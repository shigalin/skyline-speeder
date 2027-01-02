// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 CYBERVERSE LLC
/*
 * Skyline Speeder congestion-control prototype.
 *
 * A rate-driven controller for a fixed target deployment (10-20% sustained
 * random loss, 100-300ms RTT, fairness explicitly not a goal). M2 owns
 * cwnd directly in every CA state, using skyline_set_cwnd_target() by
 * default or skyline_fixed_send() when explicitly selected with M4.
 * Both paths bypass PRR and the ssthresh-driven reduction machinery.
 * Those two mechanisms are
 * kept only on the M2-off path, where they are what makes a zero-module Skyline Speeder
 * profile track real CUBIC (the B1/B2 neutrality invariant this file's
 * neutral growth core exists to satisfy). That neutral core is independently
 * derived from RFC 9438 and must pass the B1/B2 parity gate before results
 * from optional modules are interpreted.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "skyline_abi.h"

#define MSEC_PER_SEC 1000ULL
#define USEC_PER_SEC 1000000ULL
#define NSEC_PER_SEC 1000000000ULL
#define SKYLINE_CUBIC_C_PERMILLE 400ULL
#define SKYLINE_CUBIC_BETA_PERMILLE 700U
#define SKYLINE_MIN_CWND 4U
#define SKYLINE_FIXED_RATE_BPS 100000000ULL
/* Real CUBIC's "already past the curve's current target" growth rate --
 * see skyline_grow_cwnd()'s doc comment for why this must be ~cwnd, not 1. */
#define SKYLINE_CUBIC_STALLED_WEIGHT_SCALE 100U
/* skyline_loss_inflation_permille()'s ceiling: cap compensation at a measured
 * loss rate of 50% (1/(1-0.5) = 2.0x) regardless of how much higher the
 * flow's own EMA reads -- the target box's upper bound is 20% loss, and
 * retransmit overhead on top of that eats into the margin, so a lower
 * ceiling would leave too little headroom. An unbounded factor at
 * very high measured loss could still overshoot into self-inflicted
 * congestion, hence a ceiling at all. */
#define SKYLINE_LOSS_INFLATION_MAX_PERMILLE 500U
/* How many of the latest measured rounds count as what the path delivers
 * now, against the peak of the whole window -- see
 * skyline_drop_stale_peak(). */
#define SKYLINE_BW_RECENT_ROUNDS 3
/* Rounds over which CRUISE withdraws loss compensation that buys no
 * delivery -- see skyline_trim_inflation(). */
#define SKYLINE_INFLATION_STEPS 16U
/* The loss a trial in CRUISE may compensate for beyond the configured ceiling
 * (45% -> 1.818x, which times the default 1.10 pacing gain is 2.0x), and the
 * low rounds such a trial may last -- see skyline_trial_loss_boost(). */
#define SKYLINE_CRUISE_LOSS_MAX_PERMILLE 450U
#define SKYLINE_BOOST_TRIAL_ROUNDS 6U
#define min_t(type, left, right) ((type)(left) < (type)(right) ? (type)(left) : (type)(right))
#define max_t(type, left, right) ((type)(left) > (type)(right) ? (type)(left) : (type)(right))

char LICENSE[] SEC("license") = "GPL";

/* The ABI this object was built for, in a section of its own so that
 * skyline-speederd can read it from the file before loading anything --
 * libbpf makes the section a map named after it, whose initial value is this
 * variable alone -- and refuse an object built for another ABI than its own
 * (load_cc_object() in crates/skyline-speederd/src/main.rs). Without that a
 * mismatched pair loads, and skyline_adopt_config() takes no configuration.
 */
/* Keep the version first for older loaders. Bit 31 of the second word
 * advertises guarded adaptive CRUISE to the loader only. It is never
 * part of a connection's configurable feature_mask. */
#define SKYLINE_CC_CRUISE_GUARDS (1U << 31)
const volatile __u32 skyline_abi_version[] SEC(".rodata.abi") = {
    SKYLINE_ABI_VERSION, SKYLINE_FEATURE_FIXED_100_MBPS | SKYLINE_CC_CRUISE_GUARDS,
};

extern __u32 tcp_slow_start(struct tcp_sock *tp, __u32 acked) __ksym;
extern void tcp_cong_avoid_ai(struct tcp_sock *tp, __u32 w, __u32 acked) __ksym;
extern __u32 tcp_reno_undo_cwnd(struct sock *sk) __ksym;
extern void tcp_reno_cong_avoid(struct sock *sk, __u32 ack, __u32 acked) __ksym;

/* Written only by skyline-speederd, which publishes configuration number N
 * by writing it into config_slots[N & 1] and only then setting config_seq to
 * N -- see skyline_adopt_config() for why a flow can then take a copy that is
 * never half old and half new.
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, struct skyline_config);
} config_slots SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} config_seq SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct skyline_flow_state);
} flow_states SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct skyline_metrics);
} metrics SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} flow_count SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, SKYLINE_EVENT_RING_SIZE);
} events SEC(".maps");

static __always_inline struct tcp_sock *skyline_tcp_sk(struct sock *sk)
{
    return (struct tcp_sock *)sk;
}

static __always_inline struct inet_connection_sock *skyline_icsk(struct sock *sk)
{
    return (struct inet_connection_sock *)sk;
}

/* Keeps clang from moving memory accesses across this point. */
#define skyline_barrier() asm volatile("" ::: "memory")

static __always_inline __u32 *skyline_config_seq_get(void)
{
    __u32 key = 0;

    return bpf_map_lookup_elem(&config_seq, &key);
}

/* Whether the flow has adopted a configuration this object understands --
 * flow->config is zero until skyline_adopt_config() first succeeds.
 */
static __always_inline bool skyline_has_config(const struct skyline_flow_state *flow)
{
    return flow->config.abi_version == SKYLINE_ABI_VERSION;
}

static __always_inline bool skyline_fixed_mode(const struct skyline_config *config)
{
    const __u32 required = SKYLINE_FEATURE_FIXED_100_MBPS |
                           SKYLINE_FEATURE_ADAPTIVE_CWND | SKYLINE_FEATURE_PACING;

    return (config->feature_mask & required) == required;
}

static __always_inline bool skyline_switch_pacing(struct sock *sk,
                                                  struct skyline_flow_state *flow,
                                                  const struct skyline_config *next);

/* Copies the configuration skyline-speederd published last into
 * flow->config, or leaves flow->config as it was and returns false.
 *
 * The slot config_seq names is never the one being written: skyline-speederd
 * writes number N into config_slots[N & 1] while config_seq is still N - 1,
 * and the slot it writes next, N + 1's, is the other one again. So a copy
 * taken while config_seq stays put is whole. When config_seq moves during the
 * copy, the slot copied from may be the one now being rewritten, and the copy
 * is thrown away; the flow tries again at its next round.
 *
 * The objects are built for x86 (-D__TARGET_ARCH_x86), where loads are not
 * reordered with other loads and each map update skyline-speederd makes is a
 * bpf() system call made after the previous one returned. What remains is
 * the compiler: the volatile reads and the barriers keep the copy between
 * the two reads of config_seq. A port to a weakly ordered architecture needs
 * acquire semantics on both reads.
 */
static __always_inline bool skyline_adopt_config(struct sock *sk, struct skyline_flow_state *flow,
                                                bool *paced)
{
    __u32 *seq_ptr = skyline_config_seq_get();
    const struct skyline_config *published;
    struct skyline_config copy;
    __u32 seq;
    __u32 slot;

    if (!seq_ptr)
        return false;
    seq = *(volatile __u32 *)seq_ptr;
    slot = seq & 1U;
    published = bpf_map_lookup_elem(&config_slots, &slot);
    if (!published)
        return false;
    skyline_barrier();
    __builtin_memcpy(&copy, published, sizeof(copy));
    skyline_barrier();
    if (*(volatile __u32 *)seq_ptr != seq || copy.abi_version != SKYLINE_ABI_VERSION)
        return false;

    /* init can read the same slot already adopted by the handshake ACK. */
    *paced = flow->config_seq != seq && skyline_switch_pacing(sk, flow, &copy);
    __builtin_memcpy(&flow->config, &copy, sizeof(copy));
    flow->config_seq = seq;
    return true;
}

static __always_inline struct skyline_metrics *skyline_metrics_get(void)
{
    __u32 key = 0;

    return bpf_map_lookup_elem(&metrics, &key);
}

static __always_inline struct skyline_flow_state *skyline_flow_get(struct sock *sk)
{
    return bpf_sk_storage_get(&flow_states, sk, 0,
                              BPF_SK_STORAGE_GET_F_CREATE);
}

static __always_inline struct skyline_flow_state *skyline_flow_lookup(struct sock *sk)
{
    return bpf_sk_storage_get(&flow_states, sk, 0, 0);
}

static __always_inline __u64 *skyline_flow_count_get(void)
{
    __u32 key = 0;

    return bpf_map_lookup_elem(&flow_count, &key);
}

static __always_inline void skyline_emit(struct sock *sk, __u32 type, __u32 state,
                                     __u64 value_a, __u64 value_b)
{
    struct skyline_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);

    if (!event)
        return;
    event->timestamp_ns = bpf_ktime_get_ns();
    /* bpf_get_socket_cookie() is not available to struct_ops programs. */
    event->socket_cookie =
        (__u64)BPF_CORE_READ(sk, __sk_common.skc_cookie.counter);
    event->type = type;
    event->state = state;
    event->value_a = value_a;
    event->value_b = value_b;
    bpf_ringbuf_submit(event, 0);
}

static __noinline __u64 skyline_cube_root(__u64 value)
{
    __u64 low = 0;
    /* The caller caps the input to 2.5e15; ten steps keep verifier
     * complexity bounded while resolving K to about 0.13 ms.
     */
    __u64 high = 135722ULL;

#pragma clang loop unroll(disable)
    for (int index = 0; index < 10; index++) {
        __u64 middle = low + ((high - low) >> 1);
        __u64 square = middle * middle;
        __u64 cube = square * middle;

        if (cube <= value)
            low = middle + 1;
        else
            high = middle;
    }
    return low ? low - 1 : 0;
}

/* Real CUBIC's growth curve -- only exercised on the M2-off path (B1/B2
 * neutrality), see skyline_grow_cwnd().
 */
static __always_inline __u32 skyline_cubic_target(struct skyline_flow_state *flow,
                                               __u32 cwnd, __u64 now_ns)
{
    __u64 elapsed_ms;
    __u64 difference;
    __u64 offset;
    __u64 cubic_delta;

    if (!flow->epoch_start_ns) {
        flow->epoch_start_ns = now_ns;
        if (!flow->w_max)
            flow->w_max = cwnd;
        /* K (the time constant for reaching w_max on the cubic curve) is
         * computed ONCE here, from the cwnd at the START of this growth
         * epoch, and held fixed for the epoch's entire duration -- mirrors
         * real CUBIC's bictcp_update() (net/ipv4/tcp_cubic.c), which
         * computes ca->bic_K only when ca->epoch_start == 0 and never
         * touches it again until the next reduction event. Recomputing the
         * equivalent of K from the live (continuously growing) cwnd on
         * every call instead is a runaway, self-reinforcing overshoot (the
         * concave growing-from-below-toward-w_max phase flips to the convex
         * target-above-w_max phase far earlier than real elapsed time would
         * justify.
         */
        difference = flow->w_max > cwnd ? flow->w_max - cwnd : 0;
        difference = min_t(__u64, difference, 1000000ULL);
        flow->epoch_k_ms = (__u32)skyline_cube_root(difference * 2500000000ULL);
    }

    elapsed_ms = (now_ns - flow->epoch_start_ns) / 1000000ULL;
    offset = elapsed_ms > flow->epoch_k_ms
                 ? elapsed_ms - flow->epoch_k_ms
                 : flow->epoch_k_ms - elapsed_ms;
    if (offset > 100000ULL)
        offset = 100000ULL;
    cubic_delta = SKYLINE_CUBIC_C_PERMILLE * offset * offset * offset;
    cubic_delta /= 1000000000000ULL;

    if (elapsed_ms < flow->epoch_k_ms)
        return flow->w_max > cubic_delta ? flow->w_max - cubic_delta : SKYLINE_MIN_CWND;
    return flow->w_max + cubic_delta;
}

/* Whether this ACK ends the round whose end is `next`: it delivered a packet
 * sent once `next` packets had been delivered. Compared as BBR compares it,
 * !before() in 32 bits, because tp->delivered wraps after 2^32 segments --
 * about 6 TB, 14 hours at 1 Gbit/s on one connection. Compared as plain
 * integers, rounds at the wrap either ended on every ACK for a round trip or
 * two or, when the end fell just past the wrap, were never reached again --
 * and with them everything that runs on rounds stopped for the rest of the
 * connection: the bandwidth window, the loss EMA, the guardrail, the end of
 * STARTUP, configuration adoption. An ACK that timed no packet
 * (prior_mstamp 0) has a prior_delivered of 0 and ends no round, as before.
 */
static __always_inline bool skyline_round_reached(const struct rate_sample *sample, __u64 next)
{
    return sample->prior_mstamp && (__s32)(sample->prior_delivered - (__u32)next) >= 0;
}

static __always_inline bool skyline_new_round(struct tcp_sock *tp,
                                          struct skyline_flow_state *flow,
                                          const struct rate_sample *sample)
{
    if (!skyline_round_reached(sample, flow->next_round_delivered))
        return false;
    flow->next_round_delivered = tp->delivered;
    return true;
}

static __always_inline __u64 skyline_rate_sample_bps(struct tcp_sock *tp,
                                                 const struct rate_sample *sample)
{
    __u64 bytes;
    __u64 interval;

    if (sample->delivered <= 0 || sample->interval_us <= 0)
        return 0;
    bytes = (__u64)sample->delivered * max_t(__u32, tp->mss_cache, 1U);
    interval = sample->interval_us;
    return bytes * 8ULL * USEC_PER_SEC / interval;
}

static __always_inline void skyline_reset_loss_boost(struct skyline_flow_state *flow)
{
    flow->boost_withdrawn = SKYLINE_INFLATION_STEPS;
    flow->boost_low_rounds = 0;
    flow->boost_low_streak = 0;
    flow->boost_ref_bps = flow->bw_bps;
}

/* Starts the flow's model over on the configuration skyline_adopt_config()
 * just put in flow->config.
 */
static __always_inline void skyline_reset_generation(struct skyline_flow_state *flow,
                                                  struct tcp_sock *tp, bool switching)
{
    flow->mode = SKYLINE_MODE_STARTUP;
    flow->plateau_rounds = 0;
    flow->prior_cwnd = tp->snd_cwnd;
    if (!(flow->config.feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND)) {
        flow->w_max = tp->snd_cwnd;
        flow->epoch_start_ns = bpf_ktime_get_ns();
        flow->prr_delivered = 0;
    } else if (!switching || !(flow->config.feature_mask & SKYLINE_FEATURE_PACING) ||
               skyline_fixed_mode(&flow->config)) {
        flow->handoff_bw_bps = 0;
        flow->handoff_rtt_us = 0;
        flow->handoff_queue_rtt_us = 0;
    }
    /* A live handoff already reached a round boundary. If CE is pending,
     * let skyline_update_model() consume that boundary and the mark
     * together on this ACK, before either counter is rebased. */
    if (!switching || !(flow->config.feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND) ||
        flow->last_delivered_ce == tp->delivered_ce) {
        flow->last_delivered_ce = tp->delivered_ce;
        flow->next_round_delivered = tp->delivered;
    }
    flow->ce_round = 0;
    flow->last_loss_delivered = tp->delivered;
    flow->min_rtt_us = 0;
    flow->min_rtt_stamp_us = 0;
    flow->min_srtt_us = 0;
    flow->min_srtt_stamp_us = 0;
    flow->bw_bps = 0;
    flow->prior_round_bw_bps = 0;
    flow->round_rate_bps = 0;
#pragma unroll
    for (int index = 0; index < SKYLINE_BW_SAMPLES; index++)
        flow->bw_samples[index] = 0;
    /* With M2 off, w_max == cwnd (both set above), so the correct
     * frozen K for this instant is 0 (see skyline_cubic_target()'s doc
     * comment) -- keeps epoch_k_ms consistent with the reset w_max instead
     * of carrying over a stale value from before this reset.
     */
    flow->epoch_k_ms = 0;
    flow->tcp_cwnd = tp->snd_cwnd;
    flow->ack_cnt = 0;
    flow->recovery_active = 0;
    flow->loss_rate_ppm = 0;
    flow->last_lost = tp->lost;
    flow->last_loss_rate_delivered = tp->delivered;
    flow->queue_clamped = 0;
    flow->round_rwnd_limited = 0;
    flow->startup_hold_rounds = 0;
    flow->cruise_rwnd_holds = 0;
    flow->last_round_delivered = tp->delivered;
    skyline_reset_loss_boost(flow);
    flow->app_bw_bps = 0;
    flow->app_bw_rounds = 0;
}

static __always_inline void skyline_transition(struct sock *sk,
                                           struct skyline_flow_state *flow,
                                           __u32 next_mode, struct skyline_metrics *metric)
{
    if (flow->mode == next_mode)
        return;
    skyline_emit(sk, SKYLINE_EVENT_STATE, next_mode, flow->mode, next_mode);
    flow->mode = next_mode;
    if (metric)
        metric->state_transitions++;
}

/* The robust "no queueing" baseline for a flow -- deliberately max(), not
 * min(), of min_rtt_us and min_srtt_us. Under netem reordering a fraction of
 * packets legitimately bypass the emulated delay (they are not retransmits,
 * so rate_sample.is_retrans filtering would not help), so a raw per-packet
 * RTT sample genuinely collapses toward 0 -- and with it, flow->min_rtt_us.
 * tp->srtt_us is a 1/8-scaled EWMA and settles near
 * (1 - reorder_fraction) * base_delay instead, so its windowed minimum
 * (flow->min_srtt_us, maintained in skyline_update_model() the same way as
 * min_rtt_us) stays a meaningful baseline through the same reordering.
 * Taking the max of the two means this can only ever RAISE the baseline
 * relative to using min_rtt_us alone -- i.e. only ever shrink the computed
 * queue delay and grow the BDP target (skyline_bdp_packets()) -- both
 * anti-collapse directions, never a new way to overshoot.
 */
static __always_inline __u64 skyline_base_rtt_us(struct skyline_flow_state *flow)
{
    return max_t(__u64, flow->min_rtt_us, flow->min_srtt_us);
}

/* The queue-delay guardrail threshold, as max(fixed floor, ratio-of-base-RTT)
 * -- config->max_queue_delay_permille == 0 (the default) returns exactly
 * max_queue_delay_us unchanged. A deliberately-set ratio lets the guardrail
 * widen automatically as base RTT grows, so cruise_inflight_gain/
 * cruise_pacing_gain can be tuned more aggressively on high-RTT paths
 * without the guardrail tripping purely from the RTT being larger.
 */
static __always_inline __u64 skyline_delay_threshold_us(__u64 base,
                                                       const struct skyline_config *config)
{
    __u64 relative;

    if (!config->max_queue_delay_permille)
        return config->max_queue_delay_us;
    relative = base * config->max_queue_delay_permille / 1000U;
    return max_t(__u64, config->max_queue_delay_us, relative);
}

static __always_inline __u64 skyline_max_queue_delay_us(struct skyline_flow_state *flow,
                                                       const struct skyline_config *config)
{
    return skyline_delay_threshold_us(skyline_base_rtt_us(flow), config);
}

static __always_inline __u64 skyline_queue_delay_us(struct tcp_sock *tp,
                                                struct skyline_flow_state *flow)
{
    __u64 srtt = tp->srtt_us >> 3;
    __u64 base = skyline_base_rtt_us(flow);

    return srtt > base ? srtt - base : 0;
}

/* Only measured rounds can corroborate an app-limited raise. */
static __always_inline __u64 skyline_recent_peak(const struct skyline_flow_state *flow)
{
    return max_t(__u64, flow->bw_samples[0], flow->bw_samples[1]);
}

/* Whether an unclamped adaptive CRUISE flow has a short queue and recent
 * delivery of at least 60% of bw_bps. Loss compensation above the configured
 * ceiling needs this on every ACK. It does not rule out a policer: once the
 * burst has left the filter, a policed flow delivers all of its estimate
 * without a queue. skyline_trial_loss_boost() tells the two apart.
 */
static __always_inline bool skyline_cruise_short_queue_supported(struct tcp_sock *tp,
                                                                 struct skyline_flow_state *flow,
                                                                 const struct skyline_config *config)
{
    __u64 base = skyline_base_rtt_us(flow);
    __u64 delay = skyline_queue_delay_us(tp, flow);
    __u64 threshold = skyline_max_queue_delay_us(flow, config);
    __u64 peak = skyline_recent_peak(flow);

    if (!peak)
        peak = flow->round_rate_bps;
    return tp->inet_conn.icsk_ca_state != TCP_CA_Loss && !skyline_fixed_mode(config) &&
           (config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND) &&
           (config->feature_mask & SKYLINE_FEATURE_PACING) &&
           flow->mode == SKYLINE_MODE_CRUISE && base && flow->bw_bps &&
           threshold && !flow->queue_clamped && !flow->ce_round &&
           tp->delivered_ce == flow->last_delivered_ce &&
           !flow->rebase_rounds && delay <= threshold / 2 &&
           peak >= flow->bw_bps * 3ULL / 5ULL;
}

/* Use the same rounding when spending a trial round and applying its gain. */
static __always_inline __u32 skyline_loss_permille(const struct skyline_flow_state *flow,
                                                  __u32 ceiling)
{
    return min_t(__u32, (flow->loss_rate_ppm + 500U) / 1000U, ceiling);
}

/* M3's role: compensate every BDP-derived cwnd target and the pacing rate
 * for bw_bps's systematic under-provisioning at this flow's own measured
 * loss rate p.
 * bw_bps is a *delivered*-rate max filter (see skyline_update_model()) -- on a
 * path with intrinsic loss p, sustaining delivered rate B requires holding
 * roughly BDP/(1-p) in flight, so every target computed straight from
 * bw_bps*base_rtt undershoots by exactly (1-p). Returns 1000 (neutral, 1.0x)
 * whenever M3 is off or loss_inflation_max_permille is unset (0, the
 * default) -- a strict identity everywhere this isn't explicitly opted into.
 *
 * In CRUISE only the part that buys delivery is kept: flow->plateau_rounds
 * withdraws the rest, see skyline_trim_inflation(). allow_cruise_boost lets
 * the part skyline_trial_loss_boost() has not withdrawn cover loss above the
 * configured ceiling, which would otherwise ratchet bw_bps down every window.
 */
static __always_inline __u32 skyline_loss_inflation_permille(struct tcp_sock *tp,
                                                          struct skyline_flow_state *flow,
                                                          const struct skyline_config *config,
                                                          bool allow_cruise_boost)
{
    __u32 inflation;
    __u32 full;
    __u32 p;

    if (!(config->feature_mask & SKYLINE_FEATURE_LOSS_CLASSIFIER))
        return 1000U;
    if (!config->loss_inflation_max_permille)
        return 1000U;
    p = skyline_loss_permille(flow, min_t(__u32, config->loss_inflation_max_permille,
                                          SKYLINE_LOSS_INFLATION_MAX_PERMILLE));
    full = 1000U * 1000U / (1000U - p);
    inflation = full;
    if ((config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND) &&
        flow->mode == SKYLINE_MODE_CRUISE) {
        __u32 trimmed = min_t(__u32, flow->plateau_rounds, SKYLINE_INFLATION_STEPS);

        inflation -= (inflation - 1000U) * trimmed / SKYLINE_INFLATION_STEPS;
    }
    if (allow_cruise_boost && flow->mode == SKYLINE_MODE_CRUISE &&
        flow->boost_round_allowed && flow->boost_withdrawn < SKYLINE_INFLATION_STEPS &&
        skyline_cruise_short_queue_supported(tp, flow, config)) {
        __u32 boosted;

        /* Never restore what the ordinary CRUISE withdrawal removed. */
        p = skyline_loss_permille(flow, SKYLINE_CRUISE_LOSS_MAX_PERMILLE);
        boosted = 1000U * 1000U / (1000U - p);
        if (boosted > full)
            inflation += (boosted - full) *
                         (SKYLINE_INFLATION_STEPS - flow->boost_withdrawn) /
                         SKYLINE_INFLATION_STEPS;
    }
    return inflation;
}

/* Finds out, once per measured round in CRUISE, how much of M3's compensation
 * the path needs. The loss rate alone cannot tell: at a policer or a shallow
 * buffer the excess is dropped without a queue, the guardrail stays silent,
 * and 1/(1-p) raises the very loss it is computed from up to its cap, while
 * delivery stays where it was. So the compensation is withdrawn one step of
 * SKYLINE_INFLATION_STEPS per round for as long as the round still delivers
 * 95% of both the opening and updated estimates. A one-round window has
 * no older peak to resist successive small declines, so any fall below
 * the opening estimate restores compensation there. On a path
 * with random loss the mode gain alone no longer covers, delivery drops and
 * the compensation is needed. Bringing it back in steps let the estimate
 * slide down with the delivery. It is also back in full when the estimate
 * grows by more than 5%, where sending more does buy delivery.
 * The count lives in flow->plateau_rounds, which has no other use once
 * STARTUP is over.
 */
static __always_inline void skyline_trim_inflation(struct skyline_flow_state *flow)
{
    __u64 reference = max_t(__u64, flow->prior_round_bw_bps, flow->bw_bps);

    if ((flow->config.bw_window_rtts == 1 && flow->bw_samples[0] < flow->prior_round_bw_bps) ||
        flow->bw_bps * 20ULL > flow->prior_round_bw_bps * 21ULL ||
        flow->bw_samples[0] * 20ULL < reference * 19ULL)
        flow->plateau_rounds = 0;
    else if (flow->plateau_rounds < SKYLINE_INFLATION_STEPS)
        flow->plateau_rounds++;
}

/* Decides, once per measured round in CRUISE, how much compensation above the
 * configured ceiling a flow gets. A loss rate does not say whether the path
 * drops packets at random or a policer drops what exceeds its rate, and at a
 * policer the compensation causes the loss it is computed from, up to its
 * ceiling. Only the answer to sending more tells them apart, so it starts
 * withdrawn and is tried. Three rounds in a row below 90% of the estimate
 * start a trial: the loss is more than the ordinary gain covers, and bw_bps
 * would follow the delivery down. One round is not enough, since a policer's
 * rate varies too. Loss only a little above what the gain covers never gets
 * that far below: every window ends a few percent under the one before. So an
 * estimate that has lost more than 5% since boost_ref_bps was set starts a trial as
 * well. Comparing single rounds with 95% instead would take a policer's
 * ordinary variation for loss; the estimate is a maximum and hides it.
 * On random loss delivery returns within a round trip or two, and the boost
 * is then withdrawn in steps until delivery falls again. If delivery stays
 * low for SKYLINE_BOOST_TRIAL_ROUNDS, sending more bought nothing: the boost
 * stays off until neither trigger holds on an eligible measured round.
 * A queue ends a trial at once. With bw_window_rtts of 3 or less the estimate
 * is as noisy as the three rounds it is compared with, so there is no trial.
 */
static __always_inline bool skyline_trial_loss_boost(struct tcp_sock *tp,
                                                    struct skyline_flow_state *flow)
{
    const struct skyline_config *config = &flow->config;

    if (config->bw_window_rtts <= 3U || !config->loss_inflation_max_permille ||
        config->loss_inflation_max_permille >= SKYLINE_CRUISE_LOSS_MAX_PERMILLE ||
        !(config->feature_mask & SKYLINE_FEATURE_LOSS_CLASSIFIER))
        return false;
    /* Compare each completed CRUISE round with its own opening estimate.
     * A faster boundary ACK belongs to the next round and cannot turn
     * three good rounds into three misses. */
    if (flow->bw_samples[0] * 10ULL < flow->prior_round_bw_bps * 9ULL &&
        flow->bw_bps <= flow->prior_round_bw_bps)
        flow->boost_low_streak = min_t(__u32, flow->boost_low_streak + 1U, 3U);
    else
        flow->boost_low_streak = 0;

    /* Count delivery evidence while suspended, but never spend a trial
     * round or withdraw compensation that this ACK could not apply. */
    if (!skyline_cruise_short_queue_supported(tp, flow, config))
        return false;
    if (flow->boost_low_streak >= 3U ||
        flow->bw_bps * 20ULL < flow->boost_ref_bps * 19ULL) {
        /* The sixth attempt is still active until its first failure.
         * Rebase once, even if loss just dipped below the baseline.
         * Later low rounds must not move the recovery threshold down. */
        if (flow->boost_low_rounds >= SKYLINE_BOOST_TRIAL_ROUNDS) {
            if (flow->boost_withdrawn < SKYLINE_INFLATION_STEPS) {
                flow->boost_withdrawn = SKYLINE_INFLATION_STEPS;
                flow->boost_ref_bps = flow->bw_bps;
            }
            return false;
        }
        /* No loss above the baseline means no extra compensation to try. */
        if (skyline_loss_permille(flow, SKYLINE_CRUISE_LOSS_MAX_PERMILLE) <=
            config->loss_inflation_max_permille)
            return false;
        flow->boost_withdrawn = 0;
        flow->boost_low_rounds++;
    } else {
        /* Keep what is left of the boost while the estimate still grows. */
        if (flow->bw_bps * 20ULL <= flow->prior_round_bw_bps * 21ULL)
            flow->boost_withdrawn = min_t(__u32, flow->boost_withdrawn + 2U,
                                          SKYLINE_INFLATION_STEPS);
        /* Recovery ends this trial. A later drop gets its own budget. */
        flow->boost_low_rounds = 0;
    }
    return flow->boost_withdrawn < SKYLINE_INFLATION_STEPS;
}

static __always_inline __u32 skyline_guardrail_gain(const struct skyline_config *config)
{
    return config->guardrail_gain_permille ? config->guardrail_gain_permille : 1000U;
}

/* Ordered by measured round. RESET through CONFIRM form the recovery cycle. */
enum skyline_clamp {
    SKYLINE_CLAMP_OFF,
    SKYLINE_CLAMP_NORMAL,
    SKYLINE_DRAIN_START,
    SKYLINE_DRAIN_SETTLE,
    SKYLINE_DRAIN_CHECK,
    SKYLINE_DRAIN_RECHECK,
    SKYLINE_DRAIN_RESET,
    SKYLINE_DRAIN_HOLD,
    SKYLINE_DRAIN_BASELINE,
    SKYLINE_DRAIN_PROBE,
    SKYLINE_DRAIN_OBSERVE,
    SKYLINE_DRAIN_CONFIRM,
    SKYLINE_DRAIN_REOPEN,
    SKYLINE_DRAIN_RELEASE,
    SKYLINE_DRAIN_DONE,
};

/* A real bandwidth drop can itself lengthen srtt until cwnd / srtt matches
 * delivery. Test a smaller window before trusting that explanation forever.
 * Require two similar low peaks to filter out partial flights at a rate change.
 * Size the trial once, for a delay just inside the severe-queue threshold.
 * Recomputing the cap from each smaller flight would ratchet cwnd down.
 */
static __always_inline __u32 skyline_queue_clamp(struct tcp_sock *tp,
                                              struct skyline_flow_state *flow,
                                              __u64 threshold, bool severe,
                                              __u64 measured_peak, __u32 delivered)
{
    __u32 state = flow->queue_clamped;
    __u64 high, low, rtt, packets;

    /* Allow the old flight to drain and srtt to settle. If the delay stays
     * severe, the path itself may have got longer. Restore the normal clamp
     * and don't repeat the trial until the severe delay subsides.
     */
    if (state == SKYLINE_DRAIN_START || state == SKYLINE_DRAIN_SETTLE)
        return state + 1;
    if (state == SKYLINE_DRAIN_CHECK)
        return severe ? SKYLINE_DRAIN_RELEASE : SKYLINE_DRAIN_HOLD;
    /* A bandwidth trough can also raise srtt for several rounds. Don't
     * abandon a working ceiling on that evidence while delivery is still
     * fluctuating. The initial drain trial keeps its own deadline above.
     */
    if (state == SKYLINE_DRAIN_RECHECK) {
        if (!severe)
            return SKYLINE_DRAIN_HOLD;
        high = low = flow->bw_samples[0];
#pragma unroll
        for (int i = 1; i < 4; i++) {
            high = max_t(__u64, high, flow->bw_samples[i]);
            low = min_t(__u64, low, flow->bw_samples[i]);
        }
        if (!low || high - low > high / 50 || tp->delivered_ce != flow->last_delivered_ce)
            return SKYLINE_DRAIN_RECHECK;
        return SKYLINE_DRAIN_RELEASE;
    }
    if (state == SKYLINE_DRAIN_REOPEN)
        return SKYLINE_CLAMP_NORMAL;
    if (state == SKYLINE_DRAIN_RESET)
        return SKYLINE_DRAIN_HOLD;
    if (state >= SKYLINE_DRAIN_HOLD && state <= SKYLINE_DRAIN_CONFIRM) {
        if (severe)
            return SKYLINE_DRAIN_RECHECK;
        if (tp->delivered_ce != flow->last_delivered_ce || flow->drain_cwnd < 32U ||
            flow->drain_cwnd < flow->config.min_cwnd_packets)
            return SKYLINE_DRAIN_HOLD;
        if (state == SKYLINE_DRAIN_OBSERVE || state == SKYLINE_DRAIN_CONFIRM) {
            /* The same two capped rounds shift one slot on confirmation.
             * Reject a noisy baseline or an isolated peak. A shorter ACK
             * interval can raise the peak without delivering another packet.
             */
            __u32 i = state == SKYLINE_DRAIN_OBSERVE ? 2 : 3;

            high = max_t(__u64, flow->bw_samples[i], flow->bw_samples[i + 1]);
            low = min_t(__u64, flow->bw_samples[i], flow->bw_samples[i + 1]);
            if (!low || high - low > high / 25 || tp->snd_cwnd <= flow->drain_cwnd ||
                delivered <= flow->drain_cwnd || flow->bw_samples[0] <= high + high / 50)
                return SKYLINE_DRAIN_RESET;
            return state == SKYLINE_DRAIN_OBSERVE ? SKYLINE_DRAIN_CONFIRM : SKYLINE_DRAIN_REOPEN;
        }
        return state + 1;
    }
    if (state == SKYLINE_DRAIN_RELEASE || state == SKYLINE_DRAIN_DONE)
        return severe ? SKYLINE_DRAIN_DONE : SKYLINE_DRAIN_REOPEN;
    if (!state || (!severe && !measured_peak))
        return SKYLINE_CLAMP_NORMAL;

    high = max_t(__u64, flow->bw_samples[0], flow->bw_samples[1]);
    low = min_t(__u64, flow->bw_samples[0], flow->bw_samples[1]);
    if (high * 2 >= flow->prior_round_bw_bps || low * 5 < high * 4)
        return SKYLINE_CLAMP_NORMAL;
    /* Even a moderate queue can be sustained by an old peak. Only try a
     * smaller window once the entire filter delivers less than half of
     * that estimate. Stay just above the guardrail and limit the trial
     * to a one-eighth cut in case the longer RTT is intrinsic to the path.
     */
    if (!severe) {
        high = measured_peak;
        if (high * 2 >= flow->prior_round_bw_bps)
            return SKYLINE_CLAMP_NORMAL;
    }
    rtt = skyline_base_rtt_us(flow) + (severe ? threshold * 9 / 5 : threshold * 23 / 20);
    /* Use kB/s and microseconds so both factors fit in 32 bits. A variable
     * overflow test lowers to a 128-bit multiply the BPF target cannot emit.
     */
    if (rtt > 0xffffffffU || high / 8000ULL > 0xffffffffU)
        return SKYLINE_CLAMP_NORMAL;
    packets = (high / 8000ULL) * rtt / 1000U / max_t(__u32, tp->mss_cache, 1U);
    if (!packets || packets >= tp->snd_cwnd ||
        (!severe && packets * 8 < (__u64)tp->snd_cwnd * 7))
        return SKYLINE_CLAMP_NORMAL;
    flow->drain_cwnd = packets;
    return SKYLINE_DRAIN_START;
}

/* The preceding clamp limited both pacing and cwnd. At a standing queue
 * the window was sized for base RTT but takes a full srtt to turn over.
 * Delivery within 25% of either limit cannot establish that the path got
 * slower. Keep recording real samples, but don't let the clamp ratchet the
 * estimate down, either by early clipping or by aging out the peak.
 */
static __always_inline bool skyline_clamp_limited(struct tcp_sock *tp,
                                               struct skyline_flow_state *flow,
                                               const struct skyline_config *config,
                                               __u32 delivered)
{
    __u64 srtt = tp->srtt_us >> 3;
    __u64 window = (__u64)tp->snd_cwnd * tp->mss_cache;
    __u64 limit = flow->prior_round_bw_bps * skyline_guardrail_gain(config) / 1000U;

    if (!flow->queue_clamped || !limit)
        return false;
    /* Delivery reflects our own cap throughout the trial and its recovery
     * cycle. Protect the estimate through the first uncapped flight too.
     */
    if (flow->queue_clamped >= SKYLINE_DRAIN_START && flow->queue_clamped <= SKYLINE_DRAIN_RELEASE)
        return true;
    /* After an abandoned trial, srtt can already be falling while the
     * delay still counts as severe. The completed flight ran at the old
     * RTT. If it delivered at least 75% of the window, the window itself
     * can explain the low rate even when cwnd / new_srtt cannot.
     */
    if (flow->queue_clamped == SKYLINE_DRAIN_DONE &&
        (skyline_queue_delay_us(tp, flow) <= 2 * skyline_max_queue_delay_us(flow, config) ||
         (tp->snd_cwnd && (__u64)delivered * 4 >= (__u64)tp->snd_cwnd * 3)))
        return true;
    if (srtt && window && window <= ~0ULL / (8ULL * USEC_PER_SEC)) {
        __u64 window_bps = window * 8ULL * USEC_PER_SEC / srtt;

        limit = min_t(__u64, limit, window_bps);
    }
    return flow->round_rate_bps * 4ULL >= limit * 3ULL;
}

/* A protected peak belongs to the old RTT baseline. If the baseline ages
 * upward, the guardrail can clear even though the queue is still full.
 * Retire the protection on that ACK, before the larger RTT enters BDP.
 * Keep the current flight and recent measurements, including for a rebase
 * between round boundaries. Older slots must not bring the peak back.
 *
 * Deliberately a global function, neither static nor inlined: the verifier
 * then checks it once on its own. Inlined, every outcome of its loops is
 * followed through the rest of skyline_cong_control(), which ran past the
 * limit of one million instructions on 6.12 (about 280,000 this way). Its
 * argument may be NULL as far as that separate check knows.
 */
__noinline int skyline_rebase_bandwidth(struct skyline_flow_state *flow)
{
    __u64 peak;

    if (!flow)
        return 0;
    peak = flow->round_rate_bps;
    if (flow->app_bw_rounds >= min_t(__u32, flow->config.bw_window_rtts, SKYLINE_BW_RECENT_ROUNDS))
        flow->app_bw_bps = 0;
    peak = max_t(__u64, peak, flow->app_bw_bps);
#pragma unroll
    for (int i = 0; i < SKYLINE_BW_RECENT_ROUNDS; i++) {
        if ((__u32)i < flow->config.bw_window_rtts && flow->bw_samples[i] > peak)
            peak = flow->bw_samples[i];
    }
#pragma unroll
    for (int i = SKYLINE_BW_RECENT_ROUNDS; i < SKYLINE_BW_SAMPLES; i++)
        flow->bw_samples[i] = 0;
    flow->bw_bps = min_t(__u64, flow->bw_bps, peak);
    flow->prior_round_bw_bps = min_t(__u64, flow->prior_round_bw_bps, peak);
    return 0;
}

/* Drops a peak the path no longer delivers, instead of waiting for it to
 * leave the window. Called for a measured round that ended with the guardrail
 * tripped. While a queue stands the bottleneck is busy, so the delivery rate
 * is what it carries now; the clamp alone does not help there, because it
 * paces at guardrail_gain times the old peak. skyline_clamp_limited() first
 * rules out a round limited by our own window or pacing. rwnd_limited leaves
 * out a round the receive window held back: behind a head-of-line hole only a
 * trickle gets through while the SACKs raise srtt for a round trip, and taking
 * that for the path's rate cut 368 Mbit/s to 9.8 on a lossy path. A peak kept
 * that way still ages out of the filter. The new estimate
 * keeps a quarter of headroom: with none, the clamp drained the queue and
 * then left the link partly idle. Needs SKYLINE_BW_RECENT_ROUNDS measured
 * rounds, so one bad round changes nothing. Loss without a queue never gets
 * here: on its own it carries no congestion information.
 *
 * A global function for the reason skyline_rebase_bandwidth() is one.
 * rwnd_limited is an argument, not a condition at the call: as one it kept two
 * sets of states apart through the rest of skyline_cong_control(), 640,000
 * instructions instead of 430,000 on 6.12.
 */
__noinline int skyline_drop_stale_peak(struct skyline_flow_state *flow, __u32 rwnd_limited)
{
    __u64 recent, ceiling;
    __u32 gain;

    if (!flow || rwnd_limited || !flow->bw_samples[SKYLINE_BW_RECENT_ROUNDS - 1])
        return 0;
    gain = skyline_guardrail_gain(&flow->config);
    recent = flow->round_rate_bps;
#pragma unroll
    for (int offset = 0; offset < SKYLINE_BW_RECENT_ROUNDS; offset++) {
        if (flow->bw_samples[offset] > recent)
            recent = flow->bw_samples[offset];
    }
    if (flow->app_bw_rounds < SKYLINE_BW_RECENT_ROUNDS)
        recent = max_t(__u64, recent, flow->app_bw_bps);
    if (recent * 4000ULL >= flow->bw_bps * 3ULL * gain)
        return 0;
    ceiling = recent * 5ULL / 4ULL;
#pragma unroll
    for (int offset = SKYLINE_BW_RECENT_ROUNDS; offset < SKYLINE_BW_SAMPLES; offset++) {
        if (flow->bw_samples[offset] > ceiling)
            flow->bw_samples[offset] = ceiling;
    }
    flow->app_bw_bps = min_t(__u64, flow->app_bw_bps, ceiling);
    flow->bw_bps = ceiling;
    return 0;
}

/* Whether a delivery-rate sample that is not app-limited says anything about
 * the path. One whose interval spans a wait for a timer does not: a
 * tail-loss probe's SACK covers one packet over PTO + RTT, and the ACK of
 * a retransmission an RTO sent covers one packet over the backed-off RTO
 * plus an RTT, where an ACK-clocked sample covers about one RTT. Taken as
 * bandwidth such a sample reads as a few kbit/s. That matters most at the
 * start of a connection on a lossy path, when the max filter holds nothing
 * better and adopts it, and again after bw_window_rtts rounds of nothing
 * else: M4 then paces at a gain times it -- two packets every second or
 * two -- and each round measures only what that pace let through, so the
 * estimate never climbs back on its own (seen on a lossy field path: a
 * 35 KB response took 20.8 s, a 256 KB one 13.3 s). Leaving the sample out
 * keeps the filter either empty -- M2 slow-starts and M4 paces at that
 * window, see skyline_cold_pacing() -- or holding the last real estimate.
 * ACK-clocked samples taken in Recovery or Loss are kept: they cover about
 * one RTT like any other.
 */
static __always_inline bool skyline_sample_measures_path(struct tcp_sock *tp,
                                                     const struct rate_sample *sample)
{
    __u64 srtt_us = tp->srtt_us >> 3;

    return !srtt_us || (__u64)sample->interval_us <= 2ULL * srtt_us;
}

/* SKB_DATA_ALIGN() (include/linux/skbuff.h) rounds to SMP_CACHE_BYTES: 64 on
 * x86, the one target these objects are built for (-D__TARGET_ARCH_x86). */
#define SKYLINE_SKB_DATA_ALIGN(x) (((x) + 63U) & ~63U)
/* FLAG_SND_UNA_ADVANCED (net/ipv4/tcp_input.c), a bit of the flag argument
 * cong_control receives: this ACK moved snd_una. */
#define SKYLINE_FLAG_SND_UNA_ADVANCED 0x400

/* Marks the flow application-limited at an ACK, the way the kernel only does
 * when the application writes. tcp_rate_check_app_limited() runs from
 * tcp_sendmsg_locked(), and every packet sent before the flight it saw has
 * been delivered carries is_app_limited -- the samples skyline_update_model()
 * leaves out. A retransmission is not a write. When a segment near the end of
 * a response is lost, the retransmission RACK sends for it, or a tail-loss
 * probe, goes out after the marker of the response's own write has been
 * delivered, so its sample counts as a measurement of the path, while all it
 * covers is the handful of segments still in flight when the response ended:
 * a few hundred kbit/s at the RTTs this controller targets. On a lossy path
 * that is often the first sample a short response produces, and with nothing
 * in the filter before it, it becomes the estimate. M2 then cuts cwnd from the
 * initial window to min_cwnd_packets and M4 paces at
 * skyline_pacing_floor_bps() -- and the next response on a keep-alive, HTTP/2
 * or proxy-tunnel connection starts from there.
 *
 * So the kernel's test runs here too, on every ACK, after M2 and M4 have set
 * this ACK's window and rate: less than one segment left to send, nothing
 * waiting below TCP in the qdisc or the NIC (SKB_TRUESIZE(1), as the kernel
 * compares), and the window not full. The retransmissions this ACK releases
 * (tcp_xmit_recovery() runs after cong_control) and anything else sent before
 * the current flight is delivered are then app-limited, as the next write
 * would have made them. One of the kernel's conditions is left out on
 * purpose: that every segment marked lost has been retransmitted. With
 * nothing new to send, a retransmission cannot fill the pipe either. A flow
 * with data still waiting in the socket is never marked, so a transfer that
 * keeps its socket full is measured exactly as before.
 */
static __always_inline __u32 skyline_min_cwnd(const struct skyline_config *config);
static __always_inline __u32 skyline_bdp_packets(struct tcp_sock *tp,
                                                 struct skyline_flow_state *flow,
                                                 const struct skyline_config *config,
                                                 __u32 gain_permille, __u32 inflation);

/* Whether this ACK sees unsent socket data held back by the peer's advertised
 * receive window while cwnd still has room -- a shrunk/zero window, less than
 * one MSS of window space left, or a head-of-line hole with at least three
 * quarters of snd_wnd in use and at least half of unacked data or snd_wnd
 * already SACKed. Latched across the round because tcp_clean_rtx_queue()
 * clears sacked_out and advances snd_una before cong_control runs on the
 * cumulative ACK that closes a hole.
 */
static __always_inline bool skyline_rwnd_stalled_ack(struct tcp_sock *tp,
                                                     const struct skyline_config *config)
{
    __u32 mss = tp->mss_cache;
    __s64 in_flight;
    __u32 una_span;

    if (skyline_fixed_mode(config) ||
        !(config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND) ||
        !(config->feature_mask & SKYLINE_FEATURE_PACING) || !mss)
        return false;
    if (tp->write_seq - tp->snd_nxt < mss)
        return false;
    in_flight = (__s64)tp->packets_out - (__s64)tp->sacked_out -
                (__s64)tp->lost_out + (__s64)tp->retrans_out;
    if (in_flight < 0)
        in_flight = 0;
    if ((__u64)in_flight >= tp->snd_cwnd)
        return false;
    if (tp->snd_wnd < (__u64)skyline_min_cwnd(config) * mss)
        return true;
    una_span = tp->snd_nxt - tp->snd_una;
    if ((__u64)una_span + mss > tp->snd_wnd)
        return true;
    return tp->sacked_out > 0 &&
           (__u64)una_span * 4ULL >= (__u64)tp->snd_wnd * 3ULL &&
           ((__u64)tp->sacked_out * 2ULL >= tp->packets_out ||
            (__u64)tp->sacked_out * mss * 2ULL >= tp->snd_wnd);
}

static __always_inline void skyline_mark_app_limited(struct sock *sk, struct tcp_sock *tp)
{
    __s32 queued = BPF_CORE_READ(sk, sk_wmem_alloc.refs.counter) - 1;
    __u32 truesize_one = 1U +
                         SKYLINE_SKB_DATA_ALIGN(bpf_core_type_size(struct sk_buff)) +
                         SKYLINE_SKB_DATA_ALIGN(bpf_core_type_size(struct skb_shared_info));
    __u32 in_flight;

    if (tp->write_seq - tp->snd_nxt >= tp->mss_cache)
        return;
    if (queued >= (__s32)truesize_one)
        return;
    in_flight = tp->packets_out - (tp->sacked_out + tp->lost_out) + tp->retrans_out;
    if (in_flight >= tp->snd_cwnd)
        return;
    tp->app_limited = (tp->delivered + in_flight) ?: 1U;
}

static __always_inline bool skyline_update_model(struct sock *sk,
                                             struct tcp_sock *tp,
                                             struct skyline_flow_state *flow,
                                             const struct skyline_config *config,
                                             const struct rate_sample *sample,
                                             struct skyline_metrics *metric)
{
    __u64 now_us = bpf_ktime_get_ns() / 1000ULL;
    __u64 prior_base = skyline_base_rtt_us(flow);
    __u64 queue_delay = 0;
    __u64 max_queue_delay = 0;
    __u64 expiring_app_raise = 0;
    __u32 window = min_t(__u32, config->bw_window_rtts, SKYLINE_BW_SAMPLES);
    bool stalled_now = skyline_rwnd_stalled_ack(tp, config);
    bool new_round = skyline_new_round(tp, flow, sample);
    __u32 delivered_delta = new_round ? tp->delivered - flow->last_round_delivered : 0;
    bool was_rwnd_limited = false;
    bool rwnd_censored = false;
    bool queued = false;
    bool fresh_ce = false;
    /* Whether the round that just ended took a sample into the filter --
     * see the STARTUP plateau check below. */
    bool measured_round = false;
    bool clamp_limited = false;
    bool peak_expiring = false;

    if (stalled_now)
        flow->round_rwnd_limited = 2U;
    if (new_round) {
        was_rwnd_limited = flow->round_rwnd_limited != 0;
        /* Carry the latch through at most one pipe-refill round after a
         * hole closes, because packets already in flight before tcp_write_xmit()
         * refills snd_nxt were still paced by the stalled window.
         */
        flow->round_rwnd_limited =
            stalled_now ? 2U : (flow->round_rwnd_limited > 1U ? 1U : 0U);
        flow->last_round_delivered = tp->delivered;
        if (flow->app_bw_rounds < SKYLINE_BW_SAMPLES)
            flow->app_bw_rounds++;
    }

    if (sample->rtt_us > 0 &&
        (!flow->min_rtt_us || (__u64)sample->rtt_us < flow->min_rtt_us ||
         now_us - flow->min_rtt_stamp_us > config->min_rtt_window_us)) {
        flow->min_rtt_us = sample->rtt_us;
        flow->min_rtt_stamp_us = now_us;
    }
    /* Windowed minimum of srtt, aged the same way -- see skyline_base_rtt_us()'s
     * doc comment for why this (not min_rtt_us alone) is the robust choice
     * for the queue-delay/BDP baseline.
     */
    if (tp->srtt_us > 0) {
        __u64 srtt = tp->srtt_us >> 3;

        if (!flow->min_srtt_us || srtt < flow->min_srtt_us ||
            now_us - flow->min_srtt_stamp_us > config->min_rtt_window_us) {
            flow->min_srtt_us = srtt;
            flow->min_srtt_stamp_us = now_us;
        }
    }

    if (flow->queue_clamped && prior_base && skyline_base_rtt_us(flow) > prior_base) {
        skyline_rebase_bandwidth(flow);
        if (skyline_guardrail_gain(config) < 1000U) {
            flow->rebase_rounds = window;
            flow->rebase_cwnd = tp->snd_cwnd;
        }
    }

    /* Use the same queue and CE decision for window stalls, release of
     * the protected estimate and the guardrail state below. */
    if (new_round && (config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND)) {
        queue_delay = skyline_queue_delay_us(tp, flow);
        max_queue_delay = skyline_max_queue_delay_us(flow, config);
        queued = max_queue_delay && queue_delay > max_queue_delay;
        fresh_ce = tp->delivered_ce != flow->last_delivered_ce;
        rwnd_censored = was_rwnd_limited && !flow->queue_clamped && !queued && !fresh_ce;
    }

    if (new_round && flow->round_rate_bps) {
        __u32 flight_ref = flow->min_rtt_us
                               ? skyline_bdp_packets(tp, flow, config, 1000U, 1000U)
                               : skyline_min_cwnd(config);
        bool hold_trickle = rwnd_censored && window &&
                            flow->round_rate_bps < flow->bw_bps &&
                            (__u64)delivered_delta * 2ULL < (__u64)flight_ref &&
                            flow->cruise_rwnd_holds < window &&
                            (flow->mode != SKYLINE_MODE_STARTUP ||
                             flow->startup_hold_rounds < config->startup_plateau_rtts);

        if (hold_trickle) {
            /* A head-of-line hole or zero window let only a trickle of
             * retransmits through. Keep the peak window from aging out,
             * up to one bounded budget of stalled rounds.
             */
            flow->cruise_rwnd_holds++;
            if (flow->mode == SKYLINE_MODE_STARTUP && flow->bw_bps)
                flow->startup_hold_rounds++;
            flow->round_rate_bps = 0;
        } else {
            if (!rwnd_censored || flow->round_rate_bps >= flow->bw_bps)
                flow->cruise_rwnd_holds = 0;
            clamp_limited = skyline_clamp_limited(tp, flow, config, delivered_delta);
            /* Only test moderate queueing as the last sample supporting at
             * least half the estimate ages out. A longer path alone can
             * otherwise trigger the same trial again after every recovery.
             */
            if (clamp_limited && window)
                peak_expiring = flow->bw_samples[window - 1] * 2 >= flow->prior_round_bw_bps;
#pragma unroll
            for (int offset = SKYLINE_BW_SAMPLES - 1; offset > 0; offset--)
                flow->bw_samples[offset] = flow->bw_samples[offset - 1];
            flow->bw_samples[0] = flow->round_rate_bps;
            flow->round_rate_bps = 0;
            measured_round = true;
        }
    }
    /* Finish the refill round on the old budget. An idle writer may
     * leave no measured peak at all while the receive window reopens. */
    if (new_round && !flow->round_rwnd_limited)
        flow->cruise_rwnd_holds = 0;

    /* Remove our own floor before judging the boundary ACK. Even without
     * a measured round, a valid app-limited sample can beat the remaining
     * filter peak while falling below the old floor. */
    if (new_round && (measured_round || (flow->queue_clamped && !queued && !fresh_ce))) {
        __u64 measured_peak;

        /* A raise by an app-limited sample counts for as long as a peak in
         * the filter, but in rounds of any kind. It goes with the first
         * measured round after that: until then nothing speaks against it.
         */
        if (measured_round && flow->app_bw_rounds >= window) {
            /* With a one-round window, a raise inside the completed round
             * expires before STARTUP votes. Keep it for that vote only.
             * A peak already present at round entry has had its vote. */
            if (flow->app_bw_rounds == 1 && flow->app_bw_bps > flow->prior_round_bw_bps)
                expiring_app_raise = flow->app_bw_bps;
            /* An app-limited raise can be the last peak supporting the
             * protected estimate, just like the oldest measured slot. */
            if (clamp_limited && flow->app_bw_bps * 2 >= flow->prior_round_bw_bps)
                peak_expiring = true;
            flow->app_bw_bps = 0;
        }
        measured_peak = flow->app_bw_bps;
#pragma unroll
        for (int offset = 0; offset < SKYLINE_BW_SAMPLES; offset++) {
            if ((__u32)offset < window &&
                flow->bw_samples[offset] > measured_peak)
                measured_peak = flow->bw_samples[offset];
        }
        flow->bw_bps = measured_peak;
    }
    /* An empty filter is not seeded from a retransmission. Its sample counts
     * what was delivered between the resend and its ACK, and for the first
     * resend after a flight that lost a large part of itself that is the
     * resend alone: one packet over an RTT. As the first value in the filter
     * it would set the estimate -- and M2's cwnd and M4's pacing with it --
     * until something larger arrives. New data sent along with the resends
     * is acked a moment later, and its sample covers what the whole round
     * delivered; at the end of a response, where there is no new data,
     * skyline_mark_app_limited() has already made the resend app-limited.
     * Once there is an estimate, retransmission samples count as before: in
     * a stretch of sustained loss they are what keeps it current.
     */
    /* Keep RTT, queue, CE and loss accounting in fixed mode, but
     * never feed the delivery-rate filter or use it for sending.
     * An app-limited sample (a proxy that writes in chunks drains its queue
     * in between) can be too low but seldom too high. Once there is an
     * estimate, one above it raises it, as in the kernel's BBR
     * (bbr_update_bw(), net/ipv4/tcp_bbr.c). The raise is kept apart from
     * the filter, whose slots stand for measured rounds only. */
    if (!skyline_fixed_mode(config) && skyline_sample_measures_path(tp, sample) &&
        (flow->bw_bps || !sample->is_retrans)) {
        __u64 rate_bps = skyline_rate_sample_bps(tp, sample);

        /* A hold discarded the previous round, never this new sample. */
        if (!sample->is_app_limited && rate_bps > flow->round_rate_bps)
            flow->round_rate_bps = rate_bps;
        if (rate_bps > flow->bw_bps &&
            (!sample->is_app_limited || (flow->bw_bps && !sample->is_retrans))) {
            if (sample->is_app_limited) {
                flow->app_bw_bps = rate_bps;
                flow->app_bw_rounds = 0;
            }
            flow->bw_bps = rate_bps;
            flow->cruise_rwnd_holds = 0;
        }
    }

    /* M3's role: per-flow loss-rate EMA (ppm, alpha=1/8 -> ~8-round
     * time constant, about 8 RTT: 1/4 over rounds of about two RTT before
     * ABI 9, kept the same in time when rounds shortened), the shared
     * signal skyline_loss_inflation_permille() reads.
     * Deliberately computed unconditionally (not gated on any feature mask)
     * so a modules=[adaptive-cwnd] ablation profile (M3 off) still measures
     * the same underlying loss rate that a modules=[...,loss-classifier]
     * profile would report -- each mechanism gates its own *use* of the
     * signal instead (see skyline_loss_inflation_permille()'s own feature
     * check). tp->lost counts every segment ever marked lost, including a
     * retransmit that is itself later re-lost; tp->delivered is the
     * cumulative delivered-segment counter both already read elsewhere in
     * this function. Wait for at least one minimum window of resolved packets
     * before folding a sample in, so a trickle of retransmits during a
     * pinned receive window does not divide prior-flight losses by a handful
     * of segments and spike loss_rate_ppm toward 100%.
     */
    if (new_round) {
        __u32 min_sample = (config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND)
                               ? skyline_min_cwnd(config)
                               : SKYLINE_MIN_CWND;
        __u32 lost_delta = tp->lost - flow->last_lost;
        __u32 loss_delivered_delta = tp->delivered - flow->last_loss_rate_delivered;
        __u64 total = (__u64)lost_delta + loss_delivered_delta;

        if (total >= min_sample) {
            __u32 sample_ppm = (__u32)(1000000ULL * lost_delta / total);

            /* In whole permille a steady loss below 8 permille could never
             * lift this EMA off zero. Round only when M3 consumes the result.
             */
            flow->loss_rate_ppm = (flow->loss_rate_ppm * 7U + sample_ppm) / 8U;
            flow->last_lost = tp->lost;
            flow->last_loss_rate_delivered = tp->delivered;
        }
    }

    if (!(config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND)) {
        /* Re-enabling M2 must not replay marks from while it was off. */
        flow->last_delivered_ce = tp->delivered_ce;
    } else if (new_round) {
        bool was_startup = flow->mode == SKYLINE_MODE_STARTUP;
        bool was_clamped = flow->queue_clamped;
        bool severe = queued && queue_delay > 2 * max_queue_delay;
        bool can_drain = queued && measured_round && skyline_guardrail_gain(config) < 1000U;
        bool boost_allowed = false;

        /* Only continue the trial while queueing is still measurable.
         * CE alone calls for the ordinary clamp. Before restoring the
         * protected floor, bw_bps includes the new window and any
         * replacement peak on this boundary ACK.
         */
        if (can_drain)
            flow->queue_clamped = skyline_queue_clamp(tp, flow, max_queue_delay, severe,
                                                      peak_expiring ? flow->bw_bps : 0, delivered_delta);
        else if (queued || fresh_ce)
            flow->queue_clamped = SKYLINE_CLAMP_NORMAL;
        else
            flow->queue_clamped = SKYLINE_CLAMP_OFF;
        /* Only a continuing clamp can justify keeping the previous floor. */
        if (clamp_limited && flow->queue_clamped)
            flow->bw_bps = max_t(__u64, flow->bw_bps, flow->prior_round_bw_bps);

        /* Rebuild a full bandwidth window without a clamp or rapid
         * growth before trusting the larger RTT for the full cwnd gain.
         * The flight that cleared the clamp was still sent under it.
         */
        if (flow->rebase_rounds) {
            /* The two RTT minima can expire on different ACKs. Even the
             * new BDP can include queueing, so grant a quarter of the
             * delivered flight once per measured round, never per ACK.
             */
            if (measured_round) {
                __u64 cap = (__u64)tp->snd_cwnd + (delivered_delta + 3ULL) / 4;

                flow->rebase_cwnd = min_t(__u64, 0xffffffffU, cap);
            }
            if (flow->queue_clamped || flow->bw_bps * 20ULL > flow->prior_round_bw_bps * 21ULL)
                flow->rebase_rounds = window;
            else if (measured_round && !was_clamped)
                flow->rebase_rounds--;
        }

        if (metric)
            metric->guardrail_rounds++;
        if (flow->queue_clamped) {
            if (metric)
                metric->guardrail_hits++;
            skyline_emit(sk, SKYLINE_EVENT_GUARDRAIL, flow->mode, queue_delay,
                     max_queue_delay);
        }

        /* Only two modes (see skyline_abi.h's enum skyline_mode doc comment) --
         * STARTUP is the only transient state; once it exits to CRUISE
         * there is nothing left to check here every round.
         */
        if (was_startup) {
            __u64 growth_bps = max_t(__u64, flow->bw_bps, expiring_app_raise);

            /* Only a round that put a sample into the filter can show the
             * estimate has stopped growing. A round without one -- every
             * sample app-limited, which is every round of a connection that
             * carries short responses with idle gaps between them
             * (keep-alive, HTTP/2, a proxy's tunnel) -- can show growth
             * but cannot prove a plateau. Counted as "grew less than startup_growth_permille",
             * a few such responses were enough to end STARTUP on whatever
             * the first burst had measured (often an RTT the client's
             * still-small receive window held back), and CRUISE then paced
             * every later burst at cruise_pacing_permille times that. The
             * kernel's BBR leaves app-limited rounds out of the same check
             * (bbr_check_full_bw_reached(), net/ipv4/tcp_bbr.c).
             */
            /* At a zero threshold, equality counts only for a measured
             * round. Carrying an estimate through an app-limited round
             * or a held trickle must not erase guardrail votes or holds. */
            if (flow->prior_round_bw_bps &&
                (measured_round || growth_bps > flow->prior_round_bw_bps) &&
                growth_bps * 1000ULL >=
                    flow->prior_round_bw_bps *
                        (1000U + config->startup_growth_permille)) {
                flow->plateau_rounds = 0;
                flow->startup_hold_rounds = 0;
            } else if (measured_round) {
                if (!flow->prior_round_bw_bps)
                    flow->plateau_rounds = 0;
                else if (rwnd_censored && !flow->queue_clamped &&
                         flow->startup_hold_rounds < config->startup_plateau_rtts)
                    flow->startup_hold_rounds++;
                else
                    flow->plateau_rounds++;
            }
            /* The clamp above slows this round down whatever happens here.
             * Leaving STARTUP is for good, though, and one round over the
             * threshold may be jitter or a passing burst: ending STARTUP on
             * it kept the flow at CRUISE's gain on whatever it had measured
             * so far. So a single trip only counts as half a plateau, which
             * a round of real growth clears again, and STARTUP ends on the
             * second trip in a row or the second without growth in between.
             * A CE mark, or a queue twice the threshold, ends it at once.
             */
            if (flow->queue_clamped) {
                if (was_clamped || fresh_ce || severe)
                    flow->plateau_rounds = config->startup_plateau_rtts;
                else
                    flow->plateau_rounds += (config->startup_plateau_rtts + 1U) / 2U;
            }
            if (skyline_fixed_mode(config) ||
                flow->plateau_rounds >= config->startup_plateau_rtts) {
                skyline_transition(sk, flow, SKYLINE_MODE_CRUISE, metric);
                flow->plateau_rounds = 0;
                flow->cruise_rwnd_holds = 0;
            }
        } else if (measured_round) {
            skyline_trim_inflation(flow);
            if (!was_clamped && !flow->queue_clamped)
                boost_allowed = skyline_trial_loss_boost(tp, flow);
        }
        /* Start the reference at CRUISE entry, even if a STARTUP clamp
         * cleared at a higher rate. A clamp or its release also starts a
         * fresh reference, including on an unmeasured boundary. */
        if (flow->mode == SKYLINE_MODE_CRUISE) {
            /* This slot held the STARTUP hold count until the transition. */
            flow->boost_round_allowed = boost_allowed;
            if (was_startup || was_clamped || flow->queue_clamped)
                skyline_reset_loss_boost(flow);
            else
                flow->boost_ref_bps = max_t(__u64, flow->boost_ref_bps, flow->bw_bps);
        }
        /* During a severe queue, wait for two consistent samples for the
         * window trial. Clipping the estimate on a partial flight first
         * would reduce both pacing and cwnd before the trial even starts.
         */
        if (measured_round && flow->queue_clamped && !clamp_limited && !(can_drain && severe))
            skyline_drop_stale_peak(flow, was_rwnd_limited);
        flow->prior_round_bw_bps = flow->bw_bps;
        flow->ce_round = fresh_ce;
        flow->last_delivered_ce = tp->delivered_ce;
    }
    return new_round;
}

/* M2's cwnd floor -- config->min_cwnd_packets, never below SKYLINE_MIN_CWND
 * (see skyline_abi.h's min_cwnd_packets doc comment for why a BDP-derived
 * target alone is too small for thin flows on a lossy path). The max() is
 * not just defensive: it is what keeps this floor from ever dropping under
 * the one the M2-off path uses, whatever userspace wrote. M2-on path only --
 * skyline_grow_cwnd()/skyline_apply_prr()/skyline_set_state() keep the fixed
 * SKYLINE_MIN_CWND so this knob cannot perturb B1/B2 neutrality.
 */
static __always_inline __u32 skyline_min_cwnd(const struct skyline_config *config)
{
    return max_t(__u32, config->min_cwnd_packets, SKYLINE_MIN_CWND);
}

/* tcp_is_cwnd_limited() (include/net/tcp.h): the window limited the flow in
 * the last round trip (is_cwnd_limited, kept by tcp_cwnd_validate() for every
 * congestion control), or, in slow start, it is below twice the most the
 * flow had in flight in that time.
 */
static __always_inline bool skyline_cwnd_limited(struct tcp_sock *tp)
{
    if (BPF_CORE_READ_BITFIELD(tp, is_cwnd_limited))
        return true;
    if (tp->snd_cwnd < tp->snd_ssthresh)
        return tp->snd_cwnd < 2U * tp->max_packets_out;
    return false;
}

static __always_inline __u32 skyline_bdp_packets(struct tcp_sock *tp,
                                             struct skyline_flow_state *flow,
                                             const struct skyline_config *config,
                                             __u32 gain_permille, __u32 inflation)
{
    __u64 bytes;
    __u64 packets;
    __u64 base_rtt;

    if (!flow->bw_bps || !flow->min_rtt_us)
        return tp->snd_cwnd;
    base_rtt = skyline_base_rtt_us(flow);
    bytes = flow->bw_bps * base_rtt;
    bytes /= 8ULL * USEC_PER_SEC;
    bytes = bytes * gain_permille / 1000U;
    /* M3's role: see skyline_loss_inflation_permille()'s doc comment --
     * identity (1000/1000) outside the feature/regime this compensates for.
     */
    bytes = bytes * inflation / 1000U;
    packets = bytes / max_t(__u32, tp->mss_cache, 1U);
    return max_t(__u32, packets, skyline_min_cwnd(config));
}

/* SKYLINE_FEATURE_AUTO_PACING: kernel-equivalent pacing-rate ceiling for when
 * M4 (SKYLINE_FEATURE_PACING) is off, ported from tcp_update_pacing_rate()
 * (net/ipv4/tcp_input.c) -- see skyline_abi.h's SKYLINE_FEATURE_AUTO_PACING doc
 * comment for why this exists. Deliberately mirrors the kernel's exact
 * integer arithmetic (same constants, same order of operations) rather
 * than a simplified re-derivation, to avoid introducing a *different*
 * fidelity bug while fixing this one.
 */
static __always_inline void skyline_apply_auto_pacing_rate(struct sock *sk, struct tcp_sock *tp)
{
    __u64 rate;
    __u32 ratio;
    __u32 basis;

    if (!tp->srtt_us)
        return;
    /* Slow Start: cwnd < ssthresh/2 (approaching-end-of-slow-start still
     * uses the steeper 200% ratio, per the kernel's own comment) ->
     * 200%; Congestion Avoidance -> 120%. Mirrors
     * net_ipv4_sysctl_tcp_pacing_ss_ratio/_ca_ratio's compiled-in
     * defaults (200/120) -- not exposed as separate Skyline Speeder config knobs
     * since this path only exists to match kernel behavior, not to be an
     * independently-tunable Skyline Speeder feature.
     */
    ratio = (tp->snd_cwnd < tp->snd_ssthresh / 2) ? 200U : 120U;
    basis = max_t(__u32, tp->snd_cwnd, tp->packets_out);
    rate = (__u64)max_t(__u32, tp->mss_cache, 1U) * 80000ULL * (__u64)ratio * (__u64)basis;
    rate /= tp->srtt_us;
    if (rate > sk->sk_max_pacing_rate)
        rate = sk->sk_max_pacing_rate;
    sk->sk_pacing_status = SK_PACING_NEEDED;
    sk->sk_pacing_rate = rate;
}

/* M4's floor: never pace a flow below one minimum window per round trip --
 * the pacing counterpart of the cwnd floor (skyline_min_cwnd() with M2 on,
 * SKYLINE_MIN_CWND without it). skyline_sample_measures_path() keeps the
 * known kinds of bogus sample out of the bandwidth filter; this is the
 * backstop for whatever else leaves the filter holding a rate far below what
 * the window already allows, so that a round M2 sized at min_cwnd packets is
 * never spread over seconds by pacing. It is applied after the guardrail's
 * gain, before the pacing caps, just as the window floor precedes its caps.
 * 32 packets of 1448 bytes over 85 ms is 4.4 Mbit/s, so on the paths this
 * controller targets it only binds when the estimate is broken.
 */
static __always_inline __u64 skyline_pacing_floor_bps(struct tcp_sock *tp,
                                                      struct skyline_flow_state *flow,
                                                      const struct skyline_config *config)
{
    __u64 rtt_us = skyline_base_rtt_us(flow);
    __u32 packets = (config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND)
                        ? skyline_min_cwnd(config)
                        : SKYLINE_MIN_CWND;

    /* Pair the carried bandwidth with its own RTT. The new filter may
     * have seen only a single, unusually short timing sample. */
    if (!flow->bw_bps && (config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND) &&
        flow->handoff_rtt_us)
        rtt_us = flow->handoff_rtt_us;
    if (!rtt_us)
        rtt_us = tp->srtt_us >> 3;
    if (!rtt_us)
        return 0;
    return (__u64)packets * max_t(__u32, tp->mss_cache, 1U) * 8ULL * USEC_PER_SEC / rtt_us;
}

/* The old estimate can only bound a carried rate. Apply the new window
 * floor before converting the bound from bits/s to socket bytes/s. */
static __always_inline __u64 skyline_handoff_limit(struct tcp_sock *tp,
                                                 struct skyline_flow_state *flow,
                                                 const struct skyline_config *config,
                                                 __u64 reference_bps, __u32 gain)
{
    __u64 rate = reference_bps * gain / 1000U;
    __u64 floor = skyline_pacing_floor_bps(tp, flow, config);

    return max_t(__u64, rate, floor) / 8;
}

/* A successful handoff clears the rate filter, and the switching ACK may
 * be app-limited or a retransmission. Bound the rate already on the socket
 * before losing the old estimate. A fresh sample can replace it as usual. */
static __always_inline bool skyline_switch_pacing(struct sock *sk,
                                                  struct skyline_flow_state *flow,
                                                  const struct skyline_config *next)
{
    const struct skyline_config *old = &flow->config;
    bool was_fixed = skyline_fixed_mode(old);
    bool pacing = next->feature_mask & SKYLINE_FEATURE_PACING;
    __u64 cap = sk->sk_max_pacing_rate;

    if (!skyline_has_config(flow) || skyline_fixed_mode(next) || (!was_fixed && !pacing))
        return false;
    if (pacing) {
        struct tcp_sock *tp = skyline_tcp_sk(sk);
        bool adaptive = next->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND;
        bool ce = adaptive && tp->delivered_ce != flow->last_delivered_ce;
        bool cruise = flow->mode == SKYLINE_MODE_CRUISE &&
                      (old->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND) &&
                      (old->feature_mask & SKYLINE_FEATURE_PACING);

        /* M4 can be enabled before the first usable sample. Request TCP
         * pacing on that ACK without taking over from an active fq. */
        if (sk->sk_pacing_status == SK_PACING_NONE)
            sk->sk_pacing_status = SK_PACING_NEEDED;
        cap = min_t(__u64, cap, next->max_pacing_bps / 8);
        /* Keep the reference across repeated updates. On entry from
         * CUBIC these slots must be initialized even without a sample. */
        if (adaptive && (flow->bw_bps || !(old->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND))) {
            flow->handoff_bw_bps = flow->bw_bps;
            flow->handoff_rtt_us = skyline_base_rtt_us(flow);
            flow->handoff_queue_rtt_us = 0;
        } else if (adaptive && flow->handoff_bw_bps) {
            /* App-limited ACKs can establish a shorter path before the
             * next update resets both minima. Keep the lowest usable
             * interim baseline without changing the pacing floor. */
            __u64 base = skyline_base_rtt_us(flow);
            __u32 saved = flow->handoff_queue_rtt_us;
            bool usable = skyline_delay_threshold_us(base, next) != 0;
            bool saved_usable = skyline_delay_threshold_us(saved, next) != 0;

            /* If queue detection is temporarily disabled, still retain
             * the lower RTT for a later update that re-enables it. */
            if (base && (!saved || (usable == saved_usable ? base < saved : usable)))
                flow->handoff_queue_rtt_us = base;
        }
        /* The old CRUISE allowance expires even if M2 is being disabled.
         * Keep the ordinary loss compensation when there is no clamp. */
        if (flow->bw_bps && (ce || cruise)) {
            __u32 gain = skyline_guardrail_gain(adaptive ? next : old);

            if (!ce && !flow->queue_clamped)
                gain = old->cruise_pacing_permille *
                       skyline_loss_inflation_permille(tp, flow, old, false) / 1000U;
            cap = min_t(__u64, cap, skyline_handoff_limit(tp, flow, next, flow->bw_bps, gain));
        }
    }
    /* Preserve the fixed-mode release across both handshake/init and
     * round boundaries. Ordinary adaptive updates only lower a rate. */
    if (was_fixed || sk->sk_pacing_rate > cap ||
        ((old->feature_mask & SKYLINE_FEATURE_FIXED_100_MBPS) &&
         (old->feature_mask & SKYLINE_FEATURE_PACING) &&
         next->max_pacing_bps != old->max_pacing_bps &&
         sk->sk_pacing_rate == old->max_pacing_bps / 8)) {
        sk->sk_pacing_rate = cap;
        return true;
    }
    return false;
}

/* The socket clamp can be lower than even the configured window floor. */
static __always_inline __u32 skyline_window_cap(struct tcp_sock *tp,
                                               const struct skyline_config *config)
{
    __u32 cap = tp->snd_cwnd_clamp;

    return config->max_cwnd_packets ? min_t(__u32, config->max_cwnd_packets, cap) : cap;
}

/* Keep compensating through queueing. Only a fresh CE mark suppresses the
 * factor for the round. Fixed mode has no delivery estimate, so CRUISE
 * never trims the factor and plateau_rounds stays zero. */
static __always_inline __u32 skyline_fixed_inflation(struct tcp_sock *tp,
                                                     struct skyline_flow_state *flow,
                                                     const struct skyline_config *config)
{
    return flow->ce_round ? 1000U : skyline_loss_inflation_permille(tp, flow, config, false);
}

/* The opt-in send budget applies per connection.
 * RTT only sizes the window. Retransmissions come out of the same budget, so
 * at loss rate p a flat rate delivers only (1-p) of it. M3's factor
 * (`inflation`, permille) makes up for that, before the hard caps. */
static __always_inline void skyline_fixed_send(struct sock *sk, struct tcp_sock *tp,
                                              const struct skyline_config *config,
                                              __u32 inflation, bool initial)
{
    __u64 rate = SKYLINE_FIXED_RATE_BPS / 1000U * inflation;
    __u32 cap = skyline_window_cap(tp, config);
    __u32 rtt = tp->srtt_us >> 3;

    if (config->max_pacing_bps)
        rate = min_t(__u64, rate, config->max_pacing_bps);
    rate = min_t(__u64, rate / 8, sk->sk_max_pacing_rate);
    sk->sk_pacing_status = SK_PACING_NEEDED;
    sk->sk_pacing_rate = rate;

    /* Keep the configured initial window. Then allow two smoothed
     * RTTs at the capped byte rate, rounded up to whole segments. */
    if (!initial && rtt && tp->mss_cache) {
        __u64 unit = tp->mss_cache * USEC_PER_SEC;
        __u64 packets = (2 * rate * rtt + unit - 1) / unit;

        tp->snd_cwnd = max_t(__u64, packets, skyline_min_cwnd(config));
    }
    tp->snd_cwnd = min_t(__u32, tp->snd_cwnd, cap);
}

/* Use the unchanged bandwidth filter for both pacing and the window.
 * A zero allowance leaves the normal model in full control. */
static __always_inline __u32 skyline_send_allowance(struct tcp_sock *tp,
                                                   struct skyline_flow_state *flow,
                                                   const struct rate_sample *sample)
{
    const struct skyline_config *config = &flow->config;
    __u64 base = skyline_base_rtt_us(flow);
    __u64 delay = skyline_queue_delay_us(tp, flow);
    __u64 threshold = skyline_max_queue_delay_us(flow, config);
    __u64 peak = skyline_recent_peak(flow);
    __u32 guard = skyline_guardrail_gain(config);
    __u32 cruise = config->cruise_pacing_permille;
    __u32 gain = 0;

    if (!base || !flow->bw_bps || !tp->mss_cache || !threshold ||
        guard >= 1000U || cruise <= 1000U || flow->mode != SKYLINE_MODE_CRUISE ||
        flow->queue_clamped > SKYLINE_CLAMP_NORMAL ||
        flow->ce_round || tp->delivered_ce != flow->last_delivered_ce ||
        flow->rebase_rounds || flow->recovery_active || sample->losses > 0 ||
        sample->is_retrans || sample->is_app_limited ||
        tp->write_seq - tp->snd_nxt < tp->mss_cache ||
        (__u64)(tp->snd_nxt - tp->snd_una) * 8 >= (__u64)tp->snd_wnd * 7 ||
        delay > 2 * threshold)
        return 0;

    /* Probe faster while the queue is short. With a shallow clamp
     * keep most of the measured rate if a recent flight supports it. */
    if (!flow->queue_clamped && delay <= threshold / 2 && peak >= flow->bw_bps * 3 / 5)
        gain = cruise + min_t(__u32, 200U, (cruise - 1000U) * 2);
    if (flow->queue_clamped && flow->loss_rate_ppm < 30000U) {
        __u64 low = min_t(__u64, flow->bw_samples[0], flow->bw_samples[1]);
        /* Keep at least one permille of a non-neutral cut. */
        __u32 limit = 1000U - max_t(__u32, 1U, (1000U - guard) / 8);

        if (peak >= flow->bw_bps * 3 / 4) {
            gain = limit;
        } else if (low * 4 >= peak * 3 && low * 10 >= flow->bw_bps * 3) {
            /* A base-RTT clamp can itself explain two low rounds
             * after the path clears. Test 25% above the lower one,
             * never above the ordinary allowance. */
            gain = min_t(__u64, limit, low * 1250 / flow->bw_bps);
        }
    }

    return gain;
}

/* Test each baseline separately: a ratio-only threshold can round to
 * zero for one path while remaining active for the other. */
static __always_inline bool skyline_severe_delay(__u64 srtt, __u64 base,
                                                const struct skyline_config *config)
{
    __u64 threshold = skyline_delay_threshold_us(base, config);

    return base && threshold && srtt > base + 2 * threshold;
}

/* A mark can arrive after the switch, and a new RTT minimum can hide
 * an existing queue. Bound the carried rate without seeding either filter. */
static __always_inline bool skyline_guard_handoff(struct sock *sk, struct tcp_sock *tp,
                                                 struct skyline_flow_state *flow,
                                                 const struct skyline_config *config)
{
    __u64 srtt = tp->srtt_us >> 3;
    __u64 rate;

    if (!flow->ce_round && tp->delivered_ce == flow->last_delivered_ce &&
        !skyline_severe_delay(srtt, flow->handoff_rtt_us, config) &&
        !skyline_severe_delay(srtt, flow->handoff_queue_rtt_us, config) &&
        !skyline_severe_delay(srtt, skyline_base_rtt_us(flow), config))
        return false;
    rate = skyline_handoff_limit(tp, flow, config, flow->handoff_bw_bps, skyline_guardrail_gain(config));
    rate = min_t(__u64, rate, config->max_pacing_bps / 8);
    rate = min_t(__u64, rate, sk->sk_max_pacing_rate);
    if (sk->sk_pacing_rate <= rate)
        return false;
    sk->sk_pacing_rate = rate;
    return true;
}

/* Paces a flow that has no bandwidth estimate yet: the window at
 * the current gain per smoothed RTT, with cwnd / srtt in place
 * of the estimate. Left alone, the socket keeps whatever rate it had. A low
 * one from the handshake or an earlier congestion control spreads the initial
 * window over several round trips. None at all sends it at line rate, into
 * whatever buffer the path has. Recomputed on every ACK, so it follows slow
 * start and does not hold it back. Needs M2, whose window this is. Before
 * the first RTT sample only the caps apply.
 */
static __always_inline bool skyline_cold_pacing(struct sock *sk, struct tcp_sock *tp,
                                               struct skyline_flow_state *flow,
                                               const struct skyline_config *config)
{
    __u64 cap = config->max_pacing_bps ? config->max_pacing_bps : ~0ULL;
    __u32 rtt = tp->srtt_us >> 3;
    __u64 rate = cap;

    if (!(config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND) ||
        !(config->feature_mask & SKYLINE_FEATURE_PACING))
        return false;
    if (rtt && tp->mss_cache) {
        __u32 gain = flow->mode == SKYLINE_MODE_STARTUP
                         ? config->startup_gain_permille : config->cruise_pacing_permille;

        if (flow->queue_clamped)
            gain = skyline_guardrail_gain(config);
        rate = (__u64)tp->snd_cwnd * tp->mss_cache * 8ULL * USEC_PER_SEC / rtt;
        /* A guardrail cut applies to the window rate before the cap. */
        if (gain >= 1000U)
            rate = min_t(__u64, rate, cap);
        rate = rate * gain / 1000U;
        rate = max_t(__u64, rate, skyline_pacing_floor_bps(tp, flow, config));
        rate = min_t(__u64, rate, cap);
        /* fq sets its own status and must keep it. */
        if (sk->sk_pacing_status == SK_PACING_NONE)
            sk->sk_pacing_status = SK_PACING_NEEDED;
    }
    sk->sk_pacing_rate = min_t(__u64, rate / 8, sk->sk_max_pacing_rate);
    return true;
}

static __always_inline void skyline_apply_pacing(struct sock *sk,
                                             struct tcp_sock *tp,
                                             struct skyline_flow_state *flow,
                                             const struct skyline_config *config,
                                             bool *paced, __u32 inflation, __u32 allowance)
{
    __u32 gain = config->cruise_pacing_permille;
    __u64 rate;
    __u64 floor_bps;

    if (!(config->feature_mask & SKYLINE_FEATURE_PACING)) {
        if (config->feature_mask & SKYLINE_FEATURE_AUTO_PACING) {
            skyline_apply_auto_pacing_rate(sk, tp);
        } else {
            /* No pacing rate of ours -- and none of the kernel's either:
             * it skips tcp_update_pacing_rate() for a cong_control
             * algorithm, so the rate it set when the handshake completed
             * (two initial windows of 10 per round trip) is never updated.
             * Put back on every ACK, as before 0.5.2, that rate capped
             * the connection for its whole life wherever fq is the qdisc
             * -- 5.7 Mbit/s at 40 ms. The socket's own ceiling instead:
             * unpaced, unless the application set SO_MAX_PACING_RATE.
             */
            sk->sk_pacing_rate = sk->sk_max_pacing_rate;
        }
        return;
    }
    if (!flow->bw_bps) {
        if ((config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND) && flow->handoff_bw_bps &&
            skyline_guard_handoff(sk, tp, flow, config))
            *paced = true;
        else if (!flow->handoff_bw_bps && skyline_cold_pacing(sk, tp, flow, config))
            *paced = true;
        return;
    }
    if ((config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND) && flow->handoff_bw_bps) {
        flow->handoff_bw_bps = 0;
        flow->handoff_rtt_us = 0;
        flow->handoff_queue_rtt_us = 0;
    }
    sk->sk_pacing_status = SK_PACING_NEEDED;
    if ((config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND) &&
        flow->mode == SKYLINE_MODE_STARTUP)
        gain = config->startup_gain_permille;

    /* M3's role: compensate the gain for bw_bps's systematic under-
     * provisioning at this flow's measured loss rate -- see
     * skyline_loss_inflation_permille()'s doc comment. Identity (1000/1000)
     * outside M3/unset.
     */
    gain = gain * inflation / 1000U;
    /* The guardrail baseline overrides both the mode gain above
     * and the loss-inflation compensation just applied --
     * see flow->queue_clamped's doc comment in skyline_abi.h. 0 (unset) keeps
     * this at neutral (1.0x, cancels the boost but does not actively cut);
     * a configured value below 1000 makes it a real reduction. Only
     * ordinary queueing can retain a CRUISE allowance under this clamp.
     */
    if (flow->queue_clamped)
        gain = skyline_guardrail_gain(config);

    gain = max_t(__u32, gain, allowance);
    rate = flow->bw_bps * gain / 1000U;
    floor_bps = skyline_pacing_floor_bps(tp, flow, config);
    if (rate < floor_bps)
        rate = floor_bps;
    if (config->max_pacing_bps && rate > config->max_pacing_bps)
        rate = config->max_pacing_bps;
    rate /= 8ULL;
    if (rate > sk->sk_max_pacing_rate)
        rate = sk->sk_max_pacing_rate;
    sk->sk_pacing_rate = rate;
    *paced = true;
}

/* M2's cwnd owner in every CA state (see skyline_cong_control()) -- direct
 * BDP-target assignment, no AIMD stepping, mirroring how BBR itself assigns
 * cwnd from its own target every round (bbr_set_cwnd(), net/ipv4/tcp_bbr.c)
 * rather than converging toward it via additive increase. This is what lets
 * M2 keep driving cwnd straight through Recovery/CWR instead of falling back
 * to PRR's packet-conservation formula, which would otherwise throttle
 * throughput hard in the sustained-loss target regime (see this file's
 * top-of-file comment).
 */
static __always_inline void skyline_set_cwnd_target(struct tcp_sock *tp,
                                                struct skyline_flow_state *flow,
                                                const struct skyline_config *config,
                                                __u32 acked, bool after_rto, __u32 inflation,
                                                __u32 allowance)
{
    __u32 gain;
    __u32 target;

    if (!flow->bw_bps || !flow->min_rtt_us) {
        /* No bandwidth estimate yet (start of connection) -- skyline_bdp_packets()
         * would just return tp->snd_cwnd unchanged in this state, so fall
         * back to standard slow start to make some progress instead of
         * freezing until the first bw sample lands.
         */
        /* tcp_slow_start() grows the window up to ssthresh, never past it:
         * after the first loss episode, where M2's ssthresh() keeps the cwnd
         * of that moment, a flow without an estimate grows no further (see
         * docs/03-design.md section 13). Above ssthresh it would also cut the
         * window down to it -- the floor below after an RTO, say, on the
         * first ACK once Loss is over -- so it is not called there at all.
         */
        if (acked && tp->snd_cwnd < tp->snd_ssthresh)
            tcp_slow_start(tp, acked);
        /* tcp_slow_start() adds every ACKed packet, whether or not the
         * window was what limited the flow, so a flow that stays app-limited
         * keeps growing it -- and app-limited flows are the ones that never
         * get a bandwidth estimate and stay in this branch. The cap holds
         * here as it does on every other path (skyline_grow_cwnd() on the
         * M2-off path applies it after tcp_slow_start() too).
         *
         * Grow from the floor after an RTO, subject to the same cap.
         * tcp_enter_loss() sets snd_cwnd to packets_in_flight + 1 before
         * cong_control runs again, and a flow can spend its whole life in
         * this branch: a response that fits in its first flight goes out
         * with the window not full and nothing left to send, the kernel
         * marks its rate samples app-limited, and skyline_update_model()
         * only takes samples that are not -- so bw_bps typically stays zero
         * for the life of the flow. Without this floor such a flow
         * slow-starts the rest of its response back up from one packet
         * after a timeout -- the one place where "never reduce because of
         * loss" did not hold. The retransmissions this ACK releases
         * (tcp_xmit_recovery() runs after cong_control) go out under the
         * floor. Gated on TCP_CA_Loss so the start of a connection keeps
         * whatever initial window the kernel or initial_cwnd_packets chose,
         * a deliberately small one included. Outside Loss there is
         * nothing to undo: for a cong_control algorithm the kernel skips
         * PRR (tcp_cong_control()), the reset to ssthresh at the end of
         * recovery (tcp_end_cwnd_reduction()) and both idle decays
         * (tcp_slow_start_after_idle_check(), tcp_cwnd_validate()).
         */
        if (after_rto && tp->snd_cwnd < skyline_min_cwnd(config))
            tp->snd_cwnd = skyline_min_cwnd(config);
        tp->snd_cwnd = min_t(__u32, tp->snd_cwnd, skyline_window_cap(tp, config));
        return;
    }
    gain = flow->mode == SKYLINE_MODE_STARTUP ? config->startup_gain_permille
                                          : config->cruise_inflight_permille;
    /* The guardrail sets the baseline here as it does for the
     * pacing rate, but skyline_bdp_packets() still multiplies in M3's loss
     * inflation afterwards. Guarded pacing omits that compensation
     * even when the CRUISE allowance raises the baseline gain.
     */
    if (flow->queue_clamped)
        gain = skyline_guardrail_gain(config);
    /* Leave a quarter BDP of headroom as the new estimate grows. */
    else if (flow->rebase_rounds && flow->mode == SKYLINE_MODE_CRUISE)
        gain = min_t(__u32, gain, 1250U);
    if (flow->queue_clamped && allowance) {
        /* A base-RTT window can still starve the pacer on a busy
         * path. Cover at most two base RTTs and respect CRUISE. */
        __u64 base = skyline_base_rtt_us(flow);
        __u64 rtt = min_t(__u64, tp->srtt_us >> 3, base * 2);
        __u64 window_gain = (__u64)allowance * rtt / max_t(__u64, base, 1);

        gain = max_t(__u32, gain, min_t(__u64, window_gain, config->cruise_inflight_permille));
    }
    target = skyline_bdp_packets(tp, flow, config, gain, inflation);
    if (flow->rebase_rounds)
        target = min_t(__u32, target, flow->rebase_cwnd);
    if (flow->queue_clamped >= SKYLINE_DRAIN_START && flow->queue_clamped <= SKYLINE_DRAIN_CONFIRM) {
        __u64 cap = flow->drain_cwnd;

        /* Test for headroom without raising pacing or exceeding the
         * ordinary clamped target. Keep the saved window unchanged.
         * OBSERVE requires strictly more than 2% growth. One extra packet
         * cannot clear that bar at a fixed RTT for caps of 50..63.
         */
        if (flow->queue_clamped >= SKYLINE_DRAIN_PROBE)
            cap += max_t(__u64, cap / 32, cap / 50 + 1);
        target = min_t(__u64, target, cap);
    }
    target = max_t(__u32, target, skyline_min_cwnd(config));
    tp->snd_cwnd = min_t(__u32, target, skyline_window_cap(tp, config));
}

/* M2-off path only (B1/B2 neutrality) -- real CUBIC's growth curve plus its
 * TCP-friendliness Reno floor. Never called with M2 on (see
 * skyline_cong_control(): M2 on routes through skyline_set_cwnd_target() instead).
 */
static __always_inline void skyline_grow_cwnd(struct tcp_sock *tp,
                                          struct skyline_flow_state *flow,
                                          const struct skyline_config *config,
                                          __u32 acked)
{
    __u32 target;
    __u32 weight;
    bool fresh_epoch;

    if (!acked)
        return;
    /* As bictcp_cong_avoid() starts: a window that is not what limits the
     * flow is not grown. */
    if (!skyline_cwnd_limited(tp))
        return;
    if (tp->snd_cwnd < tp->snd_ssthresh) {
        acked = tcp_slow_start(tp, acked);
        if (!acked) {
            /* tcp_slow_start() can push snd_cwnd above max_cwnd_packets --
             * this early return must not skip the cap enforcement the
             * non-slow-start path below already applies.
             */
            if (config->max_cwnd_packets && tp->snd_cwnd > config->max_cwnd_packets)
                tp->snd_cwnd = config->max_cwnd_packets;
            return;
        }
    }

    fresh_epoch = !flow->epoch_start_ns;
    target = skyline_cubic_target(flow, tp->snd_cwnd, bpf_ktime_get_ns());
    /* TCP-friendliness Reno floor -- mirrors real CUBIC's bictcp_update()
     * tcp_friendliness branch (net/ipv4/tcp_cubic.c: 219,237-238,299-316),
     * applied unconditionally there (no config knob; tcp_friendliness
     * defaults on and nothing in this codebase ever turns it off). Required
     * when congestion epochs are much shorter than the cubic curve's own
     * time constant K (frequent losses at very low RTT), where cubic_delta
     * stays ~0 for the epoch's entire lifetime and the "stalled" branch's
     * near-freeze below would otherwise never let up.
     */
    if (fresh_epoch) {
        flow->tcp_cwnd = tp->snd_cwnd;
        flow->ack_cnt = acked;
    } else {
        flow->ack_cnt += acked;
    }
    {
        __u64 delta = (__u64)tp->snd_cwnd * 15ULL / 8ULL;

        if (delta) {
            __u32 incr = (__u32)(flow->ack_cnt / delta);

            if (incr) {
                flow->tcp_cwnd += incr;
                flow->ack_cnt -= incr * (__u32)delta;
            }
        }
    }

    if (target > tp->snd_cwnd) {
        weight = max_t(__u32, tp->snd_cwnd / (target - tp->snd_cwnd), 2U);
    } else {
        /* Target not yet ahead of cwnd -- real CUBIC's bictcp_update() sets
         * `ca->cnt = 100 * cwnd` here (net/ipv4/tcp_cubic.c:289), i.e. ~1
         * packet per 100 RTTs, an effective near-freeze until elapsed time
         * pushes the convex curve back above cwnd.
         */
        weight = max_t(__u32, tp->snd_cwnd * SKYLINE_CUBIC_STALLED_WEIGHT_SCALE, 2U);
    }
    if (flow->tcp_cwnd > tp->snd_cwnd) {
        __u32 friendly_gap = flow->tcp_cwnd - tp->snd_cwnd;
        __u32 friendly_weight = max_t(__u32, tp->snd_cwnd / friendly_gap, 1U);

        if (weight > friendly_weight)
            weight = friendly_weight;
    }
    /* bictcp_update() ends with ca->cnt = max(ca->cnt, 2U): at most one
     * segment per two acked, 1.5x per round trip, whatever the Reno
     * estimate says. */
    weight = max_t(__u32, weight, 2U);
    tcp_cong_avoid_ai(tp, weight, acked);

    if (config->max_cwnd_packets && tp->snd_cwnd > config->max_cwnd_packets)
        tp->snd_cwnd = config->max_cwnd_packets;
    if (tp->snd_cwnd < SKYLINE_MIN_CWND)
        tp->snd_cwnd = SKYLINE_MIN_CWND;
}

/* RFC 6937 PRR, M2-off path only (B1/B2 neutrality) -- see
 * skyline_cong_control()'s doc comment for why M2 on bypasses this entirely.
 * cong_control makes the kernel skip its own PRR (tcp_cwnd_reduction()), so
 * this reimplements it: the continuous per-ACK rate limiting through CWR and
 * Recovery that a non-cong_control CC gets for free, which is what makes a
 * zero-module Skyline Speeder flow track real CUBIC's lossy-scenario goodput
 * instead of massively overshooting it. Like the kernel's, it runs only in
 * CWR and Recovery (skyline_cong_control()) and counts what has been sent in
 * the reduction by tp->prr_out, which the kernel keeps for every congestion
 * control.
 */
static __always_inline void skyline_apply_prr(struct tcp_sock *tp,
                                          struct skyline_flow_state *flow,
                                          const struct rate_sample *sample, int flag,
                                          struct skyline_metrics *metric)
{
    __s64 packets_in_flight;
    __s64 delta;
    __s64 sndcnt;
    __u32 newly_acked;
    __u32 new_cwnd;

    newly_acked = sample->acked_sacked > 0 ? (__u32)sample->acked_sacked : 0;
    if (!newly_acked || !flow->prior_cwnd)
        return;

    flow->prr_delivered += newly_acked;
    packets_in_flight = (__s64)tp->packets_out - (__s64)tp->sacked_out -
                        (__s64)tp->lost_out + (__s64)tp->retrans_out;
    if (packets_in_flight < 0)
        packets_in_flight = 0;

    delta = (__s64)tp->snd_ssthresh - packets_in_flight;
    if (delta < 0) {
        /* In flight is still above ssthresh: PRR proper, RFC 6937's
         * proportional part -- release ssthresh/prior_cwnd of what this
         * episode has delivered, so in-flight comes down to ssthresh
         * smoothly instead of all at once.
         */
        __u64 dividend = (__u64)tp->snd_ssthresh * (__u64)flow->prr_delivered +
                          (__u64)flow->prior_cwnd - 1ULL;

        sndcnt = (__s64)(dividend / (__u64)flow->prior_cwnd) - (__s64)tp->prr_out;
    } else {
        /* PRR-SSRB, RFC 6937's Slow Start Reduction Bound: in flight is at
         * or below ssthresh -- send what has been delivered, at least what
         * this ACK newly acked, plus one when this ACK moved snd_una and
         * marked nothing newly lost, and never more than takes in-flight
         * back up to ssthresh.
         */
        sndcnt = (__s64)flow->prr_delivered - (__s64)tp->prr_out;
        if (sndcnt < (__s64)newly_acked)
            sndcnt = (__s64)newly_acked;
        if ((flag & SKYLINE_FLAG_SND_UNA_ADVANCED) && sample->losses <= 0)
            sndcnt++;
        if (sndcnt > delta)
            sndcnt = delta;
    }
    /* Force at least one segment out the first time (kickstarts fast
     * retransmit), matching tcp_cwnd_reduction()'s
     * `max(sndcnt, prr_out ? 0 : 1)`.
     */
    if (sndcnt < (tp->prr_out ? 0 : 1))
        sndcnt = tp->prr_out ? 0 : 1;
    if (sndcnt < 0)
        sndcnt = 0;

    new_cwnd = (__u32)(packets_in_flight + sndcnt);
    tp->snd_cwnd = max_t(__u32, new_cwnd, SKYLINE_MIN_CWND);
    if (metric)
        metric->prr_adjustments++;
}

SEC("struct_ops")
void BPF_PROG(skyline_init, struct sock *sk)
{
    struct tcp_sock *tp = skyline_tcp_sk(sk);
    struct skyline_flow_state *flow = skyline_flow_get(sk);
    __u64 *count;
    bool paced = false;

    if (!flow)
        return;
    /* Counted whether or not a configuration is adopted below: the socket
     * holds the struct_ops either way, and drain waits for it.
     */
    if (!flow->counted) {
        count = skyline_flow_count_get();
        if (count)
            __sync_fetch_and_add(count, 1);
        flow->counted = 1;
    }
    /* Fails when nothing this object understands has been published, and in
     * the rare case that skyline-speederd publishes during the copy. The
     * flow then keeps the configuration the handshake's ACK adopted, if it
     * did (see skyline_cong_control()), or adopts one at its next ACK --
     * either way without the initial window below.
     */
    if (!skyline_adopt_config(sk, flow, &paced))
        return;
    /* Aggressive initial window, applied before skyline_reset_generation()
     * snapshots tp->snd_cwnd into prior_cwnd/w_max/tcp_cwnd below -- see
     * skyline_abi.h's initial_cwnd_packets doc comment. 0 = leave the kernel's
     * own IW alone.
     */
    if (flow->config.initial_cwnd_packets)
        tp->snd_cwnd = flow->config.initial_cwnd_packets;
    if (skyline_fixed_mode(&flow->config))
        skyline_fixed_send(sk, tp, &flow->config, 1000U, true);
    else if (flow->config.feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND)
        tp->snd_cwnd = min_t(__u32, tp->snd_cwnd, skyline_window_cap(tp, &flow->config));
    skyline_reset_generation(flow, tp, false);
    tp->snd_ssthresh = 0x7fffffffU;
    /* After the reset, so that no estimate of an earlier use counts. */
    if (!skyline_fixed_mode(&flow->config))
        skyline_cold_pacing(sk, tp, flow, &flow->config);
    /* M4 turned off after the handshake ACK. Pace the first flight using
     * the initial window above instead of waiting for another ACK. */
    if (paced && !(flow->config.feature_mask & SKYLINE_FEATURE_PACING) &&
        (flow->config.feature_mask & SKYLINE_FEATURE_AUTO_PACING))
        skyline_apply_auto_pacing_rate(sk, tp);
}

SEC("struct_ops")
void BPF_PROG(skyline_cong_control, struct sock *sk, __u32 ack, int flag,
              const struct rate_sample *sample)
{
    struct tcp_sock *tp = skyline_tcp_sk(sk);
    struct inet_connection_sock *icsk = skyline_icsk(sk);
    struct skyline_flow_state *flow = skyline_flow_get(sk);
    const struct skyline_config *config;
    struct skyline_metrics *metric;
    bool paced = false;

    if (!flow || !sample)
        return;
    if (!skyline_has_config(flow)) {
        /* No configuration yet. Every connection comes through here once
         * before skyline_init() has run: the ACK that completes the
         * handshake goes through tcp_ack(), and so through cong_control,
         * before tcp_init_transfer() calls init -- on both ends, measured on
         * 6.12 and 7.2. (0.4.x read the empty state it created here as a
         * flow on slot 0, and while slot 1 was the active one it logged a
         * GENERATION_SWITCH from generation 0 for every new connection.)
         * Later, only after an init that adopted nothing (see there). Take
         * the configuration now, without waiting for a round, since there is
         * no old one to finish the round on; init starts the model over
         * right after anyway.
         *
         * Still nothing -- the configuration on offer is for another ABI
         * (an object and a daemon from different releases: skyline-speederd
         * refuses to load such an object, an older one does not), or the
         * rare copy that raced a publish: grow the window as the kernel's
         * Reno would. Nothing in the configuration may be read, and
         * cong_control has taken the kernel's own growth away, so before
         * this such a flow kept its initial window for life. It gets no
         * pacing rate either way.
         */
        if (!skyline_adopt_config(sk, flow, &paced)) {
            tcp_reno_cong_avoid(sk, ack, sample->acked_sacked > 0 ? (__u32)sample->acked_sacked : 0U);
            return;
        }
        skyline_reset_generation(flow, tp, false);
    } else if (skyline_round_reached(sample, flow->next_round_delivered)) {
        /* A newer configuration is adopted only here, at a round boundary,
         * so that no round runs on a mix of two. If several were published
         * during the round, the latest is the one adopted.
         */
        __u32 *seq = skyline_config_seq_get();

        if (seq && *(volatile __u32 *)seq != flow->config_seq) {
            __u32 old_generation = flow->config.generation;
            __u32 prior_mode = flow->mode;

            if (skyline_adopt_config(sk, flow, &paced)) {
                skyline_reset_generation(flow, tp, true);
                skyline_emit(sk, SKYLINE_EVENT_GENERATION_SWITCH, prior_mode,
                         old_generation, flow->config.generation);
            }
        }
    }
    config = &flow->config;

    metric = skyline_metrics_get();
    skyline_update_model(sk, tp, flow, config, sample, metric);

    /* Basic loss bookkeeping -- deliberately no classification (see this
     * file's top-of-file comment: the target regime's correct answer is
     * "never reduce for loss"). Deduplicated at most once per
     * delivered-count advance, so a burst of RACK marks within the same
     * round only counts once.
     */
    if (sample->losses > 0 && tp->delivered != flow->last_loss_delivered) {
        flow->last_loss_delivered = tp->delivered;
        if (metric) {
            metric->loss_events++;
            if (config->feature_mask & SKYLINE_FEATURE_EARLY_LOSS)
                metric->hypothetical_early_loss++;
        }
        skyline_emit(sk, SKYLINE_EVENT_LOSS, flow->mode, sample->losses, 0);
    }

    /* M2 owns cwnd directly in every CA state, bypassing PRR entirely --
     * see this file's top-of-file comment for why an
     * `icsk_ca_state < TCP_CA_CWR` gate would make the entire M2 cwnd-target
     * machinery unreachable at >=10% loss (the flow lives almost entirely
     * inside Recovery/CWR there). M2 off keeps the original CUBIC-parity/PRR
     * path unchanged (B1/B2 neutrality).
     */
    if (skyline_fixed_mode(config)) {
        skyline_fixed_send(sk, tp, config, skyline_fixed_inflation(tp, flow, config), false);
        paced = true;
    } else {
        __u32 inflation = 1000U;
        __u32 allowance = 0;

        /* Share the updated loss estimate between pacing and cwnd on this ACK. */
        if (flow->bw_bps && (config->feature_mask & (SKYLINE_FEATURE_ADAPTIVE_CWND | SKYLINE_FEATURE_PACING)))
            inflation = skyline_loss_inflation_permille(tp, flow, config, true);
        /* A configuration change resets recovery_active, but cannot end
         * TCP recovery. Gate only the extra CRUISE allowance here. */
        if ((config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND) &&
            (config->feature_mask & SKYLINE_FEATURE_PACING) &&
            icsk->icsk_ca_state < TCP_CA_CWR)
            allowance = skyline_send_allowance(tp, flow, sample);
        skyline_apply_pacing(sk, tp, flow, config, &paced, inflation, allowance);

        if (config->feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND) {
            skyline_set_cwnd_target(tp, flow, config, sample->acked_sacked,
                                    icsk->icsk_ca_state == TCP_CA_Loss, inflation, allowance);
        } else if (icsk->icsk_ca_state == TCP_CA_CWR || icsk->icsk_ca_state == TCP_CA_Recovery) {
            /* The kernel's own split (tcp_cong_control()): PRR while a
             * reduction is under way -- CWR and Recovery -- and growth
             * otherwise, Loss included, where tcp_enter_loss() has set the
             * window and the kernel slow-starts it back up to ssthresh.
             */
            if (config->feature_mask & SKYLINE_FEATURE_PRR)
                skyline_apply_prr(tp, flow, sample, flag, metric);
        } else {
            skyline_grow_cwnd(tp, flow, config, sample->acked_sacked);
        }
    }

    /* Only M2 and M4 read the bandwidth filter; with both off the flow is
     * on the kernel-CUBIC path and its rate samples stay the kernel's own. */
    if (config->feature_mask & (SKYLINE_FEATURE_ADAPTIVE_CWND | SKYLINE_FEATURE_PACING))
        skyline_mark_app_limited(sk, tp);

    if (metric) {
        metric->ack_events++;
        /* A configuration handoff and a new sample can both pace this ACK. */
        if (paced)
            metric->pacing_updates++;
        metric->delivered_packets += max_t(int, sample->delivered, 0);
        if (config->max_cwnd_packets && tp->snd_cwnd >= config->max_cwnd_packets)
            metric->cwnd_cap_hits++;
    }
}

SEC("struct_ops")
__u32 BPF_PROG(skyline_ssthresh, struct sock *sk)
{
    struct tcp_sock *tp = skyline_tcp_sk(sk);
    struct skyline_flow_state *flow = skyline_flow_get(sk);

    /* No-flow/no-config fallback: the fixed CUBIC-beta cut (0.70*cwnd),
     * matching the M2-off path below -- neither `flow` nor its configuration
     * (both required for the M2-on identity check) exist on this path.
     */
    if (!flow || !skyline_has_config(flow))
        return max_t(__u32, tp->snd_cwnd * SKYLINE_CUBIC_BETA_PERMILLE / 1000U, 2U);
    flow->prior_cwnd = tp->snd_cwnd;
    /* M2 on means "never reduce because of loss" -- the queue-delay/ECN
     * guardrail (flow->queue_clamped) is the only thing still allowed to
     * restrain the flow, and it acts through
     * skyline_set_cwnd_target()/skyline_apply_pacing()'s gain clamp, not through
     * ssthresh. M2 off keeps the exact CUBIC-beta cut (B1/B2 neutrality).
     */
    if (flow->config.feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND)
        return max_t(__u32, tp->snd_cwnd, 2U);
    flow->w_max = tp->snd_cwnd;
    flow->epoch_start_ns = 0;
    return max_t(__u32, tp->snd_cwnd * SKYLINE_CUBIC_BETA_PERMILLE / 1000U, 2U);
}

SEC("struct_ops")
__u32 BPF_PROG(skyline_undo_cwnd, struct sock *sk)
{
    struct skyline_flow_state *flow = skyline_flow_get(sk);
    __u32 reno = tcp_reno_undo_cwnd(sk);
    __u32 restored;

    if (!flow)
        return reno;
    restored = max_t(__u32, flow->prior_cwnd, reno);
    if (flow->config.feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND)
        restored = min_t(__u32, restored, skyline_window_cap(skyline_tcp_sk(sk), &flow->config));
    /* The kernel only calls .undo_cwnd() when it has decided a prior
     * reduction was spurious (typically proven by a later DSACK) and is
     * restoring cwnd -- this is the only place that happens, so every call
     * here is itself the signal, independent of whatever value ends up
     * being returned.
     */
    skyline_emit(sk, SKYLINE_EVENT_UNDO_CWND, flow->mode, flow->prior_cwnd, restored);
    return restored;
}

SEC("struct_ops")
void BPF_PROG(skyline_set_state, struct sock *sk, __u8 new_state)
{
    struct skyline_flow_state *flow = skyline_flow_get(sk);
    struct tcp_sock *tp;

    if (!flow)
        return;
    if (new_state == TCP_CA_Loss) {
        /* RTO already happened: tcp_enter_loss() unconditionally forces
         * tp->snd_cwnd down to packets_in_flight+1 before this callback
         * even fires (independent of cong_control) -- nothing to do here
         * except track that a reduction episode is open, for the M2-off
         * restore-on-exit path below.
         */
        flow->recovery_active = 1;
        return;
    }
    if (new_state == TCP_CA_Recovery || new_state == TCP_CA_CWR) {
        /* (Re)start PRR accounting for this fresh epoch -- only exercised on
         * the M2-off path; M2 on bypasses PRR entirely (see
         * skyline_cong_control()'s doc comment).
         */
        if (!(flow->config.feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND))
            flow->prr_delivered = 0;
        flow->recovery_active = 1;
    } else if (new_state == TCP_CA_Open || new_state == TCP_CA_Disorder) {
        if (!flow->recovery_active)
            return;
        flow->recovery_active = 0;
        /* M2 on: cwnd is driven every ACK by skyline_set_cwnd_target()
         * regardless of CA state (see skyline_cong_control()) -- nothing to
         * restore here, the very next ACK already sets the right value.
         * M2 off: mirrors real CUBIC's tcp_end_cwnd_reduction(), which snaps
         * cwnd to ssthresh the moment PRR stops governing it -- required
         * for B1/B2 neutrality. A flow with no configuration is one
         * skyline_cong_control() leaves alone, so neither applies.
         */
        if (skyline_has_config(flow) &&
            !(flow->config.feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND)) {
            tp = skyline_tcp_sk(sk);
            tp->snd_cwnd = max_t(__u32, tp->snd_ssthresh, SKYLINE_MIN_CWND);
        }
    }
}

/* CA_EVENT_TX_START: the first send after the connection went idle (nothing
 * in flight). Only the M2-off CUBIC core reads epoch_start_ns. */
static __always_inline void skyline_tx_start(struct sock *sk)
{
    struct skyline_flow_state *flow = skyline_flow_get(sk);

    if (flow && !(flow->config.feature_mask & SKYLINE_FEATURE_ADAPTIVE_CWND))
        flow->epoch_start_ns = bpf_ktime_get_ns();
}

SEC("struct_ops")
void BPF_PROG(skyline_cwnd_event, struct sock *sk, enum tcp_ca_event event)
{
    if (event == CA_EVENT_TX_START)
        skyline_tx_start(sk);
}

/* Linux 7.1 gave CA_EVENT_TX_START an op of its own: tcp_ca_event()
 * (include/net/tcp.h) hands it to cwnd_event_tx_start and returns, so
 * cwnd_event never sees it there and skyline_cwnd_event() above has nothing
 * left to do. Upstream CUBIC moved its TX_START handling the same way. */
SEC("struct_ops")
void BPF_PROG(skyline_cwnd_event_tx_start, struct sock *sk)
{
    skyline_tx_start(sk);
}

SEC("struct_ops")
void BPF_PROG(skyline_release, struct sock *sk)
{
    struct skyline_flow_state *flow = skyline_flow_lookup(sk);
    __u64 *count;

    if (!flow || !flow->counted)
        return;
    count = skyline_flow_count_get();
    if (count)
        __sync_fetch_and_sub(count, 1);
    flow->counted = 0;
}

SEC(".struct_ops")
struct tcp_congestion_ops skyline_cc = {
    .init = (void *)skyline_init,
    .release = (void *)skyline_release,
    .ssthresh = (void *)skyline_ssthresh,
    .undo_cwnd = (void *)skyline_undo_cwnd,
    .set_state = (void *)skyline_set_state,
    .cwnd_event = (void *)skyline_cwnd_event,
    .cong_control = (void *)skyline_cong_control,
    .name = "skyline_cc",
};

/* The same algorithm for kernels whose tcp_congestion_ops has
 * cwnd_event_tx_start (Linux 7.1+). It cannot be a member of skyline_cc
 * above: libbpf refuses a struct_ops map that sets a member the running
 * kernel lacks, so on 6.12 that map would not load at all. A second map
 * with its own type takes it instead, and skyline-speederd creates exactly
 * one of the two (BpfRuntime::load, by the kernel's BTF).
 *
 * The type is local and lists only the members set here: libbpf strips the
 * ___tx_start suffix to find the kernel's struct and matches members by
 * name, not by offset, so it needs no vmlinux.h that knows the new member
 * (the 6.12 reference header the release objects are built from does not).
 * name[] has the kernel's TCP_CA_NAME_MAX (16) entries; libbpf checks the
 * size of every data member it copies.
 *
 * "?" leaves the map uncreated unless the loader asks for it, so a loader
 * that predates it -- or plain libbpf on any kernel -- still loads the
 * object with skyline_cc alone. The map name is short enough for the 15
 * characters the kernel keeps of one (BPF_OBJ_NAME_LEN), so bpftool shows it
 * whole; the algorithm both register is "skyline_cc". */
struct tcp_congestion_ops___tx_start {
    void (*init)(struct sock *sk);
    void (*release)(struct sock *sk);
    __u32 (*ssthresh)(struct sock *sk);
    __u32 (*undo_cwnd)(struct sock *sk);
    void (*set_state)(struct sock *sk, __u8 new_state);
    void (*cwnd_event_tx_start)(struct sock *sk);
    void (*cong_control)(struct sock *sk, __u32 ack, int flag, const struct rate_sample *rs);
    char name[16];
};

SEC("?.struct_ops")
struct tcp_congestion_ops___tx_start skyline_cc_txs = {
    .init = (void *)skyline_init,
    .release = (void *)skyline_release,
    .ssthresh = (void *)skyline_ssthresh,
    .undo_cwnd = (void *)skyline_undo_cwnd,
    .set_state = (void *)skyline_set_state,
    .cwnd_event_tx_start = (void *)skyline_cwnd_event_tx_start,
    .cong_control = (void *)skyline_cong_control,
    .name = "skyline_cc",
};
