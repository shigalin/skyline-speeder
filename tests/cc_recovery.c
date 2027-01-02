// SPDX-License-Identifier: GPL-2.0-only
/* make test-cc runs the congestion-control callback on a Linux host.
 * Use one configured socket, no control-plane updates or metrics, and a
 * fixed clock inside the RTT window. The kernel verifier runs separately. */
#define BPF_NO_PRESERVE_ACCESS_INDEX
#define BPF_NO_KFUNC_PROTOTYPES
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include "skyline_abi.h"
static struct skyline_flow_state flow;
#define bpf_sk_storage_get(...) (&flow)
#define bpf_map_lookup_elem(...) ((void *)0)
#undef BPF_CORE_READ
#undef BPF_CORE_READ_BITFIELD
#undef bpf_core_type_size
#define BPF_CORE_READ(p, field) ((p)->field)
#define BPF_CORE_READ_BITFIELD(p, field) ((p)->field)
#define bpf_core_type_size(t) sizeof(t)
#define bpf_ktime_get_ns() 1000000000ULL
#define bpf_ringbuf_reserve(...) ((void *)0)
#include "skyline_cc.bpf.c"
extern int printf(const char *, ...);

/* The cold-start cases stay below ssthresh and the socket clamp. These
 * adaptive ACKs must never take the Reno fallback or undo path. */
__u32 tcp_slow_start(struct tcp_sock *sock, __u32 acked)
{
    if (sock->snd_cwnd + acked > sock->snd_ssthresh ||
        sock->snd_cwnd + acked > sock->snd_cwnd_clamp)
        __builtin_trap();
    sock->snd_cwnd += acked;
    return 0;
}

void tcp_cong_avoid_ai(struct tcp_sock *sock, __u32 w, __u32 acked) { __builtin_trap(); }
void tcp_reno_cong_avoid(struct sock *sock, __u32 ack, __u32 acked) { __builtin_trap(); }
__u32 tcp_reno_undo_cwnd(struct sock *sock) { __builtin_trap(); }

static struct tcp_sock tp;
static int failures;
static int checks;

#define CHECK(condition) do {                                           \
    checks++;                                                           \
    if (!(condition)) {                                                 \
        printf("line %d: %s failed\n", __LINE__, #condition);            \
        failures++;                                                     \
    }                                                                   \
} while (0)

static void start(bool cruise)
{
    tp = (struct tcp_sock){.mss_cache = 1250, .snd_cwnd = 100, .srtt_us = 800000,
                           .snd_cwnd_clamp = 50000, .snd_ssthresh = 0x7fffffff,
                           .snd_wnd = 10000000, .write_seq = 300000};
    tp.inet_conn.icsk_inet.sk.sk_max_pacing_rate = ~0ULL;
    flow = (struct skyline_flow_state){.config = {
        .abi_version = SKYLINE_ABI_VERSION, .cruise_inflight_permille = 3000,
        .feature_mask = SKYLINE_FEATURE_ADAPTIVE_CWND | SKYLINE_FEATURE_LOSS_CLASSIFIER |
                        SKYLINE_FEATURE_PACING,
        .min_cwnd_packets = 32, .max_queue_delay_us = 70000, .min_rtt_window_us = 30000000,
        .startup_plateau_rtts = 10, .startup_growth_permille = 200, .startup_gain_permille = 3000,
        .guardrail_gain_permille = 800, .cruise_pacing_permille = 1100, .bw_window_rtts = 12,
        .loss_inflation_max_permille = 100, .max_pacing_bps = 1200000000,
    }};
    skyline_reset_generation(&flow, &tp, false);
    if (cruise) {
        flow.mode = SKYLINE_MODE_CRUISE;
        flow.bw_bps = flow.prior_round_bw_bps = flow.boost_ref_bps = 100000000;
        flow.round_rate_bps = 100000000;
        flow.loss_rate_ppm = 300000;
        for (int i = 0; i < 12; i++)
            flow.bw_samples[i] = 100000000;
    }
}

static __u64 pacing_bps(void)
{
    return tp.inet_conn.icsk_inet.sk.sk_pacing_rate * 8ULL;
}

/* An interior ACK delivers one packet sent before the current round.
 * The rate sample can span many more packets than this ACK delivered. */
static void replay_sample(__u32 packets, bool app_limited, __u32 lost, __u32 interval_us,
                          bool boundary, bool retrans)
{
    struct rate_sample sample = {
        .prior_mstamp = 1, .delivered = packets, .acked_sacked = boundary ? packets : 1,
        .interval_us = interval_us, .rtt_us = tp.srtt_us >> 3, .is_app_limited = app_limited,
        .is_retrans = retrans,
    };
    __u64 args[] = {(__u64)&tp, 0, 0, (__u64)&sample};

    tp.delivered += sample.acked_sacked;
    /* The sampled interval ends after this ACK. Subtract the full
     * delivery delta in the same 32-bit counter space, including wrap. */
    sample.prior_delivered = tp.delivered - packets;
    tp.lost += lost;
    if (!boundary) {
        CHECK(tp.delivered - sample.prior_delivered == (__u32)sample.delivered);
        CHECK(!skyline_round_reached(&sample, flow.next_round_delivered));
    }
    skyline_cong_control(args);
}

static void replay_ack(__u32 packets, bool app_limited, __u32 lost, __u32 interval_us,
                       bool boundary)
{
    replay_sample(packets, app_limited, lost, interval_us, boundary, false);
}

/* At 1250 bytes/MSS and 100 ms, 1000 packets give 100 Mb/s. */
static void ack_with_loss(__u32 packets, bool app_limited, __u32 lost)
{
    replay_ack(packets, app_limited, lost, 100000, true);
}

static void ack(__u32 packets, bool app_limited)
{
    ack_with_loss(packets, app_limited, packets * 3 / 7);
}

static void cruise_opening_peak(void)
{
    start(false);
    ack(1000, false);
    /* A window stall and the refill round defer two plateau votes.
     * The 100 Mb/s peak expires on the first CRUISE measurement. */
    flow.round_rwnd_limited = 2;
    for (int i = 0; i < 12; i++)
        ack(940, false);
    CHECK(flow.mode == SKYLINE_MODE_CRUISE && flow.bw_bps == 100000000);
    CHECK(flow.boost_ref_bps == 100000000);
    ack(940, false);
    CHECK(flow.bw_bps == 94000000 && flow.boost_low_rounds == 1);
}

/* Let the peak expire before CRUISE, in contrast to cruise_opening_peak().
 * A single moderate queue must not carry its release rate into CRUISE. */
static void startup_clamp_before_cruise(bool app_peak, bool recovery)
{
    start(false);
    flow.config.max_queue_delay_permille = 600;
    if (!app_peak) {
        flow.config.bw_window_rtts = 4;
        flow.config.startup_plateau_rtts = 12;
    }
    ack_with_loss(100, false, 25);
    ack_with_loss(300, false, 75);
    ack_with_loss(940, false, 235);
    tp.srtt_us = 180000 * 8;
    ack_with_loss(1000, app_peak, 250);
    CHECK(flow.mode == SKYLINE_MODE_STARTUP && flow.queue_clamped);

    tp.srtt_us = 100000 * 8;
    if (app_peak) {
        for (int i = 0; i < 12; i++)
            ack_with_loss(100, true, 25);
    } else {
        ack_with_loss(940, false, 235);
    }
    CHECK(flow.mode == SKYLINE_MODE_STARTUP && !flow.queue_clamped);
    CHECK(flow.bw_bps == 100000000);
    for (int i = 0; i < 12 && flow.mode == SKYLINE_MODE_STARTUP; i++)
        ack_with_loss(940, false, 235);
    CHECK(flow.mode == SKYLINE_MODE_CRUISE && flow.bw_bps == 94000000);
    CHECK(flow.boost_ref_bps == 94000000);

    if (recovery)
        tp.inet_conn.icsk_ca_state = TCP_CA_Recovery;
    ack_with_loss(940, false, 235);
    CHECK(!flow.boost_round_allowed && flow.boost_low_rounds == 0);
    CHECK(pacing_bps() == (recovery ? 114210000 : 122200000));
    CHECK(tp.snd_cwnd == 3116);

    /* A genuine low streak must still get a trial. */
    for (int i = 0; i < 4; i++)
        ack_with_loss(800, false, 200);
    CHECK(flow.boost_round_allowed && flow.boost_low_rounds == 1);
}

static void trial_requires_extra_loss(void)
{
    start(true);
    flow.round_rate_bps = 80000000;
    flow.loss_rate_ppm = 0;
    for (int i = 0; i < 8; i++)
        ack_with_loss(800, false, 0);
    CHECK(flow.boost_low_rounds == 0 && flow.boost_withdrawn == SKYLINE_INFLATION_STEPS);
    ack_with_loss(800, false, 800);
    CHECK(flow.loss_rate_ppm == 62500 && flow.boost_low_rounds == 0);
    ack_with_loss(800, false, 800);
    CHECK(flow.loss_rate_ppm > 100000 && flow.boost_low_rounds == 1);

    /* Ordinary withdrawal applies even when the estimate has slipped. */
    for (__u32 ceiling = 450; ceiling <= 500; ceiling += 50) {
        start(true);
        flow.config.loss_inflation_max_permille = ceiling;
        flow.boost_ref_bps = 106000000;
        ack(1000, false);
        CHECK(flow.boost_low_rounds == 0 && flow.plateau_rounds == 1);
        CHECK(skyline_loss_inflation_permille(&tp, &flow, &flow.config, true) == 1402);
    }
    start(true);
    flow.boost_ref_bps = 106000000;
    ack(1000, false);
    /* 1.105 after regular withdrawal, plus only 1.428 - 1.111. */
    CHECK(skyline_loss_inflation_permille(&tp, &flow, &flow.config, true) == 1422);
}

static void repeated_trials(void)
{
    start(true);
    flow.round_rate_bps = 80000000;
    for (int i = 0; i < 8; i++)
        ack(800, false);
    CHECK(flow.boost_low_rounds == 6 && flow.boost_withdrawn == 0);
    ack(800, false);
    CHECK(flow.boost_withdrawn == SKYLINE_INFLATION_STEPS);
    ack(1000, false);
    CHECK(flow.boost_withdrawn == SKYLINE_INFLATION_STEPS);
    ack(800, false);
    CHECK(flow.boost_low_rounds == 0);
    ack(800, false);
    ack(800, false);
    CHECK(flow.boost_withdrawn == SKYLINE_INFLATION_STEPS);
    for (int i = 1; i <= 6; i++) {
        ack(800, false);
        CHECK(flow.boost_low_rounds == i && flow.boost_withdrawn == 0);
    }
    ack(800, false);
    CHECK(flow.boost_withdrawn == SKYLINE_INFLATION_STEPS);
}

static void failed_trial_reference(void)
{
    start(true);
    tp.inet_conn.icsk_ca_state = TCP_CA_Recovery;
    flow.loss_rate_ppm = 110000;
    flow.round_rate_bps = 80000000;
    for (int i = 0; i < 8; i++)
        ack_with_loss(800, false, 99);
    ack_with_loss(800, false, 0);
    CHECK(flow.boost_low_rounds == 6 && flow.boost_withdrawn == SKYLINE_INFLATION_STEPS);
    CHECK(flow.boost_ref_bps == 100000000);

    /* The filter loses the 100 Mb/s peak after failure. Neither the new
     * 80 Mb/s estimate nor the next drop to 64 Mb/s is a recovery. */
    for (int i = 0; i < 3; i++)
        ack_with_loss(800, false, 0);
    CHECK(flow.bw_bps == 80000000 && flow.boost_ref_bps == 100000000);
    ack_with_loss(640, false, 0);
    for (int i = 0; i < 5; i++)
        ack_with_loss(640, false, 160);
    CHECK(flow.loss_rate_ppm > 100000 && flow.boost_low_rounds == 6);
    CHECK(!flow.boost_round_allowed && pacing_bps() == 97760000);

    /* A drop of exactly 5% clears the reference trigger. */
    ack(949, false);
    CHECK(flow.boost_low_rounds == 6);
    ack(950, false);
    CHECK(flow.boost_low_rounds == 0 && flow.boost_ref_bps == 100000000);
    for (int i = 0; i < 4; i++)
        ack(640, false);
    CHECK(flow.boost_low_rounds == 1 && flow.boost_round_allowed);

    /* The failure itself must still replace a higher pre-trial peak. */
    start(true);
    flow.boost_ref_bps = 106000000;
    for (int i = 0; i < 7; i++)
        ack(1000, false);
    CHECK(flow.boost_ref_bps == 100000000 && !flow.boost_round_allowed);
}

static void trial_boundaries(void)
{
    start(true);
    ack(1200, false);
    CHECK(flow.boost_withdrawn == SKYLINE_INFLATION_STEPS);
    CHECK(pacing_bps() == 156000000);

    start(true);
    flow.round_rate_bps = 80000000;
    ack(800, false);
    ack(800, false);
    CHECK(flow.boost_withdrawn == SKYLINE_INFLATION_STEPS);
    ack(10, true);
    CHECK(flow.boost_withdrawn == 0);
    tp.delivered_ce++;
    ack(10, true);
    CHECK(flow.queue_clamped && flow.boost_low_rounds == 0);
    ack(10, true);
    CHECK(!flow.queue_clamped && flow.boost_withdrawn == SKYLINE_INFLATION_STEPS);

    start(true);
    flow.boost_ref_bps = 106000000;
    ack(1000, false);
    CHECK(flow.boost_withdrawn == 0);
    start(true);
    flow.config.bw_window_rtts = 3;
    flow.boost_ref_bps = 106000000;
    ack(1000, false);
    CHECK(flow.boost_withdrawn == SKYLINE_INFLATION_STEPS);
}

static void suspended_trial(void)
{
    start(true);
    flow.min_srtt_us = flow.min_rtt_us = 100000;
    flow.round_rate_bps = 80000000;
    tp.srtt_us = 150000 * 8;
    for (int i = 0; i < 8; i++)
        ack(800, false);
    CHECK(flow.boost_low_rounds == 0);
    tp.srtt_us = 100000 * 8;
    tp.inet_conn.icsk_ca_state = TCP_CA_Loss;
    ack(800, false);
    CHECK(flow.boost_low_rounds == 0);
    tp.inet_conn.icsk_ca_state = TCP_CA_Open;
    ack(800, false);
    CHECK(flow.boost_low_rounds == 1 && flow.boost_withdrawn == 0);

    /* At 50% delivery and during rebasing, even an active trial pauses. */
    flow.bw_samples[0] = flow.round_rate_bps = 50000000;
    ack(500, false);
    CHECK(flow.boost_low_rounds == 1);
    flow.rebase_rounds = 3;
    flow.round_rate_bps = 80000000;
    ack(800, false);
    CHECK(flow.boost_low_rounds == 1);
}

static void cold_pacing(void)
{
    start(false);
    ack(5, true);
    CHECK(pacing_bps() == 30000000 && tp.snd_cwnd == 105);
    tp.delivered_ce++;
    ack(5, true);
    /* Pacing uses the window before slow start grows it on each ACK. */
    CHECK(flow.queue_clamped && pacing_bps() == 8400000 && tp.snd_cwnd == 110);
    ack(5, true);
    CHECK(!flow.queue_clamped && pacing_bps() == 12100000 && tp.snd_cwnd == 115);
}

static void exhausted_trial_after_loss_dip(void)
{
    start(true);
    flow.loss_rate_ppm = 110000;
    flow.round_rate_bps = 80000000;
    for (int i = 0; i < 8; i++)
        ack_with_loss(800, false, 99);
    CHECK(flow.boost_low_rounds == 6 && flow.boost_withdrawn == 0);

    /* Still below 90% delivery. The loss EMA dips below 10% just when
     * the trial must end, then rises without a fresh delivery peak. */
    ack_with_loss(100, true, 0);
    CHECK(flow.loss_rate_ppm < 100000 && flow.boost_withdrawn == SKYLINE_INFLATION_STEPS);
    for (int i = 0; i < 3; i++) {
        ack_with_loss(100, true, 25);
        CHECK(flow.loss_rate_ppm > 100000 && flow.boost_low_rounds == 6);
        CHECK(pacing_bps() == 122200000 && tp.snd_cwnd == 3333);
    }
}

/* A boundary above half the queue threshold suspends the whole round.
 * A later ACK below it cannot reuse the preceding round's gain. */
static void paused_round(__u32 spent)
{
    tp.srtt_us = 136000 * 8;
    replay_ack(1088, false, 466, 136000, true);
    CHECK(flow.boost_low_rounds == spent && pacing_bps() == 122200000);
    tp.srtt_us = 132000 * 8;
    replay_ack(1056, false, 0, 132000, false);
    CHECK(flow.boost_low_rounds == spent && pacing_bps() == 130000000);
    CHECK(tp.snd_cwnd == 3333);
}

static void multiple_acks(void)
{
    start(true);
    flow.min_srtt_us = flow.min_rtt_us = 100000;
    flow.round_rate_bps = 80000000;
    tp.srtt_us = 134000 * 8;
    for (int i = 0; i < 3; i++)
        replay_ack(1072, false, 459, 134000, true);
    CHECK(flow.boost_low_rounds == 1 && pacing_bps() == 157000000);

    /* A round with a grant still checks the queue on every ACK. */
    tp.srtt_us = 136000 * 8;
    replay_ack(1088, false, 0, 136000, false);
    CHECK(pacing_bps() == 122200000 && tp.snd_cwnd == 3333);
    tp.srtt_us = 132000 * 8;
    replay_ack(1056, false, 0, 132000, false);
    CHECK(flow.boost_low_rounds == 1 && pacing_bps() == 157000000);

    paused_round(1);
    for (__u32 spent = 2; spent <= 6; spent++) {
        replay_ack(1056, false, 453, 132000, true);
        CHECK(flow.boost_low_rounds == spent && pacing_bps() == 157000000);
    }
    paused_round(6);
    paused_round(6);
    replay_ack(1056, false, 453, 132000, true);
    /* The twelfth measured round also ages out the 100 Mb/s peak. */
    CHECK(flow.boost_withdrawn == SKYLINE_INFLATION_STEPS && flow.boost_low_rounds == 6);
    CHECK(flow.bw_bps == 80000000 && pacing_bps() == 104000000);

    /* The first application-limited ACK closes a measured round. The
     * next closes an unmeasured one and cannot extend its grant. */
    start(true);
    flow.round_rate_bps = 80000000;
    ack(800, false);
    ack(800, false);
    ack(100, true);
    CHECK(flow.boost_low_rounds == 1 && pacing_bps() > 150000000);
    ack(100, true);
    CHECK(flow.boost_low_rounds == 1 && pacing_bps() == 122200000);
    replay_ack(800, false, 0, 100000, false);
    CHECK(flow.boost_low_rounds == 1 && pacing_bps() == 130000000);
    ack(800, false);
    CHECK(flow.boost_low_rounds == 2 && pacing_bps() > 150000000);
}

static void delivery_counter_wrap(void)
{
    start(true);
    tp.delivered = 0xffffffffU - 800U;
    flow.next_round_delivered = tp.delivered;
    flow.last_round_delivered = flow.last_loss_rate_delivered = tp.delivered;
    ack(800, false);
    replay_ack(800, false, 0, 100000, false);
    CHECK(tp.delivered == 0 && flow.next_round_delivered == 0xffffffffU);
    ack(800, false);
    CHECK(flow.next_round_delivered == 800);
}

static void expiring_queue_peak(bool app_limited, bool replacement)
{
    start(true);
    tp.inet_conn.icsk_ca_state = TCP_CA_Recovery;
    flow.loss_rate_ppm = 0;
    flow.bw_bps = flow.prior_round_bw_bps = flow.round_rate_bps = 40000000;
    for (int i = 0; i < 12; i++)
        flow.bw_samples[i] = 40000000;
    ack_with_loss(1000, app_limited, 0);
    CHECK(flow.bw_bps == 100000000);

    /* A 100 ms queue holds the window at 800 packets, delivering 40 Mb/s.
     * The separate app peak ages one round before a measured peak. */
    tp.srtt_us = 200000 * 8;
    int expiry = app_limited ? 12 : 13;
    for (int i = 1; i < expiry; i++)
        replay_ack(800, false, 0, 200000, true);
    CHECK(flow.queue_clamped == SKYLINE_CLAMP_NORMAL && tp.snd_cwnd == 800);
    replay_ack(replacement ? 1200 : 800, replacement, 0, 200000, true);
    if (replacement) {
        CHECK(flow.app_bw_bps == 60000000 && flow.queue_clamped == SKYLINE_CLAMP_NORMAL);
    } else {
        CHECK(!flow.app_bw_bps && flow.queue_clamped == SKYLINE_DRAIN_START);
        CHECK(tp.snd_cwnd == 722 && pacing_bps() == 80000000);
    }
}

static void release_with_app_sample(bool app_peak)
{
    expiring_queue_peak(app_peak, false);
    /* The 40 Mb/s flight still explains the clamp. The next flight is
     * entirely app-limited, so the release has no new measured slot. */
    replay_ack(100, true, 0, 200000, true);
    CHECK(flow.queue_clamped && flow.bw_bps == 100000000 && !flow.round_rate_bps);
    tp.srtt_us = 100000 * 8;
    ack_with_loss(600, true, 0);
    CHECK(!flow.queue_clamped && flow.bw_samples[0] == 40000000);
    CHECK(flow.bw_bps == 60000000 && flow.app_bw_bps == 60000000 && !flow.app_bw_rounds);
    CHECK(flow.boost_ref_bps == 60000000 && !flow.boost_round_allowed);
    CHECK(tp.snd_cwnd == 1800 && pacing_bps() == 66000000);
}

static void release_sample_guards(void)
{
    expiring_queue_peak(false, false);
    replay_ack(100, true, 0, 200000, true);
    tp.srtt_us = 100000 * 8;
    tp.delivered_ce++;
    ack_with_loss(600, true, 0);
    CHECK(flow.queue_clamped && flow.bw_bps == 100000000 && !flow.app_bw_bps);
    replay_sample(600, true, 0, 100000, true, true);
    CHECK(!flow.queue_clamped && flow.bw_bps == 40000000 && !flow.app_bw_bps);

    expiring_queue_peak(true, false);
    replay_ack(100, true, 0, 200000, true);
    tp.srtt_us = 100000 * 8;
    replay_ack(1800, true, 0, 300000, true);
    CHECK(!flow.queue_clamped && flow.bw_bps == 40000000 && !flow.app_bw_bps);
}

static void successive_window_stalls(__u32 window, bool raise)
{
    start(false);
    flow.config.bw_window_rtts = window;
    ack_with_loss(100, false, 0);
    ack_with_loss(300, false, 0);
    for (int i = 0; i < 16; i++)
        ack_with_loss(1000, false, 0);
    CHECK(flow.mode == SKYLINE_MODE_CRUISE && flow.bw_bps == 100000000);
    tp.snd_wnd = tp.mss_cache;
    for (__u32 i = 0; i < window; i++)
        ack_with_loss(1, false, 0);
    tp.snd_wnd = 10000000;
    tp.write_seq = tp.snd_nxt;
    ack_with_loss(1, true, 0);
    CHECK(flow.cruise_rwnd_holds == window && flow.round_rwnd_limited);

    /* The receiver has reopened but the writer sends only short bursts. */
    for (int i = 0; i < 4; i++)
        ack_with_loss(10, true, 0);
    CHECK(!flow.round_rwnd_limited && !flow.cruise_rwnd_holds);
    if (raise)
        ack_with_loss(1250, true, 0);
    tp.write_seq = tp.snd_nxt + 300000;
    tp.snd_wnd = tp.mss_cache;
    for (__u32 i = 0; i <= window; i++)
        ack_with_loss(1, false, 0);
    CHECK(flow.cruise_rwnd_holds == window);
    CHECK(flow.bw_bps == (raise ? 125000000 : 100000000));
    CHECK(flow.bw_samples[0] == 100000000);
    /* This same stall cannot acquire another budget from a quiet ACK. */
    ack_with_loss(1, true, 0);
    ack_with_loss(1, true, 0);
    CHECK(flow.cruise_rwnd_holds == window && flow.bw_samples[0] == 100000);
}

static void peak_during_stall(void)
{
    start(true);
    ack_with_loss(1000, false, 0);
    ack_with_loss(1000, false, 0);
    tp.snd_wnd = tp.mss_cache;
    ack_with_loss(1, false, 0);
    ack_with_loss(1, false, 0);
    CHECK(flow.cruise_rwnd_holds == 1);
    replay_sample(1100, true, 0, 100000, false, true);
    CHECK(flow.cruise_rwnd_holds == 1 && !flow.app_bw_bps);
    replay_ack(1100, true, 0, 100000, false);
    CHECK(flow.app_bw_bps == 110000000 && !flow.cruise_rwnd_holds);
}

static void mixed_startup_round(__u32 window, __u32 packets, bool retrans)
{
    start(false);
    flow.config.bw_window_rtts = window;
    flow.config.startup_plateau_rtts = 2;
    ack_with_loss(100, false, 0);
    ack_with_loss(100, false, 0);
    CHECK(flow.plateau_rounds == 1 && flow.bw_bps == 10000000);

    /* A second ACK in the same round raises the estimate without
     * replacing the measured 10 Mb/s peak. */
    replay_sample(packets, true, 0, 100000, false, retrans);
    CHECK(flow.round_rate_bps == 10000000 && flow.plateau_rounds == 1);
    CHECK(flow.bw_bps == (retrans ? 10000000 : packets * 100000ULL));
    ack_with_loss(100, false, 0);
    CHECK(flow.bw_samples[0] == 10000000);
    if (window == 1) {
        CHECK(!flow.app_bw_bps && flow.bw_bps == 10000000);
        CHECK(flow.prior_round_bw_bps == 10000000);
    } else {
        CHECK(flow.bw_bps == packets * 100000ULL);
    }
    if (retrans || packets < 120) {
        CHECK(flow.mode == SKYLINE_MODE_CRUISE);
        return;
    }
    CHECK(flow.mode == SKYLINE_MODE_STARTUP && !flow.plateau_rounds);
    if (window == 1) {
        CHECK(pacing_bps() == 30000000 && tp.snd_cwnd == 300);
        /* The expired raise counts only once. */
        ack_with_loss(100, false, 0);
        CHECK(flow.mode == SKYLINE_MODE_STARTUP && flow.plateau_rounds == 1);
        ack_with_loss(100, false, 0);
        CHECK(flow.mode == SKYLINE_MODE_CRUISE && flow.boost_ref_bps == 10000000);
    }
}

static void mixed_startup_guardrail(void)
{
    start(false);
    flow.config.bw_window_rtts = 1;
    ack_with_loss(100, false, 0);
    tp.snd_wnd = tp.mss_cache;
    ack_with_loss(100, false, 0);
    CHECK(flow.startup_hold_rounds == 1);
    tp.snd_wnd = 10000000;
    replay_ack(125, true, 0, 101000, false);
    tp.srtt_us = 180000 * 8;
    ack_with_loss(100, false, 0);
    CHECK(!flow.startup_hold_rounds && flow.plateau_rounds == 5);
    CHECK(flow.queue_clamped && flow.bw_bps == 10000000 && pacing_bps() == 8000000);
    tp.srtt_us = 100000 * 8;
    replay_ack(125, true, 0, 101000, false);
    tp.delivered_ce++;
    ack_with_loss(100, false, 0);
    CHECK(flow.mode == SKYLINE_MODE_CRUISE && flow.ce_round);
    CHECK(flow.boost_ref_bps == 10000000 && !flow.app_bw_bps);
}

static void mixed_round_after_boundary_raise(void)
{
    /* A raise on the opening ACK already counted at that boundary.
     * Its later expiry must not mask a decline at a zero threshold. */
    start(false);
    flow.config.bw_window_rtts = 1;
    flow.config.startup_growth_permille = 0;
    ack_with_loss(100, false, 0);
    ack_with_loss(125, true, 0);
    CHECK(flow.prior_round_bw_bps == 12500000 && !flow.plateau_rounds);
    replay_ack(100, false, 0, 100000, false);
    ack_with_loss(100, false, 0);
    CHECK(!flow.app_bw_bps && flow.bw_bps == 10000000 && flow.plateau_rounds == 1);
}

static void zero_growth_threshold(void)
{
    start(false);
    flow.config.startup_growth_permille = 0;
    ack_with_loss(100, false, 0);
    ack_with_loss(20, true, 0);

    /* Two ordinary queue trips separated by an unmeasured round still
     * add up to a full plateau when the estimate stays flat. */
    tp.srtt_us = 180000 * 8;
    ack_with_loss(20, true, 0);
    CHECK(flow.queue_clamped && flow.plateau_rounds == 5);
    tp.srtt_us = 100000 * 8;
    ack_with_loss(20, true, 0);
    CHECK(!flow.queue_clamped && flow.plateau_rounds == 5);
    CHECK(flow.bw_bps == 10000000 && !flow.round_rate_bps);
    tp.srtt_us = 180000 * 8;
    ack_with_loss(20, true, 0);
    CHECK(flow.mode == SKYLINE_MODE_CRUISE);
    tp.srtt_us = 100000 * 8;
    ack_with_loss(20, true, 0);
    CHECK(pacing_bps() == 11000000);

    /* A held trickle must consume its deferral even at zero. An actual
     * app-limited raise can reset both counters. */
    start(false);
    flow.config.startup_growth_permille = 0;
    ack_with_loss(100, false, 0);
    tp.snd_wnd = tp.mss_cache;
    ack_with_loss(1, false, 0);
    ack_with_loss(1, true, 0);
    CHECK(flow.startup_hold_rounds == 1 && flow.cruise_rwnd_holds == 1);
    tp.snd_wnd = 10000000;
    ack_with_loss(100, true, 0);
    CHECK(flow.startup_hold_rounds == 1);
    ack_with_loss(101, true, 0);
    CHECK(flow.bw_bps == 10100000 && !flow.startup_hold_rounds);

    /* A measured round that meets the zero threshold retains its
     * original equality rule. */
    start(false);
    flow.config.startup_growth_permille = 0;
    ack_with_loss(100, false, 0);
    tp.srtt_us = 180000 * 8;
    ack_with_loss(100, false, 0);
    CHECK(flow.plateau_rounds == 5);
    tp.srtt_us = 100000 * 8;
    ack_with_loss(100, false, 0);
    CHECK(flow.bw_bps == 10000000 && !flow.plateau_rounds);
}

static void startup_stall_budgets(void)
{
    start(false);
    ack_with_loss(100, false, 0);
    ack_with_loss(300, false, 0);
    ack_with_loss(1000, false, 0);
    tp.snd_wnd = tp.mss_cache;
    ack_with_loss(1, false, 0);
    ack_with_loss(1, true, 0);
    CHECK(flow.cruise_rwnd_holds == 1 && flow.startup_hold_rounds == 2);

    tp.snd_wnd = 10000000;
    tp.write_seq = tp.snd_nxt;
    ack_with_loss(10, true, 0);
    CHECK(flow.cruise_rwnd_holds == 1);
    ack_with_loss(10, true, 0);
    CHECK(!flow.cruise_rwnd_holds && flow.startup_hold_rounds == 2);
    ack_with_loss(1100, true, 0);
    CHECK(flow.startup_hold_rounds == 2);
    ack_with_loss(1320, true, 0);
    CHECK(flow.mode == SKYLINE_MODE_STARTUP && !flow.startup_hold_rounds);
}

static void window_stall(void)
{
    start(true);
    flow.mode = SKYLINE_MODE_STARTUP;
    flow.round_rate_bps = 100000;
    tp.snd_wnd = tp.mss_cache;
    for (int i = 0; i < 10; i++)
        ack(1, false);
    CHECK(flow.startup_hold_rounds == 10 && flow.plateau_rounds == 0);
    for (int i = 0; i < 10; i++)
        ack(1, false);
    CHECK(flow.mode == SKYLINE_MODE_CRUISE);
}

/* A head-of-line hole fills the receive window, and the flow delivers 30 Mb/s
 * of its 100 Mb/s estimate for three rounds. Then the SACKs raise srtt past the
 * 70 ms threshold, which trips the guardrail. */
static void slow_rounds_before_queue(bool startup, bool stalled)
{
    start(true);
    if (startup)
        flow.mode = SKYLINE_MODE_STARTUP;
    if (stalled) {
        tp.packets_out = 800;
        tp.sacked_out = 600;
        tp.snd_nxt = tp.snd_wnd = 1000000;
        tp.write_seq = tp.snd_nxt + 300000;
    }
    /* The first boundary still closes the 100 Mb/s round before. */
    for (int i = 0; i < 4; i++)
        replay_ack(600, false, 0, 200000, true);
    CHECK(flow.bw_bps == 100000000 && !flow.queue_clamped);
    CHECK(flow.bw_samples[0] == 30000000 && flow.bw_samples[2] == 30000000);
    tp.srtt_us = 180000 * 8;
    replay_ack(600, false, 0, 200000, true);
    CHECK(flow.queue_clamped == SKYLINE_CLAMP_NORMAL);
}

/* The receive window explains the low rate, so the peak stays. */
static void window_hole_keeps_peak(bool startup)
{
    slow_rounds_before_queue(startup, true);
    CHECK(flow.bw_bps == 100000000 && pacing_bps() == 80000000);

    /* The hole closes. A short round ends before srtt has settled, and the
     * flight it measured was still sent under the full window. */
    tp.packets_out = tp.sacked_out = 0;
    tp.snd_una = tp.snd_nxt;
    tp.srtt_us = 175000 * 8;
    replay_ack(10, false, 0, 100000, true);
    CHECK(flow.queue_clamped == SKYLINE_CLAMP_NORMAL && flow.bw_bps == 100000000);
    CHECK(flow.mode == SKYLINE_MODE_CRUISE);
    tp.srtt_us = 100000 * 8;
    ack_with_loss(1000, false, 0);
    CHECK(!flow.queue_clamped && flow.bw_bps == 100000000);
}

/* Without a window stall the path itself got slower: cut on the first trip. */
static void capacity_drop_cuts_peak(void)
{
    slow_rounds_before_queue(false, false);
    CHECK(flow.bw_bps == 37500000 && flow.bw_samples[11] == 37500000);
}

/* A stall that never ends cannot keep the peak longer than the filter does. */
static void stalled_peak_expires(void)
{
    slow_rounds_before_queue(false, true);
    for (int i = 0; i < 7; i++)
        replay_ack(600, false, 0, 200000, true);
    CHECK(flow.queue_clamped && flow.bw_bps == 100000000);
    replay_ack(600, false, 0, 200000, true);
    CHECK(flow.queue_clamped && flow.bw_bps == 30000000);
}

static void app_limited_raise(void)
{
    start(true);
    flow.config.feature_mask &= ~SKYLINE_FEATURE_LOSS_CLASSIFIER;
    flow.bw_samples[0] = flow.bw_samples[1] = flow.round_rate_bps = 50000000;
    ack(1250, true);
    ack(500, false);
    CHECK(flow.bw_bps == 125000000 && pacing_bps() == 137500000);

    /* Under an ordinary clamp, the same two measured peaks support only
     * the lower probe, never the 0.975 gain for a well-supported peak. */
    flow.queue_clamped = SKYLINE_CLAMP_NORMAL;
    flow.loss_rate_ppm = 0;
    struct rate_sample sample = {};
    CHECK(skyline_send_allowance(&tp, &flow, &sample) == 500);

    /* The raise expires just as a CE clamp clears, without a measurement.
     * A later measured round must still be able to retire it. */
    start(true);
    ack(1250, true);
    for (int i = 0; i < 10; i++)
        ack(10, true);
    tp.delivered_ce++;
    ack(10, true);
    CHECK(flow.queue_clamped && flow.app_bw_rounds == 11);
    ack(10, true);
    CHECK(!flow.queue_clamped && flow.bw_bps == 125000000);
    ack(900, false);
    CHECK(flow.bw_bps == 125000000);
    ack(900, false);
    CHECK(!flow.app_bw_bps && flow.bw_bps == 100000000);
}

int main(void)
{
    trial_boundaries();
    cruise_opening_peak();
    startup_clamp_before_cruise(true, false);
    startup_clamp_before_cruise(true, true);
    startup_clamp_before_cruise(false, false);
    trial_requires_extra_loss();
    repeated_trials();
    failed_trial_reference();
    exhausted_trial_after_loss_dip();
    multiple_acks();
    delivery_counter_wrap();
    expiring_queue_peak(true, false);
    expiring_queue_peak(false, false);
    expiring_queue_peak(true, true);
    release_with_app_sample(false);
    release_with_app_sample(true);
    release_sample_guards();
    successive_window_stalls(1, false);
    successive_window_stalls(12, false);
    successive_window_stalls(12, true);
    successive_window_stalls(20, true);
    peak_during_stall();
    mixed_startup_round(1, 119, false);
    mixed_startup_round(1, 120, false);
    mixed_startup_round(1, 125, false);
    mixed_startup_round(1, 125, true);
    mixed_startup_round(2, 125, false);
    mixed_startup_round(12, 125, false);
    mixed_startup_guardrail();
    mixed_round_after_boundary_raise();
    zero_growth_threshold();
    startup_stall_budgets();
    suspended_trial();
    cold_pacing();
    window_stall();
    window_hole_keeps_peak(false);
    window_hole_keeps_peak(true);
    capacity_drop_cuts_peak();
    stalled_peak_expires();
    app_limited_raise();
    printf("ACK replay: %d checks, %d failures\n", checks, failures);
    return failures != 0;
}
