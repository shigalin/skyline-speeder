// SPDX-License-Identifier: GPL-2.0-only
//! Opt-in fq limits. Change only existing fq queues, under the same lock
//! as the guard's normal replace pass and drain.
use super::{lock, managed_devices, read_root, Guard, Host, Managed, Verdict};
use anyhow::{anyhow, bail, ensure, Context, Result};

pub(super) fn parse(options: &[&str]) -> Option<u32> {
    let value = options.windows(2).find(|w| w[0] == "flow_limit")?[1];
    value.trim_end_matches('p').parse().ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Queue {
    device: String,
    parent: Option<String>,
    limit: u32,
    implicit: bool,
}

impl Queue {
    fn change(&self, host: &dyn Host, limit: u32) -> Result<()> {
        // Linux rejects a change on the kernel's handle-zero fq. Give
        // just that queue an explicit handle, preserving tuned siblings.
        let verb = if self.implicit && limit != self.limit {
            "replace"
        } else {
            "change"
        };
        let mut args = vec!["qdisc", verb, "dev", &self.device];
        match &self.parent {
            Some(parent) => args.extend(["parent", parent]),
            None => args.push("root"),
        }
        let limit = limit.to_string();
        args.extend(["fq", "flow_limit", &limit]);
        host.tc(&args)?;
        Ok(())
    }
}

fn queues(managed: &Managed) -> Result<Vec<Queue>> {
    let mut result = Vec::new();
    for target in &managed.targets {
        let name = &target.name;
        let root = target
            .root
            .as_ref()
            .map_err(|e| anyhow!("{e}"))?
            .as_ref()
            .with_context(|| format!("{name}: no root qdisc"))?;
        ensure!(
            root.verdict() == Verdict::Fq,
            "{name}: expected fq or mq/fq, found {}",
            root.summary()
        );
        let mut add = |parent, major, limit: Option<u32>| -> Result<()> {
            result.push(Queue {
                device: name.clone(),
                parent,
                implicit: major == 0,
                limit: limit.with_context(|| format!("{name}: tc did not report fq flow_limit"))?,
            });
            Ok(())
        };
        if root.kind == "mq" {
            for child in &root.children {
                add(Some(child.parent.clone()), child.major, child.flow_limit)?;
            }
        } else {
            add(None, root.major, root.flow_limit)?;
        }
    }
    ensure!(!result.is_empty(), "no managed fq queues on this interface");
    result.sort_by(|a, b| (&a.device, &a.parent).cmp(&(&b.device, &b.parent)));
    Ok(result)
}

pub(super) fn uniform(managed: &Managed) -> Option<u32> {
    let all = queues(managed).ok()?;
    let first = all.first()?.limit;
    all.iter().all(|q| q.limit == first).then_some(first)
}

fn snapshot(host: &dyn Host, interface: &str) -> Result<Vec<Queue>> {
    let root = read_root(host, interface)?;
    queues(&managed_devices(host, interface, Ok(root)))
}

// The kernel assigns handles to implicit queues when they are
// configured. Compare the device, the queue location and the limit.
fn matches_limits(current: &[Queue], original: &[Queue], limit: Option<u32>) -> bool {
    current.len() == original.len()
        && current.iter().zip(original).all(|(now, old)| {
            now.device == old.device
                && now.parent == old.parent
                && now.limit == limit.unwrap_or(old.limit)
        })
}

// Check every target before the first write. A timeout can mean the
// kernel accepted a change, so include the attempted queue in the undo.
pub(super) fn apply(
    host: &dyn Host,
    interface: &str,
    limit: u32,
    publish: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    let mut original = snapshot(host, interface)?;
    // An implicit mq has no addressable parent handles. As in replace_plan,
    // materialize it once from the fq default before targeting its leaves.
    let devices: std::collections::BTreeSet<_> = original
        .iter()
        .filter(|q| q.limit != limit && q.parent.as_deref().and_then(super::major_of) == Some(0))
        .map(|q| q.device.clone())
        .collect();
    if !devices.is_empty() {
        ensure!(
            host.default_qdisc()? == "fq",
            "implicit mq requires fq as the default"
        );
        for name in &devices {
            ensure!(
                original
                    .iter()
                    .filter(|q| &q.device == name)
                    .all(|q| q.implicit),
                "{name}: refusing to rebuild an mq with configured children"
            );
        }
        for name in devices {
            host.tc(&["qdisc", "replace", "dev", &name, "root", "mq"])?;
        }
        original = snapshot(host, interface)?;
    }
    let mut touched = Vec::new();
    let result = (|| {
        for queue in original.iter().filter(|q| q.limit != limit) {
            touched.push(queue);
            queue.change(host, limit)?;
        }
        if !touched.is_empty() {
            ensure!(
                matches_limits(&snapshot(host, interface)?, &original, Some(limit)),
                "fq flow_limit read-back failed"
            );
        }
        publish()
    })();
    if let Err(error) = result {
        let mut failures = Vec::new();
        for queue in touched.iter().rev() {
            if let Err(e) = queue.change(host, queue.limit) {
                failures.push(format!("{e:#}"));
            }
        }
        if !touched.is_empty()
            && !snapshot(host, interface).is_ok_and(|now| matches_limits(&now, &original, None))
        {
            bail!(
                "{error:#}, could not restore all fq limits: {}",
                failures.join(", ")
            );
        }
        return Err(error);
    }
    Ok(!touched.is_empty())
}

impl Guard {
    pub(crate) fn publish_retransmits(
        &self,
        recovery: u32,
        limit: u32,
        publish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut state = lock(&self.state);
        ensure!(
            state.armed && self.settings.qdisc,
            "enable Skyline and its qdisc guard first"
        );
        let interface = self
            .settings
            .interface
            .as_deref()
            .context("runtime.tc_interface is unset")?;
        let host = &*self.host;
        let previous = host.tcp_recovery()?;
        apply(host, interface, limit, || {
            if previous == recovery {
                return publish();
            }
            let result = host.set_tcp_recovery(recovery).and_then(|_| {
                ensure!(
                    host.tcp_recovery()? == recovery,
                    "tcp_recovery read-back failed"
                );
                publish()
            });
            if let Err(error) = result {
                if host.tcp_recovery().ok() != Some(previous) {
                    host.set_tcp_recovery(previous)
                        .with_context(|| format!("{error:#}, could not restore tcp_recovery"))?;
                    ensure!(
                        host.tcp_recovery()? == previous,
                        "{error:#}, tcp_recovery rollback read-back failed"
                    );
                }
                return Err(error);
            }
            Ok(())
        })?;
        state.flow_limit = Some(limit);
        Ok(())
    }
}
