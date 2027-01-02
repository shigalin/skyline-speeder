// SPDX-License-Identifier: GPL-2.0-only
// Copyright (c) 2026 CYBERVERSE LLC

use super::{check_cc_features, open_object, Daemon};
use anyhow::{bail, ensure, Context, Result};
use skyline_common::{FeatureMask, SkylineConfig};
use std::ffi::CString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt};
use std::path::Path;

impl Daemon {
    pub(super) fn enable_retransmits(&mut self) -> Result<String> {
        ensure!(
            self.accelerating,
            "run ssctl enable before enabling retransmissions"
        );
        let mut next = self.config.clone();
        next.enable_retransmits();
        next.validate()?;
        let recovery = next
            .rack_tuning
            .tcp_recovery
            .context("missing tcp_recovery")?;
        let limit = next.guard.flow_limit.context("missing flow_limit")?;
        let tc = self
            .tc
            .as_mut()
            .context("TC is unavailable, check runtime.tc_interface and tc_error")?;
        save_config(
            &self.config_path,
            |text| {
                let edited = SkylineConfig::with_retransmits(text)?;
                let saved = SkylineConfig::from_toml(&edited)?;
                ensure!(
                    saved.runtime.tc_interface == next.runtime.tc_interface,
                    "runtime.tc_interface changed on disk, restart before applying the profile"
                );
                Ok(edited)
            },
            || {
                self.guard.publish_retransmits(recovery, limit, || {
                    tc.set_redundancy(&next.redundancy, true)
                })
            },
        )?;
        // reset-redundancy must now read the new saved baseline.
        self.redundancy_defaults = next.redundancy;
        self.config = next;
        Ok(format!("Retransmission copies enabled and saved (first 64 KiB, delay 10 ms, tcp_recovery={recovery}, fq flow_limit={limit})"))
    }

    pub(super) fn set_mode(&mut self, fixed: bool) -> Result<String> {
        let mut next = self.config.clone();
        let changed = next.fixed_100_mbps != fixed;
        next.fixed_100_mbps = fixed;
        next.validate()?;
        if fixed {
            if let Some(runtime) = &self.runtime {
                ensure!(
                    runtime.cc_features & FeatureMask::FIXED_100_MBPS.bits() != 0,
                    "the attached CC object does not support fixed_100_mbps"
                );
            } else {
                // A manual edit to bpf_dir takes effect only after restart.
                check_fixed_object(&next.runtime.bpf_dir)?;
            }
        }

        // The daemon serializes requests. Publish only after the file is
        // durable. A failed slot/sequence update leaves the old slot active.
        let runtime = &mut self.runtime;
        save_mode(&self.config_path, fixed, || {
            if changed {
                next.generation = next.generation.saturating_add(1);
                if let Some(runtime) = runtime {
                    runtime.update_config(&next)?;
                }
            }
            Ok(())
        })
        .with_context(|| format!("switch send mode in {}", self.config_path.display()))?;
        self.config = next;

        let name = if fixed { "fixed 100 Mb/s" } else { "adaptive" };
        let effect = if self.runtime.is_none() {
            "not attached"
        } else if fixed && !self.config.fixed_mode() {
            "inactive without adaptive-cwnd and pacing"
        } else if changed {
            "existing connections switch at their next round"
        } else {
            "already selected"
        };
        Ok(format!("send mode {name} saved, {effect}"))
    }
}

fn check_fixed_object(dir: &Path) -> Result<()> {
    let cc = dir.join("skyline_cc.bpf.o");
    check_cc_features(&cc, &open_object(&cc)?, true)?;
    Ok(())
}

fn read_config(path: &Path) -> Result<(File, Metadata, String)> {
    let mut source = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = source.metadata()?;
    ensure!(meta.is_file(), "configuration must be a regular file");
    let mut text = String::new();
    source.read_to_string(&mut text)?;
    Ok((source, meta, text))
}

fn matches_file(path: &Path, expected: &Metadata, text: &str) -> bool {
    read_config(path).is_ok_and(|(_, meta, contents)| {
        meta.dev() == expected.dev()
            && meta.ino() == expected.ino()
            && meta.uid() == expected.uid()
            && meta.gid() == expected.gid()
            && meta.mode() == expected.mode()
            && contents == text
    })
}

// Only the daemon's own --config path can be changed. Resolve a symlink
// before staging so the operator's link survives the replacement.
fn save_mode(config: &Path, fixed: bool, publish: impl FnOnce() -> Result<()>) -> Result<()> {
    save_config(
        config,
        |original| {
            let edited = SkylineConfig::with_send_mode(original, fixed)?;
            let saved = SkylineConfig::from_toml(&edited)?;
            saved.validate()?;
            ensure!(
                saved.fixed_100_mbps == fixed,
                "could not set fixed_100_mbps"
            );
            if fixed {
                // The file a restart will use can differ from the attached object.
                check_fixed_object(&saved.runtime.bpf_dir)?;
            }
            Ok(edited)
        },
        publish,
    )
}

fn save_config(
    config: &Path,
    edit: impl FnOnce(&str) -> Result<String>,
    publish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let path = config
        .canonicalize()
        .with_context(|| format!("resolve {}", config.display()))?;
    let (source, meta, original) = read_config(&path)?;
    let edited = edit(&original)?;
    if edited == original {
        return publish();
    }

    let dir = path.parent().context("configuration has no directory")?;
    let directory = File::open(dir)?;
    let id = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    );
    let stage = dir.join(format!(".skyline-mode-{id}.new"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&stage)
        .with_context(|| format!("stage configuration in {}", dir.display()))?;
    let mut staged = Temporary(Some(&stage));
    file.write_all(edited.as_bytes())?;
    fchown(&file, Some(meta.uid()), Some(meta.gid()))?;
    copy_access_acl(&source, &file).context("preserve configuration ACL")?;
    file.set_permissions(meta.permissions())?;
    file.sync_all()?;
    let replacement = file.metadata()?;

    // Check the exact inode displaced by the exchange before publishing.
    exchange(&stage, &path)?;
    let result = (|| {
        ensure!(
            config.canonicalize()? == path
                && matches_file(&stage, &meta, &original)
                && matches_file(&path, &replacement, &edited),
            "configuration changed during update, retry"
        );
        directory.sync_all()?;
        publish()
    })();
    if let Err(error) = result {
        if !matches_file(&path, &replacement, &edited) || exchange(&stage, &path).is_err() {
            staged.0 = None;
            bail!(
                "{error:#}, could not safely roll back, previous file retained at {}",
                stage.display()
            );
        }
        // An edit could have landed between the check and the rollback.
        // Only discard the displaced file if it is still our own write.
        if !matches_file(&stage, &replacement, &edited) {
            staged.0 = None;
            bail!(
                "{error:#}, restored previous configuration, concurrent edit retained at {}",
                stage.display()
            );
        }
        directory.sync_all()?;
        return Err(error);
    }
    Ok(())
}

// Atomic exchange is available on Linux, including when built for musl
// without a renameat2 wrapper. An unsupported filesystem fails unchanged.
fn exchange(a: &Path, b: &Path) -> Result<()> {
    let a = CString::new(a.as_os_str().as_encoded_bytes())?;
    let b = CString::new(b.as_os_str().as_encoded_bytes())?;
    // SAFETY: both NUL-terminated paths live through the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("exchange configuration files");
    }
    Ok(())
}

// The group mode bits can be an ACL mask. Copying them alone can grant
// access to the wrong group. Also drop any inherited ACL absent on source.
fn copy_access_acl(source: &File, target: &File) -> io::Result<()> {
    let key = c"system.posix_acl_access";
    // Linux xattr value limit.
    let mut acl = vec![0u8; 65536];
    // SAFETY: the files are open and the buffer is valid for its full
    // length. Only the bytes returned by fgetxattr are written back.
    unsafe {
        let len = libc::fgetxattr(
            source.as_raw_fd(),
            key.as_ptr(),
            acl.as_mut_ptr().cast(),
            acl.len(),
        );
        if len >= 0 {
            if libc::fsetxattr(
                target.as_raw_fd(),
                key.as_ptr(),
                acl.as_ptr().cast(),
                len as usize,
                0,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            return Ok(());
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EOPNOTSUPP) => return Ok(()),
            Some(libc::ENODATA) => (),
            _ => return Err(error),
        }
        if libc::fremovexattr(target.as_raw_fd(), key.as_ptr()) != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENODATA) {
                return Err(error);
            }
        }
    }
    Ok(())
}

struct Temporary<'a>(Option<&'a Path>);

impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn publish_failure_restores_the_original_and_leaves_the_symlink_intact() {
        let dir = crate::tests::scratch_dir("mode-rollback");
        let path = dir.join("config");
        let link = dir.join("active.toml");
        let text = include_str!("../../../config/speeder-guest.toml")
            .replace("fixed_100_mbps = false", "fixed_100_mbps = true");
        fs::write(&path, &text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        symlink(&path, &link).unwrap();
        let error = save_mode(&link, false, || {
            assert!(!SkylineConfig::load(&link).unwrap().fixed_100_mbps);
            bail!("publish failed")
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "publish failed");
        assert_eq!(fs::read_to_string(&link).unwrap(), text);
        save_mode(&link, false, || Ok(())).unwrap();
        assert_eq!(
            fs::read_to_string(&link).unwrap(),
            text.replace("fixed_100_mbps = true", "fixed_100_mbps = false")
        );
        assert!(link.is_symlink());
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o640);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rollback_does_not_overwrite_an_intervening_edit() {
        let dir = crate::tests::scratch_dir("mode-edit");
        let path = dir.join("speeder.toml");
        let text = include_str!("../../../config/speeder.toml")
            .replace("fixed_100_mbps = false", "fixed_100_mbps = true");
        fs::write(&path, &text).unwrap();
        let edit = text.replace("max_pacing_mbps = 1200", "max_pacing_mbps = 777");
        let error = save_mode(&path, false, || {
            fs::write(&path, &edit)?;
            bail!("publish failed")
        })
        .unwrap_err();
        assert!(error.to_string().contains("previous file retained"));
        assert_eq!(fs::read_to_string(&path).unwrap(), edit);
        let backup = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|file| *file != path)
            .unwrap();
        assert_eq!(fs::read_to_string(backup).unwrap(), text);
        fs::remove_dir_all(dir).unwrap();
    }
}
