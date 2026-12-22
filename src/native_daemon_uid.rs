//! Shared test-only UID slot for the exact Debian rootless fixture.

use crate::native_port_tests::{
    PORT_LISTENER_FRAME_LIMIT, PortCountedSet, PortListenerBinding, PortSocketNode,
    parse_port_listener_join,
};
use serde_json::Value;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const STOCK_SCAN: &str = include_str!("native_dockerd_uid_scan.sh");
const HEALTH_SCAN: &str = "count=0; uid=; for status in /proc/[0-9]*/status; do [ -f \"$status\" ] || continue; IFS= read -r comm < \"${status%/status}/comm\" || continue; [ \"$comm\" = dockerd ] || continue; count=$((count+1)); while read -r key real effective saved filesystem; do if [ \"$key\" = Uid: ]; then uid=$effective; break; fi; done < \"$status\"; done; printf '%s:%s\\n' \"$count\" \"$uid\"";
const NAMED_SCAN: &str = "count=0; uid=; for p in /proc/[0-9]*/comm; do [ -r \"$p\" ] || continue; read -r n <\"$p\" || continue; [ \"$n\" = dockerd ] || continue; count=$((count+1)); uid=$(awk '/^Uid:/ {print $3}' \"${p%/comm}/status\"); done; [ \"$count\" -eq 1 ]; printf '%s\\n' \"$uid\"";
const SINGLETON_TAIL: &str = " [ \"$count\" -eq 1 ]; printf '%s\\n' \"$uid\"";

#[derive(Clone, Copy)]
pub(crate) enum UidOracle {
    Health,
    Attachment,
    Bind,
    External,
}

impl UidOracle {
    fn legacy(self) -> &'static str {
        match self {
            Self::Health => HEALTH_SCAN,
            Self::Attachment => STOCK_SCAN,
            Self::Bind | Self::External => NAMED_SCAN,
        }
    }

    fn counted(self) -> String {
        match self {
            Self::Health | Self::Attachment => self.legacy().into(),
            Self::Bind | Self::External => {
                let scan = NAMED_SCAN.strip_suffix(SINGLETON_TAIL).unwrap();
                format!("{scan} printf '%s:%s\\n' \"$count\" \"$uid\"")
            }
        }
    }

    fn legacy_uid(self, bytes: &[u8]) -> Result<u32, UidRefusal> {
        let row = std::str::from_utf8(bytes).map_err(|_| UidRefusal::Malformed)?;
        let uid = match self {
            Self::Health => {
                let (count, uid) = row
                    .trim_end_matches('\n')
                    .split_once(':')
                    .ok_or(UidRefusal::Malformed)?;
                match count {
                    "0" if uid.is_empty() => return Err(UidRefusal::Zero),
                    "1" => uid,
                    _ if decimal::<u32>(count).is_some_and(|count| count > 1) => {
                        return Err(UidRefusal::Multiple);
                    }
                    _ => return Err(UidRefusal::Malformed),
                }
            }
            Self::Attachment => row
                .strip_suffix('\n')
                .and_then(|row| row.strip_prefix("1:"))
                .filter(|uid| uid.bytes().all(|byte| byte.is_ascii_digit()))
                .ok_or(UidRefusal::Malformed)?,
            Self::Bind => row.trim_end_matches('\n'),
            Self::External => row.strip_suffix('\n').ok_or(UidRefusal::Malformed)?,
        };
        uid.parse().map_err(|_| UidRefusal::Malformed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UidRefusal {
    Zero,
    Malformed,
    Multiple,
    Changed,
    Late,
}

impl UidRefusal {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Zero => "uid_zero",
            Self::Malformed => "uid_malformed",
            Self::Multiple => "uid_multiple_unverified",
            Self::Changed => "uid_binding_changed",
            Self::Late => "uid_late",
        }
    }
}

#[derive(Default)]
pub(crate) struct UidSlot {
    binding: Option<(PortListenerBinding, &'static str)>,
    joined: bool,
    cutoff: Option<Instant>,
}

impl UidSlot {
    pub(crate) fn hold(
        lane: &str,
        rootless: bool,
        api: &str,
        run: &str,
        candidate: &str,
        socket: &Path,
    ) -> Self {
        Self {
            binding: Self::owned(lane, rootless, api, run, candidate, socket),
            joined: false,
            cutoff: None,
        }
    }

    fn owned(
        lane: &str,
        rootless: bool,
        api: &str,
        run: &str,
        candidate: &str,
        socket: &Path,
    ) -> Option<(PortListenerBinding, &'static str)> {
        if (lane, rootless, api) != ("debian11-rootless", true, "1.41")
            || run.len() != 8
            || !run.bytes().all(|byte| byte.is_ascii_alphanumeric())
            || candidate.len() != 40
            || !candidate
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            || std::env::var("NATIVE_IDENTITY_CANDIDATE_SHA")
                .ok()?
                .as_str()
                != candidate
            || !matches!(
                std::env::var("NATIVE_ENGINE_VERSION").ok()?.as_str(),
                "20.10.5" | "20.10.5+dfsg1"
            )
            || std::env::var("NATIVE_DOCKER_PACKAGE").ok()? != "20.10.5+dfsg1-1+deb11u2"
        {
            return None;
        }
        let pin = include_str!("../scripts/native-conformance.sh")
            .lines()
            .find_map(|line| {
                line.strip_prefix("DEBIAN_ROOTLESS_IMAGE='")?
                    .strip_suffix('\'')
            })?;
        let (_, digest) = pin.rsplit_once('@')?;
        if std::env::var("NATIVE_OUTER_IMAGE").ok()? != pin {
            return None;
        }
        let directory = PathBuf::from(std::env::var_os("NATIVE_CAPTURE_DIR")?);
        if Some(directory.as_os_str()) != std::env::var_os("NATIVE_OUTER_RUN_DIRECTORY").as_deref()
            || directory.file_name()?.to_str()? != format!("dockerlens-native.{run}")
        {
            return None;
        }
        let token = std::env::var("NATIVE_DEBIAN_ROOTLESS_UID_LAUNCH").ok()?;
        let binding = PortListenerBinding::hold(&directory, socket, &token)?;
        (binding.outer_id == std::env::var("NATIVE_OUTER_CONTAINER_ID").ok()?)
            .then_some((binding, digest))
    }

    pub(crate) fn vet_snapshot(&mut self, value: &Value, run: &str) {
        if let Some((binding, digest)) = &self.binding
            && (!binding.matches_snapshot_value(value, run, digest) || !binding.current())
        {
            self.binding = None;
        }
    }

    // Complete argument list after the engine bridge prefix. Every caller runs
    // this once with its original capture, accounting and outer watchdog.
    pub(crate) fn args(
        &mut self,
        oracle: UidOracle,
        outer_id: &str,
        now: Instant,
        seconds: u64,
    ) -> Vec<String> {
        if let Some((binding, _)) = &self.binding
            && binding.outer_id == outer_id
            && binding.current()
            && (1..=8).contains(&seconds)
            && let Some(uptime) = boot_centiseconds_at(now)
        {
            self.cutoff = Some(now + Duration::from_secs(seconds));
            let slot = include_str!("native_daemon_uid_slot.sh");
            return [
                "exec",
                outer_id,
                "sh",
                "-ec",
                slot,
                slot,
                &uptime.to_string(),
                &seconds.to_string(),
                &oracle.counted(),
                STOCK_SCAN,
                include_str!("native_port_daemon_listener.pl"),
                &binding.start_ticks.to_string(),
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
        }
        ["exec", outer_id, "sh", "-ec", oracle.legacy()]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    pub(crate) fn uid(&mut self, oracle: UidOracle, bytes: &[u8]) -> Result<u32, UidRefusal> {
        let Some(cutoff) = self.cutoff else {
            return oracle.legacy_uid(bytes);
        };
        let (binding, _) = self.binding.as_ref().ok_or(UidRefusal::Changed)?;
        let (uid, joined) = finish_uid(
            oracle,
            bytes,
            binding.node,
            || binding.current(),
            || Instant::now() < cutoff,
        )?;
        self.joined = joined;
        Ok(uid)
    }

    pub(crate) fn current(&self) -> bool {
        !self.joined
            || self
                .binding
                .as_ref()
                .is_some_and(|(binding, _)| binding.current())
    }
}

fn boot_centiseconds_at(anchor: Instant) -> Option<u64> {
    let mut raw = String::new();
    if File::open("/proc/uptime")
        .ok()?
        .take(129)
        .read_to_string(&mut raw)
        .ok()?
        > 128
    {
        return None;
    }
    let uptime = raw.split_once(' ')?.0;
    let (seconds, fraction) = uptime.split_once('.')?;
    if fraction.len() != 2 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    decimal::<u64>(seconds)?
        .checked_mul(100)?
        .checked_add(fraction.parse().ok()?)?
        // The guest must share the original slot, including time spent
        // preparing and spawning the outer child after the owner's clock.
        .checked_sub(u64::try_from(anchor.elapsed().as_millis().div_ceil(10)).ok()?)
}

fn decimal<T: std::str::FromStr>(field: &str) -> Option<T> {
    (!field.is_empty()
        && (field.len() == 1 || !field.starts_with('0'))
        && field.bytes().all(|byte| byte.is_ascii_digit()))
    .then(|| field.parse().ok())
    .flatten()
}

fn counted(line: &[u8]) -> Option<(u32, &str)> {
    let (count, uid) = std::str::from_utf8(line).ok()?.split_once(':')?;
    Some((decimal(count)?, uid))
}

fn scoped_uid(
    oracle: UidOracle,
    bytes: &[u8],
    node: PortSocketNode,
) -> Result<(u32, bool), UidRefusal> {
    if bytes.len() > 256 {
        return Err(UidRefusal::Malformed);
    }
    let mut lines = bytes.split_inclusive(|&byte| byte == b'\n');
    let first = lines.next().ok_or(UidRefusal::Malformed)?;
    let (count, uid) = counted(first.strip_suffix(b"\n").ok_or(UidRefusal::Malformed)?)
        .ok_or(UidRefusal::Malformed)?;
    if count == 0 && uid.is_empty() && lines.next().is_none() {
        return Err(UidRefusal::Zero);
    }
    if count == 1 && lines.next().is_none() {
        let legacy = match oracle {
            UidOracle::Health | UidOracle::Attachment => first,
            UidOracle::Bind | UidOracle::External => &first[2..],
        };
        return oracle.legacy_uid(legacy).map(|uid| (uid, false));
    }
    if !(2..=8).contains(&count) || uid.parse::<u32>().is_err() {
        return Err(UidRefusal::Malformed);
    }
    let roster = lines.next().ok_or(UidRefusal::Multiple)?;
    let p3 = lines.next().ok_or(UidRefusal::Multiple)?;
    let probe = lines.next().ok_or(UidRefusal::Multiple)?;
    let (live, roster_uid) = counted(roster.strip_suffix(b"\n").ok_or(UidRefusal::Multiple)?)
        .ok_or(UidRefusal::Multiple)?;
    if live > count
        || (matches!(oracle, UidOracle::Attachment) && count != live)
        || PortCountedSet::parse(p3, live, decimal::<u32>(roster_uid).is_some()).is_none()
        || probe.len() > PORT_LISTENER_FRAME_LIMIT
        || lines.next().is_some()
    {
        return Err(UidRefusal::Multiple);
    }
    parse_port_listener_join(probe, node)
        .map(|joined| (joined.effective, true))
        .ok_or(UidRefusal::Multiple)
}

fn finish_uid(
    oracle: UidOracle,
    bytes: &[u8],
    node: PortSocketNode,
    current: impl FnOnce() -> bool,
    on_time: impl FnOnce() -> bool,
) -> Result<(u32, bool), UidRefusal> {
    let (uid, joined) = scoped_uid(oracle, bytes, node)?;
    if joined {
        if !current() {
            return Err(UidRefusal::Changed);
        }
        if !on_time() {
            return Err(UidRefusal::Late);
        }
    }
    Ok((uid, joined))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROSTER: &str = "2:1234\nP3 complete=many incomplete=0 race=0 relation=none lifetime=stable set1=mf-mx......\n";
    const JOIN: &str = "DLPORT-LISTENER2 joined 1000 12:34\n";
    const ORACLES: [UidOracle; 4] = [
        UidOracle::Health,
        UidOracle::Attachment,
        UidOracle::Bind,
        UidOracle::External,
    ];

    #[test]
    fn original_argv_and_singleton_evidence_are_preserved() {
        for oracle in ORACLES {
            let mut slot = UidSlot::hold(
                "upstream-rootless",
                true,
                "1.56",
                "abcdefgh",
                "",
                Path::new("/"),
            );
            assert_eq!(
                slot.args(oracle, "outer", Instant::now(), 3),
                ["exec", "outer", "sh", "-ec", oracle.legacy()],
            );
            let ordinary = match oracle {
                UidOracle::Health | UidOracle::Attachment => &b"1:0\n"[..],
                UidOracle::Bind | UidOracle::External => b"0\n",
            };
            assert_eq!(slot.uid(oracle, ordinary), Ok(0));
            assert_eq!(
                finish_uid(
                    oracle,
                    b"1:1000\n",
                    PortSocketNode(12, 34),
                    || panic!("singleton does not require the listener binding"),
                    || panic!("singleton retains its original owner timer"),
                ),
                Ok((1000, false)),
            );
        }
    }

    #[test]
    fn genuine_multiple_uses_only_the_fresh_join_and_ends_at_the_slot_cutoff() {
        let endpoint = PortSocketNode(12, 34);
        let full = format!("2:1234\n{ROSTER}{JOIN}");
        for oracle in ORACLES {
            let check = |current, on_time| {
                finish_uid(oracle, full.as_bytes(), endpoint, || current, || on_time)
            };
            assert_eq!(check(true, true), Ok((1000, true)));
            assert_eq!(check(false, true), Err(UidRefusal::Changed));
            assert_eq!(check(true, false), Err(UidRefusal::Late));
        }
    }

    #[test]
    fn partial_noncanonical_and_unbound_multiple_never_reuse_the_roster_uid() {
        let endpoint = PortSocketNode(12, 34);
        let full = format!("2:1234\n{ROSTER}{JOIN}");
        for (old, new) in [
            ("2:1234\nP3", "1:1000\nP3"),
            ("2:1234\nP3", "9:1000\nP3"),
            ("P3", "P2"),
            ("race=0", "race=1"),
            ("incomplete=0", "incomplete=1"),
            ("lifetime=stable", "lifetime=changed"),
            ("1000 12:34\n", "1000 12:35\n"),
            ("1000 12:34\n", "1001 12:34\n"),
            ("1000 12:34\n", "1000 12:34"),
            ("1000 12:34\n", "1000 12:34\n\n"),
            (JOIN, ""),
        ] {
            let broken = full.replace(old, new);
            assert!(scoped_uid(UidOracle::Bind, broken.as_bytes(), endpoint).is_err());
        }
        assert_eq!(
            scoped_uid(UidOracle::Health, b"0:\n", endpoint),
            Err(UidRefusal::Zero),
        );
        assert!(scoped_uid(UidOracle::Health, &[b'x'; 257], endpoint).is_err());
    }
}
