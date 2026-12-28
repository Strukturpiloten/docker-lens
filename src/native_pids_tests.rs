//! Test-only original-owner PIDs experiment. No product executor or capability grant.
//! Private proof v2 carries measured cgroup kinds and complete-chain attribution;
//! root frames and worker/controller protocols retain their separate v1 contracts.

use super::*;
use crate::target::{Mount, PidsLimit};
use crate::version::{EngineRelease, ObservationId};
use rustix::net::{
    RecvAncillaryBuffer, RecvFlags, ReturnFlags, SendAncillaryBuffer, SendAncillaryMessage,
    SendFlags, recvmsg, sendmsg,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{IoSlice, IoSliceMut, Read};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Child, ChildStdin, ChildStdout};
use std::sync::{Arc, OnceLock};

// Root and controller/worker wire protocols remain v1 independently of the proof.
const VERSION: u64 = 1;
const PROOF_VERSION: u64 = 2;
const PROOF_CONTRACT: &str = "pids-v2";
const PROOF_FILENAME: &str = "pids-v2.json";
const CANDIDATE_MEMBERSHIP: &str = "typed_procs_local_membership_v1";
const FRAME: usize = 16 * 1024;
const HELPER_CAPTURE: usize = 64 * 1024;
// Private controller row order and the matching named proof fields.
const SAMPLE_CONTROLLER_FIELDS: [&str; 9] = [
    "identity",
    "cgroup_type",
    "maximum",
    "current",
    "events_max",
    "events_local_max",
    "current_samples",
    "events_samples",
    "events_local_samples",
];
const SLOTS: [&str; 6] = [
    "cli16",
    "cli64",
    "cli_unlimited",
    "rendered16",
    "rendered64",
    "rendered_unlimited",
];
const LABEL: &str = "io.dockerlens.native-pids";
const SLOT_LABEL: &str = "io.dockerlens.native-pids-slot";

type PidsResult<T> = Result<T, &'static str>;

fn pids_constructor_refusal_registry_valid(registry: &str) -> bool {
    if !registry.ends_with('\n')
        || registry.len() > 32 * 22
        || !registry
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'-' | b'\n'))
    {
        return false;
    }
    let mut count = 0;
    let mut previous = "";
    for code in registry.lines() {
        if count == 32
            || code.len() > 21
            || code <= previous
            || !code
                .strip_prefix("pids-")
                .is_some_and(|suffix| suffix.split('-').all(|part| !part.is_empty()))
        {
            return false;
        }
        count += 1;
        previous = code;
    }
    count == 32
}

fn pids_constructor_refusal_code(error: &str) -> &'static str {
    // One packaged registry supplies both producer and failure-only projection.
    // Return only a registry-borrowed static slice, never the supplied error.
    // Every unknown value, including a new pids-* string, has the same fallback.
    let registry = include_str!("native_pids_setup_refusals.txt");
    if !pids_constructor_refusal_registry_valid(registry) {
        return "unclassified";
    }
    registry
        .lines()
        .find(|code| *code == error)
        .unwrap_or("unclassified")
}

fn pids_constructor_refusal_diagnostic(error: &str) -> String {
    format!(
        "DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL: code={}",
        pids_constructor_refusal_code(error)
    )
}

fn pids_constructor_refused(error: &str) -> ! {
    eprintln!("{}", pids_constructor_refusal_diagnostic(error));
    panic!("private native PIDs setup refused");
}

// Measurement is a separate failure boundary from constructor/setup. Only this
// exact reviewed static vocabulary may leave the private measurement result.
fn pids_measurement_refusal_registry_valid(registry: &str) -> bool {
    registry.ends_with('\n')
        && registry.len() <= 78 * 29
        && hash(registry.as_bytes())
            == "7e69a1dd044be9883d7bc9c22c1c6e64117435ec602f3b4af7f6ec6fedd54401"
        && registry.lines().count() == 78
}

fn pids_measurement_refusal_code(error: &str) -> &'static str {
    let registry = include_str!("native_pids_measurement_refusals.txt");
    if !pids_measurement_refusal_registry_valid(registry) {
        return "unclassified";
    }
    registry
        .lines()
        .find(|code| *code == error)
        .unwrap_or("unclassified")
}

fn pids_measurement_refusal_diagnostic(error: &str) -> String {
    format!(
        "DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code={}",
        pids_measurement_refusal_code(error)
    )
}

// One failed configured-fixture guard may retain only this closed, value-free
// witness. It observes the existing immutable inspect value, never another I/O.
const CONFIGURED_FIXTURE_DIAGNOSTIC_MAX: usize = 320;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfiguredFixtureSlot {
    Cli16,
    Cli64,
    CliUnlimited,
    Rendered16,
    Rendered64,
    RenderedUnlimited,
}

impl ConfiguredFixtureSlot {
    fn from_index(index: usize) -> Option<Self> {
        match index {
            0 => Some(Self::Cli16),
            1 => Some(Self::Cli64),
            2 => Some(Self::CliUnlimited),
            3 => Some(Self::Rendered16),
            4 => Some(Self::Rendered64),
            5 => Some(Self::RenderedUnlimited),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Cli16 => "cli16",
            Self::Cli64 => "cli64",
            Self::CliUnlimited => "cli_unlimited",
            Self::Rendered16 => "rendered16",
            Self::Rendered64 => "rendered64",
            Self::RenderedUnlimited => "rendered_unlimited",
        }
    }

    const fn maximum(self) -> i64 {
        match self {
            Self::Cli16 | Self::Rendered16 => 16,
            Self::Cli64 | Self::Rendered64 => 64,
            Self::CliUnlimited | Self::RenderedUnlimited => -1,
        }
    }
    // This is only a controlled CREATE readback expectation, never general null intent.
    fn configured_limit_matches(self, field: Option<&Value>) -> bool {
        match self {
            Self::CliUnlimited | Self::RenderedUnlimited => field == Some(&Value::Null),
            _ => field.and_then(Value::as_i64) == Some(self.maximum()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfiguredFixtureShape {
    Missing,
    Null,
    False,
    True,
    Zero,
    MinusOne,
    Sixteen,
    SixtyFour,
    Integer,
    Number,
    String,
    Array,
    Object,
}

impl ConfiguredFixtureShape {
    fn observe(value: Option<&Value>) -> Self {
        match value {
            None => Self::Missing,
            Some(Value::Null) => Self::Null,
            Some(Value::Bool(false)) => Self::False,
            Some(Value::Bool(true)) => Self::True,
            Some(Value::Number(number)) => match number.as_i64() {
                Some(0) => Self::Zero,
                Some(-1) => Self::MinusOne,
                Some(16) => Self::Sixteen,
                Some(64) => Self::SixtyFour,
                Some(_) => Self::Integer,
                None if number.is_u64() => Self::Integer,
                None => Self::Number,
            },
            Some(Value::String(_)) => Self::String,
            Some(Value::Array(_)) => Self::Array,
            Some(Value::Object(_)) => Self::Object,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Null => "null",
            Self::False => "false",
            Self::True => "true",
            Self::Zero => "zero",
            Self::MinusOne => "minus_one",
            Self::Sixteen => "sixteen",
            Self::SixtyFour => "sixty_four",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::String => "string",
            Self::Array => "array",
            Self::Object => "object",
        }
    }
}

// Expected private strings are borrowed only while making the closed witness;
// none is retained in the witness or accepted by its formatter.
struct ConfiguredFixtureExpected<'a> {
    id: &'a str,
    name: &'a str,
    image: &'a str,
    owner: &'a str,
    nonce: &'a str,
    deadline: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ConfiguredFixtureWitness {
    slot: ConfiguredFixtureSlot,
    checks: [bool; 14],
    shapes: [ConfiguredFixtureShape; 12],
    lengths: [bool; 2],
}

impl ConfiguredFixtureWitness {
    fn observe(
        index: usize,
        status: u16,
        actual: &Value,
        expected: &ConfiguredFixtureExpected<'_>,
    ) -> Option<Self> {
        let slot = ConfiguredFixtureSlot::from_index(index)?;
        let config = actual.get("Config");
        let labels = config.and_then(|value| value.get("Labels"));
        let host = actual.get("HostConfig");
        // Same fixed field order in the independent wrapper and owner docs.
        let fields = [
            actual.get("Id"),
            actual.get("Name"),
            config.and_then(|value| value.get("Image")),
            labels.and_then(|value| value.get(OWNER)),
            actual.get("State").and_then(|value| value.get("Running")),
            labels.and_then(|value| value.get(LABEL)),
            labels.and_then(|value| value.get(SLOT_LABEL)),
            host.and_then(|value| value.get("PidsLimit")),
            host.and_then(|value| value.get("Init")),
            config.and_then(|value| value.get("Entrypoint")),
            config.and_then(|value| value.get("Cmd")),
            actual.get("RestartCount"),
        ];
        let entrypoint = fields[9].and_then(Value::as_array);
        let command = fields[10].and_then(Value::as_array);
        let lengths = [
            entrypoint.is_some_and(|values| values.len() == 1),
            command.is_some_and(|values| values.len() == 3),
        ];
        // Evaluate every atomic predicate, even after an earlier mismatch.
        // The owning CREATE guard uses this same presence-aware PIDs expectation.
        let checks = [
            status == 200,
            fields[0].and_then(Value::as_str).is_some_and(identifier),
            fields[0].is_some_and(|value| *value == expected.id),
            fields[1]
                .and_then(Value::as_str)
                .is_some_and(|value| value.strip_prefix('/') == Some(expected.name)),
            fields[2].is_some_and(|value| *value == expected.image),
            fields[3].is_some_and(|value| *value == expected.owner),
            fields[4].is_some_and(|value| *value == false),
            fields[5].is_some_and(|value| *value == expected.owner),
            fields[6].is_some_and(|value| *value == slot.name()),
            slot.configured_limit_matches(fields[7]),
            fields[8].is_some_and(|value| *value == false),
            entrypoint.is_some_and(|values| lengths[0] && values[0] == "/dl-pids-worker"),
            command.is_some_and(|values| {
                lengths[1]
                    && values[0] == slot.name()
                    && values[1] == expected.nonce
                    && values[2] == expected.deadline
            }),
            fields[11].is_some_and(|value| *value == 0),
        ];
        Some(Self {
            slot,
            checks,
            shapes: fields.map(ConfiguredFixtureShape::observe),
            lengths,
        })
    }

    fn suffix(self) -> Option<String> {
        if self.checks.iter().all(|passed| *passed) {
            return None;
        }
        let checks: String = self
            .checks
            .iter()
            .map(|passed| if *passed { '1' } else { '0' })
            .collect();
        let shapes = self.shapes.map(ConfiguredFixtureShape::name).join(",");
        let lengths: String = self
            .lengths
            .iter()
            .map(|matched| if *matched { '1' } else { '0' })
            .collect();
        Some(format!(
            " slot={} checks={checks} shapes={shapes} lengths={lengths}",
            self.slot.name()
        ))
    }
}

fn pids_configured_fixture_diagnostic(
    phase: &str,
    witness: Option<&ConfiguredFixtureWitness>,
) -> String {
    let mut line = pids_measurement_refusal_diagnostic(phase);
    if line == "DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code=pids-configured-fixture"
        && let Some(suffix) = witness.and_then(|value| value.suffix())
        && line.len() + suffix.len() <= CONFIGURED_FIXTURE_DIAGNOSTIC_MAX
    {
        line.push_str(&suffix);
    }
    line
}

// A startup record is only a closed site observation from an existing stderr
// capture. It does not authenticate source authority or establish a root cause.
const STARTUP_PREFIX: &str = "DOCKERLENS_NATIVE_PIDS_START:";
const STARTUP_SITES: &[&str] = &[
    "s_imports",
    "s_args",
    "s_fd0",
    "s_socket_wrap",
    "s_root_uid",
    "s_root_deadline",
    "s_gate_pipe",
    "s_block_signals",
    "s_source_fork",
    "s_par_gate_close",
    "s_par_pgroup",
    "s_par_pidfd",
    "s_par_sockclose",
    "s_par_gate_send",
    "s_par_gate_done",
    "s_mon_handlers",
    "s_mon_unmask",
    "s_mon_wait",
    "s_peer_shape",
    "s_peer_cred",
    "s_peer_pidfd",
    "s_peer_cloexec",
    "s_peer_live",
    "w_kid_gate_close",
    "w_kid_pgroup",
    "w_kid_pdeath",
    "w_kid_parent",
    "w_kid_gate_read",
    "w_kid_gate_done",
    "w_kid_unmask",
    "w_source_peer_eq",
    "w_source_budget",
    "w_source_init",
    "w_locator_init",
    "w_source_api",
    "w_source_libc",
    "w_source_getdents",
    "w_source_proc",
    "w_source_procfs",
    "w_source_readfs",
    "w_source_read",
    "w_self_stat",
    "w_self_status",
    "w_self_pidns",
    "w_self_userns",
    "w_self_cgroupns",
    "w_self_timens",
    "w_parent_live",
    "w_parent_stat",
    "w_parent_process",
    "w_parent_uid",
    "w_parent_cgroup",
    "w_parent_time",
    "w_parent_link",
    "w_anc_load",
    "w_anc_uid",
    "w_anc_ppid",
    "w_anc_sudo",
    "w_anc_exe",
    "w_anc_recheck",
    "w_anc_end",
    "w_proc_pidfd",
    "w_proc_dir",
    "w_proc_fs",
    "w_proc_start",
    "w_proc_cgroup",
    "w_proc_root",
    "w_proc_ns",
    "w_proc_status",
    "w_proc_identity",
    "w_proc_check",
    "w_proc_timens",
    "w_proc_live",
    "w_proc_reopen",
    "w_proc_fdinfo",
    "w_stat_delimiter",
    "w_stat_state",
    "w_stat_start",
    "w_status_fields",
    "w_status_pid",
    "w_status_tgid",
    "w_status_uid",
    "w_status_nspid",
    "w_status_nstgid",
    "w_cgroup_record",
    "w_channel_fds",
    "w_chan_nonblock",
    "w_chan_cloexec",
    "w_boot_wait",
    "w_boot_recv",
    "w_boot_ancillary",
    "w_boot_accumulate",
    "w_boot_marker",
    "w_boot_count",
    "w_boot_stat",
    "w_boot_dir",
    "w_boot_mode",
    "w_boot_uid",
    "w_boot_cloexec",
    "w_ready_budget",
    "w_ready_wait",
    "w_ready_send",
    "w_budget_deadline",
    "w_budget_reads",
    "w_budget_bytes",
    "w_budget_fds",
    "w_budget_opens",
    "w_budget_output",
    "w_peer_shape",
    "w_peer_cred",
    "w_peer_pidfd",
    "w_peer_cloexec",
    "w_peer_live",
];
const STARTUP_KINDS: &[&str] = &[
    "guard",
    "no_api",
    "import",
    "bad_arg",
    "denied",
    "missing",
    "unsupported",
    "resource",
    "io",
    "cancelled",
    "other",
];

const BIND_PREFIX: &str = "DOCKERLENS_NATIVE_PIDS_BIND:";
const BIND_SITES: &[&str] = &[
    "w_capture_adopt",
    "w_session_init",
    "w_request_read",
    "w_handler",
    "w_request_schema",
    "w_context_schema",
    "w_labels",
    "w_external_debit",
    "w_outer_args",
    "w_outer_process",
    "w_outer_vector",
    "w_outer_pidns",
    "w_outer_cgroup",
    "w_endpoint",
    "w_daemon_context",
    "w_daemon_bind",
    "w_reserve_api",
    "w_outer_recheck",
    "w_pending_reply",
    "w_oc_pre",
    "w_oc_host",
    "w_oc_guest",
    "w_oc_select",
    "w_oc_max",
    "w_oc_recheck",
    "w_db_budget",
    "w_db_reserve",
    "w_db_endpoint",
    "w_db_peer_socket",
    "w_db_discovery",
    "w_db_peer_bind",
    "w_db_peer_check",
    "w_db_read_budget",
    "w_db_http",
    "w_db_http_time",
    "w_db_http_proto",
    "w_db_http_size",
    "w_db_status",
    "w_db_json",
    "w_db_version",
    "w_db_api",
    "w_db_recheck",
];

const HOST_BIND_SITES: &[&str] = &[
    "w_gh_read",
    "w_gh_mount",
    "w_gh_walk",
    "w_gh_leaf",
    "w_gh_verify",
    "w_gh_root",
    "w_gh_nodes",
    "w_gv_make",
    "w_gv_call",
    "w_gv_time",
    "w_gv_record",
    "w_gv_bind",
    "w_gv_ids",
    "w_gv_dirs",
    "w_gv_files",
    "w_gv_type",
    "w_gv_cache",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosedBindException {
    Unclassified,
    Enoent,
    Eacces,
    Eperm,
    Emfile,
    Enfile,
    Enomem,
    Enospc,
    Eio,
    Einval,
    Espipe,
    Eintr,
    OtherOs,
    DeclaredUnsupportedEvents,
}

const HOST_BIND_EXCEPTIONS: &[(&str, ClosedBindException)] = &[
    ("unclassified", ClosedBindException::Unclassified),
    ("ENOENT", ClosedBindException::Enoent),
    ("EACCES", ClosedBindException::Eacces),
    ("EPERM", ClosedBindException::Eperm),
    ("EMFILE", ClosedBindException::Emfile),
    ("ENFILE", ClosedBindException::Enfile),
    ("ENOMEM", ClosedBindException::Enomem),
    ("ENOSPC", ClosedBindException::Enospc),
    ("EIO", ClosedBindException::Eio),
    ("EINVAL", ClosedBindException::Einval),
    ("ESPIPE", ClosedBindException::Espipe),
    ("EINTR", ClosedBindException::Eintr),
    ("other_os", ClosedBindException::OtherOs),
    (
        "declared_unsupported_events",
        ClosedBindException::DeclaredUnsupportedEvents,
    ),
];

impl ClosedBindException {
    fn tag(self) -> Option<&'static str> {
        HOST_BIND_EXCEPTIONS
            .iter()
            .find_map(|(tag, value)| (*value == self).then_some(*tag))
    }

    fn parse(tag: &str) -> Option<Self> {
        HOST_BIND_EXCEPTIONS
            .iter()
            .find_map(|(allowed, value)| (*allowed == tag).then_some(*value))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosedTypeDetail {
    OpenTime,
    OpenFds,
    OpenOpens,
    OpenOther,
    MagicSyscall,
    MagicGuard,
    MagicOther,
    ReadTime,
    ReadReads,
    ReadBytes,
    ReadCap,
    ReadOther,
    Domain,
    DomainThreaded,
    DomainInvalid,
    Threaded,
    DomainOther,
    Cleanup,
}

const HOST_TYPE_DETAILS: &[(&str, ClosedTypeDetail)] = &[
    ("o_time", ClosedTypeDetail::OpenTime),
    ("o_fds", ClosedTypeDetail::OpenFds),
    ("o_opens", ClosedTypeDetail::OpenOpens),
    ("o_other", ClosedTypeDetail::OpenOther),
    ("m_syscall", ClosedTypeDetail::MagicSyscall),
    ("m_guard", ClosedTypeDetail::MagicGuard),
    ("m_other", ClosedTypeDetail::MagicOther),
    ("r_time", ClosedTypeDetail::ReadTime),
    ("r_reads", ClosedTypeDetail::ReadReads),
    ("r_bytes", ClosedTypeDetail::ReadBytes),
    ("r_cap", ClosedTypeDetail::ReadCap),
    ("r_other", ClosedTypeDetail::ReadOther),
    ("d_domain", ClosedTypeDetail::Domain),
    ("d_domthr", ClosedTypeDetail::DomainThreaded),
    ("d_dominv", ClosedTypeDetail::DomainInvalid),
    ("d_thread", ClosedTypeDetail::Threaded),
    ("d_other", ClosedTypeDetail::DomainOther),
    ("cleanup", ClosedTypeDetail::Cleanup),
];

impl ClosedTypeDetail {
    fn parse(value: &str) -> Option<Self> {
        HOST_TYPE_DETAILS
            .iter()
            .find_map(|(token, detail)| (*token == value).then_some(*detail))
    }
    fn token(self) -> Option<&'static str> {
        HOST_TYPE_DETAILS
            .iter()
            .find_map(|(token, detail)| (*detail == self).then_some(*token))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosedBindSite {
    Legacy(usize),
    Host {
        site: usize,
        exception: ClosedBindException,
        detail: Option<ClosedTypeDetail>,
    },
}

impl ClosedBindSite {
    fn host(site: usize, exception: ClosedBindException) -> Option<Self> {
        let value = Self::Host {
            site,
            exception,
            detail: None,
        };
        value.parts()?;
        Some(value)
    }

    fn parts(self) -> Option<(&'static str, Option<ClosedBindException>)> {
        match self {
            Self::Legacy(site) => Some((*BIND_SITES.get(site)?, None)),
            Self::Host {
                site,
                exception,
                detail,
            } => {
                let name = *HOST_BIND_SITES.get(site)?;
                if exception == ClosedBindException::DeclaredUnsupportedEvents
                    && !["w_gh_root", "w_gh_nodes"].contains(&name)
                {
                    return None;
                }
                if detail.is_some()
                    && (name != "w_gv_type" || exception != ClosedBindException::Unclassified)
                {
                    return None;
                }
                exception.tag()?;
                Some((name, Some(exception)))
            }
        }
    }

    fn with_detail(self, detail: ClosedTypeDetail) -> Option<Self> {
        let Self::Host {
            site, exception, ..
        } = self
        else {
            return None;
        };
        let value = Self::Host {
            site,
            exception,
            detail: Some(detail),
        };
        value.parts()?;
        Some(value)
    }
    fn detail(self) -> Option<ClosedTypeDetail> {
        match self {
            Self::Host { detail, .. } => detail,
            Self::Legacy(_) => None,
        }
    }
    fn site(self) -> Option<&'static str> {
        self.parts().map(|(site, _)| site)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CapturedConstructorObservation {
    Startup(ClosedStartupFault),
    Bind(ClosedBindSite),
    Locate(ClosedLocateFailure),
}
// Failure-only source observation. This shares the original bounded stderr
// reader and retirement snapshot; it never extends START/BIND lifetimes.
const LOCATE_PREFIX: &str = "DOCKERLENS_NATIVE_PIDS_LOCATE";
const LOCATE_STAGES: &[&str] = &[
    "input",
    "inspect",
    "discovery",
    "membership",
    "distinctness",
    "recheck",
    "freeze",
    "transfer",
    "namespace",
    "module",
    "epoch",
    "discwalk",
    "disccoverage",
    "discrecords",
    "discmatch",
    "discrecheck",
    "discrelease",
    "mleaseentry",
    "mrecord",
    "mprocbind",
    "mstatussame",
    "mscope",
    "mcallback",
    "mcallbackpure",
    "mselect",
    "mfinishstate",
    "mfinishroles",
    "mfinishseen",
    "mrollback",
    "mprocpid",
    "mprocstartvalue",
    "mpidfdreserve",
    "mprocpidfd",
    "mpidfdadopt",
    "mprocdir",
    "mprocfs",
    "mprocstart",
    "mproccgroup",
    "mprocwithin",
    "mprocroot",
    "mprocns",
    "mprocstatus",
    "mprocidentity",
    "mproccheck",
    "mcheckbudget",
    "mchecklive",
    "mcheckstart",
    "mcheckcgroup",
    "mcheckstatus",
    "mcheckreopen",
    "mcheckidentity",
    "mcheckclose",
    "mtimeopen",
    "mtimematch",
    "mtimelive",
    "mtimeregister",
    "mctimeopen",
    "mctimematch",
    "mctimeclose",
    "mnamespaceactive",
    "mnamespacedepth",
    "mnamespacereserve",
    "mnamespaceparent",
    "mnamespaceadopt",
    "mnamespacecycle",
    "mnamespaceobjects",
    "mnamespacevector",
    "mstatdelimiter",
    "mstatstate",
    "mstatstart",
    "mcgrouprecord",
    "mstatusfields",
    "mstatuspid",
    "mstatustgid",
    "mstatusuid",
    "mstatusnspid",
    "mfdmount",
    "mstatusnstgid",
    "mprivate",
    "mambiguous",
    "mnomatch",
    "mbudgettime",
    "mbudgetreads",
    "mbudgetbytes",
    "mbudgetfds",
    "mbudgetopens",
    "mreadopen",
    "mreadfs",
    "mreadseek",
    "mreadsyscall",
    "mreadcap",
    "mreadclose",
];
const LOCATE_CATEGORIES: &[&str] = &[
    "BindingFailed",
    "UnsupportedPeerPidfd",
    "PeerExited",
    "NamespaceUnreachable",
    "NoMatch",
    "AmbiguousMatch",
    "UnsupportedEventSemantics",
    "ConfiguredOuterUnavailable",
    "BoundaryRefusal",
    "TopologyRefusal",
    "unclassified",
];
const LOCATE_PIDFD_CATEGORIES: &[&str] = &[
    "PidfdEsrch",
    "PidfdEperm",
    "PidfdEacces",
    "PidfdEbadf",
    "PidfdEmfile",
    "PidfdEnfile",
    "PidfdEnomem",
    "PidfdEnosys",
    "PidfdEnodev",
    "PidfdEinval",
    "PidfdEintr",
    "PidfdOtherOs",
];
const LOCATE_MEMBER_ROLES: &[&str] = &["-", "0", "1", "2", "3", "4", "5"];
const LOCATE_MEMBER_CHECKS: &[&str] = &[
    "adopt",
    "group",
    "descendant",
    "leaf",
    "pids_read",
    "pids_max",
    "pids_current",
    "controller",
    "local_witness",
    "coverage_witness",
];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosedLocateMaximum {
    Unlimited,
    Numeric(i64),
}
impl ClosedLocateMaximum {
    fn parse(role: &str, check: &str, category: &str, value: &str) -> Option<Self> {
        if check != "pids_max" || category != "BoundaryRefusal" {
            return None;
        }
        let expected = match role {
            "0" | "3" => "16",
            "1" | "4" => "64",
            "2" | "5" => "max",
            _ => return None,
        };
        if value == expected {
            return None;
        }
        if value == "max" {
            return Some(Self::Unlimited);
        }
        if value.is_empty()
            || value.len() > 19
            || (value.len() > 1 && value.starts_with('0'))
            || !value.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        Some(Self::Numeric(value.parse().ok()?))
    }

    fn as_bytes(self, digits: &mut [u8; 19]) -> Option<&[u8]> {
        match self {
            Self::Unlimited => Some(b"max"),
            Self::Numeric(value) => {
                let capacity = digits.len();
                let mut remaining = &mut digits[..];
                std::io::Write::write_fmt(&mut remaining, format_args!("{value}")).ok()?;
                let written = capacity - remaining.len();
                Some(&digits[..written])
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClosedLocateMembership {
    role: usize,
    check: usize,
    maximum: Option<ClosedLocateMaximum>,
}
impl ClosedLocateMembership {
    fn parse(stage: &str, category: &str, detail: &str) -> Option<Self> {
        let (role, check_and_maximum) = detail.split_once(" c=")?;
        let (check, maximum) = match check_and_maximum.split_once(" m=") {
            Some((check, value)) => (
                check,
                Some(ClosedLocateMaximum::parse(role, check, category, value)?),
            ),
            None => (check_and_maximum, None),
        };
        if stage != "membership" || (role == "-") != (check == "adopt") {
            return None;
        }
        Some(Self {
            role: LOCATE_MEMBER_ROLES
                .iter()
                .position(|allowed| *allowed == role)?,
            check: LOCATE_MEMBER_CHECKS
                .iter()
                .position(|allowed| *allowed == check)?,
            maximum,
        })
    }

    fn parts(self) -> Option<(&'static str, &'static str)> {
        Some((
            *LOCATE_MEMBER_ROLES.get(self.role)?,
            *LOCATE_MEMBER_CHECKS.get(self.check)?,
        ))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClosedLocateFailure {
    stage: usize,
    category: usize,
    membership: Option<ClosedLocateMembership>,
}
impl ClosedLocateFailure {
    fn parts(self) -> Option<(&'static str, &'static str)> {
        let stage = *LOCATE_STAGES.get(self.stage)?;
        if stage != "mprocpidfd" && self.category >= LOCATE_CATEGORIES.len() {
            return None;
        }
        let category = *LOCATE_CATEGORIES
            .iter()
            .chain(LOCATE_PIDFD_CATEGORIES)
            .nth(self.category)?;
        Some((stage, category))
    }
}
fn root_observation_from_capture(
    bytes: &[u8],
    overflow: bool,
) -> Option<CapturedConstructorObservation> {
    let mut records = bytes.split(|byte| *byte == b'\n').filter(|line| {
        line.trim_ascii_start()
            .starts_with(LOCATE_PREFIX.as_bytes())
    });
    let Some(line) = records.next() else {
        return constructor_observation_from_capture(bytes, overflow);
    };
    if overflow
        || bytes.len() > 1024
        || bytes.contains(&0)
        || !bytes.ends_with(b"\n")
        || records.next().is_some()
        || line.len() > 111
        || bytes.split(|byte| *byte == b'\n').any(|other| {
            let other = other.trim_ascii_start();
            other.starts_with(b"DOCKERLENS_NATIVE_PIDS_") && other != line
        })
    {
        return None;
    }
    let body =
        std::str::from_utf8(line.strip_prefix(b"DOCKERLENS_NATIVE_PIDS_LOCATE: stage=")?).ok()?;
    let (stage, category) = body.split_once(" category=")?;
    let (category, membership) = match category.split_once(" r=") {
        Some((category, detail)) => (
            category,
            Some(ClosedLocateMembership::parse(stage, category, detail)?),
        ),
        None => (category, None),
    };
    let failure = ClosedLocateFailure {
        membership,
        stage: LOCATE_STAGES.iter().position(|allowed| *allowed == stage)?,
        category: LOCATE_CATEGORIES
            .iter()
            .chain(LOCATE_PIDFD_CATEGORIES)
            .position(|allowed| *allowed == category)?,
    };
    failure.parts()?;
    Some(CapturedConstructorObservation::Locate(failure))
}
fn locate_failure_for_eof(
    caller: Option<MeasurementCaller>,
    observation: Option<CapturedConstructorObservation>,
) -> Option<ClosedLocateFailure> {
    match (caller, observation) {
        (
            Some(MeasurementCaller::LocateBatch),
            Some(CapturedConstructorObservation::Locate(failure)),
        ) => Some(failure),
        _ => None,
    }
}
fn write_locate_failure(mut output: impl std::io::Write, failure: ClosedLocateFailure) {
    let Some((stage, category)) = failure.parts() else {
        return;
    };
    let mut digits = [0; 19];
    let membership: [&[u8]; 6] = if let Some(detail) = failure.membership {
        let Some((role, check)) = detail.parts() else {
            return;
        };
        let (maximum_key, maximum_bytes) = if let Some(maximum) = detail.maximum {
            let Some(bytes) = maximum.as_bytes(&mut digits) else {
                return;
            };
            (b" m=".as_slice(), bytes)
        } else {
            (b"".as_slice(), b"".as_slice())
        };
        [
            b" r=",
            role.as_bytes(),
            b" c=",
            check.as_bytes(),
            maximum_key,
            maximum_bytes,
        ]
    } else {
        [b""; 6]
    };
    let chunks: &[&[u8]] = &[
        b"DOCKERLENS_NATIVE_PIDS_LOCATE: stage=",
        stage.as_bytes(),
        b" category=",
        category.as_bytes(),
        membership[0],
        membership[1],
        membership[2],
        membership[3],
        membership[4],
        membership[5],
        b"\n",
    ];
    let mut line = [0; 112];
    let mut length = 0usize;
    for chunk in chunks {
        let Some(next) = length.checked_add(chunk.len()) else {
            return;
        };
        let Some(destination) = line.get_mut(length..next) else {
            return;
        };
        destination.copy_from_slice(chunk);
        length = next;
    }
    let _ = output.write(&line[..length]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClosedStartupFault {
    site: usize,
    kind: usize,
}

impl ClosedStartupFault {
    fn parts(self) -> Option<(&'static str, &'static str)> {
        Some((
            *STARTUP_SITES.get(self.site)?,
            *STARTUP_KINDS.get(self.kind)?,
        ))
    }
}

fn startup_fault_from_capture(bytes: &[u8], overflow: bool) -> Option<ClosedStartupFault> {
    if overflow
        || bytes.len() > 1024
        || bytes.contains(&0)
        || !bytes.ends_with(b"\n")
        || bytes.split(|byte| *byte == b'\n').any(|line| {
            line.starts_with(BIND_PREFIX.as_bytes()) || line.starts_with(LOCATE_PREFIX.as_bytes())
        })
    {
        return None;
    }
    let mut candidate = None;
    for line in bytes.split(|byte| *byte == b'\n') {
        if !line.starts_with(STARTUP_PREFIX.as_bytes()) {
            continue;
        }
        if line.len() > 63 {
            return None;
        }
        let body = line.strip_prefix(b"DOCKERLENS_NATIVE_PIDS_START: s=")?;
        let body = std::str::from_utf8(body).ok()?;
        let (site, kind) = body.split_once(" k=")?;
        let fault = ClosedStartupFault {
            site: STARTUP_SITES.iter().position(|allowed| *allowed == site)?,
            kind: STARTUP_KINDS.iter().position(|allowed| *allowed == kind)?,
        };
        if candidate.is_some_and(|first| first != fault) {
            return None;
        }
        candidate = Some(fault);
    }
    candidate
}

fn constructor_observation_from_capture(
    bytes: &[u8],
    overflow: bool,
) -> Option<CapturedConstructorObservation> {
    if bytes
        .split(|byte| *byte == b'\n')
        .any(|line| line.starts_with(LOCATE_PREFIX.as_bytes()))
    {
        return None;
    }
    let bind = bytes
        .split(|byte| *byte == b'\n')
        .any(|line| line.starts_with(BIND_PREFIX.as_bytes()));
    if !bind {
        return startup_fault_from_capture(bytes, overflow)
            .map(CapturedConstructorObservation::Startup);
    }
    // Resolve cross-family conflicts BEFORE any Rust-phase selection. Even an
    // unknown/malformed START prefix taints a BIND capture (and conversely).
    if overflow
        || bytes.len() > 1024
        || bytes.contains(&0)
        || !bytes.ends_with(b"\n")
        || bytes
            .split(|byte| *byte == b'\n')
            .any(|line| line.starts_with(STARTUP_PREFIX.as_bytes()))
    {
        return None;
    }
    let mut candidate = None;
    for line in bytes.split(|byte| *byte == b'\n') {
        if !line.starts_with(BIND_PREFIX.as_bytes()) {
            continue;
        }
        let body = line.strip_prefix(b"DOCKERLENS_NATIVE_PIDS_BIND: s=")?;
        let body = std::str::from_utf8(body).ok()?;
        let observation = if let Some((site, tag)) = body.split_once(" e=") {
            if line.len() > 71 {
                return None;
            }
            let (tag, detail) = if let Some((tag, detail)) = tag.split_once(" d=") {
                (tag, Some(ClosedTypeDetail::parse(detail)?))
            } else {
                (tag, None)
            };
            let host = ClosedBindSite::host(
                HOST_BIND_SITES
                    .iter()
                    .position(|allowed| *allowed == site)?,
                ClosedBindException::parse(tag)?,
            )?;
            if let Some(detail) = detail {
                host.with_detail(detail)?
            } else {
                host
            }
        } else {
            if line.len() > 63 {
                return None;
            }
            ClosedBindSite::Legacy(BIND_SITES.iter().position(|allowed| *allowed == body)?)
        };
        if candidate.is_some_and(|first| first != observation) {
            return None;
        }
        candidate = Some(observation);
    }
    candidate.map(CapturedConstructorObservation::Bind)
}

fn write_bind_site(mut output: impl std::io::Write, observation: ClosedBindSite) {
    let Some((site, exception)) = observation.parts() else {
        return;
    };
    let (separator, tag) = match exception {
        None => (b"".as_slice(), b"".as_slice()),
        Some(value) => {
            let Some(tag) = value.tag() else {
                return;
            };
            (b" e=".as_slice(), tag.as_bytes())
        }
    };
    let (detail_separator, detail_token) = match observation.detail() {
        Some(value) => {
            let Some(token) = value.token() else {
                return;
            };
            (b" d=".as_slice(), token.as_bytes())
        }
        None => (b"".as_slice(), b"".as_slice()),
    };
    let chunks: &[&[u8]] = &[
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=",
        site.as_bytes(),
        separator,
        tag,
        detail_separator,
        detail_token,
        b"\n",
    ];
    let mut line = [0; 72];
    let mut length = 0usize;
    for chunk in chunks {
        let Some(next) = length.checked_add(chunk.len()) else {
            return;
        };
        let Some(destination) = line.get_mut(length..next) else {
            return;
        };
        destination.copy_from_slice(chunk);
        length = next;
    }
    let _ = output.write(&line[..length]);
}

fn write_startup_fault(mut output: impl std::io::Write, fault: ClosedStartupFault) {
    let Some((site, kind)) = fault.parts() else {
        return;
    };
    // Fixed constants only; one bounded write, no allocation, flush or retry.
    let chunks: &[&[u8]] = &[
        b"DOCKERLENS_NATIVE_PIDS_START: s=",
        site.as_bytes(),
        b" k=",
        kind.as_bytes(),
        b"\n",
    ];
    let mut line = [0; 64];
    let mut length = 0usize;
    for chunk in chunks {
        let Some(next) = length.checked_add(chunk.len()) else {
            return;
        };
        let Some(destination) = line.get_mut(length..next) else {
            return;
        };
        destination.copy_from_slice(chunk);
        length = next;
    }
    let _ = output.write(&line[..length]);
}

fn root_stderr_capture(
    source: impl Read,
    startup: &OnceLock<CapturedConstructorObservation>,
) -> (Vec<u8>, bool) {
    // stream owns exactly the original reads, cap and EOF. No partial capture,
    // overflow or reader panic may publish. Preserve its tuple for success join.
    let capture = stream(source, 1024);
    if let Some(fault) = root_observation_from_capture(&capture.0, capture.1) {
        let _ = startup.set(fault);
    }
    capture
}

// Constructor-only observation of a fatal recvmsg, not a diagnosis of its cause.
// The first fault survives later cleanup; no protocol, deadline or retry changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConstructorIoPhase {
    Ready,
    Bind,
    Confirm,
}

impl ConstructorIoPhase {
    fn name(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Bind => "bind",
            Self::Confirm => "confirm",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConstructorIoKind {
    Reset,
    NotConnected,
    BadDescriptor,
    InvalidArgument,
    PermissionDenied,
    Resource,
    Other,
    // A zero-byte exact read, not an OS error or a helper cause.
    Eof,
}

impl ConstructorIoKind {
    fn from_errno(error: rustix::io::Errno) -> Self {
        use rustix::io::Errno;
        match error {
            Errno::CONNRESET => Self::Reset,
            Errno::NOTCONN => Self::NotConnected,
            Errno::BADF | Errno::NOTSOCK => Self::BadDescriptor,
            Errno::INVAL => Self::InvalidArgument,
            Errno::ACCESS | Errno::PERM => Self::PermissionDenied,
            Errno::NOMEM | Errno::NOBUFS => Self::Resource,
            _ => Self::Other,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::NotConnected => "not_connected",
            Self::BadDescriptor => "bad_descriptor",
            Self::InvalidArgument => "invalid_argument",
            Self::PermissionDenied => "permission_denied",
            Self::Resource => "resource",
            Self::Other => "other",
            Self::Eof => "eof",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ConstructorIoFault {
    phase: ConstructorIoPhase,
    kind: ConstructorIoKind,
}

impl ConstructorIoFault {
    fn allows_startup_observation(self) -> bool {
        self.phase == ConstructorIoPhase::Ready
            && matches!(self.kind, ConstructorIoKind::Reset | ConstructorIoKind::Eof)
    }

    fn allows_bind_observation(self) -> bool {
        self.phase == ConstructorIoPhase::Bind
            && matches!(self.kind, ConstructorIoKind::Reset | ConstructorIoKind::Eof)
    }

    fn diagnostic(self) -> String {
        format!(
            "DOCKERLENS_NATIVE_PIDS_IO: phase={} kind={}",
            self.phase.name(),
            self.kind.name()
        )
    }
}

fn closed(value: &Value, fields: &[&str]) -> PidsResult<()> {
    let object = value.as_object().ok_or("pids-schema")?;
    if object.len() != fields.len() || fields.iter().any(|name| !object.contains_key(*name)) {
        return Err("pids-schema");
    }
    Ok(())
}

// serde_json::Value accepts duplicate keys. Refuse them at every object depth
// before using a protocol value, including objects nested in source samples.
struct UniqueValue(Value);
impl<'de> serde::Deserialize<'de> for UniqueValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = UniqueValue;
            fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str("a bounded JSON value with unique object members")
            }
            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueValue(json!(value)))
            }
            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueValue(json!(value)))
            }
            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueValue(json!(value)))
            }
            fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<Self::Value, E> {
                Err(E::custom("integer protocol only"))
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueValue(json!(value)))
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(UniqueValue(value)) = sequence.next_element()? {
                    values.push(value);
                }
                Ok(UniqueValue(Value::Array(values)))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(serde::de::Error::custom("duplicate member"));
                    }
                    let UniqueValue(value) = map.next_value()?;
                    values.insert(key, value);
                }
                Ok(UniqueValue(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

pub(super) fn unique_json(bytes: &[u8]) -> PidsResult<Value> {
    serde_json::from_slice::<UniqueValue>(bytes)
        .map(|value| value.0)
        .map_err(|_| "pids-json")
}

fn monotonic_ns() -> PidsResult<u64> {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    u64::try_from(now.tv_sec)
        .ok()
        .and_then(|seconds| seconds.checked_mul(SECOND))
        .and_then(|seconds| {
            u64::try_from(now.tv_nsec)
                .ok()
                .and_then(|fraction| seconds.checked_add(fraction))
        })
        .ok_or("pids-clock")
}

fn reserve(run: &HealthRun, units: usize, bytes: usize, cleanup: bool) -> PidsResult<()> {
    let calls = run.calls.get().checked_add(units).ok_or("pids-budget")?;
    let captured = run.bytes.get().checked_add(bytes).ok_or("pids-budget")?;
    let (max_calls, max_bytes, reserve) = if cleanup {
        (MAX_CALLS, MAX_BYTES, 1)
    } else {
        (MAX_CALLS - CLEANUP_CALLS, MAX_BYTES - CLEANUP_BYTES, 46)
    };
    if calls > max_calls || captured > max_bytes || run.remaining() <= Duration::from_secs(reserve)
    {
        return Err("pids-budget");
    }
    // Debit before the operation. A failed operation never refunds a reservation.
    run.calls.set(calls);
    run.bytes.set(captured);
    Ok(())
}

// Caller-side context only: an EOF does not prove the source entered this request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MeasurementCaller {
    LocateBatch,
    Sample {
        slot: ConfiguredFixtureSlot,
        phase: MeasurementSamplePhase,
    },
    SealMeasurements,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MeasurementSamplePhase {
    Before,
    AtLimit,
    AfterFailure,
    Control,
    AfterRelease,
}

impl MeasurementCaller {
    fn request(operation: &str, fields: &Value) -> Option<Self> {
        match operation {
            "LocateBatch" => Some(Self::LocateBatch),
            "SealMeasurements" => Some(Self::SealMeasurements),
            "Sample" => {
                let slot = SLOTS
                    .iter()
                    .position(|slot| fields["slot"].as_str() == Some(*slot))
                    .and_then(ConfiguredFixtureSlot::from_index)?;
                let phase = match fields["phase"].as_str()? {
                    "before" => MeasurementSamplePhase::Before,
                    "at_limit" => MeasurementSamplePhase::AtLimit,
                    "after_failure"
                        if matches!(
                            slot,
                            ConfiguredFixtureSlot::Cli16 | ConfiguredFixtureSlot::Rendered16
                        ) =>
                    {
                        MeasurementSamplePhase::AfterFailure
                    }
                    "control"
                        if !matches!(
                            slot,
                            ConfiguredFixtureSlot::Cli16 | ConfiguredFixtureSlot::Rendered16
                        ) =>
                    {
                        MeasurementSamplePhase::Control
                    }
                    "after_release" => MeasurementSamplePhase::AfterRelease,
                    _ => return None,
                };
                Some(Self::Sample { slot, phase })
            }
            _ => None,
        }
    }

    fn suffix(self) -> String {
        let (caller, slot, phase) = match self {
            Self::LocateBatch => ("locate_batch", "none", "none"),
            Self::SealMeasurements => ("seal_measurements", "none", "none"),
            Self::Sample { slot, phase } => (
                "sample",
                slot.name(),
                match phase {
                    MeasurementSamplePhase::Before => "before",
                    MeasurementSamplePhase::AtLimit => "at_limit",
                    MeasurementSamplePhase::AfterFailure => "after_failure",
                    MeasurementSamplePhase::Control => "control",
                    MeasurementSamplePhase::AfterRelease => "after_release",
                },
            ),
        };
        format!(" caller={caller} slot={slot} phase={phase}")
    }
}

fn measurement_eof_diagnostic(error: &str, caller: Option<MeasurementCaller>) -> String {
    let mut line = pids_measurement_refusal_diagnostic(error);
    if error == "pids-eof"
        && let Some(caller) = caller
    {
        line.push_str(&caller.suffix());
    }
    line
}

struct RootWire {
    measurement_caller: Option<MeasurementCaller>,
    first_measurement_eof: Option<MeasurementCaller>,
    measurement_eof_seen: bool,
    constructor_phase: Option<ConstructorIoPhase>,
    first_read_fault: Option<ConstructorIoFault>,
    stream: UnixStream,
    work: Instant,
    terminal: Instant,
    cleanup: bool,
    captured: usize,
    sent: usize,
    received: usize,
    last_frame: usize,
    sequence: u64,
    frames: usize,
}

impl RootWire {
    fn new(stream: UnixStream, terminal: Instant) -> PidsResult<Self> {
        stream.set_nonblocking(true).map_err(|_| "pids-socket")?;
        let work = terminal
            .checked_sub(Duration::from_secs(46))
            .ok_or("pids-deadline")?;
        if Instant::now() >= work {
            return Err("pids-deadline");
        }
        Ok(Self {
            measurement_caller: None,
            first_measurement_eof: None,
            measurement_eof_seen: false,
            constructor_phase: None,
            first_read_fault: None,
            stream,
            work,
            terminal,
            cleanup: false,
            captured: 0,
            sent: 0,
            received: 0,
            last_frame: 0,
            sequence: 0,
            frames: 0,
        })
    }

    fn active(&self) -> PidsResult<()> {
        let deadline = if self.cleanup {
            self.terminal
                .checked_sub(Duration::from_secs(2))
                .ok_or("pids-deadline")?
        } else {
            self.work
        };
        if Instant::now() >= deadline {
            Err("pids-deadline")
        } else {
            Ok(())
        }
    }

    fn charge(&mut self, size: usize) -> PidsResult<()> {
        self.captured = self.captured.checked_add(size).ok_or("pids-capture")?;
        if self.captured > HELPER_CAPTURE {
            return Err("pids-capture");
        }
        Ok(())
    }

    fn pause(&self) -> PidsResult<()> {
        self.active()?;
        std::thread::sleep(Duration::from_millis(1));
        self.active()
    }

    fn send(&mut self, bytes: &[u8]) -> PidsResult<()> {
        self.sent = self.sent.checked_add(bytes.len()).ok_or("pids-input")?;
        if self.sent > 8192 {
            return Err("pids-input");
        }
        let mut offset = 0;
        while offset < bytes.len() {
            self.active()?;
            match self.stream.write(&bytes[offset..]) {
                Ok(0) => return Err("pids-write"),
                Ok(size) => offset += size,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => self.pause()?,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => self.active()?,
                Err(_) => return Err("pids-write"),
            }
        }
        Ok(())
    }

    fn latch_read_fault(&mut self, error: rustix::io::Errno) -> Option<ConstructorIoFault> {
        if self.cleanup
            || self.first_read_fault.is_some()
            || matches!(error, rustix::io::Errno::AGAIN | rustix::io::Errno::INTR)
        {
            return None;
        }
        let fault = ConstructorIoFault {
            phase: self.constructor_phase?,
            kind: ConstructorIoKind::from_errno(error),
        };
        self.first_read_fault = Some(fault);
        Some(fault)
    }

    fn latch_eof_fault(&mut self) -> Option<ConstructorIoFault> {
        if self.cleanup || self.first_read_fault.is_some() {
            return None;
        }
        let fault = ConstructorIoFault {
            phase: self.constructor_phase?,
            kind: ConstructorIoKind::Eof,
        };
        self.first_read_fault = Some(fault);
        Some(fault)
    }

    fn receive(&mut self, bytes: &mut [u8]) -> PidsResult<usize> {
        if bytes.is_empty() {
            return Err("pids-read");
        }
        loop {
            self.active()?;
            // No valid root reply has ancillary data. Zero capacity causes Linux
            // to close excess received rights and report CTRUNC; refuse it even
            // when this is the final EOF read. Never silently use ordinary Read.
            let mut control = RecvAncillaryBuffer::default();
            match recvmsg(
                &self.stream,
                &mut [IoSliceMut::new(bytes)],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            ) {
                Ok(message) => {
                    if !(message.flags - ReturnFlags::CMSG_CLOEXEC).is_empty()
                        || message.bytes > bytes.len()
                        || message.address.is_some()
                    {
                        return Err("pids-ancillary");
                    }
                    self.charge(message.bytes)?;
                    self.received = self
                        .received
                        .checked_add(message.bytes)
                        .ok_or("pids-capture")?;
                    return Ok(message.bytes);
                }
                Err(rustix::io::Errno::AGAIN) => self.pause()?,
                Err(rustix::io::Errno::INTR) => self.active()?,
                Err(error) => {
                    if let Some(fault) = self.latch_read_fault(error) {
                        eprintln!("{}", fault.diagnostic());
                    }
                    return Err("pids-read");
                }
            }
        }
    }

    fn exact(&mut self, bytes: &mut [u8]) -> PidsResult<()> {
        let mut offset = 0;
        while offset < bytes.len() {
            let size = self.receive(&mut bytes[offset..])?;
            if size == 0 {
                // Only the original failing exact read observes EOF. The
                // expected terminal receive()==0 remains successful and silent.
                if let Some(fault) = self.latch_eof_fault() {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "DOCKERLENS_NATIVE_PIDS_IO: phase={} kind=eof",
                        fault.phase.name()
                    );
                }
                if !self.cleanup && self.constructor_phase.is_none() && !self.measurement_eof_seen {
                    self.measurement_eof_seen = true;
                    self.first_measurement_eof = self.measurement_caller;
                }
                return Err("pids-eof");
            }
            offset += size;
        }
        Ok(())
    }

    fn bootstrap(&mut self, capture: &File) -> PidsResult<()> {
        let descriptors = [capture.as_fd()];
        let mut space = [MaybeUninit::new(0); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !control.push(SendAncillaryMessage::ScmRights(&descriptors)) {
            return Err("pids-bootstrap");
        }
        let boot = b"BFPIDS1\n";
        let sent = loop {
            self.active()?;
            match sendmsg(
                &self.stream,
                &[IoSlice::new(boot)],
                &mut control,
                SendFlags::NOSIGNAL,
            ) {
                Ok(0) => return Err("pids-bootstrap"),
                Ok(size) if size <= boot.len() => break size,
                Ok(_) => return Err("pids-bootstrap"),
                Err(rustix::io::Errno::AGAIN) => self.pause()?,
                Err(rustix::io::Errno::INTR) => self.active()?,
                Err(_) => return Err("pids-bootstrap"),
            }
        };
        // Rights are sent once, even when the stream accepts a short payload.
        self.sent = self.sent.checked_add(sent).ok_or("pids-input")?;
        if self.sent > 8192 {
            return Err("pids-input");
        }
        self.send(&boot[sent..])?;
        let mut ready = [0; 8];
        self.exact(&mut ready)?;
        if &ready != b"BFREADY\n" {
            return Err("pids-bootstrap");
        }
        Ok(())
    }

    fn frame(&mut self, value: &Value) -> PidsResult<()> {
        let bytes = serde_json::to_vec(value).map_err(|_| "pids-json")?;
        if bytes.is_empty() || bytes.len() > FRAME {
            return Err("pids-frame");
        }
        self.frames += 1;
        if self.frames > 64 {
            return Err("pids-frames");
        }
        self.send(&(bytes.len() as u32).to_be_bytes())?;
        self.send(&bytes)
    }

    fn object(&mut self) -> PidsResult<Value> {
        let mut prefix = [0; 4];
        self.exact(&mut prefix)?;
        let size = u32::from_be_bytes(prefix) as usize;
        if size == 0 || size > FRAME {
            return Err("pids-frame");
        }
        if self
            .captured
            .checked_add(size)
            .is_none_or(|bytes| bytes > HELPER_CAPTURE)
        {
            return Err("pids-capture");
        }
        let mut bytes = vec![0; size];
        self.exact(&mut bytes)?;
        self.last_frame = size + 4;
        unique_json(&bytes)
    }
}

struct RootChannel {
    wire: RootWire,
    child: Child,
    stderr: Option<std::thread::JoinHandle<(Vec<u8>, bool)>>,
    startup: Arc<OnceLock<CapturedConstructorObservation>>,
    reservation: u64,
    inspect_calls: u64,
    inspect_bytes: u64,
    confirmed: bool,
    finished: bool,
}

// Own even the spawn-to-pipe-setup interval. Child is never detached merely
// because taking/configuring a pipe or starting its bounded reader failed.
struct SpawnedChild {
    child: Option<Child>,
    terminal: Instant,
}

impl SpawnedChild {
    fn new(child: Child, terminal: Instant) -> Self {
        Self {
            child: Some(child),
            terminal,
        }
    }

    fn child(&mut self) -> PidsResult<&mut Child> {
        self.child.as_mut().ok_or("pids-child-custody")
    }

    fn transfer(mut self) -> PidsResult<Child> {
        self.child.take().ok_or("pids-child-custody")
    }
}

fn retire_child(child: &mut Child, terminal: Instant) {
    drop(child.stdin.take());
    drop(child.stdout.take());
    drop(child.stderr.take());
    let cutoff = terminal.min(Instant::now() + Duration::from_millis(500));
    while Instant::now() < cutoff {
        if child.try_wait().is_ok_and(|status| status.is_some()) {
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    // This is the exact owned spawned child, never a discovered numeric PID.
    // Its independent supervisor/outer deadline remains authoritative when
    // privilege means the original caller cannot signal it successfully.
    let _ = child.kill();
    let _ = child.try_wait();
}

impl Drop for SpawnedChild {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            retire_child(child, self.terminal);
        }
    }
}

fn root_source_command(deadline_ns: u64) -> Command {
    let helper =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/native-pids-supervisor.py");
    let mut command = Command::new("/usr/bin/sudo");
    command
        .args(["-n", "/usr/bin/python3", "-I"])
        .arg(helper)
        .arg("supervise")
        .arg(deadline_ns.to_string());
    command
}

impl RootChannel {
    fn launch(run: &HealthRun, capture: &ProofTarget, deadline_ns: u64) -> PidsResult<Self> {
        capture.check();
        crate::native_outer_test_command::try_timeout_program().ok_or("pids-supervisor")?;
        reserve(run, 1, HELPER_CAPTURE, false)?;
        let (owner, helper) = UnixStream::pair().map_err(|_| "pids-socket")?;
        let wire = RootWire::new(owner, run.deadline)?;
        let stdin: OwnedFd = helper.into();
        let child = root_source_command(deadline_ns)
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| "pids-supervisor")?;
        let mut child = SpawnedChild::new(child, run.deadline);
        let error = child.child()?.stderr.take().ok_or("pids-supervisor")?;
        let startup = Arc::new(OnceLock::new());
        let reader_startup = Arc::clone(&startup);
        let stderr = std::thread::Builder::new()
            .spawn(move || root_stderr_capture(error, &reader_startup))
            .map_err(|_| "pids-supervisor")?;
        let mut channel = Self {
            wire,
            child: child.transfer()?,
            stderr: Some(stderr),
            startup,
            reservation: 0,
            inspect_calls: 0,
            inspect_bytes: 0,
            confirmed: false,
            finished: false,
        };
        channel.wire.constructor_phase = Some(ConstructorIoPhase::Ready);
        let ready = channel.wire.bootstrap(&capture.held);
        channel.wire.constructor_phase = None;
        ready?;
        Ok(channel)
    }

    fn request(&mut self, run: &HealthRun, operation: &str, fields: Value) -> PidsResult<Value> {
        self.wire.measurement_caller = None;
        let caller = MeasurementCaller::request(operation, &fields);
        if self.finished {
            return Err("pids-sequence");
        }
        self.wire.sequence += 1;
        let mut request = fields.as_object().cloned().ok_or("pids-schema")?;
        for key in ["version", "sequence", "op"] {
            if request.contains_key(key) {
                return Err("pids-schema");
            }
        }
        request.insert("version".into(), json!(VERSION));
        request.insert("sequence".into(), json!(self.wire.sequence));
        request.insert("op".into(), json!(operation));
        self.wire.measurement_caller = caller;
        self.wire.frame(&Value::Object(request))?;
        if operation == "OuterFinalize" {
            if !self.wire.cleanup {
                return Err("pids-sequence");
            }
            self.wire
                .stream
                .shutdown(std::net::Shutdown::Write)
                .map_err(|_| "pids-shutdown")?;
        }
        loop {
            let response = self.wire.object()?;
            if response["version"].as_u64() != Some(VERSION)
                || response["sequence"].as_u64() != Some(self.wire.sequence)
            {
                return Err("pids-sequence");
            }
            if response["op"] == "ReserveApi" {
                closed(
                    &response,
                    &[
                        "version",
                        "sequence",
                        "op",
                        "reservation",
                        "units",
                        "max_body_bytes",
                    ],
                )?;
                let ordinal = response["reservation"].as_u64().ok_or("pids-reservation")?;
                let bytes = response["max_body_bytes"]
                    .as_u64()
                    .ok_or("pids-reservation")?;
                if ordinal != self.reservation + 1
                    || ordinal > 31
                    || response["units"].as_u64() != Some(1)
                    || (ordinal == 1 && bytes != 4096)
                    || (ordinal != 1 && bytes != 32768)
                    || self.wire.cleanup
                {
                    return Err("pids-reservation");
                }
                reserve(run, 1, bytes as usize, false)?;
                self.reservation = ordinal;
                if bytes == 32768 {
                    self.inspect_calls += 1;
                    self.inspect_bytes += bytes;
                }
                self.wire.frame(&json!({"version":VERSION,"sequence":self.wire.sequence,"op":"ApiReservationAccepted","reservation":ordinal}))?;
                continue;
            }
            if response["op"] != operation {
                return Err("pids-sequence");
            }
            self.wire.measurement_caller = None;
            return Ok(response);
        }
    }

    fn constructor_status(
        &mut self,
        run: &HealthRun,
        phase: ConstructorIoPhase,
        operation: &str,
        fields: Value,
        expected: &str,
    ) -> PidsResult<()> {
        self.wire.constructor_phase = Some(phase);
        let result = self.status(run, operation, fields, expected);
        self.wire.constructor_phase = None;
        result
    }

    fn status(
        &mut self,
        run: &HealthRun,
        operation: &str,
        fields: Value,
        expected: &str,
    ) -> PidsResult<()> {
        let response = self.request(run, operation, fields)?;
        closed(&response, &["version", "sequence", "op", "status"])?;
        if response["status"] != expected {
            return Err("pids-status");
        }
        if operation == "ConfirmRuntime" {
            self.confirmed = true;
        }
        if operation == "SealMeasurements" {
            self.wire.cleanup = true;
        }
        Ok(())
    }

    fn finalize(&mut self, run: &HealthRun) -> PidsResult<Value> {
        if !self.confirmed || !self.wire.cleanup {
            return Err("pids-sequence");
        }
        let response = self.request(run, "OuterFinalize", json!({}))?;
        closed(
            &response,
            &[
                "version",
                "sequence",
                "op",
                "status",
                "reservations",
                "source_ledger",
            ],
        )?;
        let reservations = &response["reservations"];
        closed(
            reservations,
            &[
                "inspect_calls_reserved",
                "inspect_body_bytes_reserved",
                "runtime_probe_calls_reserved",
                "runtime_probe_body_bytes_reserved",
            ],
        )?;
        if response["status"] != "finalized"
            || reservations["inspect_calls_reserved"] != self.inspect_calls
            || reservations["inspect_body_bytes_reserved"] != self.inspect_bytes
            || reservations["runtime_probe_calls_reserved"] != 1
            || reservations["runtime_probe_body_bytes_reserved"] != 4096
        {
            return Err("pids-reservations");
        }
        let source = &response["source_ledger"];
        closed(
            source,
            &[
                "external_reserved",
                "root_reserved",
                "total_reserved",
                "limits",
                "fds",
                "output_reserved_before_final",
            ],
        )?;
        for section in ["external_reserved", "root_reserved", "total_reserved"] {
            closed(&source[section], &["bytes", "reads"])?;
            unsigned(&source[section]["bytes"])?;
            unsigned(&source[section]["reads"])?;
        }
        closed(
            &source["fds"],
            &[
                "peak_reservations",
                "open_reservations",
                "fixed_overhead_reservations",
                "source_owned_remaining",
            ],
        )?;
        if source["limits"]
            != json!({"bytes":33554432,"reads":65536,"output_bytes":65536,"live_fd_reservations":256,"fd_opens":32768})
            || source["output_reserved_before_final"]
                .as_u64()
                .and_then(|bytes| usize::try_from(bytes).ok())
                .and_then(|bytes| bytes.checked_add(self.wire.last_frame))
                != Some(self.wire.received)
            || source["fds"]["source_owned_remaining"] != 0
            || source["fds"]["fixed_overhead_reservations"] != 16
            || !(16..=256).contains(&unsigned(&source["fds"]["peak_reservations"])?)
            || unsigned(&source["fds"]["open_reservations"])? > 32768
        {
            return Err("pids-source-ledger");
        }
        let mut end = [0; 1];
        if self.wire.receive(&mut end)? != 0 {
            return Err("pids-trailing");
        }
        let status = loop {
            self.wire.active()?;
            if let Some(status) = self.child.try_wait().map_err(|_| "pids-supervisor")? {
                break status;
            }
            self.wire.pause()?;
        };
        let (error, overflow) = self
            .stderr
            .take()
            .ok_or("pids-supervisor")?
            .join()
            .map_err(|_| "pids-supervisor")?;
        self.wire.charge(error.len())?;
        if !status.success() || overflow || !error.is_empty() {
            return Err("pids-supervisor");
        }
        self.finished = true;
        Ok(json!({"api":reservations,"source":source,"captured_output_bytes":self.wire.received}))
    }
}

impl Drop for RootChannel {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let _ = self.wire.stream.shutdown(std::net::Shutdown::Both);
        // Closing the exclusive channel makes the fixed server refuse. Its root
        // supervisor independently enforces the original absolute terminal time.
        // Never signal a guessed PID, a foreign process group, or a new runtime.
        retire_child(&mut self.child, self.wire.terminal);
        // One nonblocking snapshot after the ORIGINAL retirement. Success still
        // joins; failure still detaches. Late/no EOF or reader panic is silent.
        let startup = self.startup.get().copied();
        if let Some(failure) = locate_failure_for_eof(self.wire.first_measurement_eof, startup) {
            write_locate_failure(std::io::stderr().lock(), failure);
        }
        match (self.wire.first_read_fault, startup) {
            (Some(io), Some(CapturedConstructorObservation::Startup(fault)))
                if io.allows_startup_observation() =>
            {
                write_startup_fault(std::io::stderr().lock(), fault);
            }
            (Some(io), Some(CapturedConstructorObservation::Bind(site)))
                if io.allows_bind_observation() =>
            {
                write_bind_site(std::io::stderr().lock(), site);
            }
            _ => {}
        }
    }
}

struct WorkerControl {
    child: Child,
    input: Option<ChildStdin>,
    output: ChildStdout,
    stderr: Option<std::thread::JoinHandle<(Vec<u8>, bool)>>,
    captured: usize,
    sequence: u64,
    sealed: bool,
    finished: bool,
    terminal: Instant,
}

impl WorkerControl {
    fn active(&self, run: &HealthRun) -> PidsResult<()> {
        if run.remaining() <= Duration::from_secs(if self.sealed { 2 } else { 46 }) {
            return Err("pids-controller-deadline");
        }
        Ok(())
    }

    fn charge(&mut self, bytes: usize) -> PidsResult<()> {
        self.captured = self
            .captured
            .checked_add(bytes)
            .ok_or("pids-controller-capture")?;
        if self.captured > HELPER_CAPTURE {
            return Err("pids-controller-capture");
        }
        Ok(())
    }

    fn launch(run: &HealthRun, nonce: &str, deadline: u64) -> PidsResult<Self> {
        let program = crate::native_outer_test_command::timeout_program();
        reserve(run, 1, HELPER_CAPTURE, false)?;
        let seconds = run
            .remaining()
            .checked_sub(Duration::from_secs(1))
            .map(|duration| duration.as_secs())
            .filter(|seconds| *seconds > 0)
            .ok_or("pids-controller-deadline")?;
        let elevated = match required("NATIVE_PODMAN_USE_SUDO").as_str() {
            "0" => false,
            "1" => true,
            _ => return Err("pids-actor"),
        };
        let mut command = Command::new(if elevated { "sudo" } else { program });
        if elevated {
            command.args(["-n", program]);
        }
        command.args(["--signal=TERM", "--kill-after=1s", &format!("{seconds}s")]);
        command.args(crate::native_outer_test_command::prefix());
        command.args([
            "pids-controller",
            &required("NATIVE_OUTER_CONTAINER_ID"),
            &run.run,
            &run.lane,
            nonce,
            &deadline.to_string(),
        ]);
        let child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| "pids-controller")?;
        let mut child = SpawnedChild::new(child, run.deadline);
        let input = child.child()?.stdin.take().ok_or("pids-controller")?;
        let output = child.child()?.stdout.take().ok_or("pids-controller")?;
        // Safe nonblocking pipe operations; no libc/unsafe exception is added
        // to this crate, and neither child I/O nor cancellation can reset time.
        rustix::io::ioctl_fionbio(&input, true).map_err(|_| "pids-controller")?;
        rustix::io::ioctl_fionbio(&output, true).map_err(|_| "pids-controller")?;
        let error = child.child()?.stderr.take().ok_or("pids-controller")?;
        let stderr = std::thread::Builder::new()
            .spawn(move || stream(error, 1024))
            .map_err(|_| "pids-controller")?;
        Ok(Self {
            child: child.transfer()?,
            input: Some(input),
            output,
            stderr: Some(stderr),
            captured: 0,
            sequence: 0,
            sealed: false,
            finished: false,
            terminal: run.deadline,
        })
    }

    fn request(&mut self, run: &HealthRun, operation: &str, fields: Value) -> PidsResult<Value> {
        self.active(run)?;
        if self.finished || (self.sealed && operation != "Close") {
            return Err("pids-controller-sequence");
        }
        reserve(run, 1, 0, self.sealed)?;
        self.sequence += 1;
        if self.sequence > 45 {
            return Err("pids-controller-sequence");
        }
        let mut value = fields.as_object().cloned().ok_or("pids-schema")?;
        for key in ["version", "sequence", "op"] {
            if value.contains_key(key) {
                return Err("pids-schema");
            }
        }
        value.insert("version".into(), json!(VERSION));
        value.insert("sequence".into(), json!(self.sequence));
        value.insert("op".into(), json!(operation));
        let mut bytes = serde_json::to_vec(&value).map_err(|_| "pids-json")?;
        bytes.push(b'\n');
        if bytes.len() > 4096 {
            return Err("pids-controller-frame");
        }
        self.charge(bytes.len())?;
        let mut offset = 0;
        while offset < bytes.len() {
            self.active(run)?;
            let input = self.input.as_ref().ok_or("pids-controller")?;
            match rustix::io::write(input, &bytes[offset..]) {
                Ok(0) => return Err("pids-controller-write"),
                Ok(size) => offset += size,
                Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(_) => return Err("pids-controller-write"),
            }
        }
        if operation == "Close" {
            // Controller cleanup acknowledgment is conditional on terminal EOF.
            // Do not wait for its response while retaining this writer.
            drop(self.input.take());
        }
        let mut captured = Vec::new();
        loop {
            self.active(run)?;
            let mut part = [0; 4097];
            match rustix::io::read(&self.output, &mut part[..]) {
                Ok(0) => return Err("pids-controller-eof"),
                Ok(size) => {
                    self.charge(size)?;
                    captured.extend_from_slice(&part[..size]);
                    if captured.len() > 4096 {
                        return Err("pids-controller-frame");
                    }
                    if captured.contains(&b'\n') {
                        break;
                    }
                }
                Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(_) => return Err("pids-controller-read"),
            }
        }
        if !captured.ends_with(b"\n") || captured.iter().filter(|&&byte| byte == b'\n').count() != 1
        {
            return Err("pids-controller-frame");
        }
        let response = unique_json(&captured)?;
        if response["version"].as_u64() != Some(VERSION)
            || response["sequence"].as_u64() != Some(self.sequence)
            || response["op"] != operation
        {
            return Err("pids-controller-sequence");
        }
        Ok(response)
    }

    fn event(&mut self, run: &HealthRun, slot: &str, command: &str) -> PidsResult<Value> {
        let response = self.request(run, "Event", json!({"slot":slot,"command":command}))?;
        closed(&response, &["version", "sequence", "op", "slot", "event"])?;
        if response["slot"] != slot {
            return Err("pids-controller-slot");
        }
        Ok(response["event"].clone())
    }

    fn seal(&mut self, run: &HealthRun) -> PidsResult<()> {
        let response = self.request(run, "Seal", json!({}))?;
        closed(&response, &["version", "sequence", "op", "status"])?;
        if response["status"] != "sealed" {
            return Err("pids-controller-status");
        }
        self.sealed = true;
        Ok(())
    }

    fn close(&mut self, run: &HealthRun) -> Result<(), PidsCleanupFailure> {
        let fail = PidsCleanupOperation::CloseAck;
        let response = self.request(run, "Close", json!({})).map_err(|error| {
            fail.failed(match error {
                "pids-controller-eof" => "eof",
                "pids-controller-deadline" => "deadline",
                "pids-budget" | "pids-controller-capture" => "budget",
                "pids-controller" | "pids-controller-write" => "write",
                "pids-controller-read" => "read",
                "pids-controller-frame" | "pids-json" => "invalid",
                "pids-controller-sequence" => "sequence",
                _ => "unknown",
            })
        })?;
        if closed(&response, &["version", "sequence", "op", "status"]).is_err()
            || response["status"] != "closed"
        {
            return Err(fail.failed("invalid"));
        }
        self.finish_close(run)
    }

    fn finish_close(&mut self, run: &HealthRun) -> Result<(), PidsCleanupFailure> {
        use std::os::unix::process::ExitStatusExt;

        let stream = PidsCleanupOperation::CloseStream;
        let mut extra = [0; 1];
        loop {
            self.active(run).map_err(|_| stream.failed("deadline"))?;
            match rustix::io::read(&self.output, &mut extra[..]) {
                Ok(0) => break,
                Ok(_) => return Err(stream.failed("trailing")),
                Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(_) => return Err(stream.failed("read")),
            }
        }
        let child = PidsCleanupOperation::CloseChild;
        let status = loop {
            self.active(run).map_err(|_| child.failed("deadline"))?;
            if let Some(status) = self.child.try_wait().map_err(|_| child.failed("wait"))? {
                break status;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        let (error, overflow) = self
            .stderr
            .take()
            .ok_or_else(|| child.failed("diagnostic_unavailable"))?
            .join()
            .map_err(|_| child.failed("diagnostic_unavailable"))?;
        self.charge(error.len())
            .map_err(|_| child.failed("budget"))?;
        if !status.success() {
            let outcome = if status.signal().is_some() {
                "signal"
            } else if status.code().is_some() {
                "nonzero"
            } else {
                "unknown"
            };
            return Err(child.failed(outcome));
        }
        if overflow {
            return Err(child.failed("diagnostic_overflow"));
        }
        if !error.is_empty() {
            return Err(child.failed("diagnostic_present"));
        }
        self.finished = true;
        Ok(())
    }
}

impl Drop for WorkerControl {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        drop(self.input.take());
        retire_child(&mut self.child, self.terminal);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OuterIdentity {
    projection: Value,
    id: String,
    pid: u32,
    start: u64,
    started_at: String,
    restart_count: u64,
    cgroup_namespace: String,
}

fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Debug, Eq, PartialEq)]
struct FileVersion {
    device: u64,
    inode: u64,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn file_version(info: &fs::Metadata) -> FileVersion {
    FileVersion {
        device: info.dev(),
        inode: info.ino(),
        size: info.len(),
        mode: info.mode(),
        uid: info.uid(),
        gid: info.gid(),
        links: info.nlink(),
        modified: (info.mtime(), info.mtime_nsec()),
        changed: (info.ctime(), info.ctime_nsec()),
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct SourceCost {
    bytes: u64,
    reads: u64,
}

impl SourceCost {
    fn add(self, other: Self) -> PidsResult<Self> {
        let bytes = self
            .bytes
            .checked_add(other.bytes)
            .ok_or("pids-source-budget")?;
        let reads = self
            .reads
            .checked_add(other.reads)
            .ok_or("pids-source-budget")?;
        if bytes > 33554432 || reads > 65536 {
            return Err("pids-source-budget");
        }
        Ok(Self { bytes, reads })
    }

    fn file(size: u64) -> PidsResult<Self> {
        let bytes = size.checked_add(1).ok_or("pids-source-budget")?;
        let reads = size
            .div_ceil(65536)
            .checked_add(1)
            .ok_or("pids-source-budget")?;
        Self::default().add(Self { bytes, reads })
    }

    fn copy(size: u64) -> PidsResult<Self> {
        let bytes = size
            .checked_mul(3)
            .and_then(|bytes| bytes.checked_add(2))
            .ok_or("pids-source-budget")?;
        let reads = size
            .div_ceil(65536)
            .checked_mul(3)
            .and_then(|reads| reads.checked_add(2))
            .ok_or("pids-source-budget")?;
        Self::default().add(Self { bytes, reads })
    }

    fn with_guest_clocks(self) -> PidsResult<Self> {
        // One controller and the six fixed workers verify before deadline use. In each guest probe the
        // two read buffers are 129 and 1 bytes, charged before first I/O.
        // Keep this paired with the local CLOCK_PROBE in the worker binary.
        const PROBES: u64 = SLOTS.len() as u64 + 1;
        self.add(Self {
            bytes: PROBES * 130,
            reads: PROBES * 2,
        })
    }

    fn value(self) -> Value {
        json!({"bytes":self.bytes,"reads":self.reads})
    }
}

fn owned_bytes(
    path: &std::path::Path,
    maximum: usize,
    mode: Option<u32>,
) -> PidsResult<(Vec<u8>, File)> {
    let mut held = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "pids-artifact")?;
    let before = held.metadata().map_err(|_| "pids-artifact")?;
    let uid = fs::metadata("/proc/self")
        .map_err(|_| "pids-artifact")?
        .uid();
    if !before.is_file()
        || before.nlink() != 1
        || before.uid() != uid
        || before.len() == 0
        || before.len() > maximum as u64
        || mode.is_some_and(|mode| before.mode() & 0o777 != mode)
    {
        return Err("pids-artifact");
    }
    // Fixed, preflighted reads include an EOF probe. Short or interrupted
    // regular-file reads refuse rather than silently enlarging I/O cost.
    let _cost = SourceCost::file(before.len())?;
    let mut bytes = Vec::with_capacity(before.len() as usize);
    let mut part = [0; 65536];
    while bytes.len() < before.len() as usize {
        let size = part.len().min(before.len() as usize - bytes.len());
        if held.read(&mut part[..size]).map_err(|_| "pids-artifact")? != size {
            return Err("pids-artifact");
        }
        bytes.extend_from_slice(&part[..size]);
    }
    if held.read(&mut part[..1]).map_err(|_| "pids-artifact")? != 0 {
        return Err("pids-artifact");
    }
    let after = held.metadata().map_err(|_| "pids-artifact")?;
    let named = fs::symlink_metadata(path).map_err(|_| "pids-artifact")?;
    if file_version(&before) != file_version(&after)
        || file_version(&after) != file_version(&named)
        || bytes.len() as u64 != before.len()
    {
        return Err("pids-artifact");
    }
    Ok((bytes, held))
}

struct PreparedWorker {
    directory: PathBuf,
    held: File,
    version: FileVersion,
    manifest: Value,
    source: SourceCost,
}

fn native_gnu_driver_target(value: &str, architecture: &str) -> bool {
    if value.len() > 128 || !matches!(architecture, "x86_64" | "aarch64") {
        return false;
    }
    let parts: Vec<_> = value.split('-').collect();
    if parts.first().copied() != Some(architecture) {
        return false;
    }
    let vendor = |value: &str| {
        !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'+'))
            && !["musl", "uclibc", "android"]
                .iter()
                .any(|abi| value.to_ascii_lowercase().contains(abi))
    };
    match parts.as_slice() {
        [_, "linux", "gnu"] => true,
        [_, middle, "linux", "gnu"] => vendor(middle),
        [_, "suse" | "redhat", "linux"] => true,
        _ => false,
    }
}

fn validate_build_tools(manifest: &Value) -> PidsResult<()> {
    let tools = &manifest["build_tools"];
    closed(
        tools,
        &[
            "schema",
            "policy",
            "driver",
            "linker",
            "wrappers",
            "invocation",
            "dependencies",
            "crt",
            "hashed_input_bytes",
            "scope",
            "implementation_closure",
        ],
    )?;
    if tools["schema"] != "dockerlens-pids-build-tools-v1"
        || tools["policy"] != "native-gcc-bfd-v1"
        || tools["scope"] != "installed-tools-and-consumed-crt-only-v1"
        || tools["implementation_closure"] != "unresolved"
        || unsigned(&tools["hashed_input_bytes"])? > 256 * 1024 * 1024
    {
        return Err("pids-build-tools");
    }
    closed(&tools["wrappers"], &["driver_sha256", "linker_sha256"])?;
    for key in ["driver_sha256", "linker_sha256"] {
        if !tools["wrappers"][key].as_str().is_some_and(identifier) {
            return Err("pids-build-tools");
        }
    }
    closed(
        &tools["invocation"],
        &["count", "size", "sha256", "output_size", "output_sha256"],
    )?;
    closed(&tools["dependencies"], &["size", "sha256"])?;
    if tools["invocation"]["count"] != 1
        || tools["invocation"]["output_size"] != manifest["size"]
        || tools["invocation"]["output_sha256"] != manifest["sha256"]
        || !(1..=65536).contains(&unsigned(&tools["invocation"]["size"])?)
        || !(1..=131072).contains(&unsigned(&tools["dependencies"]["size"])?)
    {
        return Err("pids-build-tools");
    }
    for key in ["invocation", "dependencies"] {
        if !tools[key]["sha256"].as_str().is_some_and(identifier) {
            return Err("pids-build-tools");
        }
    }
    let mut all = vec![("driver", &tools["driver"]), ("linker", &tools["linker"])];
    let crt = tools["crt"]
        .as_array()
        .filter(|rows| (6..=8).contains(&rows.len()))
        .ok_or("pids-build-tools")?;
    let mut roles = BTreeSet::new();
    for row in crt {
        let role = row["role"].as_str().ok_or("pids-build-tools")?;
        if !matches!(
            role,
            "start" | "init" | "fini" | "begin" | "end" | "libc" | "gcc-runtime" | "gcc-eh"
        ) || !roles.insert(role)
        {
            return Err("pids-build-tools");
        }
        all.push(("crt", row));
    }
    if ["start", "init", "fini", "begin", "end", "libc"]
        .iter()
        .any(|role| !roles.contains(role))
    {
        return Err("pids-build-tools");
    }
    let mut inputs = BTreeSet::new();
    let mut input_bytes = 0u64;
    for (kind, tool) in all {
        let crt = kind == "crt";
        closed(
            tool,
            if kind == "driver" {
                &[
                    "path",
                    "size",
                    "sha256",
                    "identity",
                    "package",
                    "version",
                    "native_target",
                    "file_kind",
                ]
            } else if crt {
                &[
                    "path",
                    "size",
                    "sha256",
                    "identity",
                    "package",
                    "role",
                    "file_kind",
                ]
            } else {
                &[
                    "path",
                    "size",
                    "sha256",
                    "identity",
                    "package",
                    "version",
                    "file_kind",
                ]
            },
        )?;
        if kind == "driver" {
            let target = tool["native_target"].as_str().ok_or("pids-build-tools")?;
            if !native_gnu_driver_target(target, std::env::consts::ARCH) {
                return Err("pids-build-tools");
            }
        }
        if (!crt && !matches!(tool["file_kind"].as_str(), Some("elf" | "script")))
            || (crt && !matches!(tool["file_kind"].as_str(), Some("elf" | "archive")))
        {
            return Err("pids-build-tools");
        }
        if crt {
            let archive = matches!(
                tool["role"].as_str(),
                Some("libc" | "gcc-runtime" | "gcc-eh")
            );
            if tool["file_kind"] != if archive { "archive" } else { "elf" } {
                return Err("pids-build-tools");
            }
        }
        let path = tool["path"]
            .as_str()
            .filter(|path| path.starts_with('/') && path.len() <= 4096 && !path.contains('\0'))
            .ok_or("pids-build-tools")?;
        if !inputs.insert(path)
            || !(1..=32 * 1024 * 1024).contains(&unsigned(&tool["size"])?)
            || !tool["sha256"].as_str().is_some_and(identifier)
            || (!crt
                && tool["version"]
                    .as_str()
                    .is_none_or(|version| version.is_empty() || version.len() > 8192))
        {
            return Err("pids-build-tools");
        }
        input_bytes = input_bytes
            .checked_add(unsigned(&tool["size"])?)
            .ok_or("pids-build-tools")?;
        let identity = &tool["identity"];
        closed(
            identity,
            &[
                "device", "inode", "uid", "gid", "mode", "links", "mtime_ns", "ctime_ns",
            ],
        )?;
        for key in [
            "device", "inode", "uid", "gid", "mode", "links", "mtime_ns", "ctime_ns",
        ] {
            unsigned(&identity[key])?;
        }
        if unsigned(&identity["inode"])? == 0
            || unsigned(&identity["links"])? == 0
            || unsigned(&identity["mode"])? & 0o170000 != 0o100000
        {
            return Err("pids-build-tools");
        }
        let package = &tool["package"];
        closed(package, &["status", "reason", "unverified_path_hint"])?;
        if package["status"] != "unavailable"
            || package["reason"] != "os-bootstrap-not-queried"
            || (!package["unverified_path_hint"].is_null()
                && package["unverified_path_hint"]
                    .as_str()
                    .is_none_or(|hint| hint.is_empty() || hint.len() > 255))
        {
            return Err("pids-build-tools");
        }
    }
    if input_bytes > 128 * 1024 * 1024
        || unsigned(&tools["hashed_input_bytes"])?
            < input_bytes.checked_mul(2).ok_or("pids-build-tools")?
    {
        return Err("pids-build-tools");
    }
    Ok(())
}

impl PreparedWorker {
    fn acquire(run: &HealthRun, target: &ProofTarget) -> PidsResult<Self> {
        target.check();
        let directory = target.directory.join("socket/pids-worker");
        let info = fs::symlink_metadata(&directory).map_err(|_| "pids-artifact")?;
        let uid = fs::metadata("/proc/self")
            .map_err(|_| "pids-artifact")?
            .uid();
        if !info.is_dir()
            || info.uid() != uid
            || info.mode() & 0o777 != 0o700
            || directory.canonicalize().map_err(|_| "pids-artifact")? != directory
        {
            return Err("pids-artifact");
        }
        let source_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let paths = [
            directory.join("native-pids-worker.json"),
            directory.join("native-pids-worker"),
            directory.join("native-pids-worker-build.log"),
            directory.join("native-pids-worker-driver.py"),
            directory.join("native-pids-worker-ld.py"),
            directory.join("native-pids-worker-link.json"),
            directory.join("native-pids-worker-link.d"),
            source_root.join("rust-toolchain.toml"),
            source_root.join("examples/native-pids-worker.rs"),
            source_root.join("examples/native-pids-controller/mod.rs"),
            source_root.join("Cargo.toml"),
            source_root.join("Cargo.lock"),
        ];
        let mut source = SourceCost::default();
        let mut sizes = BTreeMap::new();
        for path in &paths {
            let info = fs::symlink_metadata(path).map_err(|_| "pids-artifact")?;
            if !info.is_file() || info.nlink() != 1 || info.uid() != uid || info.len() == 0 {
                return Err("pids-artifact");
            }
            source = source.add(SourceCost::file(info.len())?)?;
            sizes.insert(path.clone(), info.len());
        }
        let binary_size = fs::symlink_metadata(&paths[1])
            .map_err(|_| "pids-artifact")?
            .len();
        source = source
            .add(SourceCost::copy(binary_size)?)?
            .add(SourceCost {
                bytes: 3 * 4097 + 16,
                reads: 7,
            })?
            .with_guest_clocks()?;
        let read = |path: &std::path::Path, maximum: usize, mode: Option<u32>| {
            let planned = sizes.get(path).copied().ok_or("pids-artifact")?;
            owned_bytes(
                path,
                maximum.min(usize::try_from(planned).map_err(|_| "pids-artifact")?),
                mode,
            )
        };
        reserve(run, 1, 0, false)?;
        let (raw, _) = read(
            &directory.join("native-pids-worker.json"),
            32768,
            Some(0o600),
        )?;
        let manifest = unique_json(&raw)?;
        closed(
            &manifest,
            &[
                "schema",
                "candidate",
                "toolchain",
                "compiler",
                "target",
                "flags",
                "profile",
                "binary",
                "size",
                "sha256",
                "elf",
                "source_sha256",
                "controller_source_sha256",
                "cargo_lock_sha256",
                "cargo_manifest_sha256",
                "build_log_sha256",
                "build_log_size",
                "original_deadline_ns",
                "build_tools",
            ],
        )?;
        validate_build_tools(&manifest)?;
        for (file, maximum, expected_size, expected_hash) in [
            (
                "native-pids-worker-driver.py",
                16384,
                None,
                &manifest["build_tools"]["wrappers"]["driver_sha256"],
            ),
            (
                "native-pids-worker-ld.py",
                16384,
                None,
                &manifest["build_tools"]["wrappers"]["linker_sha256"],
            ),
            (
                "native-pids-worker-link.json",
                65536,
                manifest["build_tools"]["invocation"]["size"].as_u64(),
                &manifest["build_tools"]["invocation"]["sha256"],
            ),
            (
                "native-pids-worker-link.d",
                131072,
                manifest["build_tools"]["dependencies"]["size"].as_u64(),
                &manifest["build_tools"]["dependencies"]["sha256"],
            ),
        ] {
            let (data, _) = read(&directory.join(file), maximum, Some(0o600))?;
            if expected_size.is_some_and(|size| data.len() as u64 != size)
                || expected_hash != &hash(&data)
            {
                return Err("pids-build-tools-raw");
            }
        }
        let (declared, _) = read(
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rust-toolchain.toml"),
            4096,
            None,
        )?;
        let declared = std::str::from_utf8(&declared).map_err(|_| "pids-artifact")?;
        let channel = declared
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("channel = \"")
                    .and_then(|line| line.strip_suffix('"'))
            })
            .ok_or("pids-artifact")?;
        let target_name = match std::env::consts::ARCH {
            "x86_64" => "x86_64-unknown-linux-gnu",
            "aarch64" => "aarch64-unknown-linux-gnu",
            _ => return Err("pids-artifact"),
        };
        let flags = if std::env::consts::ARCH == "x86_64" {
            "-C target-feature=+crt-static -C panic=abort -C strip=symbols -C linker-flavor=gcc -C linker-features=-lld"
        } else {
            "-C target-feature=+crt-static -C panic=abort -C strip=symbols -C linker-flavor=gcc"
        };
        if manifest["schema"] != "dockerlens-pids-worker-build-v1"
            || manifest["candidate"] != run.candidate
            || manifest["toolchain"] != channel
            || manifest["compiler"]["release"] != channel
            || manifest["compiler"]["host"] != target_name
            || manifest["target"] != target_name
            || manifest["binary"] != "native-pids-worker"
            || manifest["flags"] != flags
            || manifest["profile"]
                != json!({"name":"release","opt-level":"z","lto":"fat","codegen-units":1})
        {
            return Err("pids-artifact");
        }
        closed(
            &manifest["compiler"],
            &[
                "release",
                "host",
                "commit_hash",
                "commit_date",
                "llvm_version",
            ],
        )?;
        closed(
            &manifest["elf"],
            &["class", "endianness", "machine", "pt_interp", "dt_needed"],
        )?;
        if manifest["elf"]
            != json!({"class":64,"endianness":"little","machine":if std::env::consts::ARCH == "x86_64" {62} else {183},"pt_interp":false,"dt_needed":false})
        {
            return Err("pids-artifact");
        }
        for (relative, field, maximum) in [
            (
                "examples/native-pids-worker.rs",
                "source_sha256",
                128 * 1024,
            ),
            (
                "examples/native-pids-controller/mod.rs",
                "controller_source_sha256",
                128 * 1024,
            ),
            ("Cargo.toml", "cargo_manifest_sha256", 65536),
            ("Cargo.lock", "cargo_lock_sha256", 1024 * 1024),
        ] {
            let (source, _) = read(
                &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative),
                maximum,
                None,
            )?;
            if manifest[field] != hash(&source) {
                return Err("pids-artifact-source");
            }
        }
        let size = manifest["size"]
            .as_u64()
            .filter(|size| *size > 0 && *size <= 8 * 1024 * 1024)
            .ok_or("pids-artifact")?;
        // This is an actual source read of an already-bound prebuild, not a
        // claim that the binary travelled over an API or the helper's stdout.
        let (binary, held) = read(
            &directory.join("native-pids-worker"),
            size as usize,
            Some(0o700),
        )?;
        if binary.len() as u64 != size || manifest["sha256"] != hash(&binary) {
            return Err("pids-artifact");
        }
        let info = held.metadata().map_err(|_| "pids-artifact")?;
        let (log, _) = read(
            &directory.join("native-pids-worker-build.log"),
            1024 * 1024,
            Some(0o600),
        )?;
        if manifest["build_log_sha256"] != hash(&log)
            || manifest["build_log_size"].as_u64() != Some(log.len() as u64)
        {
            return Err("pids-artifact");
        }
        Ok(Self {
            directory,
            held,
            version: file_version(&info),
            manifest,
            source,
        })
    }

    fn check(&self) -> PidsResult<()> {
        let current = self.held.metadata().map_err(|_| "pids-artifact")?;
        let named = fs::symlink_metadata(self.directory.join("native-pids-worker"))
            .map_err(|_| "pids-artifact")?;
        if file_version(&current) != self.version || file_version(&named) != self.version {
            return Err("pids-artifact");
        }
        Ok(())
    }

    fn bind_copy(&self, run: &HealthRun, copy: &Value) -> PidsResult<()> {
        self.check()?;
        closed(
            copy,
            &[
                "path",
                "size",
                "sha256",
                "source",
                "copy",
                "directory_uid",
                "directory_mode",
                "io",
            ],
        )?;
        let uid = if run.mode == DaemonMode::Rootless {
            1000
        } else {
            0
        };
        if copy["path"] != format!("/tmp/dockerlens-pids-worker-{}/native-pids-worker", run.run)
            || copy["size"] != self.manifest["size"]
            || copy["sha256"] != self.manifest["sha256"]
            || copy["directory_uid"] != uid
            || copy["directory_mode"] != 0o700
        {
            return Err("pids-artifact-copy");
        }
        validate_copy_io(&copy["io"], unsigned(&self.manifest["size"])?)?;
        for field in ["source", "copy"] {
            closed(
                &copy[field],
                &["device", "inode", "uid", "gid", "mode", "links"],
            )?;
        }
        let held = self.held.metadata().map_err(|_| "pids-artifact")?;
        if copy["source"]["device"] != held.dev()
            || copy["source"]["inode"] != held.ino()
            || copy["source"]["uid"] != held.uid()
            || copy["source"]["gid"] != held.gid()
            || copy["source"]["mode"] != 0o700
            || copy["source"]["links"] != 1
            || copy["copy"]["uid"] != uid
            || copy["copy"]["gid"] != uid
            || copy["copy"]["mode"] != 0o700
            || copy["copy"]["links"] != 1
            || copy["copy"]["device"].as_u64().is_none()
            || copy["copy"]["inode"].as_u64().is_none()
        {
            return Err("pids-artifact-copy");
        }
        Ok(())
    }
}

fn validate_copy_io(io: &Value, size: u64) -> PidsResult<()> {
    closed(
        io,
        &[
            "schema",
            "chunk_bytes",
            "reserved_bytes",
            "reserved_operations",
            "read_bytes",
            "write_bytes",
            "read_operations",
            "write_operations",
            "eof_probes",
        ],
    )?;
    let cost = SourceCost::copy(size)?;
    let chunks = size.div_ceil(65536);
    if size == 0
        || size > 8 * 1024 * 1024
        || io["schema"] != "dockerlens-pids-copy-io-v1"
        || unsigned(&io["chunk_bytes"])? != 65536
        || unsigned(&io["reserved_bytes"])? != cost.bytes
        || unsigned(&io["reserved_operations"])? != cost.reads
        || unsigned(&io["read_bytes"])? != size * 2
        || unsigned(&io["write_bytes"])? != size
        || unsigned(&io["read_operations"])? != chunks * 2 + 2
        || unsigned(&io["write_operations"])? != chunks
        || unsigned(&io["eof_probes"])? != 2
    {
        return Err("pids-artifact-copy-io");
    }
    Ok(())
}

fn proc_start(bytes: &[u8], expected: u32) -> PidsResult<u64> {
    if bytes.is_empty() || bytes.len() > 4096 {
        return Err("pids-proc");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "pids-proc")?;
    let (prefix, tail) = text.rsplit_once(") ").ok_or("pids-proc")?;
    let (pid, _comm) = prefix.split_once(" (").ok_or("pids-proc")?;
    if pid.parse::<u32>().ok() != Some(expected) {
        return Err("pids-proc");
    }
    let fields: Vec<_> = tail.split_ascii_whitespace().collect();
    if fields.len() < 20 || matches!(fields[0], "Z" | "X" | "x") {
        return Err("pids-proc");
    }
    fields[19]
        .parse::<u64>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or("pids-proc")
}

fn unsigned(value: &Value) -> PidsResult<u64> {
    value.as_u64().ok_or("pids-integer")
}

fn kernel_identity(value: &Value, length: usize) -> PidsResult<Vec<u64>> {
    let values = value
        .as_array()
        .filter(|values| values.len() == length)
        .ok_or("pids-kernel-identity")?;
    values
        .iter()
        .enumerate()
        .map(|(position, value)| {
            let number = unsigned(value)?;
            if position != 0 && number == 0 {
                return Err("pids-kernel-identity");
            }
            Ok(number)
        })
        .collect()
}

fn task_set(sample: &Value, namespace_ids: &BTreeSet<u64>) -> PidsResult<BTreeSet<(u64, u64)>> {
    let rows = sample["tasks"].as_array().ok_or("pids-tasks")?;
    let coordinates = sample["task_namespace_ids"]
        .as_array()
        .ok_or("pids-tasks")?;
    if rows.len() != namespace_ids.len()
        || coordinates.len() != rows.len()
        || unsigned(&sample["current"])? != rows.len() as u64
    {
        return Err("pids-tasks");
    }
    let mut tasks = BTreeSet::new();
    let mut tids = BTreeSet::new();
    let mut observed = BTreeSet::new();
    for row in rows {
        let row = row
            .as_array()
            .filter(|row| row.len() == 2)
            .ok_or("pids-tasks")?;
        let tid = unsigned(&row[0])?;
        let start = unsigned(&row[1])?;
        if tid == 0 || start == 0 || !tids.insert(tid) || !tasks.insert((tid, start)) {
            return Err("pids-tasks");
        }
    }
    for row in coordinates {
        let row = row
            .as_array()
            .filter(|row| row.len() == 3)
            .ok_or("pids-tasks")?;
        let tid = unsigned(&row[0])?;
        let pids = row[1]
            .as_array()
            .filter(|row| row.len() >= 3 && row.len() <= 32)
            .ok_or("pids-tasks")?;
        let groups = row[2].as_array().ok_or("pids-tasks")?;
        if groups != pids
            || pids.iter().any(|value| {
                value
                    .as_u64()
                    .is_none_or(|value| value == 0 || value > i32::MAX as u64)
            })
            || unsigned(&pids[0])? != tid
            || !tids.remove(&tid)
            || !observed.insert(unsigned(pids.last().ok_or("pids-tasks")?)?)
        {
            return Err("pids-tasks");
        }
    }
    if !tids.is_empty() || &observed != namespace_ids {
        return Err("pids-tasks");
    }
    Ok(tasks)
}

fn worker_children(event: &Value, count: usize) -> PidsResult<BTreeSet<u64>> {
    let children = event["children"].as_array().ok_or("pids-worker")?;
    if children.len() != count || unsigned(&event["child_count"])? != count as u64 {
        return Err("pids-worker");
    }
    let mut found = BTreeSet::from([1]);
    for child in children {
        let child = unsigned(child)?;
        if !(2..=i32::MAX as u64).contains(&child) || !found.insert(child) {
            return Err("pids-worker");
        }
    }
    Ok(found)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CgroupKind {
    Domain,
    DomainThreaded,
    Threaded,
}

fn cgroup_kind(value: &Value) -> PidsResult<CgroupKind> {
    match value.as_str() {
        Some("domain") => Ok(CgroupKind::Domain),
        Some("domain threaded") => Ok(CgroupKind::DomainThreaded),
        Some("threaded") => Ok(CgroupKind::Threaded),
        _ => Err("pids-cgroup-type"),
    }
}

fn validate_case(
    slot: &str,
    nonce: &str,
    events: &[Value],
    samples: &[Value],
) -> PidsResult<Value> {
    if !SLOTS.contains(&slot) || events.len() != 7 || samples.len() != 4 {
        return Err("pids-case");
    }
    let finite = slot.ends_with("16");
    let phases = [
        "identity",
        "baseline",
        "attempt",
        if finite {
            "hold-failure"
        } else {
            "hold-control"
        },
        "release",
        "reuse",
        "finished",
    ];
    let identity = &events[0];
    closed(
        identity,
        &[
            "schema",
            "case",
            "nonce",
            "phase",
            "pid",
            "threads",
            "rlimit_nproc_soft",
            "rlimit_nproc_hard",
            "kernel_sysname",
            "kernel_release",
            "kernel_version",
            "kernel_machine",
        ],
    )?;
    for (position, event) in events.iter().enumerate() {
        if position != 0 {
            closed(
                event,
                &[
                    "schema",
                    "case",
                    "nonce",
                    "phase",
                    "pid",
                    "threads",
                    "children",
                    "child_count",
                    "fork_return",
                    "errno",
                    "eagain",
                ],
            )?;
        }
        if event["schema"] != "dockerlens-pids-worker-v1"
            || event["case"] != slot
            || event["nonce"] != nonce
            || event["phase"] != phases[position]
            || event["pid"] != 1
            || event["threads"] != 1
        {
            return Err("pids-worker");
        }
        if position != 0 && event["eagain"].as_i64() != Some(i64::from(libc::EAGAIN)) {
            return Err("pids-worker");
        }
        if position != 0
            && position != 3
            && position != 5
            && (!event["fork_return"].is_null() || !event["errno"].is_null())
        {
            return Err("pids-worker");
        }
    }
    if identity["kernel_sysname"] != "Linux" {
        return Err("pids-kernel");
    }
    for key in ["kernel_release", "kernel_version", "kernel_machine"] {
        if identity[key]
            .as_str()
            .is_none_or(|value| value.is_empty() || value.len() > 256)
        {
            return Err("pids-kernel");
        }
    }
    let expected_count = if finite { 15 } else { 32 };
    let baseline = worker_children(&events[1], 0)?;
    let held = worker_children(&events[2], expected_count)?;
    if worker_children(&events[3], expected_count)? != held
        || events[2]["children"] != events[3]["children"]
    {
        return Err("pids-worker");
    }
    for position in [4, 5, 6] {
        if worker_children(&events[position], 0)? != baseline {
            return Err("pids-worker");
        }
    }
    if finite {
        if events[3]["fork_return"] != -1
            || events[3]["errno"].as_i64() != Some(i64::from(libc::EAGAIN))
        {
            return Err("pids-fork-effect");
        }
    } else if !events[3]["fork_return"].is_null() || !events[3]["errno"].is_null() {
        return Err("pids-fork-effect");
    }
    if events[5]["fork_return"]
        .as_u64()
        .is_none_or(|pid| !(2..=i32::MAX as u64).contains(&pid))
        || events[5]["errno"] != 0
    {
        return Err("pids-reuse");
    }
    let maximum = if finite {
        json!(16)
    } else if slot.ends_with("64") {
        json!(64)
    } else {
        json!("max")
    };
    let mut bound = Vec::new();
    for (position, sample) in samples.iter().enumerate() {
        closed(
            sample,
            &[
                "maximum",
                "cgroup_type",
                "current",
                "events_max",
                "tasks",
                "task_namespace_ids",
                "attribution",
                "globals",
            ],
        )?;
        if sample["maximum"] != maximum {
            return Err("pids-limit");
        }
        bound.push(task_set(
            sample,
            if position == 1 || position == 2 {
                &held
            } else {
                &baseline
            },
        )?);
        let attribution = &sample["attribution"];
        closed(
            attribution,
            &[
                "event_semantics",
                "candidate_membership",
                "pids_localevents",
                "complete_chain",
                "outer_index",
                "reader_cgroup_namespace",
                "hierarchy_root",
                "controllers",
            ],
        )?;
        // This fixed tag identifies the measured algorithm; held-object custody
        // and the full attribution/effect checks still establish its scope.
        if attribution["candidate_membership"] != CANDIDATE_MEMBERSHIP
            || attribution["event_semantics"] != "hierarchical_with_local_enforcer"
            || attribution["pids_localevents"] != false
            || attribution["complete_chain"] != true
        {
            return Err("pids-attribution");
        }
        let root = &attribution["hierarchy_root"];
        closed(
            root,
            &[
                "identity",
                "pids_max_present",
                "cgroup_type_present",
                "cgroup_events_present",
                "available_pids",
                "mount_root_is_slash",
                "qualification",
            ],
        )?;
        if root["pids_max_present"] != false
            || root["cgroup_type_present"] != false
            || root["cgroup_events_present"] != false
            || root["available_pids"] != true
            || root["mount_root_is_slash"] != true
            || root["qualification"] != "root_exempt"
        {
            return Err("pids-hierarchy-root");
        }
        let hierarchy = kernel_identity(&root["identity"], 3)?;
        kernel_identity(&attribution["reader_cgroup_namespace"], 2)?;
        let rows = attribution["controllers"]
            .as_array()
            .filter(|rows| !rows.is_empty() && rows.len() <= 32)
            .ok_or("pids-ancestors")?;
        let outer = unsigned(&attribution["outer_index"])? as usize;
        if outer == 0
            || outer >= rows.len()
            || rows[outer]["maximum"] != 512
            || rows[0]["maximum"] != maximum
            || rows[0]["current"] != sample["current"]
            || rows[0]["events_max"] != sample["events_max"]
            || rows[0]["cgroup_type"] != sample["cgroup_type"]
        {
            return Err("pids-ancestors");
        }
        cgroup_kind(&sample["cgroup_type"])?;
        if cgroup_kind(&rows[outer]["cgroup_type"])? == CgroupKind::Threaded {
            return Err("pids-outer-type");
        }
        let mut groups = BTreeSet::new();
        for (index, row) in rows.iter().enumerate() {
            closed(row, &SAMPLE_CONTROLLER_FIELDS)?;
            let kind = cgroup_kind(&row["cgroup_type"])?;
            if let Some(parent) = rows.get(index + 1) {
                let parent = cgroup_kind(&parent["cgroup_type"])?;
                if !matches!(
                    (parent, kind),
                    (
                        CgroupKind::Domain,
                        CgroupKind::Domain | CgroupKind::DomainThreaded
                    ) | (
                        CgroupKind::DomainThreaded | CgroupKind::Threaded,
                        CgroupKind::Threaded
                    )
                ) {
                    return Err("pids-type-edge");
                }
            }
            // The final row's parent is the separately qualified actual root,
            // whose mixed-topology exception permits D/R/T children. No other
            // node (including namespace-visible slash or outer512) gets it.
            let group = kernel_identity(&row["identity"], 3)?;
            if group[0] != hierarchy[0]
                || group[2] != hierarchy[2]
                || group == hierarchy
                || !groups.insert(group)
            {
                return Err("pids-ancestors");
            }
            let current = unsigned(&row["current"])?;
            unsigned(&row["events_max"])?;
            unsigned(&row["events_local_max"])?;
            for (pair, scalar) in [
                ("current_samples", "current"),
                ("events_samples", "events_max"),
                ("events_local_samples", "events_local_max"),
            ] {
                let values = row[pair]
                    .as_array()
                    .filter(|values| values.len() == 2)
                    .ok_or("pids-observation-pair")?;
                let before = unsigned(&values[0])?;
                let after = unsigned(&values[1])?;
                let expected = if pair == "current_samples" {
                    before.max(after)
                } else {
                    after
                };
                if unsigned(&row[scalar])? != expected
                    || (pair != "current_samples" && after < before)
                    || (index == 0 && before != after)
                {
                    return Err("pids-observation-pair");
                }
            }
            if index != 0 {
                let margin = if position == 0 {
                    expected_count as u64 + 1
                } else {
                    1
                };
                if row["maximum"] != "max"
                    && unsigned(&row["maximum"])?
                        .checked_sub(current)
                        .is_none_or(|free| free < margin)
                {
                    return Err("pids-headroom");
                }
            }
        }
        let globals = &sample["globals"];
        closed(
            globals,
            &[
                "threads_max",
                "pid_max",
                "total_tasks",
                "total_tasks_samples",
                "sched_policy",
                "nproc_soft",
                "nproc_hard",
                "kernel_release",
                "kernel_version",
                "kernel_machine",
            ],
        )?;
        for key in ["kernel_release", "kernel_version", "kernel_machine"] {
            if globals[key] != identity[key] {
                return Err("pids-kernel");
            }
        }
        let margin = if position == 0 {
            expected_count as u64 + 1
        } else {
            1
        };
        let observed = globals["total_tasks_samples"]
            .as_array()
            .filter(|values| values.len() == 2)
            .ok_or("pids-observation-pair")?;
        if unsigned(&globals["total_tasks"])?
            != unsigned(&observed[0])?.max(unsigned(&observed[1])?)
        {
            return Err("pids-observation-pair");
        }
        if globals["sched_policy"] != 0
            || unsigned(&globals["pid_max"])? < 33
            || unsigned(&globals["threads_max"])?
                .checked_sub(unsigned(&globals["total_tasks"])?)
                .is_none_or(|free| free < margin)
        {
            return Err("pids-global-headroom");
        }
        for (key, event_key) in [
            ("nproc_soft", "rlimit_nproc_soft"),
            ("nproc_hard", "rlimit_nproc_hard"),
        ] {
            let raw = unsigned(&identity[event_key])?;
            let expected = if raw == u64::MAX {
                json!("unlimited")
            } else {
                json!(raw)
            };
            if globals[key] != expected {
                return Err("pids-nproc");
            }
        }
    }
    if bound[0] != bound[3] || bound[1] != bound[2] || !bound[0].is_subset(&bound[1]) {
        return Err("pids-task-custody");
    }
    let first = &samples[0]["attribution"];
    let first_controllers = first["controllers"].as_array().ok_or("pids-ancestors")?;
    let length = first_controllers.len();
    let outer = unsigned(&first["outer_index"])? as usize;
    for sample in &samples[1..] {
        let next = &sample["attribution"];
        if next["outer_index"] != first["outer_index"]
            || next["reader_cgroup_namespace"] != first["reader_cgroup_namespace"]
            || next["hierarchy_root"] != first["hierarchy_root"]
            || next["controllers"].as_array().map(Vec::len) != Some(length)
        {
            return Err("pids-ancestor-custody");
        }
        for index in 0..length {
            for key in ["identity", "maximum", "cgroup_type"] {
                if next["controllers"][index][key] != first["controllers"][index][key] {
                    return Err("pids-ancestor-custody");
                }
            }
        }
        for key in [
            "threads_max",
            "pid_max",
            "sched_policy",
            "nproc_soft",
            "nproc_hard",
            "kernel_release",
            "kernel_version",
            "kernel_machine",
        ] {
            if sample["globals"][key] != samples[0]["globals"][key] {
                return Err("pids-global-custody");
            }
        }
    }
    for (index, _) in first_controllers.iter().enumerate() {
        for phase in 1..4 {
            let previous = &samples[phase - 1]["attribution"]["controllers"][index];
            let current = &samples[phase]["attribution"]["controllers"][index];
            let expected_local = u64::from(finite && index == 0 && phase == 2);
            if unsigned(&current["events_local_max"])?
                .checked_sub(unsigned(&previous["events_local_max"])?)
                != Some(expected_local)
            {
                return Err("pids-enforcer");
            }
            if index <= outer {
                let expected_tree = u64::from(finite && phase == 2);
                let delta = unsigned(&current["events_max"])?
                    .checked_sub(unsigned(&previous["events_max"])?)
                    .ok_or("pids-enforcer")?;
                if (index == 0 && delta != expected_tree) || (index != 0 && delta < expected_tree) {
                    return Err("pids-enforcer");
                }
            } else if unsigned(&current["events_max"])? < unsigned(&previous["events_max"])? {
                return Err("pids-enforcer");
            }
        }
    }
    Ok(
        json!({"slot":slot,"worker_events":events,"source_samples":samples,"controlled_limit":maximum,"effect":"enforced_with_controls_unadmitted"}),
    )
}

// Independently reconcile every measurement, including shared ancestors above
// outer512. A cgroup's held identity has one measured kind and immediate parent;
// equal counters or type strings alone cannot substitute another object.
fn validate_measurement_cases(cases: &[Value], nonce: &str) -> PidsResult<()> {
    if cases.len() != SLOTS.len() {
        return Err("pids-cases");
    }
    let mut objects = BTreeMap::new();
    let mut leaves = BTreeSet::new();
    let mut ancestors = BTreeSet::new();
    let mut common_context = None;
    for (case, slot) in cases.iter().zip(SLOTS) {
        closed(
            case,
            &[
                "slot",
                "worker_events",
                "source_samples",
                "controlled_limit",
                "effect",
                "definition",
            ],
        )?;
        let events = case["worker_events"].as_array().ok_or("pids-case")?;
        let samples = case["source_samples"].as_array().ok_or("pids-case")?;
        let checked = validate_case(slot, nonce, events, samples)?;
        for key in ["slot", "controlled_limit", "effect"] {
            if case[key] != checked[key] {
                return Err("pids-case");
            }
        }
        for (phase, sample) in samples.iter().enumerate() {
            let attribution = &sample["attribution"];
            let rows = attribution["controllers"]
                .as_array()
                .ok_or("pids-ancestors")?;
            let root = kernel_identity(&attribution["hierarchy_root"]["identity"], 3)?;
            let outer = unsigned(&attribution["outer_index"])? as usize;
            let context = (
                root.clone(),
                kernel_identity(&attribution["reader_cgroup_namespace"], 2)?,
                kernel_identity(&rows[outer]["identity"], 3)?,
            );
            if common_context
                .as_ref()
                .is_some_and(|first| first != &context)
            {
                return Err("pids-measurement-custody");
            }
            common_context = Some(context);
            if phase == 0 && !leaves.insert(kernel_identity(&rows[0]["identity"], 3)?) {
                return Err("pids-distinct-leaves");
            }
            for (index, row) in rows.iter().enumerate() {
                let identity = kernel_identity(&row["identity"], 3)?;
                if index != 0 {
                    ancestors.insert(identity.clone());
                }
                let parent = if let Some(parent) = rows.get(index + 1) {
                    kernel_identity(&parent["identity"], 3)?
                } else {
                    root.clone()
                };
                let relation = (cgroup_kind(&row["cgroup_type"])?, parent);
                if objects
                    .get(&identity)
                    .is_some_and(|previous| previous != &relation)
                {
                    return Err("pids-measurement-custody");
                }
                objects.insert(identity, relation);
            }
        }
    }
    // Every worker leaf is childless in the measured scope. Reusing it as a
    // parent anywhere contradicts that role even if kind/parent custody agrees.
    if !leaves.is_disjoint(&ancestors) {
        return Err("pids-childless-leaves");
    }
    Ok(())
}

fn validate_outer_owner_state(raw: &Value, id: &str, run: &str) -> PidsResult<()> {
    // outer_context_observation already binds the selected actor's exact CID,
    // name, image, resources and private socket. Corroborate its canonical outer
    // owner here; LABEL belongs only to the six inner PIDs experiment fixtures.
    if raw["Id"] != id
        || raw["State"]["Running"] != true
        || raw["State"]["Restarting"] != false
        || raw["State"]["Paused"] != false
        || raw["Config"]["Labels"][OWNER] != run
        || raw["RestartCount"].as_u64() != Some(0)
    {
        return Err("pids-outer");
    }
    Ok(())
}

impl OuterIdentity {
    fn acquire(run: &HealthRun, backend: SourceOuterBackend, cleanup: bool) -> PidsResult<Self> {
        // This executes the original selected actor's canonical exact-CID
        // inspection now. It never accepts a serialized snapshot or a PID flag.
        let (projection, raw) = outer_context_observation(run, cleanup);
        let id = required("NATIVE_OUTER_CONTAINER_ID");
        Self::from_snapshot(backend, projection, &raw, id, &run.run, |pid| {
            reserve(run, 1, 0, cleanup)?;
            let mut process = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(format!("/proc/{pid}/stat"))
                .map_err(|_| "pids-proc")?;
            let mut bytes = [0; 4096];
            let size = process.read(&mut bytes).map_err(|_| "pids-proc")?;
            let mut end = [0; 1];
            if size == 0 || process.read(&mut end).map_err(|_| "pids-proc")? != 0 {
                return Err("pids-proc");
            }
            proc_start(&bytes[..size], pid)
        })
    }

    fn from_snapshot(
        backend: SourceOuterBackend,
        projection: Value,
        raw: &Value,
        id: String,
        run: &str,
        read_start: impl FnOnce(u32) -> PidsResult<u64>,
    ) -> PidsResult<Self> {
        let pid = raw["State"]["Pid"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 0)
            .ok_or("pids-outer")?;
        let started_at = raw["State"]["StartedAt"]
            .as_str()
            .filter(|value| !value.is_empty() && value.len() <= 64)
            .ok_or("pids-outer")?
            .to_owned();
        let restart_count = raw["RestartCount"].as_u64().ok_or("pids-outer")?;
        let cgroup_namespace = backend
            .private_cgroup_namespace(raw)
            .ok_or("pids-cgroup-namespace")?
            .to_owned();
        validate_outer_owner_state(raw, &id, run)?;
        let start = read_start(pid)?;
        Ok(Self {
            projection,
            id,
            pid,
            start,
            started_at,
            restart_count,
            cgroup_namespace,
        })
    }

    fn private_value(&self) -> Value {
        json!({"context":self.projection,"id":self.id,"pid":self.pid,"start_ticks":self.start,
            "runtime_started_at":self.started_at,"restart_count":self.restart_count,"cgroup_namespace_mode":self.cgroup_namespace})
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PidsCreateObservation {
    Sixteen,
    SixtyFour,
    Null,
}

impl PidsCreateObservation {
    fn observe(
        slot: ConfiguredFixtureSlot,
        field: &crate::observation::Observed<i64>,
    ) -> Option<Self> {
        use crate::observation::{Availability, Origin};
        if field.origin != Origin::Effective {
            return None;
        }
        match (slot, field.availability, field.value()) {
            (
                ConfiguredFixtureSlot::Cli16 | ConfiguredFixtureSlot::Rendered16,
                Availability::Present,
                Some(16),
            ) => Some(Self::Sixteen),
            (
                ConfiguredFixtureSlot::Cli64 | ConfiguredFixtureSlot::Rendered64,
                Availability::Present,
                Some(64),
            ) => Some(Self::SixtyFour),
            (
                ConfiguredFixtureSlot::CliUnlimited | ConfiguredFixtureSlot::RenderedUnlimited,
                Availability::Null,
                None,
            ) => Some(Self::Null),
            _ => None,
        }
    }

    fn json(self) -> Value {
        let (availability, value) = match self {
            Self::Sixteen => ("present", json!(16)),
            Self::SixtyFour => ("present", json!(64)),
            Self::Null => ("null", Value::Null),
        };
        json!({"availability":availability,"value":value,"origin":"effective"})
    }
}

fn decoded_create_observations<'a>(
    ids: &[Option<String>],
    fields: impl IntoIterator<
        Item = (
            &'a crate::observation::Observed<crate::evidence::ProtectedValue>,
            &'a crate::observation::Observed<i64>,
        ),
    >,
) -> PidsResult<BTreeMap<String, PidsCreateObservation>> {
    use crate::observation::{Availability, Origin};
    if ids.len() != SLOTS.len() {
        return Err("pids-decode");
    }
    let mut expected = BTreeMap::new();
    for (index, id) in ids.iter().enumerate() {
        let id = id
            .as_deref()
            .filter(|id| identifier(id))
            .ok_or("pids-decode")?;
        if expected
            .insert(
                id,
                ConfiguredFixtureSlot::from_index(index).ok_or("pids-decode")?,
            )
            .is_some()
        {
            return Err("pids-decode");
        }
    }
    let mut reported = BTreeMap::new();
    for (id, limit) in fields {
        let text = id
            .value()
            .and_then(|value| std::str::from_utf8(value.as_bytes()).ok())
            .ok_or("pids-decode")?;
        if id.availability != Availability::Present || id.origin != Origin::RuntimeAssigned {
            return Err("pids-decode");
        }
        let slot = expected.get(text).copied().ok_or("pids-decode")?;
        let observation = PidsCreateObservation::observe(slot, limit).ok_or("pids-decode")?;
        if reported.insert(text.to_owned(), observation).is_some() {
            return Err("pids-decode");
        }
    }
    if reported.len() != SLOTS.len() {
        return Err("pids-decode");
    }
    Ok(reported)
}

fn create_configured_cases(
    mut create: impl FnMut(usize) -> PidsResult<Value>,
) -> PidsResult<Vec<Value>> {
    let mut definitions = Vec::with_capacity(SLOTS.len());
    for index in [3, 4, 5, 0, 1, 2] {
        definitions.push((index, create(index)?));
    }
    definitions.sort_unstable_by_key(|(index, _)| *index);
    Ok(definitions.into_iter().map(|(_, value)| value).collect())
}

struct NativeProducer {
    run: HealthRun,
    backend: SourceOuterBackend,
    target: ProofTarget,
    root: RootChannel,
    original: OuterIdentity,
    confirmed_outer: OuterIdentity,
    deadline_ns: u64,
    observations: Vec<Value>,
    configured_fixture_witness: Option<ConfiguredFixtureWitness>,
    worker: PreparedWorker,
    controller: Option<WorkerControl>,
    nonce: String,
    cleanup_owner: BoundOuterCleanupOwner,
}

impl NativeProducer {
    fn new() -> PidsResult<Self> {
        let mut run = HealthRun::new_for("NATIVE_PIDS_CANDIDATE_SHA", "NATIVE_PIDS_DEADLINE_EPOCH");
        let backend = source_outer_backend();
        run.names = SLOTS
            .iter()
            .map(|slot| format!("dl-pids-{}-{slot}", run.run))
            .collect();
        run.ids = vec![None; SLOTS.len()];
        run.attempted = vec![false; SLOTS.len()];
        let target = ProofTarget::new_for("NATIVE_PIDS_PROOF_PATH", PROOF_FILENAME);
        if std::path::Path::new(&run.socket) != target.directory.join("socket/docker.sock") {
            return Err("pids-socket");
        }
        let worker = PreparedWorker::acquire(&run, &target)?;
        // Read CLOCK_MONOTONIC before taking the original owner's remaining
        // duration: the derived deadline can be earlier, never a renewed window.
        let before = monotonic_ns()?;
        let remaining = u64::try_from(run.remaining().as_nanos()).map_err(|_| "pids-deadline")?;
        let deadline_ns = before.checked_add(remaining).ok_or("pids-deadline")?;
        let original = OuterIdentity::acquire(&run, backend, false)?;
        assert_eq!(required("NATIVE_LIFECYCLE_CLEANUP_OWNER"), CLEANUP_OWNER);
        let cleanup_owner = BoundOuterCleanupOwner {
            snapshot: original.projection.clone(),
        };
        let mut root = RootChannel::launch(&run, &target, deadline_ns)?;
        root.constructor_status(&run, ConstructorIoPhase::Bind, "RootBindRuntime", json!({"context":{"backend":required("NATIVE_OUTER_ENGINE"),"candidate":run.candidate,"run":run.run,"lane":run.lane,"outer_id":original.id},
            "outer_pid":original.pid,"outer_start":original.start,"owner_labels":{(LABEL):run.run},"external_source":worker.source.value()}), "pending")?;
        let second = OuterIdentity::acquire(&run, backend, false)?;
        if original != second {
            return Err("pids-outer-changed");
        }
        root.constructor_status(
            &run,
            ConstructorIoPhase::Confirm,
            "ConfirmRuntime",
            json!({}),
            "confirmed",
        )?;
        reserve(&run, 1, 16, false)?;
        let mut random = [0; 16];
        if File::open("/dev/urandom")
            .map_err(|_| "pids-nonce")?
            .read(&mut random)
            .map_err(|_| "pids-nonce")?
            != random.len()
        {
            return Err("pids-nonce");
        }
        let nonce: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Self {
            run,
            backend,
            target,
            root,
            original,
            confirmed_outer: second,
            deadline_ns,
            observations: Vec::new(),
            configured_fixture_witness: None,
            worker,
            controller: None,
            nonce,
            cleanup_owner,
        })
    }

    fn context(&mut self) -> PidsResult<Value> {
        let (status, version) = self.run.api("GET", "/version", None, false);
        if status != 200 {
            return Err("pids-version");
        }
        let release = version["Version"].as_str().ok_or("pids-version")?;
        if release != required("NATIVE_ENGINE_VERSION") || version["ApiVersion"] != self.run.api {
            return Err("pids-version");
        }
        let release = EngineRelease::new(release.to_owned()).ok_or("pids-version")?;
        let (status, info) = self
            .run
            .api("GET", &format!("/v{}/info", self.run.api), None, false);
        if status != 200 {
            return Err("pids-info");
        }
        let rootless = info["Rootless"] == true
            || info["SecurityOptions"].as_array().is_some_and(|rows| {
                rows.iter().any(|row| {
                    row.as_str().is_some_and(|row| {
                        row == "name=rootless" || row.starts_with("name=rootless,")
                    })
                })
            });
        if rootless != (self.run.mode == DaemonMode::Rootless)
            || info["PidsLimit"] != true
            || info["CgroupVersion"] != "2"
            || (rootless && info["CgroupDriver"] != "systemd")
            || (!rootless && !matches!(info["CgroupDriver"].as_str(), Some("systemd" | "cgroupfs")))
        {
            return Err("pids-unqualified-destination");
        }
        if self.run.lane.starts_with("debian11-") {
            let package = self.run.outer(
                &[
                    "dpkg-query".into(),
                    "-W".into(),
                    "-f=${Version}".into(),
                    "docker.io".into(),
                ],
                false,
            );
            if package != b"20.10.5+dfsg1-1+deb11u2" {
                return Err("pids-package");
            }
        }
        let observation_id = ObservationId::fresh().map_err(|_| "pids-observation")?;
        let api = ApiVersion::new(
            NonZeroU16::new(1).unwrap(),
            if self.run.api == "1.41" { 41 } else { 56 },
        );
        let scope = CapabilityScope {
            observation_id,
            release: release.clone(),
            api_version: api,
            mode: self.run.mode,
        };
        // These are private native-test request claims, as in the existing
        // lifecycle probes. They drive the renderer under test, never publish a
        // catalogue grant or substitute for the actual effect proof below.
        let capabilities = [
            Capability::StandaloneContainer,
            Capability::Command,
            Capability::Entrypoint,
            Capability::ContainerLabels,
            Capability::BindMount,
            Capability::ContainerInit,
            Capability::PidsLimit,
        ]
        .into_iter()
        .map(|capability| CapabilityFact {
            capability,
            state: CapabilityState::Available,
            provenance: FactProvenance::NativeConformance,
            scope: Some(scope.clone()),
        })
        .collect();
        self.run.engine = release.as_str().to_owned();
        self.run.facts = Some(DaemonFacts {
            observation_id,
            release: Some(release),
            api_version: Some(api),
            minimum_api_version: None,
            mode: self.run.mode,
            capabilities,
        });
        Ok(
            json!({"release":self.run.engine,"advertised_api":self.run.api,"mode":if rootless {"rootless"} else {"rootful"},
            "reported_pids":true,"cgroup_driver":info["CgroupDriver"],"cgroup_version":"2","kernel_identity_source":"held_peer_and_live_worker"}),
        )
    }

    fn prepare_control(&mut self) -> PidsResult<Value> {
        self.worker.check()?;
        let mut controller = WorkerControl::launch(&self.run, &self.nonce, self.deadline_ns)?;
        let response = controller.request(&self.run, "Prepare", json!({}))?;
        closed(
            &response,
            &["version", "sequence", "op", "status", "artifact"],
        )?;
        if response["status"] != "prepared" {
            return Err("pids-controller-status");
        }
        self.worker.bind_copy(&self.run, &response["artifact"])?;
        self.controller = Some(controller);
        Ok(response["artifact"].clone())
    }

    fn create_case(&mut self, index: usize) -> PidsResult<Value> {
        let slot = SLOTS.get(index).copied().ok_or("pids-slot")?;
        if self.run.inspect(&self.run.names[index], false).0 != 404 {
            return Err("pids-fresh-name");
        }
        let maximum: i64 = if slot.ends_with("16") {
            16
        } else if slot.ends_with("64") {
            64
        } else {
            -1
        };
        let worker = format!(
            "/tmp/dockerlens-pids-worker-{}/native-pids-worker",
            self.run.run
        );
        let control = format!("/dockerlens-native/pids-control/{slot}");
        let arguments = vec![
            slot.to_owned(),
            self.nonce.clone(),
            self.deadline_ns.to_string(),
        ];
        let labels = json!({(OWNER):self.run.run,(LABEL):self.run.run,(SLOT_LABEL):slot});
        let literal = json!({"Image":self.run.base,"Entrypoint":["/dl-pids-worker"],"Cmd":arguments,"Labels":labels,
            "HostConfig":{"Init":false,"PidsLimit":maximum,"Mounts":[{"Type":"bind","Source":worker,"Target":"/dl-pids-worker","ReadOnly":true},
            {"Type":"bind","Source":control,"Target":"/dl-pids-control","ReadOnly":false}]}});
        self.run.attempted[index] = true;
        let rendered = slot.starts_with("rendered");
        let document;
        let id = if rendered {
            let intent =
                TargetIntent::new(vec![TargetResource::Container(Box::new(ContainerIntent {
                    reference: ResourceRef::new(1),
                    identity: TargetIdentity::new(self.run.names[index].as_bytes().to_vec())
                        .map_err(|_| "pids-intent")?,
                    image: ImageReference::new(self.run.base.as_bytes().to_vec())
                        .map_err(|_| "pids-intent")?,
                    environment: vec![],
                    ports: vec![],
                    mounts: vec![
                        Mount::bind(
                            worker.as_bytes().to_vec(),
                            b"/dl-pids-worker".to_vec(),
                            true,
                        )
                        .map_err(|_| "pids-intent")?,
                        Mount::bind(
                            control.as_bytes().to_vec(),
                            b"/dl-pids-control".to_vec(),
                            false,
                        )
                        .map_err(|_| "pids-intent")?,
                    ],
                    networks: vec![],
                    entrypoint: ImageCommand::Exec(vec![
                        Argument::new(b"/dl-pids-worker".to_vec()).map_err(|_| "pids-intent")?,
                    ]),
                    command: ImageCommand::Exec(
                        arguments
                            .iter()
                            .map(|arg| Argument::new(arg.as_bytes().to_vec()))
                            .collect::<Result<_, _>>()
                            .map_err(|_| "pids-intent")?,
                    ),
                    healthcheck: None,
                    restart: None,
                    settings: ContainerSettings {
                        labels: [
                            (OWNER, self.run.run.as_str()),
                            (LABEL, self.run.run.as_str()),
                            (SLOT_LABEL, slot),
                        ]
                        .into_iter()
                        .map(|(name, value)| {
                            ContainerLabel::new(name.as_bytes().to_vec(), value.as_bytes().to_vec())
                        })
                        .collect::<Result<_, _>>()
                        .map_err(|_| "pids-intent")?,
                        init: Some(false),
                        pids_limit: Some(if maximum == -1 {
                            PidsLimit::Unlimited
                        } else {
                            PidsLimit::Count(NonZeroU64::new(maximum as u64).unwrap())
                        }),
                        ..ContainerSettings::default()
                    },
                }))])
                .map_err(|_| "pids-intent")?;
            let facts = self.run.facts.as_ref().ok_or("pids-facts")?;
            let graph = DockerPlanner
                .plan(
                    &intent,
                    &ValidatedCapabilities::new(facts).map_err(|_| "pids-facts")?,
                )
                .map_err(|_| "pids-plan")?;
            let artifact = DockerApiRenderer
                .render(&graph)
                .map_err(|_| "pids-render")?;
            document = unique_json(&artifact.complete_bytes().map_err(|_| "pids-render")?)?;
            let path = format!(
                "/v{}/containers/create?name={}",
                self.run.api, self.run.names[index]
            );
            if document["requests"] != json!([{"method":"POST","path":path,"body":literal}]) {
                return Err("pids-independent-literal");
            }
            let expected = if self.run.mode == DaemonMode::Rootless && maximum > 0 {
                json!([{"kind":"rootless_pids","reference":"1","identity":self.run.names[index],"pids_limit":maximum.to_string(),
                    "required_cgroup_driver":"systemd","required_cgroup_version":"2","required_pids_report":true,"delegation":"unverified","enforcement":"unverified"}])
            } else {
                json!([])
            };
            if document["prerequisites"] != expected
                || document["schema_version"]
                    != if expected == json!([]) {
                        json!(1)
                    } else {
                        json!(4)
                    }
            {
                return Err("pids-prerequisite");
            }
            // Applying this exact request is confined to the isolated native
            // conformance experiment; the obligation stays unadmitted until the
            // actual independent controller/effect/cleanup result is complete.
            let (status, created) = self.run.api("POST", &path, Some(&literal), false);
            if status != 201 || !(created["Warnings"].is_null() || created["Warnings"] == json!([]))
            {
                return Err("pids-create");
            }
            created["Id"].as_str().ok_or("pids-created-id")?.to_owned()
        } else {
            let mut args = vec![
                "create".into(),
                "--name".into(),
                self.run.names[index].clone(),
                "--label".into(),
                format!("{OWNER}={}", self.run.run),
                "--label".into(),
                format!("{LABEL}={}", self.run.run),
                "--label".into(),
                format!("{SLOT_LABEL}={slot}"),
                "--pids-limit".into(),
                maximum.to_string(),
                "--init=false".into(),
                "--entrypoint".into(),
                "/dl-pids-worker".into(),
                "--mount".into(),
                format!("type=bind,src={worker},dst=/dl-pids-worker,readonly"),
                "--mount".into(),
                format!("type=bind,src={control},dst=/dl-pids-control"),
                self.run.base.clone(),
            ];
            args.extend(arguments);
            let bytes = docker(&self.run, &args);
            document = json!({"oracle":"independently_authored_cli","pids_limit":maximum,"entrypoint":"/dl-pids-worker","fixed_mounts":2});
            std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| text.strip_suffix('\n'))
                .ok_or("pids-created-id")?
                .to_owned()
        };
        if !identifier(&id)
            || id == self.original.id
            || self.run.ids.iter().flatten().any(|other| other == &id)
        {
            return Err("pids-created-id");
        }
        bind(&mut self.run, index, &id);
        let (status, actual) = self.run.inspect(&id, false);
        if status != 200
            || !owned(&self.run, &actual, index, Some(&id))
            || actual["State"]["Running"] != false
            || actual["Config"]["Labels"][LABEL] != self.run.run
            || actual["Config"]["Labels"][SLOT_LABEL] != slot
            || !ConfiguredFixtureSlot::from_index(index).is_some_and(|slot| {
                slot.configured_limit_matches(
                    actual
                        .get("HostConfig")
                        .and_then(|host| host.get("PidsLimit")),
                )
            })
            || actual["HostConfig"]["Init"] != false
            || actual["Config"]["Entrypoint"] != json!(["/dl-pids-worker"])
            || actual["Config"]["Cmd"] != json!([slot, self.nonce, self.deadline_ns.to_string()])
            || actual["RestartCount"] != 0
        {
            self.configured_fixture_witness = ConfiguredFixtureWitness::observe(
                index,
                status,
                &actual,
                &ConfiguredFixtureExpected {
                    id: &id,
                    name: &self.run.names[index],
                    image: &self.run.base,
                    owner: &self.run.run,
                    nonce: &self.nonce,
                    deadline: &self.deadline_ns.to_string(),
                },
            );
            return Err("pids-configured-fixture");
        }
        Ok(
            json!({"slot":slot,"id":id,"name":self.run.names[index],"pids_limit":maximum,"definition":document}),
        )
    }
}

// Decode the private reply only. Evidence and proof readers still use the
// fully named sample with both independently acquired coordinate vectors.
fn decode_sample_reply(mut sample: Value) -> PidsResult<Value> {
    closed(
        &sample,
        &[
            "maximum",
            "cgroup_type",
            "current",
            "events_max",
            "tasks",
            "attribution",
            "globals",
        ],
    )?;
    let packed = sample["tasks"].as_array().ok_or("pids-tasks")?;
    // The held source caps tasks at 96; the existing proof caps coordinates at 32.
    if packed.is_empty() || packed.len() > 96 {
        return Err("pids-tasks");
    }
    let mut tasks = Vec::with_capacity(packed.len());
    let mut coordinates = Vec::with_capacity(packed.len());
    for row in packed {
        let (start, pids, groups) = match row.as_array().map(Vec::as_slice) {
            Some([start, pids]) => (start, pids, pids),
            Some([start, pids, groups])
                if groups != pids
                    && groups
                        .as_array()
                        .is_some_and(|ids| (3..=32).contains(&ids.len())) =>
            {
                (start, pids, groups)
            }
            _ => return Err("pids-tasks"),
        };
        let vector = pids
            .as_array()
            .filter(|ids| (3..=32).contains(&ids.len()))
            .ok_or("pids-tasks")?;
        let tid = &vector[0];
        tasks.push(json!([tid, start]));
        coordinates.push(json!([tid, pids, groups]));
    }
    let rows = sample["attribution"]
        .get_mut("controllers")
        .and_then(Value::as_array_mut)
        .filter(|rows| (1..=32).contains(&rows.len()))
        .ok_or("pids-ancestors")?;
    for row in rows {
        let Value::Array(values) = row.take() else {
            return Err("pids-ancestors");
        };
        if values.len() != SAMPLE_CONTROLLER_FIELDS.len() {
            return Err("pids-ancestors");
        }
        *row = Value::Object(
            SAMPLE_CONTROLLER_FIELDS
                .into_iter()
                .map(str::to_owned)
                .zip(values)
                .collect(),
        );
    }
    sample["tasks"] = Value::Array(tasks);
    sample["task_namespace_ids"] = Value::Array(coordinates);
    Ok(sample)
}

impl NativeProducer {
    fn sample(&mut self, slot: &str, phase: &str) -> PidsResult<Value> {
        let mut response =
            self.root
                .request(&self.run, "Sample", json!({"slot":slot,"phase":phase}))?;
        closed(&response, &["version", "sequence", "op", "sample"])?;
        decode_sample_reply(response["sample"].take())
    }

    fn event(&mut self, slot: &str, command: &str) -> PidsResult<Value> {
        self.controller
            .as_mut()
            .ok_or("pids-controller")?
            .event(&self.run, slot, command)
    }

    fn capture_effective(&self) -> PidsResult<Value> {
        // Debit the original owner before this independent product acquisition,
        // including conservative header/request transport reservations. The
        // legacy uncharged general HealthRun.context capture is not reused.
        const REQUESTS: usize = 16;
        const BODIES: usize = 256 * 1024;
        const TRANSPORT: usize = REQUESTS * (16384 + 1024);
        reserve(&self.run, REQUESTS, BODIES + TRANSPORT, false)?;
        let ids = self
            .run
            .ids
            .iter()
            .map(|id| NativeId::new(id.clone().ok_or("pids-id")?).ok_or("pids-id"))
            .collect::<PidsResult<Vec<_>>>()?;
        let duration = self
            .run
            .remaining()
            .checked_sub(Duration::from_secs(46))
            .ok_or("pids-deadline")?
            .min(Duration::from_secs(10));
        let capture = acquire(
            &Endpoint::unix_socket(PathBuf::from(&self.run.socket)),
            Selector::ContainerIds(ids),
            Limits {
                max_requests: REQUESTS,
                max_selected_resources: 6,
                max_expansions: 8,
                max_response_bytes: 32768,
                max_total_bytes: BODIES,
                max_elapsed: duration,
            },
            &AtomicBool::new(false),
        )
        .map_err(|_| "pids-acquisition")?;
        if capture.route() != CaptureRoute::ExplicitUnixSocket
            || capture
                .exchanges()
                .iter()
                .any(|exchange| exchange.status().code() != 200)
            || capture.bounds().request_count > REQUESTS
            || capture.bounds().bytes_read > BODIES
        {
            return Err("pids-acquisition");
        }
        let decoded = decode_capture(&capture).map_err(|_| "pids-decode")?;
        if decoded.containers.len() != 6
            || decoded
                .version
                .daemon
                .release
                .as_ref()
                .map(EngineRelease::as_str)
                != Some(self.run.engine.as_str())
        {
            return Err("pids-decode");
        }
        let reported = decoded_create_observations(
            &self.run.ids,
            decoded
                .containers
                .iter()
                .map(|container| (&container.id, &container.runtime.pids_limit)),
        )?
        .into_iter()
        .map(|(id, observation)| (id, observation.json()))
        .collect::<BTreeMap<_, _>>();

        Ok(
            json!({"schema_version":2,"contract":"pids-create-observations-v2","route":"explicit_unix_socket","selected_ids":6,"reserved_calls":REQUESTS,"reserved_body_bytes":BODIES,
            "reserved_transport_bytes":TRANSPORT,"actual_requests":capture.bounds().request_count,"actual_body_bytes":capture.bounds().bytes_read,
            "limits":{"max_requests":REQUESTS,"max_selected_resources":6,"max_expansions":8,"max_response_bytes":32768,"max_total_bytes":BODIES,"max_elapsed_seconds":10},
            "observations":reported,"scope":"actual_readonly_product_acquisition"}),
        )
    }

    fn measure(&mut self) -> PidsResult<Value> {
        let daemon = self.context()?;
        let copy = self.prepare_control()?;
        let definitions = create_configured_cases(|index| self.create_case(index))?;
        for id in self.run.ids.iter().flatten() {
            let (status, _) = self.run.api(
                "POST",
                &format!("/v{}/containers/{id}/start", self.run.api),
                None,
                false,
            );
            if status != 204 {
                return Err("pids-start");
            }
        }
        let mut identities = Vec::new();
        for slot in SLOTS {
            identities.push(self.event(slot, "identity")?);
        }
        let slots: serde_json::Map<String, Value> = SLOTS
            .iter()
            .enumerate()
            .map(|(index, slot)| {
                Ok((
                    (*slot).to_owned(),
                    json!(self.run.ids[index].as_ref().ok_or("pids-id")?),
                ))
            })
            .collect::<PidsResult<_>>()?;
        self.root
            .status(&self.run, "LocateBatch", json!({"slots":slots}), "ok")?;
        for (index, slot) in SLOTS.iter().enumerate() {
            let mut events = vec![identities[index].clone(), self.event(slot, "baseline")?];
            let mut samples = vec![self.sample(slot, "before")?];
            events.push(self.event(slot, "attempt")?);
            samples.push(self.sample(slot, "at_limit")?);
            let finite = slot.ends_with("16");
            events.push(self.event(
                slot,
                if finite {
                    "hold-failure"
                } else {
                    "hold-control"
                },
            )?);
            samples.push(self.sample(slot, if finite { "after_failure" } else { "control" })?);
            events.push(self.event(slot, "release")?);
            events.push(self.event(slot, "reuse")?);
            events.push(self.event(slot, "finish")?);
            samples.push(self.sample(slot, "after_release")?);
            let mut case = validate_case(slot, &self.nonce, &events, &samples)?;
            case["definition"] = definitions[index].clone();
            self.observations.push(case);
        }
        validate_measurement_cases(&self.observations, &self.nonce)?;
        let decoded = self.capture_effective()?;
        self.worker.check()?;
        self.root
            .status(&self.run, "SealMeasurements", json!({}), "sealed")?;
        self.controller
            .as_mut()
            .ok_or("pids-controller")?
            .seal(&self.run)?;
        Ok(json!({"daemon":daemon,"artifact_copy":copy,"decoded":decoded}))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PidsCleanupOperation {
    BindIds,
    StopOwnership,
    Stop,
    Wait,
    StoppedState,
    Remove(CleanupPhase),
    CloseAck,
    CloseStream,
    CloseChild,
}

impl PidsCleanupOperation {
    fn name(self) -> &'static str {
        match self {
            Self::BindIds => "bind_ids",
            Self::StopOwnership => "stop_ownership",
            Self::Stop => "stop",
            Self::Wait => "wait",
            Self::StoppedState => "stopped_state",
            Self::Remove(phase) => phase.name(),
            Self::CloseAck => "close_ack",
            Self::CloseStream => "close_stream",
            Self::CloseChild => "close_child",
        }
    }

    fn failed(self, outcome: &'static str) -> PidsCleanupFailure {
        PidsCleanupFailure {
            operation: self,
            outcome,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PidsCleanupFailure {
    operation: PidsCleanupOperation,
    outcome: &'static str,
}

impl PidsCleanupFailure {
    fn record(self, completed: bool, mut stderr: impl Write) {
        let measurement = if completed { "complete" } else { "incomplete" };
        // Only authored literals leave the private cleanup result. A failed write
        // cannot replace the original refusal or the requested owner handoff.
        let _ = writeln!(
            stderr,
            "DOCKERLENS_NATIVE_PIDS_CLEANUP_REFUSAL: measurement={measurement} operation={} outcome={}",
            self.operation.name(),
            self.outcome,
        );
    }
}

fn require_worker_zero(reply: &[u8]) -> Result<(), PidsCleanupFailure> {
    if reply == b"0\n" {
        return Ok(());
    }
    let outcome = match reply {
        [] => "empty",
        [b'1'..=b'9', .., b'\n']
            if reply.len() <= 4
                && std::str::from_utf8(&reply[..reply.len() - 1]).is_ok_and(|status| {
                    status.bytes().all(|byte| byte.is_ascii_digit()) && status.parse::<u8>().is_ok()
                }) =>
        {
            "nonzero"
        }
        _ => "malformed",
    };
    Err(PidsCleanupOperation::Wait.failed(outcome))
}

fn stop_completed(
    run: &HealthRun,
    index: usize,
    phase: &Cell<PidsCleanupOperation>,
    inspect: &impl Fn(&HealthRun, &str) -> (u16, Value),
    outer: &impl Fn(&HealthRun, &[String]) -> Vec<u8>,
) -> Result<(), PidsCleanupFailure> {
    phase.set(PidsCleanupOperation::BindIds);
    let id = run.ids[index]
        .as_deref()
        .filter(|id| identifier(id))
        .ok_or_else(|| phase.get().failed("unbound"))?;
    phase.set(PidsCleanupOperation::StopOwnership);
    let (status, value) = inspect(run, id);
    if status != 200
        || !owned(run, &value, index, Some(id))
        || value["Config"]["Labels"][LABEL] != run.run
        || value["Config"]["Labels"][SLOT_LABEL] != SLOTS[index]
    {
        return Err(phase.get().failed("rejected"));
    }
    let prefix = vec![
        "env".into(),
        format!("DOCKER_API_VERSION={}", run.api),
        "docker".into(),
        "-H".into(),
        "unix:///dockerlens-native/docker.sock".into(),
    ];
    let mut stop = prefix.clone();
    // Both reviewed CLI versions accept -t. On 29.8.1, --time adds a
    // deprecation warning to stdout before the exact ID.
    stop.extend(["stop".into(), "-t".into(), "2".into(), id.to_owned()]);
    phase.set(PidsCleanupOperation::Stop);
    let stopped = outer(run, &stop);
    if stopped != format!("{id}\n").as_bytes() {
        return Err(phase.get().failed("invalid_reply"));
    }
    let mut wait = prefix;
    wait.extend(["wait".into(), id.to_owned()]);
    phase.set(PidsCleanupOperation::Wait);
    require_worker_zero(&outer(run, &wait))?;
    phase.set(PidsCleanupOperation::StoppedState);
    let (status, value) = inspect(run, id);
    if status != 200
        || !owned(run, &value, index, Some(id))
        || value["State"]["Running"] != false
        || value["State"]["ExitCode"] != 0
        || value["State"]["OOMKilled"] != false
        || value["RestartCount"] != 0
    {
        return Err(phase.get().failed("rejected"));
    }
    Ok(())
}

fn cleanup_pids_inner(
    run: &mut HealthRun,
    completed: bool,
    inspect: impl Fn(&HealthRun, &str) -> (u16, Value),
    outer: impl Fn(&HealthRun, &[String]) -> Vec<u8>,
    remove: impl Fn(&mut HealthRun, usize, &Cell<CleanupPhase>) -> bool,
    controller: impl FnOnce(&HealthRun, bool) -> Result<(), PidsCleanupFailure>,
) -> Result<(), PidsCleanupFailure> {
    if run.attempted.len() != SLOTS.len()
        || run.ids.len() != SLOTS.len()
        || run
            .attempted
            .iter()
            .zip(&run.ids)
            .any(|(attempted, id)| *attempted && !id.as_deref().is_some_and(identifier))
    {
        // Unknown create replies authorize only the already-bound lane
        // finalizer, never a new name lookup or a blind inner mutation.
        return Err(PidsCleanupOperation::BindIds.failed("unbound"));
    }
    let mut first_failure = Ok(());
    let mut record = |result| first_failure = first_failure.and(result);
    let stop_phase = Cell::new(PidsCleanupOperation::BindIds);
    let remove_phase = Cell::new(CleanupPhase::LookupName);
    let removal_result = |result| match result {
        Ok(true) => Ok(()),
        Ok(false) => Err(PidsCleanupOperation::Remove(remove_phase.get()).failed("rejected")),
        Err(_) => Err(PidsCleanupOperation::Remove(remove_phase.get()).failed("panic")),
    };
    for index in 0..SLOTS.len() {
        if run.attempted[index] && completed {
            record(
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    stop_completed(run, index, &stop_phase, &inspect, &outer)
                }))
                .unwrap_or_else(|_| Err(stop_phase.get().failed("panic"))),
            );
        }
        if run.attempted[index] {
            record(removal_result(std::panic::catch_unwind(
                std::panic::AssertUnwindSafe(|| remove(run, index, &remove_phase)),
            )));
        }
    }
    for _ in 0..2 {
        for index in 0..SLOTS.len() {
            if run.attempted[index] {
                record(removal_result(std::panic::catch_unwind(
                    std::panic::AssertUnwindSafe(|| {
                        remove_phase.set(CleanupPhase::ReadbackIdAbsence);
                        if !run.ids[index]
                            .as_ref()
                            .is_some_and(|id| inspect(run, id).0 == 404)
                        {
                            return false;
                        }
                        remove_phase.set(CleanupPhase::ReadbackNameAbsence);
                        inspect(run, &run.names[index]).0 == 404
                    }),
                )));
            }
        }
    }
    let controller_result = controller(run, completed && first_failure.is_ok());
    first_failure.and(controller_result)
}

impl NativeProducer {
    fn cleanup_inner(&mut self, completed: bool) -> Result<(), PidsCleanupFailure> {
        cleanup_pids_inner(
            &mut self.run,
            completed,
            |run, key| run.inspect(key, true),
            |run, args| run.outer(args, true),
            remove_container_with_phase,
            |run, close| {
                if close {
                    self.controller
                        .as_mut()
                        .ok_or_else(|| PidsCleanupOperation::CloseAck.failed("missing"))?
                        .close(run)
                } else {
                    drop(self.controller.take());
                    Ok(())
                }
            },
        )
    }

    fn finish(&mut self, measured: Value) -> PidsResult<Value> {
        let final_outer = OuterIdentity::acquire(&self.run, self.backend, true)?;
        if final_outer != self.original {
            return Err("pids-outer-changed");
        }
        let root = self.root.finalize(&self.run)?;
        if root["api"]
            != json!({"inspect_calls_reserved":18,"inspect_body_bytes_reserved":589824,
            "runtime_probe_calls_reserved":1,"runtime_probe_body_bytes_reserved":4096})
        {
            return Err("pids-final-api-ledger");
        }
        if root["source"]["external_reserved"] != self.worker.source.value() {
            return Err("pids-final-source-ledger");
        }
        for key in ["bytes", "reads"] {
            let external = unsigned(&root["source"]["external_reserved"][key])?;
            let native = unsigned(&root["source"]["root_reserved"][key])?;
            let total = unsigned(&root["source"]["total_reserved"][key])?;
            if external.checked_add(native) != Some(total)
                || total > if key == "bytes" { 33554432 } else { 65536 }
            {
                return Err("pids-final-source-ledger");
            }
        }
        if self.run.calls.get() > MAX_CALLS
            || self.run.bytes.get() > MAX_BYTES
            || self.run.remaining() <= Duration::from_secs(1)
        {
            return Err("pids-final-parent-ledger");
        }
        let context = json!({"candidate_sha":self.run.candidate,"run_id":self.run.run,"lane":self.run.lane,"engine_release":self.run.engine,
            "api_version":self.run.api,"mode":if self.run.mode == DaemonMode::Rootless {"rootless"} else {"rootful"},
            "outer_backend":required("NATIVE_OUTER_ENGINE"),"outer_id":self.original.id,"fixture_image":self.run.base,
            "outer":self.original.projection});
        validate_measurement_cases(&self.observations, &self.nonce)?;
        let proof = json!({"schema_version":PROOF_VERSION,"contract":PROOF_CONTRACT,"scope":"controlled_live_leaf_enforcement_only",
            "capability_admission":[],"catalogue_admission":false,"context":context,"nonce":self.nonce,
            "outer_before":self.original.private_value(),"outer_after_confirmation":self.confirmed_outer.private_value(),"outer_final":final_outer.private_value(),
            "artifact":self.worker.manifest,"measured":measured,"cases":self.observations,"root":root,
            "cleanup":{"containers":"absent","absence_rounds":2,"worker_exits":"finished_then_owner_term_zero","controller":"closed_and_reaped",
            "guest_copy":"removed","source_handles":"closed_before_final_ack","outer":"retained_for_lane_finalizer","outer_teardown_owner":CLEANUP_OWNER},
            "budgets":{"parent_calls":self.run.calls.get(),"parent_captured_and_reserved_bytes":self.run.bytes.get(),"max_calls":MAX_CALLS,"max_bytes":MAX_BYTES,
            "cleanup_calls_reserved":CLEANUP_CALLS,"cleanup_bytes_reserved":CLEANUP_BYTES,"terminal_monotonic_ns":self.deadline_ns,
            "external_source_reserved":self.worker.source.value(),"root_output_bytes":self.root.wire.received,"root_input_bytes":self.root.wire.sent,
            "native_effect_admission":"requires_complete_lane_exit_and_fresh_aggregate"}});
        Ok(proof)
    }
}

fn pids_cleanup_test_run() -> HealthRun {
    HealthRun {
        command_clear_phase: None,
        borrowed_owner_phase: None,
        nofile_command_observation: None,
        run: "Ab12Cd34".into(),
        lane: "upstream-rootful".into(),
        candidate: String::new(),
        api: "1.56".into(),
        engine: String::new(),
        mode: DaemonMode::Rootful,
        socket: String::new(),
        outer: String::new(),
        base: "owned-fixture".into(),
        derived_tag: String::new(),
        derived_id: None,
        image_attempted: false,
        names: SLOTS.map(str::to_owned).into(),
        ids: (b'a'..=b'f')
            .map(|digit| Some(char::from(digit).to_string().repeat(64)))
            .collect(),
        attempted: vec![true; SLOTS.len()],
        absence_lookup: HealthAbsenceLookup::Disabled,
        deadline: Instant::now() + Duration::from_secs(6),
        calls: Cell::new(78),
        bytes: Cell::new(0),
        facts: None,
        cleaned: true,
        cleanup_delegated: false,
    }
}

#[test]
fn pids_final_snapshot_preserves_the_real_cleanup_capture_limit() {
    let run = pids_cleanup_test_run();
    let launch = "unused fixture launcher\n".repeat(400);
    let raw = json!({
        "Id": "a".repeat(64),
        "Name": "owned",
        "Args": [launch],
        "Config": {"Cmd": [launch], "Labels": {"io.dockerlens.native-run": "owner"}},
        "HostConfig": {"CgroupMode": "private"},
    });
    let mut full = Command::new("sh");
    full.args(["-c", "printf '%s' \"$1\"", "full-outer", &raw.to_string()]);
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run.capture(&mut full, None, true)
        }))
        .is_err()
    );
    assert_eq!(run.bytes.get(), 8192);

    let compact = |raw: &Value| {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "printf '%s' \"$1\" | python3 \"$2\" observe container podman pids-final",
            "compact-outer",
            &raw.to_string(),
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/scripts/native-outer-observation.py"
            ),
        ]);
        command
    };
    let bytes = run.capture(&mut compact(&raw), None, true);
    assert_eq!(run.bytes.get(), 8192 + bytes.len());
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({
            "Id": "a".repeat(64),
            "Name": "owned",
            "Config": {"Labels": {"io.dockerlens.native-run": "owner"}},
            "HostConfig": {"CgroupMode": "private"},
        })
    );
    let required = json!({"Id": "a".repeat(64), "Name": "owned",
        "Mounts": [{"Type": "bind", "Source": "x".repeat(8192)}]});
    let failing = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run.capture(&mut compact(&required), None, true)
    }));
    assert!(failing.is_err());
    assert_eq!(run.bytes.get(), 8192 + bytes.len() + 8192);
}

#[test]
fn pids_worker_wait_requires_exact_zero_and_classifies_existing_bytes() {
    assert_eq!(require_worker_zero(b"0\n"), Ok(()));
    for (raw, expected) in [
        (b"137\n".as_slice(), "nonzero"),
        (b"1\n", "nonzero"),
        (b"255\n", "nonzero"),
        (b"", "empty"),
        (b"0", "malformed"),
        (b"1", "malformed"),
        (b"00\n", "malformed"),
        (b"01\n", "malformed"),
        (b"-1\n", "malformed"),
        (b"256\n", "malformed"),
        (b"1\n2\n", "malformed"),
        (b"1\r\n", "malformed"),
        (b"1\0\n", "malformed"),
        (b"1\xff\n", "malformed"),
    ] {
        assert_eq!(
            require_worker_zero(raw),
            Err(PidsCleanupOperation::Wait.failed(expected))
        );
    }
}

#[test]
fn pids_stop_requires_exact_owned_id_line_before_wait_on_both_apis() {
    use PidsCleanupOperation::Stop;

    for api in ["1.41", "1.56"] {
        let mut run = pids_cleanup_test_run();
        run.api = api.to_owned();
        let id = run.ids[0].as_deref().unwrap();
        let exact = format!("{id}\n");
        for (reply, expected) in [
            (exact.clone(), Ok(())),
            (String::new(), Err(Stop.failed("invalid_reply"))),
            (
                format!("Flag --time has been deprecated, use --timeout instead\n{exact}"),
                Err(Stop.failed("invalid_reply")),
            ),
            (
                format!("notice\n{exact}"),
                Err(Stop.failed("invalid_reply")),
            ),
            (
                format!("{exact}notice\n"),
                Err(Stop.failed("invalid_reply")),
            ),
            (format!("{exact}{exact}"), Err(Stop.failed("invalid_reply"))),
            (
                format!("{}\n", "b".repeat(64)),
                Err(Stop.failed("invalid_reply")),
            ),
            (
                format!("{}\n", &id[..12]),
                Err(Stop.failed("invalid_reply")),
            ),
            (format!("{id}\r\n"), Err(Stop.failed("invalid_reply"))),
            (id.to_owned(), Err(Stop.failed("invalid_reply"))),
        ] {
            let inspections = Cell::new(0);
            let commands = Cell::new(0);
            let phase = Cell::new(PidsCleanupOperation::BindIds);
            let result = stop_completed(
                &run,
                0,
                &phase,
                &|_, key| {
                    assert_eq!(key, id);
                    inspections.set(inspections.get() + 1);
                    (
                        200,
                        json!({"Id":id,"Name":format!("/{}",run.names[0]),
                            "Config":{"Image":run.base,"Labels":{(OWNER):run.run,(LABEL):run.run,(SLOT_LABEL):SLOTS[0]}},
                            "State":{"Running":false,"ExitCode":0,"OOMKilled":false},"RestartCount":0}),
                    )
                },
                &|_, args| {
                    commands.set(commands.get() + 1);
                    assert_eq!(args[1], format!("DOCKER_API_VERSION={api}"));
                    match commands.get() {
                        1 => {
                            assert_eq!(&args[5..], ["stop", "-t", "2", id]);
                            reply.as_bytes().to_vec()
                        }
                        2 => {
                            assert_eq!(&args[5..], ["wait", id]);
                            b"0\n".to_vec()
                        }
                        _ => panic!("unexpected PIDs cleanup command"),
                    }
                },
            );
            assert_eq!(result, expected);
            let expected_calls = if expected.is_ok() { 2 } else { 1 };
            assert_eq!(commands.get(), expected_calls);
            assert_eq!(inspections.get(), expected_calls);
        }
    }
}

fn pids_cleanup_inert_trace(
    completed: bool,
    fail: bool,
) -> (Result<(), PidsCleanupFailure>, Vec<String>) {
    use std::cell::RefCell;

    let mut run = pids_cleanup_test_run();
    let deleted = Cell::new([false; SLOTS.len()]);
    let trace = RefCell::new(Vec::new());
    let result = cleanup_pids_inner(
        &mut run,
        completed,
        |run, key| {
            let id = run.ids.iter().position(|id| id.as_deref() == Some(key));
            let index = id.unwrap_or_else(|| SLOTS.iter().position(|slot| *slot == key).unwrap());
            let slot = SLOTS[index];
            trace.borrow_mut().push(format!(
                "{} {slot}",
                if id.is_some() { "id" } else { "name" }
            ));
            if deleted.get()[index] {
                (404, Value::Null)
            } else {
                (
                    200,
                    json!({"Id":key,"Name":format!("/{slot}"),
                    "Config":{"Image":run.base,"Labels":{(OWNER):run.run,(LABEL):run.run,(SLOT_LABEL):slot}},
                    "State":{"Running":false,"ExitCode":0,"OOMKilled":false},"RestartCount":0}),
                )
            }
        },
        |run, args| {
            let id = args.last().unwrap();
            let index = run
                .ids
                .iter()
                .position(|key| key.as_ref() == Some(id))
                .unwrap();
            assert_eq!(
                &args[..5],
                [
                    "env",
                    "DOCKER_API_VERSION=1.56",
                    "docker",
                    "-H",
                    "unix:///dockerlens-native/docker.sock"
                ]
            );
            let action = args[5].as_str();
            trace
                .borrow_mut()
                .push(format!("{action} {}", SLOTS[index]));
            match action {
                "stop" => {
                    assert_eq!(&args[6..8], ["-t", "2"]);
                    format!("{id}\n").into_bytes()
                }
                "wait" if fail && index == 0 => b"137\n".to_vec(),
                "wait" => b"0\n".to_vec(),
                _ => panic!("unexpected cleanup argv"),
            }
        },
        |_, index, phase| {
            trace.borrow_mut().push(format!("remove {}", SLOTS[index]));
            let mut state = deleted.get();
            state[index] = true;
            deleted.set(state);
            phase.set(CleanupPhase::PostDeleteIdAbsence);
            if fail && index == 1 {
                panic!("PRIVATE_PIDS_CANARY");
            }
            completed || !fail || index != 0
        },
        |_, close| {
            trace
                .borrow_mut()
                .push(if close { "close" } else { "drop" }.into());
            Ok(())
        },
    );
    if let Err(failure) = result {
        let owner = BoundOuterCleanupOwner {
            snapshot: Value::Null,
        };
        terminal_cleanup(&mut run, &owner, CleanupDisposition::OuterTeardownRequired);
        failure.record(completed, std::io::stderr().lock());
    }
    (result, trace.into_inner())
}

#[test]
fn pids_cleanup_wait_refusal_survives_later_panic() {
    eprintln!("DOCKERLENS_NATIVE_CHECK: pids_context");
    eprintln!("DOCKERLENS_NATIVE_CHECK: pids_cleanup");
    let (failure, mut trace) = pids_cleanup_inert_trace(true, true);
    assert_eq!(failure, Err(PidsCleanupOperation::Wait.failed("nonzero")));
    assert_eq!(trace.pop().as_deref(), Some("drop"));
    assert_eq!(
        &trace[..5],
        [
            "id cli16",
            "stop cli16",
            "wait cli16",
            "remove cli16",
            "id cli64"
        ]
    );
    assert!(trace.iter().any(|step| step == "remove rendered_unlimited"));
    let readbacks = SLOTS
        .iter()
        .flat_map(|slot| [format!("id {slot}"), format!("name {slot}")])
        .collect::<Vec<_>>();
    for round in trace[trace.len() - 24..].as_chunks::<12>().0 {
        assert_eq!(round, readbacks.as_slice());
    }
    assert_eq!(
        trace
            .iter()
            .filter(|step| step.starts_with("remove "))
            .count(),
        6
    );
}

#[test]
fn pids_cleanup_measurement_refusal_stays_independent() {
    eprintln!("DOCKERLENS_NATIVE_CHECK: pids_context");
    eprintln!("DOCKERLENS_NATIVE_CHECK: pids_cleanup");
    let (failure, trace) = pids_cleanup_inert_trace(false, true);
    eprintln!("{}", pids_measurement_refusal_diagnostic("pids-eof"));
    assert_eq!(
        failure,
        Err(PidsCleanupOperation::Remove(CleanupPhase::PostDeleteIdAbsence).failed("rejected"))
    );
    assert_eq!(trace.last().map(String::as_str), Some("drop"));
    assert_eq!(
        trace
            .iter()
            .filter(|step| step.starts_with("remove "))
            .count(),
        6
    );
    assert_eq!(trace.len(), 31);
    assert!(
        trace
            .iter()
            .all(|step| !step.starts_with("stop ") && !step.starts_with("wait "))
    );
}

#[test]
fn pids_cleanup_positive_trace_reaches_close_last() {
    let (result, trace) = pids_cleanup_inert_trace(true, false);
    assert_eq!(result, Ok(()));
    assert_eq!(trace.last().map(String::as_str), Some("close"));
    assert_eq!(trace.len(), 55);
}

fn pids_inert_controller(run: &HealthRun, reply: &str, ending: &str) -> WorkerControl {
    let mut child = Command::new("sh")
        .args([
            "-c",
            r#"IFS= read -r request && [ "$request" = '{"op":"Close","sequence":45,"version":1}' ] || exit 2
               if IFS= read -r extra || [ -n "$extra" ]; then exit 2; fi
               if [ "$1" != "" ]; then printf '%s\n' "$1"; fi
               case "$2" in
                   signal) kill -TERM "$$" ;;
                   diagnostic) printf 'private\n' >&2 ;;
                   overflow) printf '%1025s' 'private' >&2 ;;
                   *) exit "$2" ;;
               esac"#,
            "sh",
            reply,
            ending,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let error = child.stderr.take().unwrap();
    let controller = WorkerControl {
        input: child.stdin.take(),
        output: child.stdout.take().unwrap(),
        child,
        stderr: Some(std::thread::spawn(move || stream(error, 1024))),
        captured: 0,
        sequence: 44,
        sealed: true,
        finished: false,
        terminal: run.deadline,
    };
    rustix::io::ioctl_fionbio(controller.input.as_ref().unwrap(), true).unwrap();
    rustix::io::ioctl_fionbio(&controller.output, true).unwrap();
    controller
}

const INERT_CLOSE_ACK: &str = r#"{"op":"Close","sequence":45,"status":"closed","version":1}"#;

#[test]
fn pids_controller_cleanup_requires_close_reply_eof_and_zero_exit() {
    use PidsCleanupOperation::{CloseAck, CloseChild};

    for (reply, ending, expected) in [
        (INERT_CLOSE_ACK, "0", None),
        ("", "77", Some(CloseAck.failed("eof"))),
        ("{", "0", Some(CloseAck.failed("invalid"))),
        (
            r#"{"op":"Close","sequence":45,"status":"refused","version":1}"#,
            "0",
            Some(CloseAck.failed("invalid")),
        ),
        (
            r#"{"op":"Close","sequence":44,"status":"closed","version":1}"#,
            "0",
            Some(CloseAck.failed("sequence")),
        ),
        (INERT_CLOSE_ACK, "1", Some(CloseChild.failed("nonzero"))),
        (INERT_CLOSE_ACK, "signal", Some(CloseChild.failed("signal"))),
        (
            INERT_CLOSE_ACK,
            "diagnostic",
            Some(CloseChild.failed("diagnostic_present")),
        ),
        (
            INERT_CLOSE_ACK,
            "overflow",
            Some(CloseChild.failed("diagnostic_overflow")),
        ),
    ] {
        let run = pids_cleanup_test_run();
        let mut controller = pids_inert_controller(&run, reply, ending);
        assert_eq!(controller.close(&run).err(), expected);
        assert_eq!(controller.finished, expected.is_none());
        assert!(controller.input.is_none());
        assert_eq!(run.calls.get(), 79);
        assert_eq!(run.bytes.get(), 0);
    }
}

#[test]
fn pids_controller_cleanup_rejects_a_post_ack_stream_byte() {
    let run = pids_cleanup_test_run();
    let mut controller = pids_inert_controller(&run, INERT_CLOSE_ACK, "0");
    let ack = controller.request(&run, "Close", json!({})).unwrap();
    assert_eq!(
        ack,
        json!({"op":"Close","sequence":45,"status":"closed","version":1})
    );
    // Supply a separate inert pipe after the real request has consumed the ACK.
    // This makes the trailing-byte boundary deterministic under any scheduling.
    let mut tail = Command::new("sh")
        .args(["-c", "printf x"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(tail.wait().unwrap().success());
    controller.output = tail.stdout.take().unwrap();
    rustix::io::ioctl_fionbio(&controller.output, true).unwrap();
    assert_eq!(
        controller.finish_close(&run),
        Err(PidsCleanupOperation::CloseStream.failed("trailing"))
    );
    assert!(!controller.finished);
    assert_eq!(run.calls.get(), 79);
}
#[test]
#[ignore = "requires exact disposable native harness"]
fn live_pids_limits_and_effects_match_engine() {
    crate::native_profile::require_current();
    eprintln!("DOCKERLENS_NATIVE_CHECK: pids_context");
    let mut producer =
        NativeProducer::new().unwrap_or_else(|error| pids_constructor_refused(error));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| producer.measure()));
    let completed = result.as_ref().is_ok_and(|result| result.is_ok());
    eprintln!("DOCKERLENS_NATIVE_CHECK: pids_cleanup");
    let cleanup = producer.cleanup_inner(completed);
    // Disarm the legacy Drop once and request only the already-bound owner.
    terminal_cleanup(
        &mut producer.run,
        &producer.cleanup_owner,
        cleanup_disposition(cleanup.is_ok()),
    );
    if let Err(failure) = cleanup {
        failure.record(completed, std::io::stderr().lock());
    }
    let measured = match result {
        Err(error) => {
            std::panic::resume_unwind(error);
        }
        Ok(Err(phase)) => {
            let diagnostic = if phase == "pids-eof" {
                measurement_eof_diagnostic(phase, producer.root.wire.first_measurement_eof)
            } else {
                pids_configured_fixture_diagnostic(
                    phase,
                    producer.configured_fixture_witness.as_ref(),
                )
            };
            eprintln!("{diagnostic}");
            panic!("private native PIDs observation refused");
        }
        Ok(Ok(value)) => value,
    };
    if cleanup.is_err() {
        panic!("private native PIDs cleanup unverified");
    }
    let proof = producer
        .finish(measured)
        .unwrap_or_else(|_| panic!("private native PIDs finalization refused"));
    // Other source families keep their original16KiB proof limit. This one
    // bounded private record includes all24 measured snapshots and seven
    // real worker barriers per role; it is never a public capability record.
    producer.target.publish_bounded(&proof, 128 * 1024);
    eprintln!("DOCKERLENS_NATIVE_CHECK: pids_evidence");
}

#[test]
fn pids_bind_records_have_only_closed_worker_sites_and_no_kind() {
    // Independent frozen wire vocabulary, not expectations derived from the parser.
    let expected = [
        "w_capture_adopt",
        "w_session_init",
        "w_request_read",
        "w_handler",
        "w_request_schema",
        "w_context_schema",
        "w_labels",
        "w_external_debit",
        "w_outer_args",
        "w_outer_process",
        "w_outer_vector",
        "w_outer_pidns",
        "w_outer_cgroup",
        "w_endpoint",
        "w_daemon_context",
        "w_daemon_bind",
        "w_reserve_api",
        "w_outer_recheck",
        "w_pending_reply",
        "w_oc_pre",
        "w_oc_host",
        "w_oc_guest",
        "w_oc_select",
        "w_oc_max",
        "w_oc_recheck",
        "w_db_budget",
        "w_db_reserve",
        "w_db_endpoint",
        "w_db_peer_socket",
        "w_db_discovery",
        "w_db_peer_bind",
        "w_db_peer_check",
        "w_db_read_budget",
        "w_db_http",
        "w_db_http_time",
        "w_db_http_proto",
        "w_db_http_size",
        "w_db_status",
        "w_db_json",
        "w_db_version",
        "w_db_api",
        "w_db_recheck",
    ];
    assert_eq!(BIND_SITES, expected);
    assert_eq!(expected.len(), 42);
    let mut longest = 0;
    for site in expected {
        let line = format!("DOCKERLENS_NATIVE_PIDS_BIND: s={site}\n");
        assert!(line.is_ascii());
        longest = longest.max(line.len());
        assert!(line.len() <= 48);
        let Some(CapturedConstructorObservation::Bind(observed)) =
            constructor_observation_from_capture(line.as_bytes(), false)
        else {
            panic!("finite BIND site must parse");
        };
        assert_eq!(observed.site(), Some(site));
        assert_eq!(startup_fault_from_capture(line.as_bytes(), false), None);
    }
    assert_eq!(longest, 48);
    let literal = b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_outer_cgroup\n";
    let Some(CapturedConstructorObservation::Bind(site)) =
        constructor_observation_from_capture(literal, false)
    else {
        panic!("literal BIND record must parse");
    };
    assert_eq!(site.site(), Some("w_outer_cgroup"));
    let mut output = Vec::new();
    write_bind_site(&mut output, site);
    assert_eq!(output.as_slice(), literal);
    assert_eq!(ClosedBindSite::Legacy(usize::MAX).site(), None);
}

#[test]
fn pids_outer_cgroup_bind_literals_keep_the_closed_phase_gate() {
    for (literal, expected) in [
        (
            b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_oc_pre\n".as_slice(),
            "w_oc_pre",
        ),
        (
            b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_oc_host\n".as_slice(),
            "w_oc_host",
        ),
        (
            b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_oc_guest\n".as_slice(),
            "w_oc_guest",
        ),
        (
            b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_oc_select\n".as_slice(),
            "w_oc_select",
        ),
        (
            b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_oc_max\n".as_slice(),
            "w_oc_max",
        ),
        (
            b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_oc_recheck\n".as_slice(),
            "w_oc_recheck",
        ),
    ] {
        let Some(CapturedConstructorObservation::Bind(site)) =
            constructor_observation_from_capture(literal, false)
        else {
            panic!("literal refined BIND record must parse");
        };
        assert_eq!(site.site(), Some(expected));
        for phase in [
            ConstructorIoPhase::Ready,
            ConstructorIoPhase::Bind,
            ConstructorIoPhase::Confirm,
        ] {
            for kind in [
                ConstructorIoKind::Eof,
                ConstructorIoKind::Reset,
                ConstructorIoKind::Other,
            ] {
                let io = ConstructorIoFault { phase, kind };
                let mut output = Vec::new();
                if io.allows_bind_observation() {
                    write_bind_site(&mut output, site);
                }
                if [("bind", "eof"), ("bind", "reset")].contains(&(phase.name(), kind.name())) {
                    assert_eq!(output, literal);
                } else {
                    assert!(output.is_empty());
                }
            }
        }
    }
}

#[test]
fn pids_host_bind_223_pairs_are_closed_typed_bounded_and_round_trip() {
    let sites = [
        "w_gh_read",
        "w_gh_mount",
        "w_gh_walk",
        "w_gh_leaf",
        "w_gh_verify",
        "w_gh_root",
        "w_gh_nodes",
        "w_gv_make",
        "w_gv_call",
        "w_gv_time",
        "w_gv_record",
        "w_gv_bind",
        "w_gv_ids",
        "w_gv_dirs",
        "w_gv_files",
        "w_gv_type",
        "w_gv_cache",
    ];
    let tags = [
        "unclassified",
        "ENOENT",
        "EACCES",
        "EPERM",
        "EMFILE",
        "ENFILE",
        "ENOMEM",
        "ENOSPC",
        "EIO",
        "EINVAL",
        "ESPIPE",
        "EINTR",
        "other_os",
        "declared_unsupported_events",
    ];
    assert_eq!(HOST_BIND_SITES, sites);
    assert_eq!(
        HOST_BIND_EXCEPTIONS
            .iter()
            .map(|(tag, _)| *tag)
            .collect::<Vec<_>>(),
        tags
    );
    let mut count = 0;
    let mut longest = 0;
    for (index, site) in sites.into_iter().enumerate() {
        for tag in tags {
            let exception = ClosedBindException::parse(tag).unwrap();
            let legal =
                tag != "declared_unsupported_events" || ["w_gh_root", "w_gh_nodes"].contains(&site);
            let typed = ClosedBindSite::host(index, exception);
            assert_eq!(typed.is_some(), legal);
            let line = format!("DOCKERLENS_NATIVE_PIDS_BIND: s={site} e={tag}\n");
            let observed = constructor_observation_from_capture(line.as_bytes(), false);
            if !legal {
                assert_eq!(observed, None);
                let mut output = Vec::new();
                write_bind_site(
                    &mut output,
                    ClosedBindSite::Host {
                        site: index,
                        exception,
                        detail: None,
                    },
                );
                assert!(output.is_empty());
                continue;
            }
            count += 1;
            longest = longest.max(line.len());
            assert!(line.is_ascii() && line.len() <= 72);
            let typed = typed.unwrap();
            assert_eq!(observed, Some(CapturedConstructorObservation::Bind(typed)));
            assert_eq!(typed.parts(), Some((site, Some(exception))));
            for malformed in [
                format!("DOCKERLENS_NATIVE_PIDS_BIND: s={site}\n"),
                format!("DOCKERLENS_NATIVE_PIDS_BIND: s={site} e={tag} k=guard\n"),
                format!("DOCKERLENS_NATIVE_PIDS_BIND: e={tag} s={site}\n"),
                line.trim_end().to_owned(),
                format!("{line}DOCKERLENS_NATIVE_PIDS_START: PRIVATE_HOST_CANARY\n"),
            ] {
                assert_eq!(
                    constructor_observation_from_capture(malformed.as_bytes(), false),
                    None
                );
            }
            assert_eq!(
                constructor_observation_from_capture(line.as_bytes(), true),
                None
            );
            assert_eq!(
                constructor_observation_from_capture(format!("{line}{line}").as_bytes(), false),
                observed
            );
            for (code, kind) in [
                ("pids-eof", ConstructorIoKind::Eof),
                ("pids-read", ConstructorIoKind::Reset),
            ] {
                let io = ConstructorIoFault {
                    phase: ConstructorIoPhase::Bind,
                    kind,
                };
                assert!(
                    [("pids-eof", "eof"), ("pids-read", "reset")].contains(&(code, kind.name()))
                );
                let mut output = Vec::new();
                if io.allows_bind_observation() {
                    write_bind_site(&mut output, typed);
                }
                assert_eq!(output, line.as_bytes());
            }
            for phase in [ConstructorIoPhase::Ready, ConstructorIoPhase::Confirm] {
                assert!(
                    !ConstructorIoFault {
                        phase,
                        kind: ConstructorIoKind::Eof
                    }
                    .allows_bind_observation()
                );
            }
        }
    }
    assert_eq!(count, 223);
    assert_eq!(longest, 72);
    assert_eq!(ClosedBindException::parse("PRIVATE_HOST_CANARY"), None);
    assert_eq!(
        ClosedBindSite::host(usize::MAX, ClosedBindException::Unclassified),
        None
    );
}

#[test]
fn pids_type_details_add_only_18_finite_forms_to_223_bare_forms() {
    let expected = [
        "o_time",
        "o_fds",
        "o_opens",
        "o_other",
        "m_syscall",
        "m_guard",
        "m_other",
        "r_time",
        "r_reads",
        "r_bytes",
        "r_cap",
        "r_other",
        "d_domain",
        "d_domthr",
        "d_dominv",
        "d_thread",
        "d_other",
        "cleanup",
    ];
    assert_eq!(
        HOST_TYPE_DETAILS
            .iter()
            .map(|(token, _)| *token)
            .collect::<Vec<_>>(),
        expected
    );
    let index = HOST_BIND_SITES
        .iter()
        .position(|site| *site == "w_gv_type")
        .unwrap();
    let bare = ClosedBindSite::host(index, ClosedBindException::Unclassified).unwrap();
    let mut count = 223;
    for token in expected {
        let detail = ClosedTypeDetail::parse(token).unwrap();
        assert_eq!(detail.token(), Some(token));
        let typed = bare.with_detail(detail).unwrap();
        let line = format!("DOCKERLENS_NATIVE_PIDS_BIND: s=w_gv_type e=unclassified d={token}\n");
        assert!(line.is_ascii() && line.len() <= 72);
        let mut output = Vec::new();
        write_bind_site(&mut output, typed);
        assert_eq!(output, line.as_bytes());
        let observed = Some(CapturedConstructorObservation::Bind(typed));
        assert_eq!(
            constructor_observation_from_capture(line.as_bytes(), false),
            observed
        );
        assert_eq!(
            constructor_observation_from_capture(format!("{line}{line}").as_bytes(), false),
            observed
        );
        assert_eq!(
            constructor_observation_from_capture(line.as_bytes(), true),
            None
        );
        for malformed in [
            line.trim_end().to_owned(),
            line.replace(" d=", "  d="),
            line.replace("w_gv_type", "w_gv_files"),
            line.replace("unclassified", "ENOENT"),
            line.replace("unclassified", "other_os"),
            line.replace(" e=unclassified", ""),
            line.replace(" d=", " d=PRIVATE d="),
            format!("{line}DOCKERLENS_NATIVE_PIDS_BIND: s=w_gv_type e=unclassified\n"),
            format!("{line}DOCKERLENS_NATIVE_PIDS_START: PRIVATE\n"),
        ] {
            assert_eq!(
                constructor_observation_from_capture(malformed.as_bytes(), false),
                None
            );
        }
        let other = if token == "cleanup" {
            "o_time"
        } else {
            "cleanup"
        };
        assert_eq!(
            constructor_observation_from_capture(
                format!(
                    "{line}DOCKERLENS_NATIVE_PIDS_BIND: s=w_gv_type e=unclassified d={other}\n"
                )
                .as_bytes(),
                false
            ),
            None
        );
        for (site, _) in HOST_BIND_SITES.iter().enumerate() {
            for (_, exception) in HOST_BIND_EXCEPTIONS {
                let legal = site == index && *exception == ClosedBindException::Unclassified;
                if let Some(host) = ClosedBindSite::host(site, *exception) {
                    assert_eq!(host.with_detail(detail).is_some(), legal);
                }
                if !legal {
                    let mut output = Vec::new();
                    write_bind_site(
                        &mut output,
                        ClosedBindSite::Host {
                            site,
                            exception: *exception,
                            detail: Some(detail),
                        },
                    );
                    assert!(output.is_empty());
                }
            }
        }
        for kind in [ConstructorIoKind::Eof, ConstructorIoKind::Reset] {
            assert!(
                ConstructorIoFault {
                    phase: ConstructorIoPhase::Bind,
                    kind
                }
                .allows_bind_observation()
            );
        }
        assert_eq!(ClosedBindSite::Legacy(0).with_detail(detail), None);
        count += 1;
    }
    assert_eq!(count, 241);
    assert_eq!(ClosedTypeDetail::parse("PRIVATE"), None);
}

#[test]
fn pids_host_bind_strict_fields_conflicts_and_partial_eof_are_unobserved() {
    let valid = "DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_read e=ENOENT\n";
    let start = "DOCKERLENS_NATIVE_PIDS_START: PRIVATE_HOST_CANARY\n";
    for bytes in [
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_read\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_oc_host e=ENOENT\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_read e=declared_unsupported_events\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_verify e=declared_unsupported_events\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_read e=PRIVATE_HOST_CANARY\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_private e=ENOENT\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: e=ENOENT s=w_gh_read\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_read  e=ENOENT\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_read e=ENOENT e=ENOENT\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_read e=ENOENT k=guard\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_read e=ENOENT\r\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_read e=ENOENT\0\n".to_vec(),
        valid.trim_end().as_bytes().to_vec(),
        [valid.as_bytes(), &[b'x'; 1024], b"\n"].concat(),
        format!("{valid}DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_read e=EACCES\n").into_bytes(),
        format!("{valid}DOCKERLENS_NATIVE_PIDS_BIND: s=w_oc_host\n").into_bytes(),
        format!("{valid}{start}").into_bytes(),
        format!("{start}{valid}").into_bytes(),
    ] {
        assert_eq!(constructor_observation_from_capture(&bytes, false), None);
        assert_eq!(startup_fault_from_capture(&bytes, false), None);
    }
    assert_eq!(
        constructor_observation_from_capture(valid.as_bytes(), true),
        None
    );
}

#[test]
fn pids_host_bind_writer_invalid_indices_and_write_failure_do_not_retry() {
    struct Checked<'a> {
        calls: &'a std::cell::Cell<usize>,
        short: bool,
    }
    impl std::io::Write for Checked<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.calls.set(self.calls.get() + 1);
            assert!(bytes.len() <= 72);
            assert!(HOST_BIND_SITES.iter().any(|site| {
                bytes.starts_with(format!("DOCKERLENS_NATIVE_PIDS_BIND: s={site} e=").as_bytes())
            }));
            if self.short {
                Ok(1)
            } else {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            panic!("host BIND must not flush")
        }
    }
    let calls = std::cell::Cell::new(0);
    for index in 0..HOST_BIND_SITES.len() {
        for (tag, _) in HOST_BIND_EXCEPTIONS {
            let Some(valid) = ClosedBindSite::host(index, ClosedBindException::parse(tag).unwrap())
            else {
                continue;
            };
            for short in [false, true] {
                write_bind_site(
                    Checked {
                        calls: &calls,
                        short,
                    },
                    valid,
                );
            }
        }
    }
    let index = HOST_BIND_SITES
        .iter()
        .position(|site| *site == "w_gv_type")
        .unwrap();
    let bare = ClosedBindSite::host(index, ClosedBindException::Unclassified).unwrap();
    for (_, detail) in HOST_TYPE_DETAILS {
        for short in [false, true] {
            write_bind_site(
                Checked {
                    calls: &calls,
                    short,
                },
                bare.with_detail(*detail).unwrap(),
            );
        }
    }
    assert_eq!(calls.get(), 482);
    for invalid in [
        ClosedBindSite::Legacy(usize::MAX),
        ClosedBindSite::Host {
            site: usize::MAX,
            exception: ClosedBindException::Unclassified,
            detail: None,
        },
        ClosedBindSite::Host {
            site: 0,
            exception: ClosedBindException::DeclaredUnsupportedEvents,
            detail: None,
        },
    ] {
        write_bind_site(
            Checked {
                calls: &calls,
                short: false,
            },
            invalid,
        );
    }
    assert_eq!(calls.get(), 482);
}

#[test]
fn pids_bind_conflicts_taint_both_families_before_phase_selection() {
    let bind = "DOCKERLENS_NATIVE_PIDS_BIND: s=w_outer_cgroup\n";
    let start = "DOCKERLENS_NATIVE_PIDS_START: s=w_parent_uid k=guard\n";
    let expected = constructor_observation_from_capture(bind.as_bytes(), false).unwrap();
    assert_eq!(
        constructor_observation_from_capture(format!("{bind}{bind}").as_bytes(), false),
        Some(expected)
    );
    for bytes in [
        format!("{start}{bind}").into_bytes(),
        format!("{bind}{start}").into_bytes(),
        format!("{bind}DOCKERLENS_NATIVE_PIDS_START:\n").into_bytes(),
        format!("{start}DOCKERLENS_NATIVE_PIDS_BIND:\n").into_bytes(),
        format!("{bind}DOCKERLENS_NATIVE_PIDS_BIND: s=w_endpoint\n").into_bytes(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_outer_cgroup k=guard\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=s_outer_cgroup\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_PRIVATE_CANARY\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_outer_cgroup PRIVATE_CANARY\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_outer_cgroup\r\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_outer_cgroup\0\n".to_vec(),
        bind.trim_end().as_bytes().to_vec(),
        [bind.as_bytes(), &[b'x'; 1024], b"\n"].concat(),
    ] {
        assert_eq!(constructor_observation_from_capture(&bytes, false), None);
        // The legacy-only helper cannot accidentally ignore BIND taint either.
        assert_eq!(startup_fault_from_capture(&bytes, false), None);
    }
    assert_eq!(
        constructor_observation_from_capture(bind.as_bytes(), true),
        None
    );
}

#[test]
fn pids_bind_writer_never_flushes_or_retries_failed_or_short_writes() {
    struct Checked<'a> {
        calls: &'a std::cell::Cell<usize>,
        short: bool,
    }
    impl std::io::Write for Checked<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.calls.set(self.calls.get() + 1);
            assert!(bytes.len() <= 64);
            assert!(bytes.starts_with(b"DOCKERLENS_NATIVE_PIDS_BIND:"));
            if self.short {
                Ok(1)
            } else {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            panic!("BIND observation must not flush")
        }
    }
    let Some(CapturedConstructorObservation::Bind(site)) =
        constructor_observation_from_capture(b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_endpoint\n", false)
    else {
        panic!("literal BIND record must parse")
    };
    let calls = std::cell::Cell::new(0);
    write_bind_site(
        Checked {
            calls: &calls,
            short: false,
        },
        site,
    );
    assert_eq!(calls.get(), 1);
    write_bind_site(
        Checked {
            calls: &calls,
            short: true,
        },
        site,
    );
    assert_eq!(calls.get(), 2);
    write_bind_site(
        Checked {
            calls: &calls,
            short: false,
        },
        ClosedBindSite::Legacy(usize::MAX),
    );
    assert_eq!(calls.get(), 2);
}

#[test]
fn pids_bind_late_slot_and_closed_phase_pairs_stay_unobserved_elsewhere() {
    let slot = OnceLock::new();
    let snapshot = slot.get().copied();
    root_stderr_capture(
        std::io::Cursor::new(b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_endpoint\n"),
        &slot,
    );
    assert_eq!(snapshot, None);
    assert!(matches!(
        slot.get(),
        Some(CapturedConstructorObservation::Bind(_))
    ));
    for phase in [
        ConstructorIoPhase::Ready,
        ConstructorIoPhase::Bind,
        ConstructorIoPhase::Confirm,
    ] {
        for kind in [
            ConstructorIoKind::Reset,
            ConstructorIoKind::Eof,
            ConstructorIoKind::Other,
            ConstructorIoKind::NotConnected,
            ConstructorIoKind::BadDescriptor,
            ConstructorIoKind::InvalidArgument,
            ConstructorIoKind::PermissionDenied,
            ConstructorIoKind::Resource,
        ] {
            let io = ConstructorIoFault { phase, kind };
            assert_eq!(
                io.allows_bind_observation(),
                [("bind", "reset"), ("bind", "eof")].contains(&(phase.name(), kind.name()))
            );
            assert_eq!(
                io.allows_startup_observation(),
                [("ready", "reset"), ("ready", "eof")].contains(&(phase.name(), kind.name()))
            );
        }
    }
}

#[test]
fn pids_startup_records_have_closed_origins_kinds_and_literal_bounds() {
    for site in STARTUP_SITES {
        for kind in STARTUP_KINDS {
            let line = format!("DOCKERLENS_NATIVE_PIDS_START: s={site} k={kind}\n");
            assert!(line.is_ascii());
            assert!(line.len() <= 64);
            let fault = startup_fault_from_capture(line.as_bytes(), false).unwrap();
            assert_eq!(fault.parts(), Some((*site, *kind)));
        }
    }
    for (literal, expected) in [
        (
            b"DOCKERLENS_NATIVE_PIDS_START: s=w_parent_uid k=guard\n".as_slice(),
            ("w_parent_uid", "guard"),
        ),
        (
            b"DOCKERLENS_NATIVE_PIDS_START: s=s_mon_wait k=io\n".as_slice(),
            ("s_mon_wait", "io"),
        ),
        (
            b"DOCKERLENS_NATIVE_PIDS_START: s=w_kid_gate_read k=guard\n".as_slice(),
            ("w_kid_gate_read", "guard"),
        ),
    ] {
        assert_eq!(
            startup_fault_from_capture(literal, false).unwrap().parts(),
            Some(expected)
        );
    }
    assert_eq!(
        ClosedStartupFault {
            site: usize::MAX,
            kind: 0
        }
        .parts(),
        None
    );
    assert_eq!(
        ClosedStartupFault {
            site: 0,
            kind: usize::MAX
        }
        .parts(),
        None
    );
}

#[test]
fn pids_startup_capture_refuses_unknown_partial_overflow_and_cross_process_conflicts() {
    let first = "DOCKERLENS_NATIVE_PIDS_START: s=w_parent_uid k=guard\n";
    let second = "DOCKERLENS_NATIVE_PIDS_START: s=s_par_gate_send k=io\n";
    let gate = "DOCKERLENS_NATIVE_PIDS_START: s=w_kid_gate_read k=guard\n";
    let valid = startup_fault_from_capture(first.as_bytes(), false).unwrap();
    assert_eq!(
        startup_fault_from_capture(format!("{first}{first}").as_bytes(), false),
        Some(valid)
    );
    for bytes in [
        first.trim_end().as_bytes().to_vec(),
        format!("{first}DOCKERLENS_NATIVE_PIDS_START: s=w_parent_uid k=PRIVATE_CANARY\n").into_bytes(),
        b"DOCKERLENS_NATIVE_PIDS_START: s=w_PRIVATE_CANARY k=guard\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_START: s=s_parent_uid k=guard\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_START: s=w_mon_wait k=io\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_START: s=w_parent_uid k=guard\r\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_START: s=w_parent_uid k=guard\0\n".to_vec(),
        format!("{first}PRIVATE_CANARY\0\n").into_bytes(),
        format!("{first}{second}").into_bytes(),
        format!("{second}{first}").into_bytes(),
        format!("{second}{gate}").into_bytes(),
        format!("{gate}{second}").into_bytes(),
        b"DOCKERLENS_NATIVE_PIDS_START: s=s_peer_live k=io\nDOCKERLENS_NATIVE_PIDS_START: s=w_peer_live k=io\n".to_vec(),
        [first.as_bytes(), &[b'x'; 1024], b"\n"].concat(),
    ] {
        assert_eq!(startup_fault_from_capture(&bytes, false), None);
    }
    assert_eq!(startup_fault_from_capture(first.as_bytes(), true), None);
    assert_eq!(
        startup_fault_from_capture(b"private non-record stderr\n", false),
        None
    );
}

#[test]
fn pids_startup_reader_preserves_original_tuple_and_every_read() {
    struct Counted<'a> {
        bytes: std::io::Cursor<Vec<u8>>,
        calls: &'a std::cell::Cell<usize>,
    }
    impl Read for Counted<'_> {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            self.calls.set(self.calls.get() + 1);
            self.bytes.read(bytes)
        }
    }
    for bytes in [
        b"DOCKERLENS_NATIVE_PIDS_START: s=w_parent_uid k=guard\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_START: s=w_parent_uid k=guard".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_endpoint\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_endpoint".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_LOCATE: stage=discovery category=NoMatch\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_LOCATE: stage=discovery category=NoMatch".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_nodes e=declared_unsupported_events\n".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_gh_read e=ENOENT".to_vec(),
        b"DOCKERLENS_NATIVE_PIDS_START: s=w_parent_uid k=guard\nDOCKERLENS_NATIVE_PIDS_BIND: s=w_endpoint\n".to_vec(),
        vec![b'x'; 8193],
    ] {
        let original_calls = std::cell::Cell::new(0);
        let observed_calls = std::cell::Cell::new(0);
        let original = stream(
            Counted {
                bytes: std::io::Cursor::new(bytes.clone()),
                calls: &original_calls,
            },
            1024,
        );
        let slot = OnceLock::new();
        let observed = root_stderr_capture(
            Counted {
                bytes: std::io::Cursor::new(bytes),
                calls: &observed_calls,
            },
            &slot,
        );
        assert_eq!(observed, original);
        assert_eq!(observed_calls.get(), original_calls.get());
        assert_eq!(
            slot.get().copied(),
            root_observation_from_capture(&original.0, original.1)
        );
    }
}

#[test]
fn pids_startup_diagnostic_write_failure_preserves_failure_without_flush_or_retry() {
    struct RefusedWrite<'a>(&'a std::cell::Cell<usize>);
    impl std::io::Write for RefusedWrite<'_> {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            self.0.set(self.0.get() + 1);
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            panic!("startup diagnostics must not flush");
        }
    }
    let record = b"DOCKERLENS_NATIVE_PIDS_START: s=w_parent_uid k=guard\n";
    let fault = startup_fault_from_capture(record, false).unwrap();
    let calls = std::cell::Cell::new(0);
    write_startup_fault(RefusedWrite(&calls), fault);
    assert_eq!(calls.get(), 1);
    struct ShortWrite<'a>(&'a std::cell::Cell<usize>);
    impl std::io::Write for ShortWrite<'_> {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            self.0.set(self.0.get() + 1);
            Ok(1)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            panic!("startup diagnostics must not flush");
        }
    }
    write_startup_fault(ShortWrite(&calls), fault);
    assert_eq!(calls.get(), 2);
    let mut bytes = Vec::new();
    write_startup_fault(&mut bytes, fault);
    assert_eq!(bytes, record);
}

#[test]
fn pids_startup_no_eof_panic_and_late_publication_do_not_change_snapshot() {
    struct Incomplete {
        supplied: bool,
        panic: bool,
        bind: bool,
    }
    impl Read for Incomplete {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            if !self.supplied {
                self.supplied = true;
                let record: &[u8] = if self.bind {
                    b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_endpoint\n"
                } else {
                    b"DOCKERLENS_NATIVE_PIDS_START: s=w_parent_uid k=guard\n"
                };
                bytes[..record.len()].copy_from_slice(record);
                return Ok(record.len());
            }
            assert!(!self.panic, "synthetic reader panic before EOF");
            Err(std::io::ErrorKind::WouldBlock.into())
        }
    }
    for bind in [false, true] {
        for panic in [false, true] {
            let slot = OnceLock::new();
            let result = std::panic::catch_unwind(|| {
                root_stderr_capture(
                    Incomplete {
                        supplied: false,
                        panic,
                        bind,
                    },
                    &slot,
                )
            });
            assert!(result.is_err());
            assert_eq!(slot.get(), None);
        }
    }
    let slot = OnceLock::new();
    // This is the sole nonblocking failure snapshot. A later EOF publication
    // cannot retroactively become an observed failure or require another read.
    let snapshot = slot.get().copied();
    root_stderr_capture(
        std::io::Cursor::new(b"DOCKERLENS_NATIVE_PIDS_START: s=w_parent_uid k=guard\n"),
        &slot,
    );
    assert_eq!(snapshot, None);
    assert!(slot.get().is_some());
}

#[test]
fn pids_constructor_io_has_literal_closed_phases_kinds_and_bounds() {
    use rustix::io::Errno;
    let phases = [
        (ConstructorIoPhase::Ready, "ready"),
        (ConstructorIoPhase::Bind, "bind"),
        (ConstructorIoPhase::Confirm, "confirm"),
    ];
    let errors = [
        (Errno::CONNRESET, "reset"),
        (Errno::NOTCONN, "not_connected"),
        (Errno::BADF, "bad_descriptor"),
        (Errno::NOTSOCK, "bad_descriptor"),
        (Errno::INVAL, "invalid_argument"),
        (Errno::ACCESS, "permission_denied"),
        (Errno::PERM, "permission_denied"),
        (Errno::NOMEM, "resource"),
        (Errno::NOBUFS, "resource"),
        // Unrecognized errno is redacted, never rendered as a number or Debug.
        (Errno::IO, "other"),
        // Valid Linux boundary errno remains outside the named diagnostic kinds.
        (Errno::from_raw_os_error(4095), "other"),
    ];
    for (phase, expected_phase) in phases {
        for (error, expected_kind) in errors {
            let line = ConstructorIoFault {
                phase,
                kind: ConstructorIoKind::from_errno(error),
            }
            .diagnostic();
            assert_eq!(
                line,
                format!("DOCKERLENS_NATIVE_PIDS_IO: phase={expected_phase} kind={expected_kind}")
            );
            assert!(line.len() <= 64);
            assert!(line.is_ascii());
            assert!(!line.contains(['\n', '\r', '\0']));
        }
    }
}

#[test]
fn pids_constructor_io_latches_first_fatal_only_and_ignores_cleanup() {
    use rustix::io::Errno;
    let (owner, _peer) = UnixStream::pair().unwrap();
    let mut wire = RootWire::new(owner, Instant::now() + Duration::from_secs(50)).unwrap();
    assert_eq!(wire.latch_read_fault(Errno::CONNRESET), None);
    assert_eq!(wire.first_read_fault, None);
    wire.constructor_phase = Some(ConstructorIoPhase::Ready);
    for retry in [Errno::AGAIN, Errno::INTR] {
        assert_eq!(wire.latch_read_fault(retry), None);
        assert_eq!(wire.first_read_fault, None);
    }
    assert_eq!(wire.receive(&mut []), Err("pids-read"));
    assert_eq!(wire.first_read_fault, None);
    let first = ConstructorIoFault {
        phase: ConstructorIoPhase::Ready,
        kind: ConstructorIoKind::Reset,
    };
    assert_eq!(wire.latch_read_fault(Errno::CONNRESET), Some(first));
    wire.constructor_phase = Some(ConstructorIoPhase::Bind);
    assert_eq!(wire.latch_read_fault(Errno::ACCESS), None);
    wire.constructor_phase = Some(ConstructorIoPhase::Confirm);
    assert_eq!(wire.latch_read_fault(Errno::INVAL), None);
    wire.constructor_phase = None;
    wire.cleanup = true;
    assert_eq!(wire.latch_read_fault(Errno::BADF), None);
    assert_eq!(wire.first_read_fault, Some(first));
    // Even accidental phase activation during cleanup cannot create a detail.
    wire.first_read_fault = None;
    wire.constructor_phase = Some(ConstructorIoPhase::Confirm);
    assert_eq!(wire.latch_read_fault(Errno::BADF), None);
    assert_eq!(wire.first_read_fault, None);
    wire.cleanup = false;
    for phase in [ConstructorIoPhase::Bind, ConstructorIoPhase::Confirm] {
        wire.first_read_fault = None;
        wire.constructor_phase = Some(phase);
        assert_eq!(
            wire.latch_read_fault(Errno::NOTCONN),
            Some(ConstructorIoFault {
                phase,
                kind: ConstructorIoKind::NotConnected
            })
        );
    }
}

#[test]
fn pids_constructor_io_exact_eof_has_closed_phase_and_preserves_error() {
    for (phase, name) in [
        (ConstructorIoPhase::Ready, "ready"),
        (ConstructorIoPhase::Bind, "bind"),
        (ConstructorIoPhase::Confirm, "confirm"),
    ] {
        let (owner, peer) = UnixStream::pair().unwrap();
        let mut wire = RootWire::new(owner, Instant::now() + Duration::from_secs(50)).unwrap();
        wire.constructor_phase = Some(phase);
        drop(peer);
        assert_eq!(wire.exact(&mut [0; 8]), Err("pids-eof"));
        let fault = wire.first_read_fault.unwrap();
        assert_eq!(
            fault,
            ConstructorIoFault {
                phase,
                kind: ConstructorIoKind::Eof
            }
        );
        assert_eq!(
            fault.diagnostic(),
            format!("DOCKERLENS_NATIVE_PIDS_IO: phase={name} kind=eof")
        );
        assert!(fault.diagnostic().is_ascii());
        assert!(fault.diagnostic().len() <= 64);
        assert_eq!(wire.received, 0);
        assert_eq!(wire.captured, 0);
    }
}

#[test]
fn pids_constructor_io_partial_ready_and_frames_preserve_eof_and_byte_counts() {
    let (owner, mut peer) = UnixStream::pair().unwrap();
    let mut wire = RootWire::new(owner, Instant::now() + Duration::from_secs(50)).unwrap();
    wire.constructor_phase = Some(ConstructorIoPhase::Ready);
    std::io::Write::write_all(&mut peer, b"BFRE").unwrap();
    drop(peer);
    assert_eq!(wire.exact(&mut [0; 8]), Err("pids-eof"));
    assert_eq!(wire.received, 4);
    assert_eq!(wire.first_read_fault.unwrap().kind, ConstructorIoKind::Eof);
    // Partial length prefix and partial positive-length frame body. Neither
    // becomes a complete frame, a schema error or an invented recvmsg errno.
    for phase in [ConstructorIoPhase::Bind, ConstructorIoPhase::Confirm] {
        for bytes in [vec![0, 0], vec![0, 0, 0, 4, b'{', b'}']] {
            let (owner, mut peer) = UnixStream::pair().unwrap();
            let mut wire = RootWire::new(owner, Instant::now() + Duration::from_secs(50)).unwrap();
            wire.constructor_phase = Some(phase);
            std::io::Write::write_all(&mut peer, &bytes).unwrap();
            drop(peer);
            assert_eq!(wire.object(), Err("pids-eof"));
            assert_eq!(wire.received, bytes.len());
            assert_eq!(wire.captured, bytes.len());
            assert_eq!(wire.last_frame, 0);
            assert_eq!(
                wire.first_read_fault,
                Some(ConstructorIoFault {
                    phase,
                    kind: ConstructorIoKind::Eof
                })
            );
        }
    }
}

#[test]
fn pids_constructor_io_valid_frame_and_expected_terminal_eof_remain_silent() {
    let (owner, mut peer) = UnixStream::pair().unwrap();
    let mut wire = RootWire::new(owner, Instant::now() + Duration::from_secs(50)).unwrap();
    wire.constructor_phase = Some(ConstructorIoPhase::Confirm);
    std::io::Write::write_all(&mut peer, b"\0\0\0\x02{}").unwrap();
    drop(peer);
    assert_eq!(wire.object(), Ok(json!({})));
    assert_eq!(wire.first_read_fault, None);
    wire.constructor_phase = None;
    wire.cleanup = true;
    assert_eq!(wire.receive(&mut [0; 1]), Ok(0));
    assert_eq!(wire.first_read_fault, None);
    assert_eq!(wire.received, 6);
    assert_eq!(wire.captured, 6);
    // Even an active phase does not convert a direct, successful EOF receive
    // into an exact-read failure. The original finalize uses receive directly.
    wire.cleanup = false;
    wire.constructor_phase = Some(ConstructorIoPhase::Ready);
    assert_eq!(wire.receive(&mut [0; 1]), Ok(0));
    assert_eq!(wire.first_read_fault, None);
}

#[test]
fn pids_constructor_io_eof_inactive_cleanup_empty_and_invalid_frame_do_not_latch() {
    for (phase, cleanup) in [(None, false), (Some(ConstructorIoPhase::Ready), true)] {
        let (owner, peer) = UnixStream::pair().unwrap();
        let mut wire = RootWire::new(owner, Instant::now() + Duration::from_secs(50)).unwrap();
        wire.constructor_phase = phase;
        wire.cleanup = cleanup;
        drop(peer);
        assert_eq!(wire.exact(&mut [0; 1]), Err("pids-eof"));
        assert_eq!(wire.first_read_fault, None);
    }
    let (owner, mut peer) = UnixStream::pair().unwrap();
    let mut wire = RootWire::new(owner, Instant::now() + Duration::from_secs(50)).unwrap();
    wire.constructor_phase = Some(ConstructorIoPhase::Bind);
    assert_eq!(wire.exact(&mut []), Ok(()));
    assert_eq!(wire.receive(&mut []), Err("pids-read"));
    assert_eq!(wire.first_read_fault, None);
    std::io::Write::write_all(&mut peer, b"\0\0\0\0").unwrap();
    drop(peer);
    assert_eq!(wire.object(), Err("pids-frame"));
    assert_eq!(wire.first_read_fault, None);
    assert_eq!(wire.received, 4);
}

#[test]
fn pids_constructor_io_first_eof_and_first_errno_cannot_replace_each_other() {
    use rustix::io::Errno;
    let (owner, _peer) = UnixStream::pair().unwrap();
    let mut wire = RootWire::new(owner, Instant::now() + Duration::from_secs(50)).unwrap();
    wire.constructor_phase = Some(ConstructorIoPhase::Ready);
    for retry in [Errno::AGAIN, Errno::INTR] {
        assert_eq!(wire.latch_read_fault(retry), None);
    }
    let eof = ConstructorIoFault {
        phase: ConstructorIoPhase::Ready,
        kind: ConstructorIoKind::Eof,
    };
    assert_eq!(wire.latch_eof_fault(), Some(eof));
    assert_eq!(wire.latch_read_fault(Errno::CONNRESET), None);
    wire.constructor_phase = Some(ConstructorIoPhase::Bind);
    assert_eq!(wire.latch_eof_fault(), None);
    wire.cleanup = true;
    assert_eq!(wire.latch_eof_fault(), None);
    assert_eq!(wire.first_read_fault, Some(eof));
    wire.cleanup = false;
    wire.first_read_fault = None;
    let reset = wire.latch_read_fault(Errno::CONNRESET).unwrap();
    assert_eq!(wire.latch_eof_fault(), None);
    assert_eq!(wire.first_read_fault, Some(reset));
}

#[test]
fn pids_constructor_startup_context_is_only_ready_reset_or_ready_eof() {
    for phase in [
        ConstructorIoPhase::Ready,
        ConstructorIoPhase::Bind,
        ConstructorIoPhase::Confirm,
    ] {
        for kind in [
            ConstructorIoKind::Reset,
            ConstructorIoKind::Eof,
            ConstructorIoKind::NotConnected,
            ConstructorIoKind::BadDescriptor,
            ConstructorIoKind::InvalidArgument,
            ConstructorIoKind::PermissionDenied,
            ConstructorIoKind::Resource,
            ConstructorIoKind::Other,
        ] {
            let eligible = ConstructorIoFault { phase, kind }.allows_startup_observation();
            assert_eq!(
                eligible,
                [("ready", "reset"), ("ready", "eof")].contains(&(phase.name(), kind.name()))
            );
        }
    }
}

#[test]
fn pids_constructor_refusal_preserves_only_explicit_static_codes() {
    // Independent literal expectations include prebuild, outer, resource,
    // supervisor and protocol refusals reachable before producer.measure.
    for code in [
        "pids-ancillary",
        "pids-artifact",
        "pids-artifact-source",
        "pids-bootstrap",
        "pids-budget",
        "pids-build-tools",
        "pids-build-tools-raw",
        "pids-capture",
        "pids-cgroup-namespace",
        "pids-child-custody",
        "pids-clock",
        "pids-deadline",
        "pids-eof",
        "pids-frame",
        "pids-frames",
        "pids-input",
        "pids-integer",
        "pids-json",
        "pids-nonce",
        "pids-outer",
        "pids-outer-changed",
        "pids-proc",
        "pids-read",
        "pids-reservation",
        "pids-schema",
        "pids-sequence",
        "pids-shutdown",
        "pids-socket",
        "pids-source-budget",
        "pids-status",
        "pids-supervisor",
        "pids-write",
    ] {
        assert_eq!(pids_constructor_refusal_code(code), code);
        let line = pids_constructor_refusal_diagnostic(code);
        assert_eq!(
            line,
            format!("DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL: code={code}")
        );
        assert!(line.len() <= 64);
        assert_eq!(line.lines().count(), 1);
        assert!(line.is_ascii());
    }
}

#[test]
fn pids_constructor_refusal_redacts_every_unknown_input_to_one_bounded_line() {
    let expected = "DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL: code=unclassified";
    for input in [
        "".to_owned(),
        "unrecognized setup error".to_owned(),
        "/tmp/private-owner/socket/docker.sock".to_owned(),
        "source-token=eyJhbGciOiJIUzI1NiJ9.private-signature".to_owned(),
        "private run 123e4567-e89b-12d3-a456-426614174000".to_owned(),
        "io.dockerlens.native-run=protected-owner".to_owned(),
        "pids-secret-protected-owner".to_owned(),
        "pids-version".to_owned(),
        "pids-outer-private-value".to_owned(),
        "pids-outer\nDOCKERLENS_NATIVE_CHECK: pids_evidence".to_owned(),
        "pids-outer\r\nprivate value".to_owned(),
        "pids-outer\0private value".to_owned(),
        "\u{1b}[31mpids-outer\u{1b}[0m".to_owned(),
        "pids-outer ".to_owned(),
        "pids-secret-".repeat(65536),
        "保護された値".to_owned(),
    ] {
        assert_eq!(pids_constructor_refusal_code(&input), "unclassified");
        let line = pids_constructor_refusal_diagnostic(&input);
        assert_eq!(line, expected);
        assert!(line.len() <= 64);
        assert_eq!(line.lines().count(), 1);
        assert!(!line.contains(['\n', '\r', '\0', '\u{1b}']));
    }
}

#[test]
fn pids_constructor_refusal_registry_refuses_malformed_or_widened_schema() {
    let registry = include_str!("native_pids_setup_refusals.txt");
    assert!(pids_constructor_refusal_registry_valid(registry));
    for changed in [
        registry.trim_end().to_owned(),
        registry.replace('\n', "\r\n"),
        registry.replace("pids-write", "pids-status"),
        registry.replace("pids-write", "pids-secret-xxxxxxxxxx"),
        registry.replace("pids-write", "pids--write"),
        registry.replace("pids-write", "pids-write-"),
        registry.replace("pids-write", "pids-WRITE"),
        registry.replace("pids-write", "pids-writé"),
        format!("{registry}pids-z\n"),
        registry.lines().rev().collect::<Vec<_>>().join("\n") + "\n",
    ] {
        assert!(!pids_constructor_refusal_registry_valid(&changed));
    }
}

#[test]
fn pids_constructor_refusal_keeps_the_original_failure() {
    for error in ["pids-cgroup-namespace", "private setup failure"] {
        let failure = std::panic::catch_unwind(|| pids_constructor_refused(error));
        let payload = failure.expect_err("a diagnostic must not turn setup failure into success");
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"private native PIDs setup refused")
        );
    }
}

#[test]
fn pids_outer_owner_state_accepts_canonical_outer_without_inner_label() {
    // Literal fixture facts come from the native coordinator's outer role,
    // independently of the constants and inner-label constructors above.
    let mut outer = json!({
        "Id": "a".repeat(64),
        "State": {"Running": true, "Restarting": false, "Paused": false},
        "RestartCount": 0,
        "Config": {"Labels": {"io.dockerlens.native-run": "outer-owner-fixture"}}
    });
    let id = "a".repeat(64);
    assert_eq!(
        validate_outer_owner_state(&outer, &id, "outer-owner-fixture"),
        Ok(())
    );
    // An unrelated inner-role label must neither be required nor substitute
    // for the canonical outer ownership binding.
    outer["Config"]["Labels"]["io.dockerlens.native-pids"] = json!("different-inner-owner");
    assert_eq!(
        validate_outer_owner_state(&outer, &id, "outer-owner-fixture"),
        Ok(())
    );
}

#[test]
fn pids_outer_owner_state_refuses_wrong_role_key_and_value() {
    let id = "b".repeat(64);
    let outer = json!({
        "Id": id,
        "State": {"Running": true, "Restarting": false, "Paused": false},
        "RestartCount": 0,
        "Config": {"Labels": {"io.dockerlens.native-run": "outer-owner-fixture"}}
    });
    for labels in [
        json!({"io.dockerlens.native-pids": "outer-owner-fixture"}),
        json!({"io.dockerlens.native-pids-slot": "outer-owner-fixture"}),
        json!({"io.dockerlens.native-run-other": "outer-owner-fixture"}),
        json!({"io.dockerlens.native-run": "other-owner", "io.dockerlens.native-pids": "outer-owner-fixture"}),
        json!({"io.dockerlens.native-run": null}),
        json!({"io.dockerlens.native-run": true}),
        json!({}),
        Value::Null,
    ] {
        let mut changed = outer.clone();
        changed["Config"]["Labels"] = labels;
        assert_eq!(
            validate_outer_owner_state(&changed, &id, "outer-owner-fixture"),
            Err("pids-outer")
        );
    }
}

#[test]
fn pids_outer_owner_state_preserves_exact_cid_running_and_restart_guards() {
    let id = "c".repeat(64);
    let outer = json!({
        "Id": id,
        "State": {"Running": true, "Restarting": false, "Paused": false},
        "RestartCount": 0,
        "Config": {"Labels": {"io.dockerlens.native-run": "outer-owner-fixture"}}
    });
    assert_eq!(
        validate_outer_owner_state(&outer, &id, "outer-owner-fixture"),
        Ok(())
    );
    for (pointer, replacement) in [
        ("/Id", json!("d".repeat(64))),
        ("/Id", Value::Null),
        ("/State/Running", json!(false)),
        ("/State/Running", json!("true")),
        ("/State/Restarting", json!(true)),
        ("/State/Paused", json!(true)),
        ("/RestartCount", json!(1)),
        ("/RestartCount", json!(-1)),
        ("/RestartCount", json!(false)),
        ("/RestartCount", Value::Null),
    ] {
        let mut changed = outer.clone();
        *changed.pointer_mut(pointer).unwrap() = replacement;
        assert_eq!(
            validate_outer_owner_state(&changed, &id, "outer-owner-fixture"),
            Err("pids-outer")
        );
    }
}

#[test]
fn pids_outer_snapshot_keeps_namespace_identity_and_proc_order() {
    let id = "a".repeat(64);
    let owner = "outer-owner-fixture";
    let projection = json!({"bound": true});
    let mut raw = json!({
        "Id": id,
        "Config": {"Labels": {"io.dockerlens.native-run": owner}},
        "State": {
            "Pid": 17, "StartedAt": "2026-11-01T00:00:00Z",
            "Running": true, "Restarting": false, "Paused": false
        },
        "RestartCount": 0
    });
    for (backend, field, crossed) in [
        (
            SourceOuterBackend::Docker,
            "CgroupnsMode",
            SourceOuterBackend::Podman,
        ),
        (
            SourceOuterBackend::Podman,
            "CgroupMode",
            SourceOuterBackend::Docker,
        ),
    ] {
        raw["HostConfig"] = json!({(field): "private"});
        let observe = |selected, raw, read_start: fn(u32) -> PidsResult<u64>| {
            OuterIdentity::from_snapshot(
                selected,
                projection.clone(),
                raw,
                id.clone(),
                owner,
                read_start,
            )
        };
        let identity = observe(backend, &raw, |pid| {
            assert_eq!(pid, 17);
            Ok(234)
        })
        .unwrap();
        assert_eq!(
            identity.private_value(),
            json!({
                "context": projection, "id": id, "pid": 17, "start_ticks": 234,
                "runtime_started_at": "2026-11-01T00:00:00Z", "restart_count": 0,
                "cgroup_namespace_mode": "private"
            })
        );
        assert_eq!(
            observe(crossed, &raw, |_| panic!("namespace must precede proc")),
            Err("pids-cgroup-namespace")
        );
        assert_eq!(
            observe(backend, &raw, |_| Err("pids-proc")),
            Err("pids-proc")
        );
        let mut wrong_owner = raw.clone();
        wrong_owner["Config"]["Labels"]["io.dockerlens.native-run"] = json!("other-owner");
        assert_eq!(
            observe(backend, &wrong_owner, |_| panic!(
                "ownership must precede proc"
            )),
            Err("pids-outer")
        );
    }
}

#[test]
fn pids_proc_start_is_kernel_tick_identity_not_runtime_wall_clock() {
    let mut fields = vec!["1"; 20];
    fields[0] = "S";
    fields[19] = "12345";
    let bytes = format!("345 (a ) complicated comm) {}\n", fields.join(" "));
    assert_eq!(proc_start(bytes.as_bytes(), 345), Ok(12345));
    assert!(proc_start(bytes.as_bytes(), 346).is_err());
    fields[0] = "Z";
    assert!(proc_start(format!("345 (x) {}", fields.join(" ")).as_bytes(), 345).is_err());
    assert!(proc_start(b"2026-10-25T22:00:00Z", 345).is_err());
}

fn authored_case(slot: &str) -> (Vec<Value>, Vec<Value>) {
    // Hermetic independent expectations, not native observations. Large reader
    // IDs and a three-row hierarchy exercise coordinate and counter semantics.
    let nonce = "0123456789abcdef0123456789abcdef";
    let finite = slot.ends_with("16");
    let count = if finite { 15 } else { 32 };
    let identity = json!({"schema":"dockerlens-pids-worker-v1","case":slot,"nonce":nonce,"phase":"identity","pid":1,"threads":1,
        "rlimit_nproc_soft":32768,"rlimit_nproc_hard":32768,"kernel_sysname":"Linux","kernel_release":"6.17.0-fixture","kernel_version":"#1 independent authored expectation","kernel_machine":"x86_64"});
    let mut events = vec![identity];
    for (position, phase) in [
        "baseline",
        "attempt",
        if finite {
            "hold-failure"
        } else {
            "hold-control"
        },
        "release",
        "reuse",
        "finished",
    ]
    .iter()
    .enumerate()
    {
        let children: Vec<_> = if position == 1 || position == 2 {
            (2..=count + 1).collect()
        } else {
            vec![]
        };
        events.push(json!({"schema":"dockerlens-pids-worker-v1","case":slot,"nonce":nonce,"phase":phase,"pid":1,"threads":1,
            "child_count":children.len(),"children":children,"fork_return":if position == 2 && finite {json!(-1)} else if position == 4 {json!(99)} else {Value::Null},
            "errno":if position == 2 && finite {json!(libc::EAGAIN)} else if position == 4 {json!(0)} else {Value::Null},"eagain":libc::EAGAIN}));
    }
    let maximum = if finite {
        json!(16)
    } else if slot.ends_with("64") {
        json!(64)
    } else {
        json!("max")
    };
    let mut samples = Vec::new();
    for phase in 0..4 {
        let held = phase == 1 || phase == 2;
        let tasks: Vec<_> = if held {
            (1..=count + 1).collect()
        } else {
            vec![1]
        };
        let reader: Vec<_> = tasks
            .iter()
            .map(|pid| json!([45000 + pid, 9_000_000 + pid]))
            .collect();
        let coordinates: Vec<_> = tasks
            .iter()
            .map(|pid| {
                json!([
                    45000 + pid,
                    [45000 + pid, 1000 + pid, pid],
                    [45000 + pid, 1000 + pid, pid]
                ])
            })
            .collect();
        let event = u64::from(finite && phase >= 2);
        let rows: Vec<_> = (0..3).map(|index| {
            let current = if index == 0 {tasks.len() as u64} else {100+tasks.len() as u64};
            let local = if index == 0 {event} else {0};
            json!({"identity":[28,1001+index,77],"cgroup_type":"domain","maximum":if index == 0 {maximum.clone()} else if index == 1 {json!(512)} else {json!("max")},
                "current":current,"current_samples":[current,current],"events_max":event,"events_samples":[event,event],"events_local_max":local,"events_local_samples":[local,local]})
        }).collect();
        samples.push(json!({"maximum":maximum,"cgroup_type":"domain","current":tasks.len(),"events_max":event,"tasks":reader,"task_namespace_ids":coordinates,
            "attribution":{"event_semantics":"hierarchical_with_local_enforcer","candidate_membership":"typed_procs_local_membership_v1","pids_localevents":false,"complete_chain":true,"outer_index":1,
                "reader_cgroup_namespace":[5,4026531835_u64],"hierarchy_root":{"identity":[28,2,77],"pids_max_present":false,"cgroup_type_present":false,
                "cgroup_events_present":false,"available_pids":true,"mount_root_is_slash":true,"qualification":"root_exempt"},"controllers":rows},
            "globals":{"threads_max":100000,"pid_max":4194304,"total_tasks":700,"total_tasks_samples":[700,700],"sched_policy":0,"nproc_soft":32768,"nproc_hard":32768,
                "kernel_release":"6.17.0-fixture","kernel_version":"#1 independent authored expectation","kernel_machine":"x86_64"}}));
    }
    (events, samples)
}

// Authored literals exercise the independent reader, never a native provider.
fn authored_typed_case(slot: &str, kinds: &[&str], outer: usize) -> (Vec<Value>, Vec<Value>) {
    let (events, mut samples) = authored_case(slot);
    for sample in &mut samples {
        sample["cgroup_type"] = json!(kinds[0]);
        let rows = sample["attribution"]["controllers"].as_array_mut().unwrap();
        rows.truncate(kinds.len());
        for (index, (row, kind)) in rows.iter_mut().zip(kinds).enumerate() {
            row["cgroup_type"] = json!(kind);
            if index != 0 {
                row["maximum"] = if index == outer {
                    json!(512)
                } else {
                    json!("max")
                };
            }
        }
        sample["attribution"]["outer_index"] = json!(outer);
    }
    (events, samples)
}

fn authored_measurement_cases() -> Vec<Value> {
    SLOTS
        .iter()
        .enumerate()
        .map(|(index, slot)| {
            let (events, mut samples) = authored_case(slot);
            for sample in &mut samples {
                sample["attribution"]["controllers"][0]["identity"] = json!([28, 2000 + index, 77]);
            }
            let mut case =
                validate_case(slot, "0123456789abcdef0123456789abcdef", &events, &samples).unwrap();
            case["definition"] = json!({"authored": true});
            case
        })
        .collect()
}

#[test]
fn pids_v2_proof_is_separate_from_v1_wire_protocols() {
    assert_eq!(VERSION, 1);
    assert_eq!(PROOF_VERSION, 2);
    assert_eq!(PROOF_CONTRACT, "pids-v2");
    assert_eq!(PROOF_FILENAME, "pids-v2.json");
    assert_eq!(CANDIDATE_MEMBERSHIP, "typed_procs_local_membership_v1");
}

#[test]
fn pids_typed_reader_accepts_childless_d_r_t_and_actual_root_child() {
    for (kinds, outer) in [
        (vec!["domain", "domain", "domain"], 1),
        (vec!["domain threaded", "domain", "domain"], 1),
        (vec!["threaded", "domain threaded", "domain"], 1),
        // The final non-root R is directly below the qualified genuine root.
        (vec!["threaded", "domain threaded"], 1),
        (vec!["threaded", "threaded", "domain threaded"], 2),
    ] {
        for slot in SLOTS {
            let (events, samples) = authored_typed_case(slot, &kinds, outer);
            assert!(
                validate_case(slot, "0123456789abcdef0123456789abcdef", &events, &samples).is_ok()
            );
        }
    }
}

#[test]
fn pids_typed_reader_requires_closed_canonical_measurement_fields() {
    let nonce = "0123456789abcdef0123456789abcdef";
    let (events, samples) = authored_case("cli16");
    for pointer in [
        "/cgroup_type",
        "/attribution/candidate_membership",
        "/attribution/controllers/0/cgroup_type",
        "/attribution/controllers/1/cgroup_type",
        "/attribution/controllers/2/cgroup_type",
    ] {
        for replacement in [
            Value::Null,
            json!(1),
            json!(true),
            json!([]),
            json!({}),
            json!("domain\n"),
            json!("Domain"),
            json!("domain invalid"),
            json!("pids-v1"),
        ] {
            let mut changed = samples.clone();
            *changed[0].pointer_mut(pointer).unwrap() = replacement;
            assert!(
                validate_case("cli16", nonce, &events, &changed).is_err(),
                "{pointer}"
            );
        }
        let mut changed = samples.clone();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        changed[0]
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(key);
        assert!(
            validate_case("cli16", nonce, &events, &changed).is_err(),
            "{pointer}"
        );
    }
    for pointer in [
        "",
        "/attribution",
        "/attribution/controllers/0",
        "/attribution/hierarchy_root",
    ] {
        let mut changed = samples.clone();
        changed[0]
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("role".into(), json!("root"));
        assert!(validate_case("cli16", nonce, &events, &changed).is_err());
    }
    // A valid canonical value in the wrong field is still refused.
    let mut changed = samples.clone();
    changed[0]["attribution"]["candidate_membership"] = json!("domain");
    assert!(validate_case("cli16", nonce, &events, &changed).is_err());
    changed = samples.clone();
    changed[0]["cgroup_type"] = json!("domain threaded");
    assert!(validate_case("cli16", nonce, &events, &changed).is_err());
    // Partial legacy/current mixing is refused even when three phases are v2.
    changed = samples.clone();
    changed[2].as_object_mut().unwrap().remove("cgroup_type");
    assert!(validate_case("cli16", nonce, &events, &changed).is_err());
}

#[test]
fn pids_typed_reader_rejects_prohibited_edges_outer_t_and_type_drift() {
    let nonce = "0123456789abcdef0123456789abcdef";
    // Every prohibited parent→child pair, including hidden-prefix attempts to
    // reuse the genuine-root exception for a non-root controller row.
    for kinds in [
        vec!["threaded", "domain", "domain"],
        vec!["domain", "domain threaded", "domain"],
        vec!["domain threaded", "domain threaded", "domain"],
        vec!["domain", "domain", "threaded"],
        vec!["threaded", "domain threaded", "threaded"],
        vec!["domain", "domain", "domain threaded"],
        vec!["threaded", "threaded", "domain threaded"],
    ] {
        let (events, samples) = authored_typed_case("cli16", &kinds, 1);
        assert!(validate_case("cli16", nonce, &events, &samples).is_err());
    }
    let (events, mut samples) = authored_case("cli16");
    // D→R leaf is valid in isolation but cannot change during measurements.
    samples[2]["cgroup_type"] = json!("domain threaded");
    samples[2]["attribution"]["controllers"][0]["cgroup_type"] = json!("domain threaded");
    assert!(validate_case("cli16", nonce, &events, &samples).is_err());
    let (events, mut samples) = authored_case("cli16");
    samples[2]["attribution"]["hierarchy_root"]["identity"] = json!([28, 99, 77]);
    assert!(validate_case("cli16", nonce, &events, &samples).is_err());
}

#[test]
fn pids_threaded_reader_retains_task_enforcer_and_headroom_requirements() {
    let nonce = "0123456789abcdef0123456789abcdef";
    let (events, samples) =
        authored_typed_case("cli16", &["threaded", "domain threaded", "domain"], 1);
    for (pointer, replacement, refusal) in [
        (
            "/attribution/controllers/0/events_local_max",
            json!(0),
            "pids-enforcer",
        ),
        (
            "/attribution/controllers/1/events_local_max",
            json!(1),
            "pids-enforcer",
        ),
        (
            "/attribution/controllers/1/current",
            json!(512),
            "pids-headroom",
        ),
        ("/globals/threads_max", json!(700), "pids-global-headroom"),
        ("/task_namespace_ids/0/2/2", json!(2), "pids-tasks"),
        (
            "/attribution/hierarchy_root/mount_root_is_slash",
            json!(false),
            "pids-hierarchy-root",
        ),
        (
            "/attribution/hierarchy_root/cgroup_type_present",
            json!(true),
            "pids-hierarchy-root",
        ),
    ] {
        let mut changed = samples.clone();
        *changed[2].pointer_mut(pointer).unwrap() = replacement.clone();
        // Keep each endpoint pair internally valid so the actual attribution
        // or headroom predicate, rather than a malformed pair, must refuse.
        let pair = if pointer.ends_with("events_local_max") {
            Some(pointer.replace("events_local_max", "events_local_samples"))
        } else if pointer.ends_with("/current") {
            Some(pointer.replace("/current", "/current_samples"))
        } else {
            None
        };
        if let Some(pair) = pair {
            *changed[2].pointer_mut(&pair).unwrap() = json!([replacement, replacement]);
        }
        assert_eq!(
            validate_case("cli16", nonce, &events, &changed),
            Err(refusal)
        );
    }
    for (pointer, replacement, refusal) in [
        ("/threads", json!(2), "pids-worker"),
        ("/errno", json!(libc::ENOMEM), "pids-fork-effect"),
        ("/fork_return", json!(0), "pids-fork-effect"),
    ] {
        let mut changed = events.clone();
        *changed[3].pointer_mut(pointer).unwrap() = replacement;
        assert_eq!(
            validate_case("cli16", nonce, &changed, &samples),
            Err(refusal)
        );
    }
}

#[test]
fn pids_all_measurements_accept_coherent_r_and_t_leaves() {
    let nonce = "0123456789abcdef0123456789abcdef";
    for (leaf, outer) in [
        ("domain threaded", "domain"),
        ("threaded", "domain threaded"),
    ] {
        let mut cases = authored_measurement_cases();
        for case in &mut cases {
            for sample in case["source_samples"].as_array_mut().unwrap() {
                sample["cgroup_type"] = json!(leaf);
                sample["attribution"]["controllers"][0]["cgroup_type"] = json!(leaf);
                sample["attribution"]["controllers"][1]["cgroup_type"] = json!(outer);
            }
        }
        assert_eq!(validate_measurement_cases(&cases, nonce), Ok(()));
    }
}

#[test]
fn pids_all_measurements_bind_shared_types_parents_root_outer_and_namespace() {
    let nonce = "0123456789abcdef0123456789abcdef";
    let cases = authored_measurement_cases();
    assert_eq!(validate_measurement_cases(&cases, nonce), Ok(()));
    for (pointer, replacement) in [
        ("/attribution/hierarchy_root/identity", json!([28, 99, 77])),
        ("/attribution/reader_cgroup_namespace", json!([5, 99])),
        ("/attribution/controllers/1/identity", json!([28, 99, 77])),
        ("/attribution/controllers/2/identity", json!([28, 99, 77])),
        ("/attribution/controllers/0/identity", json!([28, 2000, 77])),
    ] {
        let mut changed = cases.clone();
        for sample in changed[1]["source_samples"].as_array_mut().unwrap() {
            *sample.pointer_mut(pointer).unwrap() = replacement.clone();
        }
        // Every individual case remains valid; global custody must refuse.
        let events = changed[1]["worker_events"].as_array().unwrap();
        let samples = changed[1]["source_samples"].as_array().unwrap();
        assert!(validate_case("cli64", nonce, events, samples).is_ok());
        assert!(
            validate_measurement_cases(&changed, nonce).is_err(),
            "{pointer}"
        );
    }
    let mut changed = cases.clone();
    for sample in changed[1]["source_samples"].as_array_mut().unwrap() {
        sample["cgroup_type"] = json!("threaded");
        sample["attribution"]["controllers"][0]["cgroup_type"] = json!("threaded");
        sample["attribution"]["controllers"][1]["cgroup_type"] = json!("domain threaded");
    }
    assert!(
        validate_case(
            "cli64",
            nonce,
            changed[1]["worker_events"].as_array().unwrap(),
            changed[1]["source_samples"].as_array().unwrap()
        )
        .is_ok()
    );
    assert!(validate_measurement_cases(&changed, nonce).is_err());
    let mut changed = cases.clone();
    changed.swap(0, 1);
    assert!(validate_measurement_cases(&changed, nonce).is_err());
    assert!(validate_measurement_cases(&cases[..5], nonce).is_err());
}

#[test]
fn pids_all_measurements_reject_worker_leaf_reused_as_an_ancestor() {
    let nonce = "0123456789abcdef0123456789abcdef";
    let mut cases = authored_measurement_cases();
    // cli64's actual leaf has D kind and outer512 as parent. Use the same
    // identity, kind, maximum and parent as an intermediate in cli_unlimited;
    // all per-case predicates and global identity relations still agree.
    let intermediate = cases[1]["source_samples"][0]["attribution"]["controllers"][0].clone();
    for sample in cases[2]["source_samples"].as_array_mut().unwrap() {
        sample["attribution"]["controllers"]
            .as_array_mut()
            .unwrap()
            .insert(1, intermediate.clone());
        sample["attribution"]["outer_index"] = json!(2);
    }
    assert!(
        validate_case(
            "cli_unlimited",
            nonce,
            cases[2]["worker_events"].as_array().unwrap(),
            cases[2]["source_samples"].as_array().unwrap()
        )
        .is_ok()
    );
    assert_eq!(
        validate_measurement_cases(&cases, nonce),
        Err("pids-childless-leaves")
    );
}

#[test]
fn pids_all_measurements_allow_different_depths_and_outer_indices() {
    let nonce = "0123456789abcdef0123456789abcdef";
    let mut cases = authored_measurement_cases();
    for sample in cases[1]["source_samples"].as_array_mut().unwrap() {
        let mut intermediate = sample["attribution"]["controllers"][2].clone();
        intermediate["identity"] = json!([28, 3000, 77]);
        sample["attribution"]["controllers"]
            .as_array_mut()
            .unwrap()
            .insert(1, intermediate);
        sample["attribution"]["outer_index"] = json!(2);
    }
    assert_eq!(validate_measurement_cases(&cases, nonce), Ok(()));
}

#[test]
fn pids_sample_wire_round_trip_preserves_effect_proof_for_all_slots() {
    const NONCE: &str = "0123456789abcdef0123456789abcdef";
    for slot in SLOTS {
        let (events, samples) = authored_case(slot);
        let mut decoded = Vec::new();
        for sample in &samples {
            let mut packed = sample.clone();
            packed.as_object_mut().unwrap().remove("task_namespace_ids");
            packed["tasks"] = Value::Array(
                sample["tasks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .zip(sample["task_namespace_ids"].as_array().unwrap())
                    .map(|(task, ids)| json!([task[1], ids[1]]))
                    .collect(),
            );
            packed["attribution"]["controllers"] = Value::Array(
                sample["attribution"]["controllers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| {
                        json!([
                            row["identity"],
                            row["cgroup_type"],
                            row["maximum"],
                            row["current"],
                            row["events_max"],
                            row["events_local_max"],
                            row["current_samples"],
                            row["events_samples"],
                            row["events_local_samples"]
                        ])
                    })
                    .collect(),
            );

            let (mut writer, reader) = UnixStream::pair().unwrap();
            let wire = json!({"version":1,"sequence":1,"op":"Sample","sample":packed});
            let body = serde_json::to_vec(&wire).unwrap();
            std::io::Write::write_all(&mut writer, &(body.len() as u32).to_be_bytes()).unwrap();
            std::io::Write::write_all(&mut writer, &body).unwrap();
            let mut root =
                RootWire::new(reader, Instant::now() + Duration::from_secs(180)).unwrap();
            let mut reply = root.object().unwrap();
            decoded.push(decode_sample_reply(reply["sample"].take()).unwrap());
        }
        assert_eq!(decoded, samples);
        let expected = validate_case(slot, NONCE, &events, &samples).unwrap();
        assert_eq!(validate_case(slot, NONCE, &events, &decoded), Ok(expected));
    }
}

#[test]
fn pids_effect_reader_requires_owned_fork_local_enforcer_and_higher_controls() {
    for slot in SLOTS {
        let (events, samples) = authored_case(slot);
        assert!(validate_case(slot, "0123456789abcdef0123456789abcdef", &events, &samples).is_ok());
    }
    let (events, samples) = authored_case("cli16");
    for field in ["events_max", "events_local_max"] {
        let mut altered = samples.clone();
        altered[2]["attribution"]["controllers"][0][field] = json!(0);
        assert!(
            validate_case(
                "cli16",
                "0123456789abcdef0123456789abcdef",
                &events,
                &altered
            )
            .is_err()
        );
    }
    let mut changed = events.clone();
    changed[3]["errno"] = json!(libc::ENOMEM);
    assert!(
        validate_case(
            "cli16",
            "0123456789abcdef0123456789abcdef",
            &changed,
            &samples
        )
        .is_err()
    );
    let mut changed = samples.clone();
    changed[2]["attribution"]["controllers"][1]["events_local_max"] = json!(1);
    changed[2]["attribution"]["controllers"][1]["events_local_samples"] = json!([1, 1]);
    assert!(
        validate_case(
            "cli16",
            "0123456789abcdef0123456789abcdef",
            &events,
            &changed
        )
        .is_err()
    );
}

#[test]
fn pids_effect_reader_preserves_endpoint_pairs_without_claiming_a_global_freeze() {
    let (events, mut samples) = authored_case("cli16");
    samples[1]["globals"]["total_tasks_samples"] = json!([701, 703]);
    samples[1]["globals"]["total_tasks"] = json!(703);
    samples[1]["attribution"]["controllers"][1]["current_samples"] = json!([118, 120]);
    samples[1]["attribution"]["controllers"][1]["current"] = json!(120);
    assert!(
        validate_case(
            "cli16",
            "0123456789abcdef0123456789abcdef",
            &events,
            &samples
        )
        .is_ok()
    );
    samples[1]["globals"]["total_tasks"] = json!(701);
    assert!(
        validate_case(
            "cli16",
            "0123456789abcdef0123456789abcdef",
            &events,
            &samples
        )
        .is_err()
    );
}

#[test]
fn pids_effect_reader_rejects_missing_root_exemption_foreign_tasks_and_kernel_mismatch() {
    let (events, samples) = authored_case("rendered16");
    for position in 0..4 {
        let mut changed = samples.clone();
        changed[position]["attribution"]["complete_chain"] = json!(false);
        assert!(
            validate_case(
                "rendered16",
                "0123456789abcdef0123456789abcdef",
                &events,
                &changed
            )
            .is_err()
        );
        let mut changed = samples.clone();
        changed[position]["globals"]["kernel_version"] = json!("other-kernel");
        assert!(
            validate_case(
                "rendered16",
                "0123456789abcdef0123456789abcdef",
                &events,
                &changed
            )
            .is_err()
        );
    }
    let mut changed = samples.clone();
    changed[1]["task_namespace_ids"][1][1][2] = json!(999);
    assert!(
        validate_case(
            "rendered16",
            "0123456789abcdef0123456789abcdef",
            &events,
            &changed
        )
        .is_err()
    );
}

#[test]
fn pids_root_source_command_fixes_privilege_and_absolute_isolated_interpreter() {
    let command = root_source_command(123456789);
    assert_eq!(command.get_program(), "/usr/bin/sudo");
    let arguments: Vec<_> = command.get_args().collect();
    assert_eq!(arguments.len(), 6);
    assert_eq!(arguments[0], "-n");
    assert_eq!(arguments[1], "/usr/bin/python3");
    assert_eq!(arguments[2], "-I");
    assert_eq!(
        PathBuf::from(arguments[3]),
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/native-pids-supervisor.py")
    );
    assert_eq!(arguments[4], "supervise");
    assert_eq!(arguments[5], "123456789");
}

#[test]
fn pids_native_gnu_driver_target_keeps_raw_vendor_aliases_without_abi_fallback() {
    for architecture in ["x86_64", "aarch64"] {
        for suffix in [
            "linux-gnu",
            "unknown-linux-gnu",
            "vendor_1.2+3-linux-gnu",
            "suse-linux",
            "redhat-linux",
        ] {
            assert!(native_gnu_driver_target(
                &format!("{architecture}-{suffix}"),
                architecture
            ));
        }
        for suffix in [
            "linux",
            "unknown-linux",
            "suse-linux-musl",
            "linux-gnux32",
            "linux-gnueabi",
            "android-linux-gnu",
            "musl-linux-gnu",
            "uclibc-linux-gnu",
            "unknown-unknown-linux-gnu",
            "-linux-gnu",
            "custom_musl-linux-gnu",
            "custom_MUSL-linux-gnu",
            "custom_uClibc-linux-gnu",
            "custom_Android-linux-gnu",
            "preandroidpost-linux-gnu",
            "véndor-linux-gnu",
        ] {
            assert!(!native_gnu_driver_target(
                &format!("{architecture}-{suffix}"),
                architecture
            ));
        }
        let prefix = format!("{architecture}-");
        let suffix = "-linux-gnu";
        let boundary = format!(
            "{prefix}{}{suffix}",
            "v".repeat(128 - prefix.len() - suffix.len())
        );
        assert_eq!(boundary.len(), 128);
        assert!(native_gnu_driver_target(&boundary, architecture));
        assert!(!native_gnu_driver_target(
            &format!(
                "{prefix}v{}{suffix}",
                "v".repeat(128 - prefix.len() - suffix.len())
            ),
            architecture
        ));
    }
    assert!(!native_gnu_driver_target("aarch64-linux-gnu", "x86_64"));
    assert!(!native_gnu_driver_target("x86_64-linux-gnu", "aarch64"));
}

#[test]
fn pids_copy_io_requires_actual_complete_fixed_chunk_receipt() {
    // Independent literal one-full-chunk-plus-one-byte expectation.
    let expected = json!({"schema":"dockerlens-pids-copy-io-v1","chunk_bytes":65536,
        "reserved_bytes":196613,"reserved_operations":8,
        "read_bytes":131074,"write_bytes":65537,"read_operations":6,
        "write_operations":2,"eof_probes":2});
    assert_eq!(validate_copy_io(&expected, 65537), Ok(()));
    for key in [
        "chunk_bytes",
        "reserved_bytes",
        "reserved_operations",
        "read_bytes",
        "write_bytes",
        "read_operations",
        "write_operations",
        "eof_probes",
    ] {
        let mut changed = expected.clone();
        changed[key] = json!(0);
        assert!(validate_copy_io(&changed, 65537).is_err(), "{key}");
        changed[key] = json!(true);
        assert!(validate_copy_io(&changed, 65537).is_err(), "{key}");
    }
    let mut extra = expected.clone();
    extra["predicted_only"] = json!(true);
    assert!(validate_copy_io(&extra, 65537).is_err());
    assert!(validate_copy_io(&expected, 0).is_err());
}

#[test]
fn pids_wire_json_rejects_duplicate_nested_keys_and_nonintegers() {
    assert!(unique_json(br#"{"a":1,"a":2}"#).is_err());
    assert!(unique_json(br#"{"a":{"b":1,"b":2}}"#).is_err());
    assert!(unique_json(br#"{"a":1.0}"#).is_err());
    assert!(unique_json(br#"{"a":1} trailing"#).is_err());
    assert_eq!(
        unique_json(br#"{"a":[1,true,null,"x"]}"#).unwrap(),
        json!({"a":[1,true,null,"x"]})
    );
}

#[test]
fn pids_wire_rejects_received_rights_and_requires_clean_eof() {
    let (owner, peer) = UnixStream::pair().unwrap();
    let mut wire = RootWire::new(owner, Instant::now() + Duration::from_secs(50)).unwrap();
    peer.set_nonblocking(true).unwrap();
    let file = File::open("/dev/null").unwrap();
    let descriptors = [file.as_fd()];
    let mut space = [MaybeUninit::new(0); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    assert!(ancillary.push(SendAncillaryMessage::ScmRights(&descriptors)));
    assert_eq!(
        sendmsg(
            &peer,
            &[IoSlice::new(b"x")],
            &mut ancillary,
            SendFlags::NOSIGNAL
        )
        .unwrap(),
        1
    );
    let mut data = [0; 1];
    assert_eq!(wire.receive(&mut data), Err("pids-ancillary"));
}

#[test]
fn pids_measurement_refusal_maps_authored_measurement_checks_without_constructor_widening() {
    for code in [
        "pids-version",
        "pids-info",
        "pids-unqualified-destination",
        "pids-artifact-copy-io",
        "pids-controller-frame",
        "pids-cgroup-type",
        "pids-measurement-custody",
        "pids-decode",
    ] {
        assert_eq!(pids_measurement_refusal_code(code), code);
        assert_eq!(
            pids_measurement_refusal_diagnostic(code),
            format!("DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code={code}")
        );
    }
    assert_eq!(
        pids_constructor_refusal_code("pids-version"),
        "unclassified"
    );
    assert_eq!(
        pids_measurement_refusal_code("pids-bootstrap"),
        "unclassified"
    );
    assert_eq!(
        pids_measurement_refusal_code("pids-shutdown"),
        "unclassified"
    );
}

#[test]
fn pids_measurement_refusal_redacts_unknown_private_and_cross_family_values() {
    let expected = "DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code=unclassified";
    for input in [
        "",
        "pids-new-measurement",
        "pids-version ",
        "pids-version\nprivate",
        "pids-version\rprivate",
        "pids-version\0private",
        "pids-version:secret",
        "nofile-status",
        "pids-bootstrap",
        "/run/private/native.sock",
        "private exception: permission denied",
        "保護された値",
    ] {
        assert_eq!(pids_measurement_refusal_diagnostic(input), expected);
    }
    assert_eq!(
        pids_measurement_refusal_diagnostic(&"private".repeat(65536)),
        expected
    );
    assert!(expected.len() <= 96 && expected.is_ascii() && expected.lines().count() == 1);
}

#[test]
fn pids_measurement_refusal_registry_binds_exact_packaged_bytes() {
    let registry = include_str!("native_pids_measurement_refusals.txt");
    assert!(pids_measurement_refusal_registry_valid(registry));
    for changed in [
        registry.trim_end().to_owned(),
        registry.replace('\n', "\r\n"),
        registry.replace("pids-version", "pids-verson"),
        registry.replace("pids-version", "pids-info"),
        format!("{registry}pids-z\n"),
    ] {
        assert!(!pids_measurement_refusal_registry_valid(&changed));
    }
}

fn configured_fixture_authored_expected() -> ConfiguredFixtureExpected<'static> {
    ConfiguredFixtureExpected {
        id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        name: "PRIVATE_NAME_CANARY",
        image: "PRIVATE_IMAGE_CANARY",
        owner: "PRIVATE_OWNER_CANARY",
        nonce: "PRIVATE_NONCE_CANARY",
        deadline: "123456789",
    }
}

fn configured_fixture_authored_input(slot: &str, maximum: i64) -> Value {
    // Independent inspect literal, not a rendered request or witness output.
    json!({
        "Id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "Name": "/PRIVATE_NAME_CANARY",
        "Config": {
            "Image": "PRIVATE_IMAGE_CANARY",
            "Labels": {
                "io.dockerlens.native-run": "PRIVATE_OWNER_CANARY",
                "io.dockerlens.native-pids": "PRIVATE_OWNER_CANARY",
                "io.dockerlens.native-pids-slot": slot
            },
            "Entrypoint": ["/dl-pids-worker"],
            "Cmd": [slot, "PRIVATE_NONCE_CANARY", "123456789"]
        },
        "State": {"Running": false},
        "HostConfig": {"PidsLimit": if maximum == -1 { Value::Null } else { json!(maximum) }, "Init": false},
        "RestartCount": 0
    })
}

#[test]
fn pids_configured_fixture_witness_has_independent_all_slot_expectations() {
    use ConfiguredFixtureShape::{Array, False, Null, Sixteen, SixtyFour, String, Zero};
    for (index, (slot, maximum, shape)) in [
        ("cli16", 16, Sixteen),
        ("cli64", 64, SixtyFour),
        ("cli_unlimited", -1, Null),
        ("rendered16", 16, Sixteen),
        ("rendered64", 64, SixtyFour),
        ("rendered_unlimited", -1, Null),
    ]
    .into_iter()
    .enumerate()
    {
        let actual = configured_fixture_authored_input(slot, maximum);
        let witness = ConfiguredFixtureWitness::observe(
            index,
            200,
            &actual,
            &configured_fixture_authored_expected(),
        )
        .unwrap();
        assert_eq!(witness.slot.name(), slot);
        assert_eq!(witness.checks, [true; 14]);
        assert_eq!(witness.lengths, [true; 2]);
        assert_eq!(
            witness.shapes,
            [
                String, String, String, String, False, String, String, shape, False, Array, Array,
                Zero
            ]
        );
        assert_eq!(witness.suffix(), None);
        assert_eq!(
            pids_configured_fixture_diagnostic("pids-configured-fixture", Some(&witness)),
            "DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code=pids-configured-fixture"
        );
    }
}

#[test]
fn pids_configured_fixture_witness_observes_every_atomic_guard_without_values() {
    for failed in 0..14 {
        let mut actual = configured_fixture_authored_input("cli16", 16);
        let mut expected = configured_fixture_authored_expected();
        let mut status = 200;
        match failed {
            0 => status = 503,
            1 => {
                actual["Id"] = json!("PRIVATE_NONCANONICAL_ID_CANARY");
                expected.id = "PRIVATE_NONCANONICAL_ID_CANARY";
            }
            2 => {
                actual["Id"] =
                    json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            }
            3 => actual["Name"] = json!("/PRIVATE_OTHER_NAME_CANARY"),
            4 => actual["Config"]["Image"] = json!("PRIVATE_OTHER_IMAGE_CANARY"),
            5 => {
                actual["Config"]["Labels"]["io.dockerlens.native-run"] =
                    json!("PRIVATE_OTHER_OWNER_CANARY")
            }
            6 => actual["State"]["Running"] = json!(true),
            7 => {
                actual["Config"]["Labels"]["io.dockerlens.native-pids"] =
                    json!("PRIVATE_OTHER_LABEL_CANARY")
            }
            8 => {
                actual["Config"]["Labels"]["io.dockerlens.native-pids-slot"] =
                    json!("PRIVATE_OTHER_SLOT_CANARY")
            }
            9 => actual["HostConfig"]["PidsLimit"] = json!(64),
            10 => actual["HostConfig"]["Init"] = json!(true),
            11 => actual["Config"]["Entrypoint"] = json!(["PRIVATE_OTHER_ENTRYPOINT_CANARY"]),
            12 => {
                actual["Config"]["Cmd"] =
                    json!(["cli16", "PRIVATE_OTHER_NONCE_CANARY", "123456789"])
            }
            13 => actual["RestartCount"] = json!(1),
            _ => unreachable!(),
        }
        let witness = ConfiguredFixtureWitness::observe(0, status, &actual, &expected).unwrap();
        let mut checks = [true; 14];
        checks[failed] = false;
        assert!(witness.checks == checks, "atomic predicate {failed}");
        let line = pids_configured_fixture_diagnostic("pids-configured-fixture", Some(&witness));
        assert!(line.starts_with("DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code=pids-configured-fixture slot=cli16 checks="));
        for private in [
            "PRIVATE",
            expected.id,
            expected.name,
            expected.image,
            expected.owner,
            expected.nonce,
            expected.deadline,
        ] {
            assert!(
                !line.contains(private),
                "only closed metadata may be projected"
            );
        }
        assert!(line.is_ascii() && !line.contains('\n'));
        assert!(line.len() <= CONFIGURED_FIXTURE_DIAGNOSTIC_MAX);
    }
}

#[test]
fn pids_configured_fixture_witness_retains_simultaneous_and_absent_predicates() {
    let expected = configured_fixture_authored_expected();
    let mut actual = configured_fixture_authored_input("cli16", 16);
    actual["Config"]["Labels"]["io.dockerlens.native-run"] = json!("PRIVATE_OTHER_OWNER");
    actual["HostConfig"]["Init"] = json!(true);
    actual["Config"]["Cmd"] = json!(["PRIVATE_ARGV_CANARY"]);
    let witness = ConfiguredFixtureWitness::observe(0, 503, &actual, &expected).unwrap();
    assert_eq!(
        witness.checks,
        [
            false, true, true, true, true, false, true, true, true, true, false, true, false, true
        ]
    );
    assert_eq!(witness.lengths, [true, false]);
    assert!(witness.suffix().unwrap().contains("checks=01111011110101"));
    for actual in [json!({}), Value::Null, json!("PRIVATE_ROOT_CANARY")] {
        let witness = ConfiguredFixtureWitness::observe(5, 503, &actual, &expected).unwrap();
        assert_eq!(witness.checks, [false; 14]);
        assert_eq!(witness.shapes, [ConfiguredFixtureShape::Missing; 12]);
        assert_eq!(witness.lengths, [false; 2]);
        assert!(witness.suffix().unwrap().contains("checks=00000000000000"));
    }
}

#[test]
fn pids_configured_fixture_shapes_distinguish_absence_null_false_zero_and_wrong_types() {
    use ConfiguredFixtureShape::{
        Array, False, Integer, MinusOne, Missing, Null, Number, Object, Sixteen, SixtyFour, String,
        True, Zero,
    };
    assert_eq!(ConfiguredFixtureShape::observe(None), Missing);
    for (value, shape) in [
        (Value::Null, Null),
        (json!(false), False),
        (json!(true), True),
        (json!(0), Zero),
        (json!(-1), MinusOne),
        (json!(16), Sixteen),
        (json!(64), SixtyFour),
        (json!(17), Integer),
        (json!(u64::MAX), Integer),
        (json!(0.5), Number),
        (json!("PRIVATE_SHAPE_CANARY"), String),
        (json!([]), Array),
        (json!({}), Object),
    ] {
        assert_eq!(ConfiguredFixtureShape::observe(Some(&value)), shape);
        let mut actual = configured_fixture_authored_input("cli16", 16);
        actual["HostConfig"]["Init"] = value.clone();
        actual["HostConfig"]["PidsLimit"] = value.clone();
        actual["RestartCount"] = value;
        let witness = ConfiguredFixtureWitness::observe(
            0,
            200,
            &actual,
            &configured_fixture_authored_expected(),
        )
        .unwrap();
        assert_eq!(witness.shapes[8], shape);
        assert_eq!(witness.shapes[7], shape);
        assert_eq!(witness.shapes[11], shape);
        assert_eq!(witness.checks[10], shape == False);
        assert_eq!(witness.checks[9], shape == Sixteen);
        assert_eq!(witness.checks[13], shape == Zero);
    }
    let mut actual = configured_fixture_authored_input("cli16", 16);
    actual["HostConfig"].as_object_mut().unwrap().remove("Init");
    let witness =
        ConfiguredFixtureWitness::observe(0, 200, &actual, &configured_fixture_authored_expected())
            .unwrap();
    assert_eq!(witness.shapes[8], Missing);
    assert!(!witness.checks[10]);
    for value in [
        Value::Null,
        json!(false),
        json!("PRIVATE_ARRAY_CANARY"),
        json!({}),
        json!([]),
    ] {
        actual["Config"]["Entrypoint"] = value.clone();
        actual["Config"]["Cmd"] = value;
        let witness = ConfiguredFixtureWitness::observe(
            0,
            200,
            &actual,
            &configured_fixture_authored_expected(),
        )
        .unwrap();
        assert_eq!(witness.lengths, [false; 2]);
        assert!(!witness.checks[11] && !witness.checks[12]);
    }
}

#[test]
fn pids_configured_fixture_metadata_failure_keeps_the_original_bare_phase() {
    let actual = configured_fixture_authored_input("cli16", 16);
    assert_eq!(
        ConfiguredFixtureWitness::observe(6, 200, &actual, &configured_fixture_authored_expected()),
        None
    );
    let mut witness =
        ConfiguredFixtureWitness::observe(0, 503, &actual, &configured_fixture_authored_expected())
            .unwrap();
    for phase in [
        "pids-configured-fixture",
        "pids-version",
        "PRIVATE_ERROR_CANARY",
    ] {
        assert_eq!(
            pids_configured_fixture_diagnostic(phase, None),
            pids_measurement_refusal_diagnostic(phase)
        );
        if phase != "pids-configured-fixture" {
            assert_eq!(
                pids_configured_fixture_diagnostic(phase, Some(&witness)),
                pids_measurement_refusal_diagnostic(phase)
            );
        }
    }
    witness.slot = ConfiguredFixtureSlot::RenderedUnlimited;
    witness.checks = [false; 14];
    witness.shapes = [ConfiguredFixtureShape::SixtyFour; 12];
    witness.lengths = [true; 2];
    let line = pids_configured_fixture_diagnostic("pids-configured-fixture", Some(&witness));
    assert!(line.len() <= CONFIGURED_FIXTURE_DIAGNOSTIC_MAX);
    assert!(line.ends_with("lengths=11"));
}

#[test]
fn pids_configured_creation_restores_logical_results_before_starts() -> PidsResult<()> {
    let mut trace = Vec::new();
    let definitions = create_configured_cases(|index| {
        trace.push(format!("create:{}", SLOTS[index]));
        Ok(json!({"slot": SLOTS[index], "owned_index": index}))
    })?;
    for (index, definition) in definitions.iter().enumerate() {
        assert_eq!(definition["owned_index"], index);
        trace.push(format!(
            "start:{}",
            definition["slot"].as_str().ok_or("pids-slot")?
        ));
    }
    assert_eq!(
        trace,
        [
            "create:rendered16",
            "create:rendered64",
            "create:rendered_unlimited",
            "create:cli16",
            "create:cli64",
            "create:cli_unlimited",
            "start:cli16",
            "start:cli64",
            "start:cli_unlimited",
            "start:rendered16",
            "start:rendered64",
            "start:rendered_unlimited",
        ]
    );
    assert_eq!(definitions.len(), 6);
    Ok(())
}

#[test]
fn pids_configured_api_failure_retains_sparse_ownership_without_cli_or_starts() {
    let mut visits = Vec::new();
    let mut attempted = [false; 6];
    let mut bound = [None; 6];
    let mut starts = Vec::new();
    let mut refusal = None;
    let result = create_configured_cases(|index| {
        visits.push(index);
        attempted[index] = true;
        bound[index] = Some(100 + index);
        if index == 5 {
            let mut actual = configured_fixture_authored_input("rendered_unlimited", -1);
            actual["HostConfig"]
                .as_object_mut()
                .unwrap()
                .remove("PidsLimit");
            refusal = ConfiguredFixtureWitness::observe(
                index,
                200,
                &actual,
                &configured_fixture_authored_expected(),
            );
            return Err("pids-configured-fixture");
        }
        Ok(json!({"slot": SLOTS[index]}))
    })
    .inspect(|definitions| {
        starts.extend(0..definitions.len());
    });
    assert_eq!(result, Err("pids-configured-fixture"));
    assert_eq!(visits, [3, 4, 5]);
    assert!(starts.is_empty());
    assert_eq!(attempted, [false, false, false, true, true, true]);
    assert_eq!(bound, [None, None, None, Some(103), Some(104), Some(105)]);
    let cleanup_owned: Vec<_> = attempted
        .iter()
        .zip(bound)
        .enumerate()
        .filter_map(|(index, (attempted, id))| {
            if *attempted {
                id.map(|id| (index, id))
            } else {
                None
            }
        })
        .collect();
    assert_eq!(cleanup_owned, [(3, 103), (4, 104), (5, 105)]);
    assert!(refusal.is_some_and(|witness| witness.slot
        == ConfiguredFixtureSlot::RenderedUnlimited
        && !witness.checks[9]
        && witness.shapes[7] == ConfiguredFixtureShape::Missing));
}

#[test]
fn pids_configured_cli_failure_follows_all_api_controls_without_starts() {
    let mut visits = Vec::new();
    let mut attempted = [false; 6];
    let mut bound = [None; 6];
    let mut starts = Vec::new();
    let result = create_configured_cases(|index| {
        visits.push(index);
        attempted[index] = true;
        bound[index] = Some(100 + index);
        if index == 2 {
            return Err("pids-configured-fixture");
        }
        Ok(json!({"slot": SLOTS[index], "owned_index": index}))
    })
    .inspect(|definitions| {
        starts.extend(0..definitions.len());
    });
    assert_eq!(result, Err("pids-configured-fixture"));
    assert_eq!(visits, [3, 4, 5, 0, 1, 2]);
    assert!(starts.is_empty());
    assert_eq!(attempted, [true; 6]);
    assert_eq!(
        bound,
        [
            Some(100),
            Some(101),
            Some(102),
            Some(103),
            Some(104),
            Some(105)
        ]
    );
}

#[test]
fn pids_configured_creation_error_keeps_unbound_attempt_for_existing_teardown() {
    let mut visits = Vec::new();
    let mut attempted = [false; 6];
    let mut bound = [None; 6];
    let mut starts = Vec::new();
    let result = create_configured_cases(|index| {
        visits.push(index);
        attempted[index] = true;
        if index == 4 {
            return Err("pids-create");
        }
        bound[index] = Some(100 + index);
        Ok(json!({"slot": SLOTS[index]}))
    })
    .inspect(|definitions| {
        starts.extend(0..definitions.len());
    });
    assert_eq!(result, Err("pids-create"));
    assert_eq!(visits, [3, 4]);
    assert!(starts.is_empty());
    assert_eq!(attempted, [false, false, false, true, true, false]);
    assert_eq!(bound, [None, None, None, Some(103), None, None]);
    assert!(
        attempted
            .iter()
            .zip(bound)
            .any(|(attempted, id)| *attempted && id.is_none())
    );
}

#[test]
fn pids_controlled_create_readback_is_presence_aware_for_all_six_slots() {
    for index in 0..6 {
        let slot = ConfiguredFixtureSlot::from_index(index).unwrap();
        let mut actual = configured_fixture_authored_input(slot.name(), slot.maximum());
        assert!(
            slot.configured_limit_matches(
                actual
                    .get("HostConfig")
                    .and_then(|host| host.get("PidsLimit"))
            )
        );
        for value in [
            Value::Null,
            json!(-1),
            json!(0),
            json!(16),
            json!(64),
            json!(false),
            json!("16"),
            json!(16.0),
            json!({}),
            json!([]),
        ] {
            let expected = match index {
                0 | 3 => value.as_i64() == Some(16),
                1 | 4 => value.as_i64() == Some(64),
                _ => value == Value::Null,
            };
            actual["HostConfig"]["PidsLimit"] = value;
            let witness = ConfiguredFixtureWitness::observe(
                index,
                200,
                &actual,
                &configured_fixture_authored_expected(),
            )
            .unwrap();
            assert_eq!(witness.checks[9], expected);
            assert_eq!(
                slot.configured_limit_matches(
                    actual
                        .get("HostConfig")
                        .and_then(|host| host.get("PidsLimit"))
                ),
                expected
            );
        }
        actual["HostConfig"]
            .as_object_mut()
            .unwrap()
            .remove("PidsLimit");
        assert!(
            !slot.configured_limit_matches(
                actual
                    .get("HostConfig")
                    .and_then(|host| host.get("PidsLimit"))
            )
        );
        let witness = ConfiguredFixtureWitness::observe(
            index,
            200,
            &actual,
            &configured_fixture_authored_expected(),
        )
        .unwrap();
        assert!(!witness.checks[9]);
        assert_eq!(witness.shapes[7], ConfiguredFixtureShape::Missing);
    }
}

struct AuthoredCreateAcquisition {
    ids: Vec<Option<String>>,
    fields: Vec<(
        crate::observation::Observed<crate::evidence::ProtectedValue>,
        crate::observation::Observed<i64>,
    )>,
}

fn authored_create_acquisition() -> AuthoredCreateAcquisition {
    use crate::observation::{Availability, Observed, Origin};
    let mut ids = Vec::new();
    let mut fields = Vec::new();
    for (index, value) in [Some(16), Some(64), None, Some(16), Some(64), None]
        .into_iter()
        .enumerate()
    {
        let id = format!("{:064x}", index + 1);
        fields.push((
            Observed::present(
                crate::evidence::ProtectedValue::new(id.as_bytes().to_vec()),
                Availability::Present,
                Origin::RuntimeAssigned,
            ),
            value.map_or_else(
                || Observed::unavailable(Availability::Null, Origin::Effective),
                |value| Observed::present(value, Availability::Present, Origin::Effective),
            ),
        ));
        ids.push(Some(id));
    }
    AuthoredCreateAcquisition { ids, fields }
}

#[test]
fn pids_create_acquisition_preserves_actual_null_without_authored_minus_one() {
    let fixture = authored_create_acquisition();
    let observations = decoded_create_observations(
        &fixture.ids,
        fixture.fields.iter().map(|(id, limit)| (id, limit)),
    )
    .unwrap();
    for (index, expected) in [
        json!({"availability":"present","value":16,"origin":"effective"}),
        json!({"availability":"present","value":64,"origin":"effective"}),
        json!({"availability":"null","value":null,"origin":"effective"}),
        json!({"availability":"present","value":16,"origin":"effective"}),
        json!({"availability":"present","value":64,"origin":"effective"}),
        json!({"availability":"null","value":null,"origin":"effective"}),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(
            &observations[fixture.ids[index].as_deref().unwrap()].json(),
            expected
        );
    }
}

#[test]
fn pids_create_acquisition_refuses_unproved_values_origins_and_presence() {
    use crate::observation::{Availability, Observed, Origin};
    for index in 0..6 {
        for availability in [
            Availability::Missing,
            Availability::Null,
            Availability::Empty,
            Availability::Present,
            Availability::Redacted,
        ] {
            for value in [None, Some(-1), Some(0), Some(16), Some(64)] {
                for origin in [
                    Origin::Configured,
                    Origin::Effective,
                    Origin::RuntimeAssigned,
                    Origin::Unknown,
                ] {
                    let mut fixture = authored_create_acquisition();
                    fixture.fields[index].1 = value.map_or_else(
                        || Observed::unavailable(availability, origin),
                        |value| Observed::present(value, availability, origin),
                    );
                    let valid = origin == Origin::Effective
                        && match index {
                            0 | 3 => availability == Availability::Present && value == Some(16),
                            1 | 4 => availability == Availability::Present && value == Some(64),
                            _ => availability == Availability::Null && value.is_none(),
                        };
                    let result = decoded_create_observations(
                        &fixture.ids,
                        fixture.fields.iter().map(|(id, limit)| (id, limit)),
                    );
                    assert_eq!(result.is_ok(), valid);
                }
            }
        }
    }
}

#[test]
fn pids_create_acquisition_refuses_unknown_duplicate_missing_and_mismatched_ids() {
    use crate::observation::{Availability, Observed, Origin};
    for case in [
        "unknown",
        "duplicate",
        "missing",
        "wrong-origin",
        "wrong-availability",
        "swapped-limits",
        "missing-binding",
        "duplicate-binding",
        "short-inventory",
    ] {
        let mut fixture = authored_create_acquisition();
        match case {
            "unknown" => {
                fixture.fields[0].0 = Observed::present(
                    crate::evidence::ProtectedValue::new(
                        b"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                            .to_vec(),
                    ),
                    Availability::Present,
                    Origin::RuntimeAssigned,
                )
            }
            "duplicate" => {
                fixture.fields[3].0 = Observed::present(
                    crate::evidence::ProtectedValue::new(
                        fixture.ids[0].as_ref().unwrap().as_bytes().to_vec(),
                    ),
                    Availability::Present,
                    Origin::RuntimeAssigned,
                )
            }
            "missing" => {
                fixture.fields[0].0 =
                    Observed::unavailable(Availability::Missing, Origin::RuntimeAssigned)
            }
            "wrong-origin" => fixture.fields[0].0.origin = Origin::Unknown,
            "wrong-availability" => fixture.fields[0].0.availability = Availability::Redacted,
            "swapped-limits" => fixture.fields.swap(0, 2),
            "missing-binding" => fixture.ids[0] = None,
            "duplicate-binding" => fixture.ids[3] = fixture.ids[0].clone(),
            _ => {
                fixture.fields.pop();
            }
        }
        // Swapping whole observation rows is harmless: the mapping is ID-bound, not positional.
        if case == "swapped-limits" {
            fixture.fields[0].1 = Observed::present(16, Availability::Present, Origin::Effective);
        }
        assert!(
            decoded_create_observations(
                &fixture.ids,
                fixture.fields.iter().map(|(id, limit)| (id, limit))
            )
            .is_err(),
            "{case}"
        );
    }
    let mut fixture = authored_create_acquisition();
    fixture.fields.reverse();
    assert!(
        decoded_create_observations(
            &fixture.ids,
            fixture.fields.iter().map(|(id, limit)| (id, limit))
        )
        .is_ok()
    );
}

#[test]
fn pids_controlled_unlimited_null_never_bypasses_other_fixture_guards() {
    for index in [2, 5] {
        let slot = ConfiguredFixtureSlot::from_index(index).unwrap();
        for predicate in [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13] {
            let mut actual = configured_fixture_authored_input(slot.name(), -1);
            let mut expected = configured_fixture_authored_expected();
            let mut status = 200;
            match predicate {
                0 => status = 503,
                1 => actual["Id"] = json!("not-an-id"),
                2 => {
                    expected.id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                }
                3 => actual["Name"] = json!("/different-owned-name"),
                4 => actual["Config"]["Image"] = json!("different-image"),
                5 => actual["Config"]["Labels"][OWNER] = json!("different-owner"),
                6 => actual["State"]["Running"] = json!(true),
                7 => actual["Config"]["Labels"][LABEL] = json!("different-owner"),
                8 => actual["Config"]["Labels"][SLOT_LABEL] = json!("cli16"),
                10 => actual["HostConfig"]["Init"] = json!(true),
                11 => actual["Config"]["Entrypoint"] = json!([]),
                12 => actual["Config"]["Cmd"] = json!([]),
                _ => actual["RestartCount"] = json!(1),
            }
            let witness =
                ConfiguredFixtureWitness::observe(index, status, &actual, &expected).unwrap();
            assert!(witness.checks[9]);
            assert!(!witness.checks[predicate]);
            assert!(!witness.checks.iter().all(|passed| *passed));
        }
    }
    assert!(ConfiguredFixtureSlot::from_index(6).is_none());
}

#[test]
fn pids_measurement_eof_retains_first_caller_across_cleanup_without_constructor_alias() {
    for caller in [
        Some(MeasurementCaller::LocateBatch),
        Some(MeasurementCaller::Sample {
            slot: ConfiguredFixtureSlot::Cli16,
            phase: MeasurementSamplePhase::Before,
        }),
        Some(MeasurementCaller::SealMeasurements),
        None,
    ] {
        let (owner, peer) = UnixStream::pair().unwrap();
        let mut wire = RootWire::new(owner, Instant::now() + Duration::from_secs(50)).unwrap();
        wire.measurement_caller = caller;
        drop(peer);
        assert_eq!(wire.exact(&mut [0]), Err("pids-eof"));
        assert!(wire.measurement_eof_seen);
        assert_eq!(wire.first_measurement_eof, caller);
        assert!(wire.first_read_fault.is_none());
        wire.measurement_caller = Some(MeasurementCaller::SealMeasurements);
        assert_eq!(wire.exact(&mut [0]), Err("pids-eof"));
        wire.cleanup = true;
        wire.measurement_caller = Some(MeasurementCaller::LocateBatch);
        assert_eq!(wire.exact(&mut [0]), Err("pids-eof"));
        assert_eq!(wire.first_measurement_eof, caller);
        assert_eq!(wire.received, 0);
        assert_eq!(wire.frames, 0);
    }
    let (owner, mut peer) = UnixStream::pair().unwrap();
    let mut wire = RootWire::new(owner, Instant::now() + Duration::from_secs(50)).unwrap();
    wire.measurement_caller = Some(MeasurementCaller::LocateBatch);
    peer.write_all(&[7]).unwrap();
    assert_eq!(wire.exact(&mut [0]), Ok(()));
    assert!(!wire.measurement_eof_seen);
    wire.cleanup = true;
    drop(peer);
    assert_eq!(wire.exact(&mut [0]), Err("pids-eof"));
    assert!(!wire.measurement_eof_seen);
    assert!(wire.first_measurement_eof.is_none());
}

#[test]
fn pids_measurement_caller_context_is_closed_request_only_and_valid_for_slot() {
    for slot in SLOTS {
        for phase in [
            "before",
            "at_limit",
            "after_failure",
            "control",
            "after_release",
            "private",
            "",
        ] {
            let caller = MeasurementCaller::request("Sample", &json!({"slot":slot,"phase":phase}));
            let expected = matches!(phase, "before" | "at_limit" | "after_release")
                || phase == "after_failure" && slot.ends_with("16")
                || phase == "control" && !slot.ends_with("16");
            assert_eq!(caller.is_some(), expected);
            if let Some(caller) = caller {
                let line = measurement_eof_diagnostic("pids-eof", Some(caller));
                assert!(line.contains(" caller=sample slot="));
                assert!(line.is_ascii() && line.len() <= 180);
                assert_eq!(
                    measurement_eof_diagnostic("pids-read", Some(caller)),
                    pids_measurement_refusal_diagnostic("pids-read")
                );
            }
        }
    }
    for (operation, fields) in [
        ("Sample", json!({"slot":"private-id","phase":"before"})),
        ("Sample", json!({"slot":"cli16","phase":null})),
        ("OuterFinalize", json!({})),
        ("private", json!({})),
    ] {
        assert!(MeasurementCaller::request(operation, &fields).is_none());
    }
    assert_eq!(
        measurement_eof_diagnostic("pids-eof", None),
        pids_measurement_refusal_diagnostic("pids-eof")
    );
}

#[test]
fn pids_locate_membership_roundtrips_closed_roles_checks_and_canonical_maximum() {
    let prefix = "DOCKERLENS_NATIVE_PIDS_LOCATE: stage=membership category=BoundaryRefusal";
    for role in 0..6 {
        for check in &LOCATE_MEMBER_CHECKS[1..] {
            let suffix = if *check == "pids_max" { " m=76" } else { "" };
            let line = format!("{prefix} r={role} c={check}{suffix}\n");
            let captured = root_observation_from_capture(line.as_bytes(), false).unwrap();
            let failure =
                locate_failure_for_eof(Some(MeasurementCaller::LocateBatch), Some(captured))
                    .unwrap();
            assert!(failure.membership.is_some());
            let mut output = Vec::new();
            write_locate_failure(&mut output, failure);
            assert_eq!(output, line.as_bytes());
            assert!(output.len() <= 112);
            assert!(
                locate_failure_for_eof(Some(MeasurementCaller::SealMeasurements), Some(captured))
                    .is_none()
            );
            assert!(root_observation_from_capture(line.as_bytes(), true).is_none());
        }
    }
    for detail in [
        "r=- c=adopt",
        "r=2 c=pids_max",
        "r=5 c=pids_max m=9223372036854775807",
    ] {
        assert!(
            root_observation_from_capture(format!("{prefix} {detail}\n").as_bytes(), false)
                .is_some()
        );
    }
    for detail in [
        "r=- c=leaf",
        "r=0 c=adopt",
        "r=6 c=pids_max m=76",
        "r=00 c=leaf",
        "r=2 c=pids_max m=max",
        "r=0 c=pids_max m=16",
        "r=2 c=pids_current m=2",
        "r=2 c=pids_max m=076",
        "r=2 c=pids_max m=-1",
        "r=2 c=pids_max m=+76",
        "r=2 c=pids_max m=9223372036854775808",
        "r=2 c=pids_max m=76 m=76",
        "r=2 c=PRIVATE_MEMBERSHIP_CANARY",
        "r=2 c=pids_max m=76\0",
    ] {
        assert!(
            root_observation_from_capture(format!("{prefix} {detail}\n").as_bytes(), false)
                .is_none()
        );
    }
}

#[test]
fn pids_locate_membership_rejects_indented_competitors_before_reencoding() {
    let row = "DOCKERLENS_NATIVE_PIDS_LOCATE: stage=membership category=BoundaryRefusal r=2 c=pids_max m=83\n";
    for prefix in ["", " ", "\t", " \t"] {
        for competitor in [
            row.replace("m=83", "m=85"),
            "DOCKERLENS_NATIVE_PIDS_BIND: s=w_capture_adopt\n".to_owned(),
            "DOCKERLENS_NATIVE_PIDS_START: s=source_read k=exception\n".to_owned(),
            "DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code=pids-eof\n".to_owned(),
            "DOCKERLENS_NATIVE_PIDS_IO: phase=bind kind=eof\n".to_owned(),
            "DOCKERLENS_NATIVE_PIDS_SETUP_REFUSAL: code=pids-eof\n".to_owned(),
        ] {
            let bytes = format!("{row}{prefix}{competitor}");
            assert!(root_observation_from_capture(bytes.as_bytes(), false).is_none());
        }
        if !prefix.is_empty() {
            assert!(
                root_observation_from_capture(format!("{prefix}{row}").as_bytes(), false).is_none()
            );
        }
    }
    for unrelated in [
        "unrelated output\n",
        "debug: DOCKERLENS_NATIVE_PIDS_BIND is a token\n",
    ] {
        let bytes = format!("{unrelated}{row}{unrelated}");
        let captured = root_observation_from_capture(bytes.as_bytes(), false).unwrap();
        let failure =
            locate_failure_for_eof(Some(MeasurementCaller::LocateBatch), Some(captured)).unwrap();
        let mut output = Vec::new();
        write_locate_failure(&mut output, failure);
        assert_eq!(output, row.as_bytes());
    }
}

#[test]
fn pids_locate_refined_pidfd_categories_require_the_syscall_stage() {
    let categories = [
        "PidfdEsrch",
        "PidfdEperm",
        "PidfdEacces",
        "PidfdEbadf",
        "PidfdEmfile",
        "PidfdEnfile",
        "PidfdEnomem",
        "PidfdEnosys",
        "PidfdEnodev",
        "PidfdEinval",
        "PidfdEintr",
        "PidfdOtherOs",
    ];
    assert_eq!(LOCATE_PIDFD_CATEGORIES, categories);
    for category in categories {
        let line = format!("DOCKERLENS_NATIVE_PIDS_LOCATE: stage=mprocpidfd category={category}\n");
        let captured = root_observation_from_capture(line.as_bytes(), false).unwrap();
        let failure =
            locate_failure_for_eof(Some(MeasurementCaller::LocateBatch), Some(captured)).unwrap();
        assert_eq!(failure.parts(), Some(("mprocpidfd", category)));
        let mut output = Vec::new();
        write_locate_failure(&mut output, failure);
        assert_eq!(output, line.as_bytes());
        assert!(line.len() <= 91);
        for stage in [
            "mpidfdreserve",
            "mpidfdadopt",
            "mbudgetfds",
            "mrollback",
            "discrelease",
        ] {
            let contradiction = line.replace("mprocpidfd", stage);
            assert!(root_observation_from_capture(contradiction.as_bytes(), false).is_none());
        }
    }
}

#[test]
fn pids_locate_capture_is_closed_unique_and_never_a_constructor_observation() {
    assert_eq!(
        LOCATE_STAGES,
        &[
            "input",
            "inspect",
            "discovery",
            "membership",
            "distinctness",
            "recheck",
            "freeze",
            "transfer",
            "namespace",
            "module",
            "epoch",
            "discwalk",
            "disccoverage",
            "discrecords",
            "discmatch",
            "discrecheck",
            "discrelease",
            "mleaseentry",
            "mrecord",
            "mprocbind",
            "mstatussame",
            "mscope",
            "mcallback",
            "mcallbackpure",
            "mselect",
            "mfinishstate",
            "mfinishroles",
            "mfinishseen",
            "mrollback",
            "mprocpid",
            "mprocstartvalue",
            "mpidfdreserve",
            "mprocpidfd",
            "mpidfdadopt",
            "mprocdir",
            "mprocfs",
            "mprocstart",
            "mproccgroup",
            "mprocwithin",
            "mprocroot",
            "mprocns",
            "mprocstatus",
            "mprocidentity",
            "mproccheck",
            "mcheckbudget",
            "mchecklive",
            "mcheckstart",
            "mcheckcgroup",
            "mcheckstatus",
            "mcheckreopen",
            "mcheckidentity",
            "mcheckclose",
            "mtimeopen",
            "mtimematch",
            "mtimelive",
            "mtimeregister",
            "mctimeopen",
            "mctimematch",
            "mctimeclose",
            "mnamespaceactive",
            "mnamespacedepth",
            "mnamespacereserve",
            "mnamespaceparent",
            "mnamespaceadopt",
            "mnamespacecycle",
            "mnamespaceobjects",
            "mnamespacevector",
            "mstatdelimiter",
            "mstatstate",
            "mstatstart",
            "mcgrouprecord",
            "mstatusfields",
            "mstatuspid",
            "mstatustgid",
            "mstatusuid",
            "mstatusnspid",
            "mfdmount",
            "mstatusnstgid",
            "mprivate",
            "mambiguous",
            "mnomatch",
            "mbudgettime",
            "mbudgetreads",
            "mbudgetbytes",
            "mbudgetfds",
            "mbudgetopens",
            "mreadopen",
            "mreadfs",
            "mreadseek",
            "mreadsyscall",
            "mreadcap",
            "mreadclose",
        ]
    );
    assert_eq!(
        LOCATE_CATEGORIES,
        &[
            "BindingFailed",
            "UnsupportedPeerPidfd",
            "PeerExited",
            "NamespaceUnreachable",
            "NoMatch",
            "AmbiguousMatch",
            "UnsupportedEventSemantics",
            "ConfiguredOuterUnavailable",
            "BoundaryRefusal",
            "TopologyRefusal",
            "unclassified",
        ]
    );
    let mut maximum_producer_bytes = 0;
    for stage in LOCATE_STAGES {
        for category in LOCATE_CATEGORIES {
            let line =
                format!("DOCKERLENS_NATIVE_PIDS_LOCATE: stage={stage} category={category}\n");
            let Some(CapturedConstructorObservation::Locate(failure)) =
                root_observation_from_capture(line.as_bytes(), false)
            else {
                panic!("closed locate observation required");
            };
            assert_eq!(failure.parts(), Some((*stage, *category)));
            assert!(constructor_observation_from_capture(line.as_bytes(), false).is_none());
            assert!(startup_fault_from_capture(line.as_bytes(), false).is_none());
            let mut written = Vec::new();
            write_locate_failure(&mut written, failure);
            assert_eq!(written, line.as_bytes());
            maximum_producer_bytes = maximum_producer_bytes.max(written.len());
            assert!(written.len() <= 91);
        }
    }
    assert_eq!(maximum_producer_bytes, 91);
    let line = "DOCKERLENS_NATIVE_PIDS_LOCATE: stage=discovery category=NoMatch\n";
    for bytes in [
        line.trim_end().as_bytes().to_vec(),
        format!("{line}{line}").into_bytes(),
        line.replace("NoMatch", "PRIVATE_LOCATE_CANARY")
            .into_bytes(),
        line.replace("discovery", "PRIVATE_LOCATE_CANARY")
            .into_bytes(),
        line.replace("\n", "\r\n").into_bytes(),
        line.replace("\n", "\0\n").into_bytes(),
        format!("{line}DOCKERLENS_NATIVE_PIDS_START: s=s_imports k=import\n").into_bytes(),
        format!("{line}DOCKERLENS_NATIVE_PIDS_BIND: s=w_endpoint\n").into_bytes(),
        b"DOCKERLENS_NATIVE_PIDS_LOCATE\n".to_vec(),
        format!("{line}{}\n", "x".repeat(1024)).into_bytes(),
    ] {
        assert!(root_observation_from_capture(&bytes, false).is_none());
        assert!(constructor_observation_from_capture(&bytes, false).is_none());
    }
    assert!(root_observation_from_capture(line.as_bytes(), true).is_none());
}

#[test]
fn pids_locate_snapshot_is_only_retained_locate_eof_and_never_late_or_cleanup_context() {
    struct Incomplete {
        supplied: bool,
        panic: bool,
    }
    impl Read for Incomplete {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            if !self.supplied {
                self.supplied = true;
                let record =
                    b"DOCKERLENS_NATIVE_PIDS_LOCATE: stage=inspect category=BindingFailed\n";
                bytes[..record.len()].copy_from_slice(record);
                return Ok(record.len());
            }
            assert!(!self.panic, "synthetic reader panic before EOF");
            Err(std::io::ErrorKind::WouldBlock.into())
        }
    }
    for panic in [false, true] {
        let slot = OnceLock::new();
        assert!(
            std::panic::catch_unwind(|| root_stderr_capture(
                Incomplete {
                    supplied: false,
                    panic
                },
                &slot
            ))
            .is_err()
        );
        assert!(slot.get().is_none());
    }
    let slot = OnceLock::new();
    let snapshot = slot.get().copied();
    let bytes = b"DOCKERLENS_NATIVE_PIDS_LOCATE: stage=discovery category=NoMatch\n";
    assert_eq!(
        root_stderr_capture(std::io::Cursor::new(bytes), &slot),
        (bytes.to_vec(), false)
    );
    assert!(locate_failure_for_eof(Some(MeasurementCaller::LocateBatch), snapshot).is_none());
    let observed = slot.get().copied();
    assert!(locate_failure_for_eof(Some(MeasurementCaller::LocateBatch), observed).is_some());
    for caller in [
        None,
        Some(MeasurementCaller::SealMeasurements),
        Some(MeasurementCaller::Sample {
            slot: ConfiguredFixtureSlot::Cli16,
            phase: MeasurementSamplePhase::Before,
        }),
    ] {
        assert!(locate_failure_for_eof(caller, observed).is_none());
    }
    assert!(
        locate_failure_for_eof(
            Some(MeasurementCaller::LocateBatch),
            constructor_observation_from_capture(
                b"DOCKERLENS_NATIVE_PIDS_BIND: s=w_endpoint\n",
                false
            )
        )
        .is_none()
    );
    struct RefusedWrite<'a>(&'a std::cell::Cell<usize>, bool);
    impl std::io::Write for RefusedWrite<'_> {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            self.0.set(self.0.get() + 1);
            if self.1 {
                Ok(0)
            } else {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            panic!("diagnostic cannot flush");
        }
    }
    for short in [false, true] {
        let writes = std::cell::Cell::new(0);
        write_locate_failure(
            RefusedWrite(&writes, short),
            locate_failure_for_eof(Some(MeasurementCaller::LocateBatch), observed).unwrap(),
        );
        assert_eq!(writes.get(), 1);
    }
}
