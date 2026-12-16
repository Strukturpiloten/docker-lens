//! Test-only attribution of the original waited child; never an inner-status oracle.

use std::cell::Cell;
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;

#[derive(Clone, Copy, Default)]
struct State {
    step: usize,
    active: Option<(usize, &'static str)>,
    child: Option<&'static str>,
    owner: Option<usize>,
    http: Option<HttpObservation>,
    binding: Option<Binding>,
}

thread_local! {
    static STATE: Cell<Option<State>> = const { Cell::new(None) };
    static PENDING: Cell<Option<CleanupObservation>> = const { Cell::new(None) };
    static CLEANUP: Cell<Option<CleanupObservation>> = const { Cell::new(None) };
}

pub(super) struct Run;

pub(super) struct Pause(Option<State>);

pub(super) fn pause() -> Pause {
    Pause(STATE.with(|slot| slot.replace(None)))
}

impl Drop for Pause {
    fn drop(&mut self) {
        STATE.with(|slot| slot.set(self.0));
    }
}

impl Run {
    pub(super) fn begin() -> Self {
        CLEANUP.with(|slot| assert!(slot.get().is_none(), "no overlapping supplementary cleanup"));
        PENDING.with(|slot| slot.set(None));
        STATE.with(|slot| {
            assert!(slot.get().is_none(), "one supplementary diagnostic owner");
            slot.set(Some(State::default()));
        });
        Self
    }

    pub(super) fn for_owner(owner: usize) -> Self {
        let run = Self::begin();
        STATE.with(|slot| {
            let mut state = slot.get().unwrap();
            state.owner = Some(owner);
            slot.set(Some(state));
        });
        run
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if let Some(state) = STATE.with(|slot| slot.replace(None))
            && let (Some(owner), Some(http)) = (state.owner, state.http)
        {
            PENDING.with(|slot| {
                slot.set(Some(CleanupObservation {
                    owner,
                    step: state.step,
                    http,
                    binding: state.binding.filter(|binding| binding.index == http.index),
                    inspected: false,
                    snapshot: Snapshot::unavailable("unavailable"),
                }))
            });
        }
    }
}

// Only finite comparisons and the canonical created ID remain in memory. The
// ID is never formatted, hashed into output, or written to a diagnostic file.
#[derive(Clone, Copy)]
pub(super) struct Comparisons {
    pub(super) image: &'static str,
    pub(super) user: &'static str,
    pub(super) command: &'static str,
    pub(super) groups: &'static str,
}

#[derive(Clone, Copy)]
struct Binding {
    index: usize,
    id: [u8; 64],
    comparisons: Comparisons,
}

pub(super) fn observe_binding(owner: usize, index: usize, id: &str, comparisons: Comparisons) {
    let Ok(id) = <[u8; 64]>::try_from(id.as_bytes()) else {
        return;
    };
    if !id
        .iter()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return;
    }
    STATE.with(|slot| {
        let Some(mut state) = slot.get() else { return };
        if index < 10
            && state.owner == Some(owner)
            && state.active == Some((index, "bind_inspect"))
            && state.http.is_none()
        {
            state.binding = Some(Binding {
                index,
                id,
                comparisons,
            });
            slot.set(Some(state));
        }
    });
}

pub(super) struct InspectState<'a> {
    pub(super) status: Option<&'a str>,
    pub(super) running: Option<bool>,
    pub(super) dead: Option<bool>,
    pub(super) oom: Option<bool>,
    pub(super) error: Option<&'a str>,
}

#[derive(Clone, Copy)]
struct Snapshot {
    custody: &'static str,
    status: &'static str,
    running: &'static str,
    dead: &'static str,
    oom: &'static str,
    error: &'static str,
    reason: &'static str,
}

impl Snapshot {
    fn unavailable(custody: &'static str) -> Self {
        Self {
            custody,
            status: "unavailable",
            running: "unavailable",
            dead: "unavailable",
            oom: "unavailable",
            error: "unavailable",
            reason: "unavailable",
        }
    }
}

#[derive(Clone, Copy)]
struct CleanupObservation {
    owner: usize,
    step: usize,
    http: HttpObservation,
    binding: Option<Binding>,
    inspected: bool,
    snapshot: Snapshot,
}

pub(super) struct Cleanup;

impl Cleanup {
    pub(super) fn for_owner(owner: usize) -> Self {
        let pending = PENDING.with(|slot| slot.replace(None));
        CLEANUP.with(|slot| slot.set(pending.filter(|pending| pending.owner == owner)));
        Self
    }

    pub(super) fn emit(self) {
        if let Some(line) = materialization_line() {
            // A closed diagnostic pipe must not replace the original panic or
            // prevent the original terminal cleanup handler from running.
            let _ = writeln!(std::io::stderr(), "{line}");
        }
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        CLEANUP.with(|slot| slot.set(None));
    }
}

pub(super) fn observe_cleanup_inspect(
    owner: usize,
    index: usize,
    requested: Option<&str>,
    authenticated: bool,
    value: InspectState<'_>,
) {
    CLEANUP.with(|slot| {
        let Some(mut pending) = slot.get() else {
            return;
        };
        let Some(binding) = pending.binding else {
            return;
        };
        if pending.inspected
            || pending.owner != owner
            || pending.http.index != index
            || requested.map(str::as_bytes) != Some(binding.id.as_slice())
        {
            return;
        }
        // First existing name inspect only. A later successful lookup cannot
        // repair a conflicting first response. Foreign fields are not retained.
        pending.inspected = true;
        pending.snapshot = if !authenticated {
            Snapshot::unavailable("identity_mismatch")
        } else {
            let flag = |value| match value {
                Some(true) => "true",
                Some(false) => "false",
                None => "unavailable",
            };
            let status = match value.status {
                Some("created") => "created",
                Some("running") => "running",
                Some("paused") => "paused",
                Some("restarting") => "restarting",
                Some("removing") => "removing",
                Some("exited") => "exited",
                Some("dead") => "dead",
                Some(_) => "unknown",
                None => "unavailable",
            };
            let (error, reason) = match value.error {
                Some("") => ("empty", "none"),
                Some(message)
                    if message.len() <= 65_536
                        && !message
                            .chars()
                            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) =>
                {
                    ("unclassified", "unclassified")
                }
                _ => ("unavailable", "unavailable"),
            };
            Snapshot {
                custody: "owned",
                status,
                running: flag(value.running),
                dead: flag(value.dead),
                oom: flag(value.oom),
                error,
                reason,
            }
        };
        slot.set(Some(pending));
    });
}

fn materialization_line() -> Option<String> {
    CLEANUP.with(|slot| {
        let pending = slot.get()?;
        let (case, role) = labels(pending.http.index, "start")?;
        let comparisons = pending.binding.map_or(Comparisons { image:"unavailable",user:"unavailable",command:"unavailable",groups:"unavailable" }, |binding| binding.comparisons);
        let Snapshot {custody,status,running,dead,oom,error,reason} = pending.snapshot;
        Some(format!("DOCKERLENS_NATIVE_SUPPLEMENTARY_MATERIALIZATION: step={} case={case} role={role} op=start image={} user={} command={} groups={} cleanup={custody} state={status} running={running} dead={dead} oom={oom} error={error} reason={reason}",pending.step,comparisons.image,comparisons.user,comparisons.command,comparisons.groups))
    })
}

#[cfg(test)]
pub(super) fn observed_materialization_line() -> Option<String> {
    materialization_line()
}

fn labels(index: usize, operation: &str) -> Option<(&'static str, &'static str)> {
    let case = ["omitted", "one", "pair", "named", "mixed", "unknown"].get(index / 2)?;
    let role = if index.is_multiple_of(2) && index < 10 {
        "oracle"
    } else {
        "rendered"
    };
    let allowed = match operation {
        "absence_lookup" | "bind_inspect" | "start" | "inspect_before" | "inspect_after" => {
            index <= 10
        }
        "create_cli" => index < 10 && index.is_multiple_of(2),
        "create_rendered" => index <= 10 && (index == 10 || !index.is_multiple_of(2)),
        "prepare" | "collect" => index < 10,
        "group_database" => index == 0,
        _ => false,
    };
    allowed.then_some((*case, role))
}

pub(super) fn stage(index: usize, operation: &'static str) {
    let (case, role) = labels(index, operation).expect("closed supplementary operation");
    STATE.with(|slot| {
        let mut state = slot.get().expect("bound supplementary diagnostic owner");
        assert!(state.child.is_none(), "no overlapping supplementary child");
        state.step += 1;
        assert!(
            state.step <= 87,
            "bounded supplementary diagnostic sequence"
        );
        state.active = Some((index, operation));
        slot.set(Some(state));
        eprintln!(
            "DOCKERLENS_NATIVE_SUPPLEMENTARY_STAGE: step={} case={case} role={role} op={operation}",
            state.step
        );
    });
}

pub(super) struct Child(Option<&'static str>);

pub(super) fn child(layer: &'static str) -> Child {
    assert!(matches!(layer, "outer_exec_timer" | "curl_timer"));
    let previous = STATE.with(|slot| {
        let mut state = slot.get()?;
        let previous = state.child;
        assert!(previous.is_none(), "one original supplementary child");
        state.child = Some(layer);
        slot.set(Some(state));
        previous
    });
    Child(previous)
}

impl Drop for Child {
    fn drop(&mut self) {
        STATE.with(|slot| {
            if let Some(mut state) = slot.get() {
                state.child = self.0;
                slot.set(Some(state));
            }
        });
    }
}

// Called with the exact ExitStatus returned by the existing child.wait(), after
// bounded stream joins and before the original stream/success assertions.
pub(super) fn observe(status: ExitStatus, limited: bool) {
    if status.success() || limited {
        return;
    }
    STATE.with(|slot| {
        let Some(state) = slot.get() else { return };
        let Some((index, operation)) = state.active else { return };
        let Some(layer) = state.child else { return };
        let Some((case, role)) = labels(index, operation) else { return };
        let (termination, value) = if let Some(code) = status.code() {
            ("exit", code)
        } else if let Some(signal) = status.signal() {
            ("signal", signal)
        } else {
            return;
        };
        eprintln!("DOCKERLENS_NATIVE_SUPPLEMENTARY_CHILD: step={} case={case} role={role} op={operation} layer={layer} termination={termination} value={value}", state.step);
    });
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct HttpError {
    pub(super) envelope: &'static str,
    pub(super) class: &'static str,
    pub(super) reason: &'static str,
}

impl HttpError {
    pub(super) fn unavailable(envelope: &'static str) -> Self {
        Self {
            envelope,
            class: "unavailable",
            reason: "unavailable",
        }
    }
}

#[derive(Clone, Copy)]
struct HttpObservation {
    index: usize,
    status: u16,
    error: HttpError,
}

pub(super) fn http_scope(owner: usize, index: usize) -> bool {
    STATE.with(|slot| {
        slot.get().is_some_and(|state| {
            index < 10
                && state.owner == Some(owner)
                && state.active == Some((index, "start"))
                && state.child.is_none()
                && state.http.is_none()
        })
    })
}

fn http_line(state: State, observed: HttpObservation) -> String {
    let (case, role) = labels(observed.index, "start").unwrap();
    let HttpError {
        envelope,
        class,
        reason,
    } = observed.error;
    format!(
        "DOCKERLENS_NATIVE_SUPPLEMENTARY_HTTP: step={} case={case} role={role} op=start site=lifecycle_start expected=204 actual={} envelope={envelope} class={class} reason={reason}",
        state.step, observed.status
    )
}

// Original parsed response only, after api_capture's success guard. No new I/O.
pub(super) fn observe_http_start(owner: usize, index: usize, status: u16, error: HttpError) {
    if status == 204 || !http_scope(owner, index) {
        return;
    }
    STATE.with(|slot| {
        let mut state = slot.get().unwrap();
        let observed = HttpObservation {
            index,
            status,
            error,
        };
        state.http = Some(observed);
        slot.set(Some(state));
        eprintln!("{}", http_line(state, observed));
    });
}

#[cfg(test)]
pub(super) fn observed_http_line() -> Option<String> {
    STATE.with(|slot| {
        let state = slot.get()?;
        Some(http_line(state, state.http?))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supplementary_http_scope_requires_original_owner_index_stage_and_positive_slot() {
        let error = HttpError {
            envelope: "message",
            class: "identity",
            reason: "invalid_argument",
        };
        observe_http_start(1, 0, 500, error);
        assert!(observed_http_line().is_none());
        let guard = Run::for_owner(1);
        stage(0, "prepare");
        observe_http_start(1, 0, 500, error);
        assert!(observed_http_line().is_none());
        stage(1, "start");
        observe_http_start(1, 0, 500, error);
        assert!(observed_http_line().is_none());
        stage(10, "start");
        observe_http_start(1, 10, 500, error);
        assert!(observed_http_line().is_none());
        stage(0, "start");
        observe_http_start(2, 0, 500, error);
        observe_http_start(1, 0, 204, error);
        assert!(observed_http_line().is_none());
        observe_http_start(1, 0, 500, error);
        let original = observed_http_line().unwrap();
        observe_http_start(1, 0, 409, error);
        assert_eq!(observed_http_line().as_ref(), Some(&original));
        drop(guard);
        observe_http_start(1, 0, 500, error);
        assert!(observed_http_line().is_none());
        let _unbound = Run::begin();
        stage(0, "start");
        observe_http_start(1, 0, 500, error);
        assert!(observed_http_line().is_none());
    }

    #[test]
    fn labels_refuse_unreachable_operations() {
        for (index, operation) in [
            (11, "absence_lookup"),
            (1, "create_cli"),
            (0, "create_rendered"),
            (10, "create_cli"),
            (10, "prepare"),
            (1, "group_database"),
            (0, "private"),
        ] {
            assert!(labels(index, operation).is_none());
        }
        assert_eq!(labels(10, "start"), Some(("unknown", "rendered")));
        assert_eq!(labels(0, "group_database"), Some(("omitted", "oracle")));
    }

    #[test]
    fn unwind_clears_the_owner_before_cleanup() {
        let result = std::panic::catch_unwind(|| {
            let _run = Run::begin();
            stage(0, "absence_lookup");
            let _child = child("curl_timer");
            panic!("inert original failure");
        });
        assert!(result.is_err());
        STATE.with(|slot| assert!(slot.get().is_none()));
    }

    #[test]
    fn supplementary_retirement_pause_restores_stage_without_adopting_cleanup_child() {
        let _run = Run::for_owner(1);
        stage(0, "group_database");
        let original = STATE.with(|slot| slot.get().unwrap().step);
        let panic = std::panic::catch_unwind(|| {
            let _pause = pause();
            let _child = child("curl_timer");
            assert!(!http_scope(1, 0));
            STATE.with(|slot| assert!(slot.get().is_none()));
            panic!("inert cleanup failure");
        });
        assert!(panic.is_err());
        STATE.with(|slot| {
            let state = slot.get().unwrap();
            assert!(
                state.step == original
                    && state.active == Some((0, "group_database"))
                    && state.child.is_none()
            );
        });
    }

    #[test]
    fn supplementary_materialization_requires_bound_scope_and_first_identity() {
        let comparisons = Comparisons {
            image: "match",
            user: "match",
            command: "match",
            groups: "match",
        };
        let guard = Run::for_owner(1);
        stage(7, "bind_inspect");
        observe_binding(2, 7, &"a".repeat(64), comparisons);
        observe_binding(1, 6, &"a".repeat(64), comparisons);
        observe_binding(1, 7, &"a".repeat(64), comparisons);
        stage(7, "start");
        observe_http_start(
            1,
            7,
            500,
            HttpError {
                envelope: "message",
                class: "runtime",
                reason: "unclassified",
            },
        );
        drop(guard);
        assert!(observed_materialization_line().is_none());
        let cleanup = Cleanup::for_owner(1);
        let value = || InspectState {
            status: Some("created"),
            running: Some(false),
            dead: Some(false),
            oom: Some(false),
            error: Some("PRIVATE_STATE_ERROR"),
        };
        observe_cleanup_inspect(2, 7, Some(&"a".repeat(64)), true, value());
        observe_cleanup_inspect(1, 6, Some(&"a".repeat(64)), true, value());
        observe_cleanup_inspect(1, 7, Some(&"b".repeat(64)), true, value());
        assert!(
            observed_materialization_line()
                .unwrap()
                .contains("cleanup=unavailable")
        );
        observe_cleanup_inspect(1, 7, Some(&"a".repeat(64)), false, value());
        observe_cleanup_inspect(1, 7, Some(&"a".repeat(64)), true, value());
        assert!(
            observed_materialization_line()
                .unwrap()
                .contains("cleanup=identity_mismatch state=unavailable")
        );
        drop(cleanup);
        assert!(observed_materialization_line().is_none());

        let guard = Run::for_owner(1);
        stage(7, "start");
        observe_http_start(1, 7, 204, HttpError::unavailable("not_error_status"));
        drop(guard);
        let _cleanup = Cleanup::for_owner(1);
        assert!(observed_materialization_line().is_none(), "success silence");
    }

    #[test]
    fn supplementary_materialization_missing_binding_and_wrong_cleanup_owner_stay_unknown() {
        let run = Run::for_owner(1);
        stage(7, "start");
        observe_http_start(1, 7, 500, HttpError::unavailable("empty"));
        drop(run);
        let cleanup = Cleanup::for_owner(1);
        assert!(observed_materialization_line().unwrap().contains(
            "image=unavailable user=unavailable command=unavailable groups=unavailable cleanup=unavailable"
        ));
        drop(cleanup);
        let run = Run::for_owner(1);
        stage(7, "start");
        observe_http_start(1, 7, 500, HttpError::unavailable("empty"));
        drop(run);
        let _foreign_cleanup = Cleanup::for_owner(2);
        assert!(observed_materialization_line().is_none());
    }
}
