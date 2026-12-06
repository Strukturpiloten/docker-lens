//! Test-only attribution of the original waited child; never an inner-status oracle.

use std::cell::Cell;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;

#[derive(Clone, Copy, Default)]
struct State {
    step: usize,
    active: Option<(usize, &'static str)>,
    child: Option<&'static str>,
    owner: Option<usize>,
    http: Option<HttpObservation>,
}

thread_local! {
    static STATE: Cell<Option<State>> = const { Cell::new(None) };
}

pub(super) struct Run;

impl Run {
    pub(super) fn begin() -> Self {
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
        STATE.with(|slot| slot.set(None));
    }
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
}
