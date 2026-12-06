//! Test-only attribution of the original waited child; never an inner-status oracle.

use std::cell::Cell;
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;

#[derive(Clone, Copy, Default)]
struct State {
    step: usize,
    active: Option<(usize, &'static str)>,
    child: Option<&'static str>,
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

#[cfg(test)]
mod tests {
    use super::*;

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
