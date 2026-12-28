//! Inert boundary controls, not native kernel or compatibility evidence.
use super::*;

#[test]
fn supplementary_lifetime_boundary_controls() {
    if std::env::var_os("DL_SG_LIFETIME_INERT").is_none() {
        let output = std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/native_supplementary_lifetime_fixture.py"
            ))
            .arg(std::env::current_exe().unwrap())
            .output()
            .unwrap();
        if !output.status.success() {
            // Fixture diagnostics contain only finite counters and closed errors.
            std::io::stderr().write_all(&output.stderr).unwrap();
        }
        assert!(
            output.status.success(),
            "inert lifetime boundary driver failed"
        );
        std::io::stdout().write_all(&output.stdout).unwrap();
        return;
    }
    lifetime_case();
}

fn lifetime_case() {
    use crate::version::{
        ApiVersion, CapabilityScope, DaemonFacts, DaemonMode, EngineRelease, ObservationId,
    };
    let mode = std::env::var("DL_SG_LIFETIME_CASE").unwrap();
    let mut run = super::super::default_effect::allowlist_fixture("upstream-rootless");
    run.engine = "29.8.1".into();
    run.socket = std::env::var("DL_SG_LIFETIME_SOCKET").unwrap();
    run.names = CASES
        .into_iter()
        .flat_map(|(name, _, _)| {
            ["oracle", "rendered"].map(|role| format!("dl-sg-A1B2C3D4-{name}-{role}"))
        })
        .chain(std::iter::once("dl-sg-A1B2C3D4-unknown-rendered".into()))
        .collect();
    run.ids = vec![None; 11];
    run.attempted = vec![false; 11];
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Work);
    let observation_id = ObservationId::fresh().unwrap();
    let release = EngineRelease::new("29.8.1".into()).unwrap();
    let api_version = ApiVersion::new(NonZeroU16::new(1).unwrap(), 56);
    let scope = CapabilityScope {
        observation_id,
        release: release.clone(),
        api_version,
        mode: DaemonMode::Rootless,
    };
    run.facts = Some(DaemonFacts {
        observation_id,
        release: Some(release),
        api_version: Some(api_version),
        minimum_api_version: None,
        mode: DaemonMode::Rootless,
        capabilities: [
            Capability::StandaloneContainer,
            Capability::Command,
            Capability::ContainerLabels,
            Capability::ContainerUser,
            Capability::SupplementaryGroups,
        ]
        .into_iter()
        .map(|capability| CapabilityFact {
            capability,
            state: CapabilityState::Available,
            provenance: FactProvenance::NativeConformance,
            scope: Some(scope.clone()),
        })
        .collect(),
    });
    let image = json!({"id":format!("sha256:{}","c".repeat(64))});
    let mut states = Vec::new();
    let mut retirement = NumericRetirement::default();
    let diagnostic = supplementary_diagnostic::Run::for_owner(std::ptr::from_ref(&run).addr());
    let work = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for index in 0..6 {
            create_group_fixture(&mut run, index, &image);
            group_stage(index, "start");
            start(&run, index);
            group_stage(index, "inspect_before");
            let before = configured_groups(&run, index, &image);
            let _effect = effect(&run, index);
            group_stage(index, "inspect_after");
            assert!(configured_groups(&run, index, &image) == before);
            states.push(before);
        }
        group_stage(0, "group_database");
        let database = docker(
            &run,
            &[
                "exec".into(),
                "--user".into(),
                "12345:3456".into(),
                run.ids[0].as_ref().unwrap().clone(),
                "head".into(),
                "-c".into(),
                "4097".into(),
                "/etc/group".into(),
            ],
        );
        assert!(
            fixture_group_database(&database),
            "original live group read"
        );
        let backend = source_outer_backend();
        if mode != "baseline" {
            let captured = acquisition(&run, &states, backend);
            assert!(captured["selected_ids"] == 6, "original six-ID capture");
            retirement.retire(&mut run);
        }
        for index in 6..10 {
            create_group_fixture(&mut run, index, &image);
            group_stage(index, "start");
            start(&run, index);
            group_stage(index, "inspect_before");
            let before = configured_groups(&run, index, &image);
            let _effect = effect(&run, index);
            group_stage(index, "inspect_after");
            assert!(configured_groups(&run, index, &image) == before);
        }
        let negative = unknown_start_refusal(&mut run, &image);
        assert!(
            negative["never_started"] == true,
            "real unknown-role assertion"
        );
        if mode == "baseline" {
            let _capture = acquisition(&run, &states, backend);
        }
        run.finish_borrowed_work();
    }));
    drop(diagnostic);
    let before = (run.calls.get(), run.bytes.get());
    let started = Instant::now();
    run.borrowed_owner_phase = Some(BorrowedOwnerPhase::Cleanup(
        retirement.cleanup_anchor(started),
    ));
    let disposition =
        cleanup_range_after_removals(&mut run, 0..OWNER_SLOTS, retirement.closed_prefix).0;
    let disposition = if retirement.uncertain {
        CleanupDisposition::OuterTeardownRequired
    } else {
        disposition
    };
    let cleanup_calls = run.calls.get() - before.0 + retirement.calls;
    let owner = BoundOuterCleanupOwner {
        snapshot: Value::Null,
    };
    terminal_cleanup(&mut run, &owner, disposition);
    let work_failed = work.is_err();
    let original_payload = work.as_ref().err().map(|error| {
        error
            .downcast_ref::<&str>()
            .copied()
            .expect("closed injected work assertion")
    });
    let propagated = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        require_verified_result(work, disposition)
    }));
    if matches!(mode.as_str(), "baseline" | "success") {
        assert!(propagated.is_ok(), "inert work must succeed");
        assert!(
            disposition == CleanupDisposition::VerifiedAbsent,
            "terminal absence"
        );
        let measured = run.begin_borrowed_final(
            Instant::now(),
            before.0 - retirement.calls,
            before.1 - retirement.bytes,
        );
        assert!(
            measured.0 == 99 && cleanup_calls == 99,
            "unchanged 99 cleanup captures"
        );
        assert!(
            run.calls.get() - measured.0 == 103,
            "exact inert work units including acquisition reservation"
        );
    } else {
        assert!(propagated.is_err(), "injected failure must stay failed");
        if let Some(original) = original_payload {
            assert!(
                propagated
                    .as_ref()
                    .unwrap_err()
                    .downcast_ref::<&str>()
                    .copied()
                    == Some(original),
                "original work assertion must propagate unchanged"
            );
        }
        if mode == "early_failure" {
            assert!(
                disposition == CleanupDisposition::OuterTeardownRequired,
                "uncertain early removal must not be promoted"
            );
        }
    }
    println!(
        "LIFETIME_BOUNDARY: {{\"calls\":{},\"cleanup_calls\":{},\"early_calls\":{},\"closed_prefix\":{},\"work_failed\":{},\"uncertain\":{}}}",
        run.calls.get(),
        cleanup_calls,
        retirement.calls,
        retirement.closed_prefix,
        work_failed,
        retirement.uncertain
    );
}

#[test]
fn supplementary_retirement_preserves_one_deadline_and_cleanup_window() {
    let now = Instant::now();
    let retirement = NumericRetirement {
        elapsed: Duration::from_secs(31),
        ..NumericRetirement::default()
    };
    let cutoff = BorrowedOwnerPhase::Cleanup(retirement.cleanup_anchor(now))
        .cutoff(now + Duration::from_secs(90), true);
    assert!(
        cutoff == now + Duration::from_secs(15),
        "only unused original cleanup time remains"
    );
    let expired = NumericRetirement {
        elapsed: Duration::from_secs(47),
        ..NumericRetirement::default()
    };
    assert!(
        BorrowedOwnerPhase::Cleanup(expired.cleanup_anchor(now))
            .cutoff(now + Duration::from_secs(90), true)
            < now
    );
}
