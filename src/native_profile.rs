//! Admission for the test harness only. Capture and negotiation remain independent.

pub(crate) fn require_current() {
    let read = |key| std::env::var(key).ok();
    assert!(
        is_current(
            read("NATIVE_LANE").as_deref(),
            read("NATIVE_DAEMON_MODE").as_deref(),
            read("NATIVE_ENGINE_VERSION").as_deref(),
            read("NATIVE_API_VERSION").as_deref(),
            read("NATIVE_DOCKER_PACKAGE").as_deref(),
        ),
        "exact upstream native profile required"
    );
}

pub(crate) fn is_current(
    lane: Option<&str>,
    mode: Option<&str>,
    engine: Option<&str>,
    api: Option<&str>,
    package: Option<&str>,
) -> bool {
    matches!(
        (lane, mode, engine, api, package),
        (
            Some("upstream-rootful"),
            Some("rootful"),
            Some("29.8.1"),
            Some("1.56"),
            Some("")
        ) | (
            Some("upstream-rootless"),
            Some("rootless"),
            Some("29.8.1"),
            Some("1.56"),
            Some("")
        )
    )
}
