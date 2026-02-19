use std::sync::LazyLock;

/// Defines the application version.
///
/// When built inside a git repository the version includes the short commit
/// hash and build date (e.g. `v0.1.0-abc1234-2026-02-15`).  When git info is
/// unavailable (tarball builds, CI without checkout, etc.) it falls back to
/// the plain crate version.
pub static VERSION: LazyLock<String> = LazyLock::new(|| {
    let sha = env!("VERGEN_GIT_SHA");
    let date = env!("VERGEN_BUILD_DATE");

    if sha.contains("VERGEN_IDEMPOTENT") || sha.is_empty() {
        format!("v{}", env!("CARGO_PKG_VERSION"))
    } else {
        format!(
            "v{}-{}-{}",
            env!("CARGO_PKG_VERSION"),
            &sha[..sha.len().min(7)],
            date
        )
    }
});
