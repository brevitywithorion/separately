mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("separately-report-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn probe_cmd(canary: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_separately"));
    cmd.arg("probe").arg(canary);
    for arg in args {
        cmd.arg(arg);
    }
    if cfg!(target_os = "linux") {
        let display_set = std::env::var("DISPLAY")
            .map(|value| !value.is_empty())
            .unwrap_or(false)
            || std::env::var("WAYLAND_DISPLAY")
                .map(|value| !value.is_empty())
                .unwrap_or(false);
        if !display_set {
            cmd.env("DISPLAY", ":99");
        }
    }
    cmd
}

fn run_probe(canary: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = probe_cmd(canary, args);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().unwrap()
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn report_is_written_on_pass_and_failure_without_secret_contents() {
    let dir = tmp("secret");
    let canary = common::canary_app();
    let report = dir.join("probe-report.json");
    let secret = "canary-secret-value-9f3a";
    let output = run_probe(
        &canary,
        &["--verify", "--report", report.to_str().unwrap()],
        &[
            ("CANARY_LEAK_HOME", ".secret/token"),
            ("CANARY_LEAK_CONTENT", secret),
            ("SEPARATELY_TEST_SECRET", secret),
        ],
    );
    let stderr = stderr_of(&output);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert_eq!(output.status.code(), Some(22), "{stdout}\n{stderr}");
    assert!(report.is_file(), "missing {}", report.display());
    let text = fs::read_to_string(&report).unwrap();
    assert!(!text.contains(secret), "secret leaked into report: {text}");
    assert!(
        !stderr.contains(secret),
        "secret leaked into stderr: {stderr}"
    );
    assert!(
        !stdout.contains(secret),
        "secret leaked into stdout: {stdout}"
    );
    assert!(text.contains("\"schema\":1"), "{text}");
    assert!(text.contains("\"status\":\"failed\""), "{text}");
    assert!(text.contains("\"exit_code\":22"), "{text}");
    assert!(text.contains("\"failing_phase\":4"), "{text}");
    assert!(
        text.contains("\"leaked_paths\":[\".secret/token\"]"),
        "{text}"
    );
    assert!(text.contains("\"remediation_hint\":\""), "{text}");
    assert!(text.contains("\"candidate_attempts\":["), "{text}");
    assert!(text.contains("\"duration_ms\":"), "{text}");
}

#[test]
fn report_is_written_for_collapse_and_inconclusive() {
    let dir = tmp("codes");
    let canary = common::canary_app();
    let collapse_report = dir.join("collapse.json");
    let collapse = run_probe(
        &canary,
        &["--verify", "--report", collapse_report.to_str().unwrap()],
        &[("CANARY_COLLAPSE_SECOND", "1")],
    );
    assert_eq!(collapse.status.code(), Some(23), "{}", stderr_of(&collapse));
    let collapse_text = fs::read_to_string(&collapse_report).unwrap();
    assert!(
        collapse_text.contains("\"exit_code\":23"),
        "{collapse_text}"
    );
    assert!(
        collapse_text.contains("\"failing_phase\":2"),
        "{collapse_text}"
    );
    assert!(
        collapse_text.contains("\"status\":\"failed\""),
        "{collapse_text}"
    );

    let inconclusive_report = dir.join("inconclusive.json");
    let inconclusive = run_probe(
        &canary,
        &[
            "--verify",
            "--timeout",
            "2",
            "--report",
            inconclusive_report.to_str().unwrap(),
        ],
        &[("CANARY_NO_WRITE", "1")],
    );
    assert_eq!(
        inconclusive.status.code(),
        Some(24),
        "{}",
        stderr_of(&inconclusive)
    );
    let inconclusive_text = fs::read_to_string(&inconclusive_report).unwrap();
    assert!(
        inconclusive_text.contains("\"exit_code\":24"),
        "{inconclusive_text}"
    );
    assert!(
        inconclusive_text.contains("\"failing_phase\":1"),
        "{inconclusive_text}"
    );
}

#[test]
fn pass_report_contains_emitted_yaml_and_os_checks() {
    let dir = tmp("pass");
    let canary = common::canary_app();
    let report = dir.join("pass.json");
    let output = run_probe(
        &canary,
        &["--verify", "--report", report.to_str().unwrap()],
        &[],
    );
    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let text = fs::read_to_string(&report).unwrap();
    assert!(text.contains("\"status\":\"passed\""), "{text}");
    assert!(text.contains("\"exit_code\":0"), "{text}");
    assert!(text.contains("\"leaked_paths\":[]"), "{text}");
    assert!(text.contains("\"emitted_yaml\":\"schema: 1"), "{text}");
    assert!(text.contains("verification:\\n  tier: untested"), "{text}");
    assert!(text.contains("shareable_paths: []"), "{text}");
    assert!(text.contains("\"os_checks\":{"), "{text}");
    #[cfg(target_os = "linux")]
    assert!(text.contains("\"linux_bwrap_sentinel\":"), "{text}");
}

#[test]
fn progress_json_streams_monotonic_ndjson_events() {
    let canary = common::canary_app();
    let output = run_probe(&canary, &["--verify", "--progress-json"], &[]);
    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let mut events: Vec<&str> = vec![];
    let mut timestamps: Vec<u64> = vec![];
    for line in stderr.lines() {
        assert!(line.starts_with('{') && line.ends_with('}'), "{line}");
        let event = line
            .split("\"event\":\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or("");
        assert!(!event.is_empty(), "{line}");
        events.push(event);
        let timestamp = line
            .split("\"timestamp_ms\":")
            .nth(1)
            .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|digits| digits.parse::<u64>().ok())
            .unwrap_or(0);
        assert!(timestamp > 0, "{line}");
        timestamps.push(timestamp);
    }
    assert!(!events.is_empty(), "no progress events");
    for name in [
        "phase_start",
        "phase_progress",
        "candidate_result",
        "probe_complete",
    ] {
        assert!(events.contains(&name), "missing {name}: {events:?}");
    }
    for pair in timestamps.windows(2) {
        assert!(
            pair[0] <= pair[1],
            "timestamps not monotonic: {timestamps:?}"
        );
    }
    let last = stderr.lines().last().unwrap();
    assert!(last.contains("\"event\":\"probe_complete\""), "{last}");
    assert!(last.contains("\"status\":\"passed\""), "{last}");
    assert!(last.contains("\"exit_code\":0"), "{last}");
}

#[cfg(target_os = "linux")]
#[test]
fn headless_linux_probe_exits_11_with_xvfb_hint() {
    let canary = common::canary_app();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_separately"));
    cmd.arg("probe")
        .arg(&canary)
        .args(["--verify", "--timeout", "2"])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY");
    let output = cmd.output().unwrap();
    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(11), "{stderr}");
    assert!(stderr.contains("error[ENV_UNSUPPORTED]"), "{stderr}");
    assert!(stderr.contains("xvfb-run"), "{stderr}");
}

#[test]
fn doctor_probe_env_reports_probe_prerequisites() {
    let out = Command::new(env!("CARGO_BIN_EXE_separately"))
        .args(["doctor", "--probe-env"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.code() == Some(0) || out.status.code() == Some(11),
        "{stdout}"
    );
    assert!(stdout.contains("probe "), "{stdout}");
    #[cfg(target_os = "linux")]
    {
        assert!(stdout.contains("probe bwrap:"), "{stdout}");
        assert!(stdout.contains("probe xvfb-run:"), "{stdout}");
    }
    #[cfg(target_os = "macos")]
    assert!(stdout.contains("probe codesign:"), "{stdout}");
    #[cfg(target_os = "windows")]
    assert!(stdout.contains("probe job-object:"), "{stdout}");
}

#[cfg(target_os = "linux")]
#[test]
fn unsuccessful_workspace_cleanup_never_emits_a_recipe_or_tries_the_next_candidate() {
    verify_unremovable_probe_workspace(None, 24);
}

#[cfg(target_os = "linux")]
#[test]
fn unsuccessful_workspace_cleanup_does_not_mask_a_profile_leak() {
    verify_unremovable_probe_workspace(Some(".secret/test-leak"), 22);
}

#[cfg(target_os = "linux")]
fn verify_unremovable_probe_workspace(leak: Option<&str>, expected_code: i32) {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;

    let dir = tmp(if leak.is_some() {
        "unremovable-leak"
    } else {
        "unremovable-workspace"
    });
    let report = dir.join("report.json");
    let recipes = dir.join("recipes");
    fs::create_dir(&recipes).unwrap();
    let canary = common::canary_app();
    assert!(canary.is_file(), "build the workspace canary first");
    let marker_text = format!(
        "cleanup fixture {} {}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let mut command = probe_cmd(
        &canary,
        &[
            "--verify",
            "--try-strategies",
            "--report",
            report.to_str().unwrap(),
            "--write",
            "--id",
            "cleanup-fixture",
        ],
    );
    if let Some(leak) = leak {
        command.env("CANARY_LEAK_HOME", leak);
    }
    let child = command
        .env("CANARY_READONLY_PROBE_SUBDIR", &marker_text)
        .env("SEPARATELY_RECIPES_DIR", &recipes)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let prefix = format!("sv-probe-{}-", child.id());
    let output = child.wait_with_output().unwrap();
    // Restore only the deliberately protected canary fixtures under this
    // specific child PID, then remove their now-removable temporary roots.
    let mut residue = 0;
    for entry in fs::read_dir("/tmp").unwrap().flatten() {
        if !entry.file_name().to_string_lossy().starts_with(&prefix)
            || !entry.file_type().unwrap().is_dir()
        {
            continue;
        }
        let root = entry.path();
        let mut matched = 0;
        for side in ["profile-a", "profile-b"] {
            let protected = root.join(side).join("cleanup-refusal");
            let marker = protected.join("owned-marker");
            if fs::read(&marker).is_ok_and(|m| m == marker_text.as_bytes()) {
                fs::set_permissions(&protected, fs::Permissions::from_mode(0o700)).unwrap();
                matched += 1;
            }
        }
        if matched > 0 {
            fs::remove_dir_all(root).unwrap();
            residue += matched;
        }
    }
    let stderr = stderr_of(&output);
    assert_eq!(
        residue, 2,
        "both isolated profile canaries wrote their state"
    );
    assert_eq!(output.status.code(), Some(expected_code), "{stderr}");
    let payload = fs::read_to_string(&report).unwrap();
    assert!(
        payload.contains(r#""probe_workspace_cleanup":"fail""#),
        "{payload}"
    );
    assert!(payload.contains(r#""emitted_yaml":null"#), "{payload}");
    if let Some(leak) = leak {
        assert!(payload.contains(leak), "{payload}");
    }
    assert!(stderr.contains("stopping the strategy ladder"), "{stderr}");
    assert_eq!(payload.matches(r#""candidate":"#).count(), 1, "{payload}");
    assert!(fs::read_dir(recipes).unwrap().next().is_none());
    fs::remove_dir_all(dir).unwrap();
}
