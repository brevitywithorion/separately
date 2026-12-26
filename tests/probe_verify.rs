mod common;

use separately::*;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::SystemTime;

fn host_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = ["HOME", "USERPROFILE", "APPDATA"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .map(PathBuf::from)
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs
}

fn host_mtimes(dirs: &[PathBuf]) -> Vec<Option<SystemTime>> {
    dirs.iter()
        .map(|dir| {
            std::fs::metadata(dir)
                .ok()
                .and_then(|metadata| metadata.modified().ok())
        })
        .collect()
}

fn probe_canary(extra_args: &[&str], envs: &[(&str, &str)]) -> Output {
    let canary = common::canary_app();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_separately"));
    cmd.arg("probe").arg(&canary).arg("--verify");
    cmd.args(extra_args);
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
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().unwrap()
}

#[test]
fn normal_canary_passes_and_leaves_host_mtimes_untouched() {
    let dirs = host_dirs();
    let before = host_mtimes(&dirs);
    let output = probe_canary(&[], &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
    for phase in ["phase 1/4:", "phase 2/4:", "phase 3/4:", "phase 4/4:"] {
        assert!(stderr.contains(phase), "{stderr}");
    }
    assert!(
        stderr.contains("decoy_home diff (0 leaked paths)"),
        "{stderr}"
    );
    let recipe = parse_recipe(&stdout).expect("emitted recipe parses");
    assert_eq!(recipe.verification.tier, VerificationTier::Untested);
    assert!(recipe.shareable_paths.is_empty());
    assert_eq!(before, host_mtimes(&dirs), "probe touched host home dirs");
}

#[test]
fn leak_home_canary_exits_22_and_lists_the_path() {
    let dirs = host_dirs();
    let before = host_mtimes(&dirs);
    let output = probe_canary(&[], &[("CANARY_LEAK_HOME", ".secret/token")]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(22),
        "{}\n{stderr}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(stderr.contains("error[PROBE_LEAK_DETECTED]"), "{stderr}");
    assert!(
        stderr.contains("LEAKED PATHS (outside profile_dir):"),
        "{stderr}"
    );
    assert!(stderr.contains(".secret/token"), "{stderr}");
    assert!(stderr.contains("bytes)"), "{stderr}");
    assert_eq!(before, host_mtimes(&dirs), "probe touched host home dirs");
}

#[test]
fn collapse_second_canary_exits_23() {
    let dirs = host_dirs();
    let before = host_mtimes(&dirs);
    let output = probe_canary(&[], &[("CANARY_COLLAPSE_SECOND", "1")]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(23),
        "{}\n{stderr}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        stderr.contains("error[PROBE_SINGLE_INSTANCE_COLLAPSE]"),
        "{stderr}"
    );
    assert!(stderr.contains("probe-b exited early"), "{stderr}");
    assert!(stderr.contains("while probe-a remained alive"), "{stderr}");
    assert!(
        stderr.contains("single-instance lock collapsed"),
        "{stderr}"
    );
    assert_eq!(before, host_mtimes(&dirs), "probe touched host home dirs");
}

#[test]
fn no_write_canary_exits_24() {
    let dirs = host_dirs();
    let before = host_mtimes(&dirs);
    let output = probe_canary(&["--timeout", "3"], &[("CANARY_NO_WRITE", "1")]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(24),
        "{}\n{stderr}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(stderr.contains("error[PROBE_INCONCLUSIVE]"), "{stderr}");
    assert!(
        stderr.contains("no files written to profile_dir within 3s"),
        "{stderr}"
    );
    assert_eq!(before, host_mtimes(&dirs), "probe touched host home dirs");
}

#[cfg(target_os = "linux")]
#[test]
fn missing_bubblewrap_never_executes_a_probe_target_on_the_host() {
    let root = std::env::temp_dir().join(format!(
        "separately-missing-probe-sandbox-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let directory = root.to_str().unwrap();
    let output = probe_canary(
        &["--timeout", "1"],
        &[("PATH", directory), ("HOME", directory)],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(24), "{stderr}");
    assert!(
        stderr.contains("bubblewrap is required for Linux probe execution"),
        "{stderr}"
    );
    assert!(!stderr.contains("bootstrap probe-a"), "{stderr}");
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[test]
fn gecko_launcher_handoff_does_not_pass_without_two_live_profiles() {
    let root =
        std::env::temp_dir().join(format!("separately-gecko-launcher-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let exe = root.join(if cfg!(windows) {
        "firefox.exe"
    } else {
        "firefox"
    });
    std::fs::copy(common::canary_app(), &exe).unwrap();
    std::fs::write(root.join("omni.ja"), b"fixture only").unwrap();
    std::fs::write(
        root.join(if cfg!(windows) {
            "xul.dll"
        } else {
            "libxul.so"
        }),
        b"fixture only",
    )
    .unwrap();

    // A fresh process carries only fixture settings. This avoids mutating
    // the environment of unrelated parallel tests, including DISPLAY.
    let report = root.join("windows-gecko-receipt.json");
    let quiet_probe = |no_wait| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_separately"));
        if cfg!(windows) && !no_wait {
            command
                .arg("probe")
                .arg(&exe)
                .args(["--verify", "--timeout", "3", "--report"])
                .arg(&report);
        } else {
            // The Linux fixture binary is an oracle for the launcher contract,
            // not Firefox Windows runtime. The real Windows option wiring is
            // asserted in probe_fingerprint and in the Windows path above.
            command = Command::new(std::env::current_exe().unwrap());
            command.args([
                "--exact",
                "probe_gecko_launcher_fixture_worker",
                "--ignored",
                "--nocapture",
            ]);
            command.env("SEPARATELY_TEST_GECKO_FIXTURE", &exe);
            command.env_remove("SEPARATELY_TEST_GECKO_NO_WAIT");
            if no_wait {
                command.env("SEPARATELY_TEST_GECKO_NO_WAIT", "1");
            }
        }
        command
            .env("CANARY_GECKO_LAUNCHER", "1")
            .env("DISPLAY", ":99");
        command.output().unwrap()
    };
    let negative = quiet_probe(true);
    assert!(negative.status.success(), "{negative:?}");
    assert!(
        String::from_utf8_lossy(&negative.stdout).contains("GECKO_NO_WAIT_REFUSED"),
        "{negative:?}"
    );
    let positive = quiet_probe(false);
    assert!(positive.status.success(), "{positive:?}");
    if cfg!(windows) {
        let receipt = String::from_utf8_lossy(&positive.stderr);
        assert!(
            receipt.contains("phase 2/4: dual-instance check"),
            "{receipt}"
        );
        assert!(
            receipt.contains("decoy_home diff (0 leaked paths)"),
            "{receipt}"
        );
        let saved = std::fs::read_to_string(report).unwrap();
        assert!(
            saved.contains(r#""windows_job_containment":"pass""#),
            "{saved}"
        );
    } else {
        assert!(
            String::from_utf8_lossy(&positive.stdout).contains("GECKO_WAIT_VERIFIED"),
            "{positive:?}"
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[ignore = "invoked as a fresh process by gecko_launcher_handoff_does_not_pass_without_two_live_profiles"]
#[test]
fn probe_gecko_launcher_fixture_worker() {
    let Some(raw) = std::env::var_os("SEPARATELY_TEST_GECKO_FIXTURE") else {
        return;
    };
    let exe = PathBuf::from(raw);
    let mut strategy = probe_path(&exe).unwrap().candidate_strategies.remove(0);
    if std::env::var_os("SEPARATELY_TEST_GECKO_NO_WAIT").is_some() {
        strategy.args.retain(|arg| arg != "--wait-for-browser");
        let attempt = verify_candidate(&exe, &strategy, 3, false, &mut |_| ());
        assert!(
            !attempt.passed && matches!(attempt.exit_code, 23 | 24),
            "{attempt:?}"
        );
        println!("GECKO_NO_WAIT_REFUSED");
        return;
    }
    if !cfg!(windows) {
        strategy.args.push("--wait-for-browser".into());
    }
    let attempt = verify_candidate(&exe, &strategy, 3, false, &mut |_| ());
    assert!(attempt.passed, "{attempt:?}");
    assert!(attempt.duration_ms >= STABILIZATION_MILLIS, "{attempt:?}");
    assert!(attempt.probe_a_pid.is_some() && attempt.probe_b_pid.is_some());
    assert_ne!(attempt.probe_a_pid, attempt.probe_b_pid);
    assert!(attempt.files_a > 0 && attempt.files_b > 0 && attempt.leaked_paths.is_empty());
    println!("GECKO_WAIT_VERIFIED");
}
