use crate::Failure;
use std::fs;
use std::io::{self, IsTerminal};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Duration;

// Desktop shortcuts do not use terminal job control. Give their normal
// launches an owned group whose life can outlast the executable wrapper.
// Do not change interactive terminal semantics or bubblewrap's own session.
pub(crate) fn prepare_desktop_group(cmd: &mut Command, sandbox: bool) -> Result<bool, Failure> {
    if sandbox || io::stdin().is_terminal() {
        return Ok(false);
    }
    let readable = fs::read("/proc/self/stat")
        .ok()
        .and_then(|contents| stat_group(&contents))
        .is_some();
    if !readable {
        return Err(Failure::EnvUnsupported {
            missing: "cannot verify Linux desktop process lifetime without /proc".into(),
            fix: "run from a normal Linux desktop session with its process filesystem mounted"
                .into(),
        });
    }
    cmd.process_group(0);
    Ok(true)
}

fn stat_group(bytes: &[u8]) -> Option<(i32, bool)> {
    // The process name can contain spaces, parentheses, and non-UTF-8 bytes.
    // Only parse the ASCII fields after its final closing parenthesis.
    let close = bytes.iter().rposition(|byte| *byte == b')')?;
    let fields = &bytes[close + 1..];
    let mut fields = std::str::from_utf8(fields).ok()?.split_whitespace();
    let state = fields.next()?;
    let _parent = fields.next()?;
    let group = fields.next()?.parse().ok()?;
    Some((group, !matches!(state, "Z" | "X" | "x")))
}

fn group_exists(group: i32) -> bool {
    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }
    const ESRCH: i32 = 3;
    // A positive group from the spawned child makes the negative identifier
    // a group selector. Signal zero only queries existence; no signal is sent.
    let result = unsafe { kill(-group, 0) };
    result == 0 || io::Error::last_os_error().raw_os_error() != Some(ESRCH)
}

fn group_has_live_processes(group: i32) -> bool {
    if !group_exists(group) {
        return false;
    }
    let Ok(entries) = fs::read_dir("/proc") else {
        return true;
    };
    let mut saw_group = false;
    let mut incomplete = false;
    for entry in entries {
        let Ok(entry) = entry else {
            incomplete = true;
            continue;
        };
        if entry.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        match fs::read(entry.path().join("stat")) {
            Ok(contents) => match stat_group(&contents) {
                Some((member_group, live)) if member_group == group => {
                    if live {
                        return true;
                    }
                    saw_group = true;
                }
                Some(_) => {}
                None => incomplete = true,
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => incomplete = true,
        }
    }
    // An orphan zombie cannot touch the profile. Only accept a zombie-only
    // result when the scan could actually observe the group and was complete.
    if saw_group && !incomplete {
        return false;
    }
    group_exists(group)
}

pub(crate) fn wait_for_desktop_group(leader: u32) {
    let Ok(group) = i32::try_from(leader) else {
        return;
    };
    if group > 0 {
        while group_has_live_processes(group) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_group_parser_handles_complex_process_names_and_ignores_zombies() {
        assert_eq!(
            stat_group(b"123 (app ) with \xff) S 1 123 100"),
            Some((123, true))
        );
        assert_eq!(
            stat_group(b"456 (finished) Z 1 123 100"),
            Some((123, false))
        );
        assert_eq!(stat_group(b"456 (broken)"), None);
    }
}
