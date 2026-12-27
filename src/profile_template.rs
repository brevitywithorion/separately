use crate::config_unlink::refuse;
use crate::profile_purge::{same_volume, Directory};
use crate::Failure;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

const PROFILE: &str = "{profile_dir}";

/// Use the same expansion in planned commands, actual launches and probes.
/// Normalize only the placeholder and its path tail, never unrelated URLs,
/// fixed recipe arguments or later path-list entries.
pub(crate) fn expand(template: &str, profile: &Path) -> String {
    expand_for(template, &profile.to_string_lossy(), cfg!(windows))
}

fn expand_for(template: &str, profile: &str, windows: bool) -> String {
    if !windows {
        return template.replace(PROFILE, profile);
    }
    let mut fragments = template.split(PROFILE);
    let mut output = String::from(fragments.next().unwrap_or_default());
    for tail in fragments {
        output.extend(profile.chars().map(windows_separator));
        if tail.starts_with(['/', '\\']) {
            // A profile path / path-list tail ends at a non-path separator,
            // such as a Windows PATH separator or a URI/query boundary.
            let end = tail
                .find([';', ',', '?', '#', '|', ':'])
                .unwrap_or(tail.len());
            output.extend(tail[..end].chars().map(windows_separator));
            output.push_str(&tail[end..]);
        } else {
            output.push_str(tail);
        }
    }
    output
}

// Only provision paths the recipe explicitly derives from this profile.
// Literal paths and unrelated environment settings are never created.
pub(crate) fn prepare_private_temp_dirs(
    base: &Path,
    data: &Path,
    env: &BTreeMap<String, String>,
) -> Result<(), Failure> {
    let mut targets = BTreeSet::new();
    for (name, template) in env {
        let temp_var = ["TMPDIR", "TEMP", "TMP"]
            .iter()
            .any(|key| name == key || (cfg!(windows) && name.eq_ignore_ascii_case(key)));
        if !temp_var {
            continue;
        }
        let Some(tail) = template.strip_prefix(PROFILE) else {
            continue;
        };
        if !(tail.starts_with('/') || (cfg!(windows) && tail.starts_with('\\'))) {
            continue;
        }
        let expanded = PathBuf::from(expand(template, data));
        let rel = expanded
            .strip_prefix(data)
            .map_err(|_| refuse(&expanded, "temporary directory is outside the profile"))?;
        if tail.contains(PROFILE) || rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            return Err(refuse(
                &expanded,
                "temporary directory must be a normal child of the profile",
            ));
        }
        if !rel.as_os_str().is_empty() {
            targets.insert(rel.to_path_buf());
        }
    }
    if targets.is_empty() {
        return Ok(());
    }

    let io_failure = |path: &Path, error: io::Error| Failure::EnvUnsupported {
        missing: format!(
            "cannot prepare profile temporary directory {}: {error}",
            path.display()
        ),
        fix: "check the recipe and profile directory permissions, then run again".into(),
    };
    let root = fs::canonicalize(base).map_err(|err| io_failure(base, err))?;
    let root_pin = Directory::read(&root, true)?
        .ok_or_else(|| refuse(&root, "profile store disappeared during launch"))?;
    let relative_data = data
        .strip_prefix(base)
        .map_err(|_| refuse(data, "profile data is outside the store"))?;
    let mut parent = root;
    let mut pins = vec![root_pin];
    for part in relative_data.components() {
        parent.push(part);
        let pin = Directory::read(&parent, true)?
            .ok_or_else(|| refuse(&parent, "profile directory disappeared during launch"))?;
        same_volume(&pin, &pins[0])?;
        pins.push(pin);
    }
    for target in targets {
        let mut path = parent.clone();
        let mut children = Vec::new();
        for part in target.components() {
            pins.iter()
                .chain(&children)
                .try_for_each(Directory::unchanged)?;
            path.push(part);
            let mut dir = Directory::read(&path, true)?;
            if dir.is_none() {
                #[cfg(unix)]
                let created = {
                    use std::os::unix::fs::DirBuilderExt;
                    fs::DirBuilder::new().mode(0o700).create(&path)
                };
                #[cfg(not(unix))]
                let created = fs::create_dir(&path);
                match created {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(io_failure(&path, err)),
                }
                dir = Directory::read(&path, true)?;
            }
            let pin = dir.ok_or_else(|| refuse(&path, "temporary directory disappeared"))?;
            same_volume(&pin, &pins[0])?;
            children.push(pin);
        }
        pins.iter()
            .chain(&children)
            .try_for_each(Directory::unchanged)?;
    }
    Ok(())
}

fn windows_separator(ch: char) -> char {
    if ch == '/' {
        '\\'
    } else {
        ch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_arguments_and_nested_environment_paths_are_native() {
        let root = r"C:\Test home/state\数据";
        assert_eq!(
            expand_for(
                "--extensions-dir={profile_dir}/settings/asset cache",
                root,
                true
            ),
            r"--extensions-dir=C:\Test home\state\数据\settings\asset cache"
        );
        assert_eq!(
            expand_for("{profile_dir}\\Local/cache/store", root, true),
            r"C:\Test home\state\数据\Local\cache\store"
        );
        assert_eq!(
            expand_for("{profile_dir}/app/local/cache", "//host/share/state", true),
            r"\\host\share\state\app\local\cache"
        );
    }

    #[test]
    fn literal_urls_and_path_list_delimiters_remain_unchanged() {
        let root = r"D:\separate";
        assert_eq!(
            expand_for(
                "{profile_dir}/one/two;https://host/a/b;{profile_dir}/three/four",
                root,
                true
            ),
            r"D:\separate\one\two;https://host/a/b;D:\separate\three\four"
        );
        assert_eq!(
            expand_for("--proxy=https://host/a/b?next=/x", root, true),
            "--proxy=https://host/a/b?next=/x"
        );
        assert_eq!(
            expand_for("{profile_dir}/one/two?value=/untouched", root, true),
            r"D:\separate\one\two?value=/untouched"
        );
        assert_eq!(
            expand_for(
                "{profile_dir}/one/two=https://host/keep/slashes",
                root,
                true
            ),
            r"D:\separate\one\two=https://host/keep/slashes"
        );
    }

    #[test]
    fn posix_expands_without_rewriting_literal_backslashes() {
        assert_eq!(
            expand_for(
                r"{profile_dir}/one/two;{profile_dir}/foo\bar",
                "/tmp/test home",
                false
            ),
            r"/tmp/test home/one/two;/tmp/test home/foo\bar"
        );
    }
}
