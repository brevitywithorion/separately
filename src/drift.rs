use crate::{config_unlink, sha256_hex};
use std::fs;
use std::io::{self, Read};
use std::path::Path;

const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Default)]
pub(super) struct Drift {
    pub class: &'static str,
    pub reason: Option<&'static str>,
    pub size_delta: i64,
    pub profile_hash: String,
    pub source_hash: String,
}

impl Drift {
    fn class(class: &'static str) -> Self {
        Self {
            class,
            ..Self::default()
        }
    }

    pub(super) fn skipped(reason: &'static str) -> Self {
        Self {
            class: "not_compared",
            reason: Some(reason),
            ..Self::default()
        }
    }
}

fn metadata(path: &Path) -> Result<Option<fs::Metadata>, &'static str> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("unreadable"),
    }
}

fn fingerprint(path: &Path, meta: &fs::Metadata) -> Result<(i64, String), &'static str> {
    if meta.len() > MAX_FILE_BYTES {
        return Err("too_large");
    }
    let expected = config_unlink::regular_identity(path).ok_or("unverified_path")?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    // Open only a regular leaf. Do not block if a local editor replaces a
    // previously observed file with a pipe while a diff is in progress.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0x20000;
        const O_NONBLOCK: i32 = 0x800;
        options.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0x100;
        const O_NONBLOCK: i32 = 0x4;
        options.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }
    let mut file = options.open(path).map_err(|_| "unreadable")?;
    let opened = file.metadata().map_err(|_| "unreadable")?;
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        Some((opened.dev(), opened.ino(), 0))
    };
    #[cfg(windows)]
    let identity = config_unlink::windows_file_identity(&file);
    #[cfg(not(any(unix, windows)))]
    let identity = None;
    if !opened.is_file() || config_unlink::redirected(&opened) || identity != Some(expected) {
        return Err("unverified_path");
    }
    if opened.len() > MAX_FILE_BYTES {
        return Err("too_large");
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "unreadable")?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("too_large");
    }
    let after = file.metadata().map_err(|_| "unreadable")?;
    if bytes.len() as u64 != opened.len()
        || after.len() != opened.len()
        || after.modified().ok() != opened.modified().ok()
        || config_unlink::regular_identity(path) != Some(expected)
    {
        return Err("changed");
    }
    Ok((bytes.len() as i64, sha256_hex(&bytes)))
}

fn compare(
    base: &Path,
    target: &Path,
    source: &Path,
    registered: bool,
) -> Result<Drift, &'static str> {
    let target_meta = config_unlink::inspect(base, target).map_err(|_| "unverified_path")?;
    let target_is_link = if let Some(meta) = &target_meta {
        if meta.is_symlink() {
            if !registered
                || !fs::read_link(target)
                    .ok()
                    .is_some_and(|actual| config_unlink::same_link_destination(&actual, source))
            {
                return Err("unverified_link");
            }
            true
        } else {
            if config_unlink::redirected(meta) {
                return Err("unverified_path");
            }
            false
        }
    } else {
        false
    };
    let source_meta = if registered {
        let found = metadata(source)?;
        if found.is_some()
            && !fs::canonicalize(source)
                .ok()
                .is_some_and(|actual| config_unlink::same_link_destination(&actual, source))
        {
            return Err("unverified_path");
        }
        found
    } else {
        config_unlink::inspect(base, source).map_err(|_| "unverified_path")?
    };
    let Some(source_meta) = source_meta else {
        return Ok(Drift::class(if target_is_link {
            "broken_link"
        } else {
            "missing_in_source"
        }));
    };
    let Some(target_meta) = target_meta else {
        return Ok(Drift::class("missing_in_profile"));
    };
    if target_meta.is_dir() || source_meta.is_dir() {
        return Err("directory");
    }
    if !source_meta.is_file()
        || config_unlink::redirected(&source_meta)
        || (!target_is_link && !target_meta.is_file())
    {
        return Err("not_regular");
    }
    if target_is_link || (registered && config_unlink::same_regular_file(target, source)) {
        // Link identity does not require reading shared settings contents.
        return Ok(Drift::class("linked"));
    }

    let (profile_len, profile_hash) = fingerprint(target, &target_meta)?;
    let (source_len, source_hash) = fingerprint(source, &source_meta)?;
    Ok(Drift {
        class: if profile_hash == source_hash {
            "identical"
        } else {
            "diverged"
        },
        reason: None,
        size_delta: profile_len - source_len,
        profile_hash,
        source_hash,
    })
}

pub(super) fn inspect(base: &Path, target: &Path, source: &Path, registered: bool) -> Drift {
    compare(base, target, source, registered).unwrap_or_else(Drift::skipped)
}
