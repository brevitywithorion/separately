use crate::{parse_pids, Failure};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const GUARD: &str = "store.lease";
const LEGACY_MARKER: &str = "store.lock";
const MARKER_TAG: &str = "separately-store-lease-v2 ";
const MAX_MARKER: u64 = 256;
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn nonce() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let serial = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("{}-{now}-{serial}", std::process::id())
}

/// Stage a complete, private file without taking ownership of any file left
/// by another writer or process. The writer is closed before publication.
pub(super) fn stage_file(base: &Path, label: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    let path = base.join(format!(".{label}.pending-{}", nonce()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    let prepared = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = prepared {
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    Ok(path)
}

fn regular_file(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(Some(metadata)),
        Ok(_) => Err(io::Error::other("expected a regular store lock file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn marker_at(path: &Path) -> io::Result<Option<String>> {
    let Some(info) = regular_file(path)? else {
        return Ok(None);
    };
    if info.len() > MAX_MARKER {
        return Err(io::Error::other(
            "store marker exceeds the supported length",
        ));
    }
    let mut marker = String::new();
    match fs::File::open(path) {
        Ok(file) => {
            file.take(MAX_MARKER + 1).read_to_string(&mut marker)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    if marker.len() as u64 > MAX_MARKER {
        return Err(io::Error::other("store marker changed while reading"));
    }
    Ok(Some(marker))
}

fn generated_marker(marker: &str) -> bool {
    let mut lines = marker.lines();
    let Some(pid) = lines
        .next()
        .and_then(|pid| pid.parse::<u32>().ok())
        .filter(|pid| *pid != 0)
    else {
        return false;
    };
    let Some(token) = lines.next().and_then(|s| s.strip_prefix(MARKER_TAG)) else {
        return false;
    };
    let mut fields = token.split('-');
    fields.next().and_then(|x| x.parse::<u32>().ok()) == Some(pid)
        && fields.next().and_then(|x| x.parse::<u128>().ok()).is_some()
        && fields.next().and_then(|x| x.parse::<u64>().ok()).is_some()
        && fields.next().is_none()
        && lines.next().is_none()
}

fn open_guard(path: &Path) -> io::Result<fs::File> {
    regular_file(path)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    let actual = regular_file(path)?.ok_or_else(|| io::Error::other("store lease disappeared"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata()?;
        if (actual.dev(), actual.ino()) != (opened.dev(), opened.ino()) {
            return Err(io::Error::other("store lease changed while opening"));
        }
    }
    #[cfg(not(unix))]
    let _ = actual;
    Ok(file)
}

fn pause(deadline: Instant) -> bool {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return false;
    }
    std::thread::sleep(remaining.min(Duration::from_millis(25)));
    true
}

/// Serializes catalog transactions across threads and processes. The OS
/// owns the stable lock, and the fully written v1-path marker also lets
/// older binaries recognize a live mutation instead of racing an empty file.
pub(super) struct StoreLock {
    path: PathBuf,
    marker: String,
    _guard: fs::File,
}

impl StoreLock {
    pub(super) fn acquire(base: &Path) -> Result<Self, Failure> {
        Self::acquire_until(base, Instant::now() + Duration::from_secs(10))
    }

    pub(super) fn root(&self) -> &Path {
        self.path.parent().expect("store lease has a root")
    }

    fn acquire_until(base: &Path, deadline: Instant) -> Result<Self, Failure> {
        let lock_error = |e: io::Error| Failure::PartialSetupRolledBack {
            step: "store lease".into(),
            source: e.to_string(),
        };
        fs::create_dir_all(base).map_err(lock_error)?;
        let base = fs::canonicalize(base).map_err(lock_error)?;
        let path = base.join(LEGACY_MARKER);
        let guard = open_guard(&base.join(GUARD)).map_err(lock_error)?;
        let busy = |marker: Option<&str>| Failure::ProfileLocked {
            profile: path.clone(),
            pids: marker.map(parse_pids).unwrap_or_default(),
        };
        loop {
            match guard.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) if pause(deadline) => {}
                Err(fs::TryLockError::WouldBlock) => {
                    return Err(busy(marker_at(&path).ok().flatten().as_deref()));
                }
                Err(fs::TryLockError::Error(error)) => return Err(lock_error(error)),
            }
        }

        let marker = format!("{}\n{MARKER_TAG}{}\n", std::process::id(), nonce());
        loop {
            if let Some(found) = marker_at(&path).map_err(lock_error)? {
                if generated_marker(&found)
                    && marker_at(&path).map_err(lock_error)?.as_ref() == Some(&found)
                {
                    // No current writer can own a v2 marker while this OS
                    // lease is held. Never reclaim an unknown legacy file.
                    match fs::remove_file(&path) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(lock_error(error)),
                    }
                } else {
                    if !pause(deadline) {
                        return Err(busy(Some(&found)));
                    }
                    continue;
                }
            }

            let staged = stage_file(&base, "store-lock", marker.as_bytes()).map_err(lock_error)?;
            let published = fs::hard_link(&staged, &path);
            let _ = fs::remove_file(staged);
            match published {
                Ok(()) => {
                    return Ok(Self {
                        path,
                        marker,
                        _guard: guard,
                    })
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && pause(deadline) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    return Err(busy(marker_at(&path).ok().flatten().as_deref()));
                }
                Err(error) => return Err(lock_error(error)),
            }
        }
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        if marker_at(&self.path).ok().flatten().as_ref() == Some(&self.marker) {
            let _ = fs::remove_file(&self.path);
        }
        // The stable inode is not unlinked. Release the OS lease last.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestStore(PathBuf);

    impl TestStore {
        fn new(suffix: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("separately-store-lock-tests-{suffix}-{}", nonce()));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for TestStore {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn catalog_mutations_in_the_same_process_cannot_steal_a_live_store_lock() {
        let dir = TestStore::new("same-process");
        let lock = StoreLock::acquire(&dir.0).unwrap();
        let marker = dir.0.join(LEGACY_MARKER);
        let original = fs::read_to_string(&marker).unwrap();
        assert_eq!(parse_pids(&original), [std::process::id()]);
        let contender = StoreLock::acquire_until(&dir.0, Instant::now());
        assert!(matches!(contender, Err(ref error) if error.code() == 30));
        assert_eq!(fs::read_to_string(&marker).unwrap(), original);
        drop(lock);
        assert!(dir.0.join(GUARD).is_file());
        assert!(StoreLock::acquire(&dir.0).is_ok());
    }

    #[test]
    fn unfinished_or_foreign_legacy_locks_are_not_removed() {
        let dir = TestStore::new("legacy");
        let path = dir.0.join(LEGACY_MARKER);
        for legacy in [
            String::new(),
            format!("{}\n", std::process::id()),
            "unknown bytes".into(),
        ] {
            fs::write(&path, &legacy).unwrap();
            let rejected = StoreLock::acquire_until(&dir.0, Instant::now());
            assert!(matches!(rejected, Err(ref error) if error.code() == 30));
            assert_eq!(fs::read_to_string(&path).unwrap(), legacy);
        }

        fs::remove_file(&path).unwrap();
        let guard = StoreLock::acquire(&dir.0).unwrap();
        fs::write(&path, "not our marker").unwrap();
        drop(guard);
        assert_eq!(fs::read_to_string(&path).unwrap(), "not our marker");
    }

    #[ignore = "child fixture for abandoned_process_recovery"]
    #[test]
    fn exit_while_owning_store_lease() {
        let Some(root) = std::env::var_os("SEPARATELY_TEST_ABANDONED_LEASE") else {
            return;
        };
        let _guard = StoreLock::acquire(Path::new(&root)).unwrap();
        std::process::exit(0);
    }

    #[test]
    fn abandoned_process_recovery() {
        let dir = TestStore::new("abandoned");
        let exit = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "store_lock::tests::exit_while_owning_store_lease",
                "--ignored",
            ])
            .env("SEPARATELY_TEST_ABANDONED_LEASE", &dir.0)
            .output()
            .unwrap();
        assert!(exit.status.success(), "{exit:?}");
        let path = dir.0.join(LEGACY_MARKER);
        let old = fs::read_to_string(&path).unwrap();
        assert!(generated_marker(&old));
        let guard = StoreLock::acquire_until(&dir.0, Instant::now()).unwrap();
        assert_ne!(fs::read_to_string(&path).unwrap(), old);
        drop(guard);
        assert!(!path.exists());
        assert!(dir.0.join(GUARD).is_file());
    }

    #[cfg(unix)]
    #[test]
    fn saving_catalog_never_writes_through_a_preexisting_staging_symlink() {
        let dir = TestStore::new("catalog-symlink");
        let outside = TestStore::new("other-user-file");
        let settings = outside.0.join("saved-settings");
        fs::write(&settings, "unaltered").unwrap();
        let old = dir
            .0
            .join(format!("profiles.json.tmp-{}", std::process::id()));
        std::os::unix::fs::symlink(&settings, &old).unwrap();
        let _guard = StoreLock::acquire(&dir.0).unwrap();
        crate::save_store(&dir.0, &std::collections::BTreeMap::new()).unwrap();
        assert_eq!(fs::read_to_string(settings).unwrap(), "unaltered");
        assert!(fs::symlink_metadata(old).unwrap().is_symlink());
        assert!(crate::load_store(&dir.0).unwrap().is_empty());
    }
}
