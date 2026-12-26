use crate::{store_lock, Failure};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) fn refuse(path: &Path, reason: &str) -> Failure {
    Failure::IsolationBreachRisk {
        path: path.to_path_buf(),
        why: reason.into(),
    }
}

fn unlink_error(e: io::Error) -> Failure {
    Failure::PartialSetupRolledBack {
        step: "unlink".into(),
        source: e.to_string(),
    }
}

fn redirected(md: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Include junctions and unknown reparse-point types, not just symlinks.
        md.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        md.is_symlink()
    }
}

#[cfg(unix)]
fn same_regular_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::symlink_metadata(a), fs::symlink_metadata(b)) {
        (Ok(a), Ok(b)) => a.is_file() && b.is_file() && a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

#[cfg(windows)]
fn same_regular_file(a: &Path, b: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FileIdInfo, GetFileInformationByHandleEx, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO,
    };
    fn identity(path: &Path) -> Option<(u64, [u8; 16])> {
        let file = fs::OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)
            .ok()?;
        let md = file.metadata().ok()?;
        if !md.is_file() || redirected(&md) {
            return None;
        }
        let mut info = FILE_ID_INFO::default();
        // SAFETY: the live File owns the handle; info has the exact FileIdInfo layout.
        unsafe {
            GetFileInformationByHandleEx(
                HANDLE(file.as_raw_handle()),
                FileIdInfo,
                (&mut info as *mut FILE_ID_INFO).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        }
        .ok()?;
        (info.FileId.Identifier != [0; 16])
            .then_some((info.VolumeSerialNumber, info.FileId.Identifier))
    }
    match (identity(a), identity(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(not(any(unix, windows)))]
fn same_regular_file(_a: &Path, _b: &Path) -> bool {
    false
}

// Check every parent from the selected store, never using a redirected profile
// data directory or intermediate directory to reach a registered leaf.
pub(crate) fn present_owned(
    base: &Path,
    target: &Path,
    source: &Path,
    copy: bool,
) -> Result<bool, Failure> {
    let rel = target
        .strip_prefix(base)
        .map_err(|_| refuse(target, "outside the active store"))?;
    let mut components = rel.components().peekable();
    let mut current = base.to_path_buf();
    while let Some(part) = components.next() {
        current.push(part);
        let md = match fs::symlink_metadata(&current) {
            Ok(md) => md,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(unlink_error(e)),
        };
        if components.peek().is_some() {
            if redirected(&md) || !md.is_dir() {
                return Err(refuse(&current, "parent is redirected or not a directory"));
            }
        } else {
            let owned = if md.is_symlink() {
                fs::read_link(&current).map_err(unlink_error)? == source
            } else {
                md.is_file() && !redirected(&md) && same_regular_file(&current, source)
            };
            if !owned {
                return Err(refuse(
                    target,
                    "no longer matches the registered shared file",
                ));
            }
            if copy && !fs::metadata(target).map_err(unlink_error)?.is_file() {
                return Err(refuse(target, "--copy requires a regular shared file"));
            }
            return Ok(true);
        }
    }
    Err(refuse(target, "not a file inside the store"))
}

pub(crate) struct Edit {
    target: PathBuf,
    source: PathBuf,
    scratch: Option<PathBuf>,
    staged_copy: Option<PathBuf>,
    moved: bool,
    copied: bool,
}

impl Edit {
    pub(crate) fn new(target: PathBuf, source: PathBuf) -> Self {
        Self {
            target,
            source,
            scratch: None,
            staged_copy: None,
            moved: false,
            copied: false,
        }
    }

    fn prepare(&mut self, copy: bool) -> Result<(), Failure> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let parent = self.target.parent().expect("validated file inside store");
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        for _ in 0..128 {
            let path = parent.join(format!(
                ".separately-unlink-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match builder.create(&path) {
                Ok(()) => {
                    self.scratch = Some(path);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(unlink_error(e)),
            }
        }
        let path = self
            .scratch
            .as_ref()
            .ok_or_else(|| unlink_error(io::Error::other("cannot stage unlink")))?;
        if copy {
            // The staging directory is exclusively ours; the staged copy is
            // published without overwriting any unexpected leaf.
            let name = store_lock::stage_file(path, "copy", &[]).map_err(unlink_error)?;
            self.staged_copy = Some(name.clone());
            let mut input = fs::File::open(&self.target).map_err(unlink_error)?;
            let mut output = fs::OpenOptions::new()
                .write(true)
                .open(name)
                .map_err(unlink_error)?;
            io::copy(&mut input, &mut output).map_err(unlink_error)?;
            output.sync_all().map_err(unlink_error)?;
        }
        Ok(())
    }

    fn stage_old(&mut self) -> Result<(), Failure> {
        let before = self
            .scratch
            .as_ref()
            .expect("prepared edit")
            .join("previous");
        fs::rename(&self.target, before).map_err(unlink_error)?;
        self.moved = true;
        if let Some(copy) = &self.staged_copy {
            fs::hard_link(copy, &self.target).map_err(unlink_error)?;
            self.copied = true;
        }
        Ok(())
    }

    fn restore(&mut self) -> io::Result<()> {
        if self.copied {
            if !same_regular_file(
                &self.target,
                self.staged_copy.as_ref().expect("staged copy"),
            ) {
                return Err(io::Error::other("profile file was replaced during unlink"));
            }
            fs::remove_file(&self.target)?;
        }
        if self.moved {
            match fs::symlink_metadata(&self.target) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
                Ok(_) => return Err(io::Error::other("profile path was recreated during unlink")),
            }
            let before = self
                .scratch
                .as_ref()
                .expect("prepared edit")
                .join("previous");
            fs::rename(before, &self.target)?;
            self.moved = false;
        }
        Ok(())
    }

    fn cleanup(&self) -> io::Result<()> {
        let Some(scratch) = &self.scratch else {
            return Ok(());
        };
        if self.moved {
            // Owned leaves are only symlinks or confirmed hardlinks. Never
            // recursively remove a path moved from profile data.
            let previous = scratch.join("previous");
            #[cfg(windows)]
            {
                use std::os::windows::fs::FileTypeExt;
                if fs::symlink_metadata(&previous)?
                    .file_type()
                    .is_symlink_dir()
                {
                    fs::remove_dir(&previous)?;
                } else {
                    fs::remove_file(&previous)?;
                }
            }
            #[cfg(not(windows))]
            fs::remove_file(previous)?;
        }
        if let Some(copy) = &self.staged_copy {
            fs::remove_file(copy)?;
        }
        fs::remove_dir(scratch)
    }
}

pub(crate) fn apply(
    base: &Path,
    edits: &mut [Edit],
    copy: bool,
    save: impl FnOnce() -> Result<(), Failure>,
) -> Result<(), Failure> {
    let result = (|| {
        for edit in edits.iter_mut() {
            if !present_owned(base, &edit.target, &edit.source, copy)? {
                return Err(refuse(&edit.target, "shared path changed before staging"));
            }
            edit.prepare(copy)?;
        }
        for edit in edits.iter_mut() {
            if !present_owned(base, &edit.target, &edit.source, copy)? {
                return Err(refuse(&edit.target, "shared path changed before unlink"));
            }
            edit.stage_old()?;
        }
        save()
    })();
    let committed = result.is_ok();
    let mut errors = Vec::new();
    for edit in edits.iter_mut().rev() {
        let cleanup = if committed { Ok(()) } else { edit.restore() }.and_then(|()| edit.cleanup());
        if let Err(e) = cleanup {
            if let Some(dir) = &edit.scratch {
                errors.push(format!("{}: {e}", dir.display()));
            }
        }
    }
    if !errors.is_empty() {
        let state = if committed {
            "catalog saved"
        } else {
            "catalog unchanged"
        };
        return Err(unlink_error(io::Error::other(format!(
            "{state}; staged unlink files may need recovery: {}",
            errors.join("; ")
        ))));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_every_link_if_the_catalog_write_fails() {
        let lab =
            std::env::temp_dir().join(format!("separately-unlink-rollback-{}", std::process::id()));
        fs::create_dir(&lab).unwrap();
        let mut edits = Vec::new();
        for label in ["a", "b"] {
            let source = lab.join(format!("{label}-source"));
            let target = lab.join(format!("{label}-target"));
            fs::write(&source, label).unwrap();
            fs::hard_link(&source, &target).unwrap();
            edits.push(Edit::new(target, source));
        }
        let result = apply(&lab, &mut edits, true, || {
            for label in ["a", "b"] {
                assert!(!same_regular_file(
                    &lab.join(format!("{label}-target")),
                    &lab.join(format!("{label}-source"))
                ));
            }
            Err(unlink_error(io::Error::other(
                "synthetic catalog write failure",
            )))
        });
        assert!(result.is_err());
        for edit in edits {
            assert!(same_regular_file(&edit.target, &edit.source));
        }
        assert_eq!(fs::read_dir(&lab).unwrap().count(), 4);
        fs::remove_dir_all(lab).unwrap();
    }
}
