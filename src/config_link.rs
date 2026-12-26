use crate::config_unlink::{
    inspect, refuse, regular_identity, remove_leaf, same_link_destination, same_regular_file,
    scratch_dir, FileIdentity,
};
use crate::Failure;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

fn link_error(e: io::Error) -> Failure {
    Failure::PartialSetupRolledBack {
        step: "link".into(),
        source: e.to_string(),
    }
}

fn verify_source(source: &Path) -> Result<bool, Failure> {
    let md = fs::symlink_metadata(source).map_err(link_error)?;
    if fs::canonicalize(source).map_err(link_error)? != source || !(md.is_file() || md.is_dir()) {
        return Err(refuse(
            source,
            "shared source changed or is not a regular file or directory",
        ));
    }
    Ok(md.is_dir())
}

pub(crate) fn verify_data_directory(base: &Path, dir: &Path) -> Result<(), Failure> {
    let Some(md) = inspect(base, dir)? else {
        return Err(refuse(dir, "missing profile data directory"));
    };
    // Inspect a hypothetical child to include the data directory in the same
    // redirected-parent check (including Windows junctions).
    inspect(base, &dir.join(".separately-directory-check"))?;
    if !md.is_dir() {
        return Err(refuse(dir, "not a managed profile directory"));
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Leaf {
    Missing,
    File(FileIdentity),
    Symlink(PathBuf),
}

fn leaf(base: &Path, target: &Path) -> Result<Leaf, Failure> {
    let Some(md) = inspect(base, target)? else {
        return Ok(Leaf::Missing);
    };
    if md.is_symlink() {
        return fs::read_link(target).map(Leaf::Symlink).map_err(link_error);
    }
    if let Some(id) = regular_identity(target) {
        return Ok(Leaf::File(id));
    }
    Err(refuse(
        target,
        "an existing directory, special file, or unverified redirect will not be replaced",
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Symlink,
    Hardlink,
}

impl Kind {
    fn at(self, source: &Path, target: &Path, directory: bool) -> io::Result<()> {
        match self {
            Self::Hardlink => fs::hard_link(source, target),
            Self::Symlink => {
                #[cfg(unix)]
                {
                    let _ = directory;
                    std::os::unix::fs::symlink(source, target)
                }
                #[cfg(windows)]
                {
                    if directory {
                        std::os::windows::fs::symlink_dir(source, target)
                    } else {
                        std::os::windows::fs::symlink_file(source, target)
                    }
                }
                #[cfg(not(any(unix, windows)))]
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "no symlinks on this platform",
                ))
            }
        }
    }
}

pub(crate) struct Edit {
    target: PathBuf,
    source: PathBuf,
    directory: bool,
    original: Leaf,
    same: bool,
    kind: Kind,
    scratch: Option<PathBuf>,
    backed_up: bool,
    installed: bool,
}

impl Edit {
    pub(crate) fn plan(
        base: &Path,
        target: PathBuf,
        source: PathBuf,
        previous: Option<&Path>,
        replace: bool,
    ) -> Result<Self, Failure> {
        let directory = verify_source(&source)?;
        let original = leaf(base, &target)?;
        let (same, kind) = match &original {
            Leaf::Missing => (false, Kind::Symlink),
            Leaf::Symlink(dest) => {
                if !previous.is_some_and(|registered| same_link_destination(dest, registered)) {
                    return Err(refuse(
                        &target,
                        "an existing symbolic link is not registered to this profile",
                    ));
                }
                if !same_link_destination(dest, &source) && !replace {
                    return Err(refuse(
                        &target,
                        "already exists and differs; pass --replace",
                    ));
                }
                (same_link_destination(dest, &source), Kind::Symlink)
            }
            Leaf::File(_)
                if previous == Some(source.as_path()) && same_regular_file(&target, &source) =>
            {
                (true, Kind::Hardlink)
            }
            Leaf::File(_) if !replace => {
                return Err(refuse(
                    &target,
                    "already exists and differs; pass --replace",
                ))
            }
            Leaf::File(_) => (false, Kind::Symlink),
        };
        Ok(Self {
            target,
            source,
            directory,
            original,
            same,
            kind,
            scratch: None,
            backed_up: false,
            installed: false,
        })
    }

    pub(crate) fn source(&self) -> &Path {
        &self.source
    }
    pub(crate) fn is_hardlink(&self) -> bool {
        self.kind == Kind::Hardlink
    }

    fn prepare(&mut self, parent: &Path) -> Result<(), Failure> {
        if self.same {
            return Ok(());
        }
        let scratch = scratch_dir(parent, "link").map_err(link_error)?;
        let prepared = scratch.join("prepared");
        self.scratch = Some(scratch);
        match self.kind.at(&self.source, &prepared, self.directory) {
            Ok(()) => Ok(()),
            Err(e) if cfg!(windows) && e.raw_os_error() == Some(1314) && !self.directory => {
                self.kind = Kind::Hardlink;
                self.kind
                    .at(&self.source, &prepared, self.directory)
                    .map_err(link_error)
            }
            Err(e) if cfg!(windows) && e.raw_os_error() == Some(1314) => {
                Err(Failure::EnvUnsupported {
                    missing: "directory symlinks need Developer Mode or elevation".into(),
                    fix: "enable Developer Mode, or select a regular config file".into(),
                })
            }
            Err(e) => Err(link_error(e)),
        }
    }

    fn apply(&mut self, base: &Path) -> Result<(), Failure> {
        if verify_source(&self.source)? != self.directory
            || leaf(base, &self.target)? != self.original
        {
            return Err(refuse(
                &self.target,
                "shared source or profile file changed before linking",
            ));
        }
        if self.same {
            if self.kind == Kind::Hardlink && !same_regular_file(&self.target, &self.source) {
                return Err(refuse(&self.target, "registered hardlink source changed"));
            }
            return Ok(());
        }
        let scratch = self.scratch.as_ref().expect("prepared link");
        if self.original != Leaf::Missing {
            let previous = scratch.join("previous");
            fs::rename(&self.target, &previous).map_err(link_error)?;
            self.backed_up = true;
            if leaf(base, &previous)? != self.original {
                return Err(refuse(
                    &self.target,
                    "profile file changed while moving it to safety",
                ));
            }
        }
        let verified_source = if self.kind == Kind::Hardlink {
            let prepared = scratch.join("prepared");
            if !same_regular_file(&prepared, &self.source) {
                return Err(refuse(
                    &self.target,
                    "source file changed during link preparation",
                ));
            }
            prepared
        } else {
            self.source.clone()
        };
        // Symlink and hardlink both refuse an unexpected occupied destination.
        self.kind
            .at(&verified_source, &self.target, self.directory)
            .map_err(link_error)?;
        self.installed = true;
        Ok(())
    }

    fn verifies(&self, base: &Path) -> Result<(), Failure> {
        let leaf = leaf(base, &self.target)?;
        let valid = match self.kind {
            Kind::Hardlink => {
                matches!(leaf, Leaf::File(_)) && same_regular_file(&self.target, &self.source)
            }
            Kind::Symlink => {
                matches!(leaf, Leaf::Symlink(found) if same_link_destination(&found, &self.source))
            }
        };
        if !valid {
            return Err(refuse(
                &self.target,
                "new shared link changed before catalog commit",
            ));
        }
        Ok(())
    }

    fn restore(&mut self) -> io::Result<()> {
        let Some(dir) = &self.scratch else {
            return Ok(());
        };
        if self.installed {
            let expected = if self.kind == Kind::Hardlink {
                same_regular_file(&self.target, &dir.join("prepared"))
            } else {
                fs::read_link(&self.target)
                    .is_ok_and(|found| same_link_destination(&found, &self.source))
            };
            if !expected {
                return Err(io::Error::other("profile file changed during rollback"));
            }
            remove_leaf(&self.target)?;
        }
        if self.backed_up {
            match fs::symlink_metadata(&self.target) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
                Ok(_) => {
                    return Err(io::Error::other(
                        "profile path was recreated before rollback",
                    ))
                }
            }
            fs::rename(dir.join("previous"), &self.target)?;
            self.backed_up = false;
        }
        Ok(())
    }

    fn cleanup(&self) -> io::Result<()> {
        if let Some(dir) = &self.scratch {
            if self.backed_up {
                remove_leaf(&dir.join("previous"))?;
            }
            match remove_leaf(&dir.join("prepared")) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
            fs::remove_dir(dir)?;
        }
        Ok(())
    }
}

pub(crate) fn validate_relationships(edits: &[Edit], data: &Path) -> Result<(), Failure> {
    let canonical_data = fs::canonicalize(data).map_err(link_error)?;
    // Include case aliases on Windows before mutating the first requested file.
    let normalized = |path: &Path| -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(path.to_string_lossy().to_lowercase())
        } else {
            path.to_path_buf()
        }
    };
    let canonical_targets = edits
        .iter()
        .map(|edit| {
            let rel = edit
                .target
                .strip_prefix(data)
                .map_err(|_| refuse(&edit.target, "outside profile data directory"))?;
            Ok(normalized(&canonical_data.join(rel)))
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    for (i, edit) in edits.iter().enumerate() {
        for (j, other) in canonical_targets.iter().enumerate() {
            let target = &canonical_targets[i];
            if i != j && (target.starts_with(other) || other.starts_with(target)) {
                return Err(refuse(
                    &edit.target,
                    "overlapping or duplicate shared paths",
                ));
            }
            let source = normalized(&edit.source);
            if source.starts_with(other) || other.starts_with(&source) {
                return Err(refuse(
                    &edit.target,
                    "shared source and profile destination overlap",
                ));
            }
        }
    }
    Ok(())
}

fn ensure_parents(base: &Path, target: &Path, created: &mut Vec<PathBuf>) -> Result<(), Failure> {
    let parent = target.parent().expect("target inside profile");
    let rel = parent
        .strip_prefix(base)
        .map_err(|_| refuse(parent, "outside active store"))?;
    let mut dir = base.to_path_buf();
    for segment in rel.components() {
        dir.push(segment);
        inspect(base, &dir.join(".separately-directory-check"))?;
        match fs::create_dir(&dir) {
            Ok(()) => created.push(dir.clone()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(link_error(e)),
        }
    }
    Ok(())
}

pub(crate) fn apply(
    base: &Path,
    edits: &mut [Edit],
    save: impl FnOnce(&[Edit]) -> Result<(), Failure>,
) -> Result<bool, Failure> {
    let mut created = Vec::new();
    let result = (|| {
        for edit in edits.iter_mut() {
            if !edit.same {
                ensure_parents(base, &edit.target, &mut created)?;
                let parent = edit
                    .target
                    .parent()
                    .expect("target inside profile")
                    .to_path_buf();
                edit.prepare(&parent)?;
            }
        }
        for edit in edits.iter_mut() {
            edit.apply(base)?;
        }
        for edit in edits.iter() {
            edit.verifies(base)?;
        }
        save(edits)
    })();
    let committed = result.is_ok();
    let mut failures = Vec::new();
    for edit in edits.iter_mut().rev() {
        let cleanup = if committed { Ok(()) } else { edit.restore() }.and_then(|()| edit.cleanup());
        if let Err(e) = cleanup {
            if let Some(dir) = &edit.scratch {
                failures.push(format!("{}: {e}", dir.display()));
            }
        }
    }
    if !committed {
        for dir in created.iter().rev() {
            // Concurrent foreign content is preserved rather than recursively removed.
            let _ = fs::remove_dir(dir);
        }
    }
    if !failures.is_empty() {
        let state = if committed {
            "catalog saved"
        } else {
            "catalog unchanged"
        };
        return Err(link_error(io::Error::other(format!(
            "{state}; staged link files may need recovery: {}",
            failures.join("; ")
        ))));
    }
    result.map(|()| edits.iter().any(Edit::is_hardlink))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(case: &str) -> (PathBuf, Vec<Edit>) {
        let lab =
            std::env::temp_dir().join(format!("separately-link-{case}-{}", std::process::id()));
        fs::create_dir(&lab).unwrap();
        let lab = fs::canonicalize(lab).unwrap();
        let data = lab.join("data");
        fs::create_dir(&data).unwrap();
        let mut edits = Vec::new();
        for name in ["a", "b"] {
            let dest = data.join(name);
            let source = lab.join(format!("shared-{name}"));
            fs::write(&dest, format!("original-{name}")).unwrap();
            fs::write(&source, format!("shared-{name}")).unwrap();
            edits.push(Edit::plan(&lab, dest, source, None, true).unwrap());
        }
        (lab, edits)
    }

    #[test]
    fn restores_every_original_when_catalog_persistence_fails() {
        let (lab, mut links) = fixture("catalog-failure");
        let result = apply(&lab, &mut links, |edits| {
            for edit in edits {
                assert_ne!(fs::read(&edit.target).unwrap(), b"original-a");
                assert_eq!(
                    fs::read(&edit.target).unwrap(),
                    fs::read(edit.source()).unwrap()
                );
            }
            Err(link_error(io::Error::other(
                "synthetic catalog write failure",
            )))
        });
        assert!(result.is_err());
        assert_eq!(fs::read(lab.join("data/a")).unwrap(), b"original-a");
        assert_eq!(fs::read(lab.join("data/b")).unwrap(), b"original-b");
        assert_eq!(fs::read_dir(lab.join("data")).unwrap().count(), 2);
        fs::remove_dir_all(lab).unwrap();
    }

    #[test]
    fn restores_already_applied_link_if_a_later_leaf_changed_after_preflight() {
        let (lab, mut links) = fixture("changed-leaf");
        // An independently written replacement must survive along with the
        // first original; no catalog write may be attempted.
        let alternate = lab.join("foreign");
        fs::write(&alternate, b"independent user's file").unwrap();
        fs::rename(&alternate, lab.join("data/b")).unwrap();
        let result = apply(&lab, &mut links, |_| {
            panic!("stale link must not reach catalog")
        });
        assert!(matches!(result, Err(Failure::IsolationBreachRisk { .. })));
        assert_eq!(fs::read(lab.join("data/a")).unwrap(), b"original-a");
        assert_eq!(
            fs::read(lab.join("data/b")).unwrap(),
            b"independent user's file"
        );
        assert_eq!(fs::read_dir(lab.join("data")).unwrap().count(), 2);
        fs::remove_dir_all(lab).unwrap();
    }

    #[test]
    fn stages_every_link_before_modifying_the_first_existing_file() {
        let (lab, mut links) = fixture("stage-failure");
        fs::remove_file(links[1].source()).unwrap();
        // Blocking the second destination's parent forces setup failure after
        // preparing the first link, before a live leaf is touched.
        fs::write(lab.join("blocked"), b"not a directory").unwrap();
        links[1].target = lab.join("blocked/b");
        let result = apply(&lab, &mut links, |_| {
            panic!("staging failure must not reach catalog")
        });
        assert!(result.is_err());
        assert_eq!(fs::read(lab.join("data/a")).unwrap(), b"original-a");
        assert_eq!(fs::read(lab.join("data/b")).unwrap(), b"original-b");
        assert_eq!(fs::read_dir(lab.join("data")).unwrap().count(), 2);
        fs::remove_dir_all(lab).unwrap();
    }
}
