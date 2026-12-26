use crate::{owned_desktop_entry, Failure, Recipe};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub struct JobState;

pub fn job_new() -> Result<JobState, Failure> {
    Ok(JobState)
}

pub fn job_assign(_state: &JobState, _pid: u32) -> Result<(), Failure> {
    Ok(())
}

pub fn job_wait(_state: &JobState) {}

pub fn watch_windows(_state: &JobState, _aumid: &str, _icon: &Path) -> Option<super::WindowWatch> {
    None
}

pub fn find_on_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
}

pub fn resolve(recipe: &Recipe) -> (Option<PathBuf>, Vec<PathBuf>) {
    let mut checked = vec![];
    for candidate in recipe.executables.get("linux").into_iter().flatten() {
        let p = PathBuf::from(candidate);
        if p.is_absolute() {
            checked.push(p.clone());
            if p.is_file() {
                return (Some(p), checked);
            }
        } else if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let full = dir.join(&p);
                checked.push(full.clone());
                if full.is_file() {
                    return (Some(full), checked);
                }
            }
        }
    }
    (None, checked)
}

fn applications_dir() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".local/share")
        });
    base.join("applications")
}

const MENU_RECEIPT: &str = "linux-menu.path";
const MENU_COPY: &str = "linux-menu.desktop";

fn invalid_menu(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

fn filename(base: &Path, recipe: &Recipe, profile: &str) -> String {
    // The digest avoids ordinary filename collisions; it is not an
    // ownership proof. Never overwrite, and compare the complete copy
    // (including the canonical store) before removing a menu item.
    let tag = base
        .as_os_str()
        .as_encoded_bytes()
        .iter()
        .copied()
        .chain([0])
        .chain(recipe.id.bytes())
        .chain([0])
        .chain(profile.bytes())
        .fold(0xcbf29ce484222325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        });
    let app: String = recipe.id.chars().take(32).collect();
    let profile: String = profile.chars().take(32).collect();
    format!("com.smresponsibilities.separately.{app}-{profile}-{tag:016x}.desktop")
}

fn bounded_regular(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err(invalid_menu("expected a bounded regular launcher file"));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid_menu("launcher file changed while reading"));
    }
    Ok(bytes)
}

pub fn launcher_path(base: &Path, dir: &Path, recipe: &Recipe, profile: &str) -> Option<PathBuf> {
    let base = fs::canonicalize(base).ok()?;
    let receipt = String::from_utf8(bounded_regular(&dir.join(MENU_RECEIPT), 4096).ok()?).ok()?;
    let path = PathBuf::from(receipt);
    if !path.is_absolute()
        || path.file_name()?.to_str()? != filename(&base, recipe, profile)
        || fs::canonicalize(&path).ok()? != path
    {
        return None;
    }
    let reference = bounded_regular(&dir.join(MENU_COPY), 32768).ok()?;
    if reference.is_empty() || bounded_regular(&path, 32768).ok()? != reference {
        return None;
    }
    Some(path)
}

fn write_menu(base: &Path, dir: &Path, recipe: &Recipe, profile: &str) -> io::Result<PathBuf> {
    let base = fs::canonicalize(base)?;
    let executable = std::env::current_exe()?;
    let metadata = fs::metadata(&executable)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        return Err(invalid_menu(
            "installed Separately path is not an executable file",
        ));
    }
    let entry = owned_desktop_entry(
        recipe,
        profile,
        &fs::canonicalize(dir.join("icon.png"))?,
        &executable,
        &base,
        &std::path::absolute(crate::local_recipes_dir())?,
    )?;
    if entry.len() > 32768 {
        return Err(invalid_menu("desktop entry is too long"));
    }
    let menu = applications_dir();
    fs::create_dir_all(&menu)?;
    let menu = fs::canonicalize(menu)?;
    let name = filename(&base, recipe, profile);
    let path = menu.join(&name);
    let path_text = path
        .to_str()
        .filter(|s| s.len() <= 4096 && !s.chars().any(char::is_control))
        .ok_or_else(|| invalid_menu("desktop registration path is not supported"))?;
    let pending = menu.join(format!(".{name}.tmp-{}", std::process::id()));
    let mut staging = fs::File::options()
        .write(true)
        .create_new(true)
        .open(&pending)?;
    let result = (|| {
        staging.write_all(entry.as_bytes())?;
        staging.sync_all()?;
        fs::File::options()
            .write(true)
            .create_new(true)
            .open(dir.join(MENU_COPY))?
            .write_all(entry.as_bytes())?;
        let receipt = dir.join(MENU_RECEIPT);
        let mut marker = fs::File::options()
            .write(true)
            .create_new(true)
            .open(&receipt)?;
        let result = marker.write_all(path_text.as_bytes()).and_then(|()| {
            // Same-directory link creates the complete menu atomically and
            // cannot overwrite regular files, symlinks, or another store.
            fs::hard_link(&pending, &path)
        });
        if result.is_err() {
            let _ = fs::remove_file(receipt);
        }
        result
    })();
    let _ = fs::remove_file(pending);
    result?;
    Ok(path)
}

pub fn remove_launcher(base: &Path, dir: &Path, recipe: &Recipe, profile: &str) {
    let Some(path) = launcher_path(base, dir, recipe, profile) else {
        return;
    };
    if fs::remove_file(path).is_ok() {
        let _ = fs::remove_file(dir.join(MENU_RECEIPT));
        let _ = fs::remove_file(dir.join(MENU_COPY));
    }
}

pub fn after_commit(
    base: &Path,
    dir: &Path,
    recipe: &Recipe,
    profile: &str,
) -> Result<(), Failure> {
    write_menu(base, dir, recipe, profile)
        .map(|_| ())
        .map_err(|error| Failure::PartialSetupRolledBack {
            step: "Linux menu registration".into(),
            source: error.to_string(),
        })
}

pub fn check_supported(_target: &Path) -> Result<(), Failure> {
    Ok(())
}

/// Fixed inputs for the bubblewrap command line, so the argument order is
/// testable without a host.
pub struct SandboxInputs {
    pub home: PathBuf,
    pub data_dir: PathBuf,
    pub exe: String,
    pub args: Vec<String>,
    pub wayland: Option<PathBuf>,
    pub x11: bool,
    pub dri: bool,
    pub dbus_host: Option<PathBuf>,
    pub dbus_sandbox: Option<PathBuf>,
    pub exe_ro_bind: Option<PathBuf>,
    pub extra_binds: Vec<PathBuf>,
    pub lang: String,
    pub env: Vec<(String, String)>,
}

/// The bwrap argument vector. Order is load-bearing: masks follow the
/// read-only root bind, and binds come after the tmpfs masks.
pub fn sandbox_args(i: &SandboxInputs) -> Vec<String> {
    let home = i.home.to_string_lossy().into_owned();
    let data = i.data_dir.to_string_lossy().into_owned();
    let mut a: Vec<String> = vec![
        "--ro-bind".into(),
        "/".into(),
        "/".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--tmpfs".into(),
        "/home".into(),
        "--tmpfs".into(),
        "/root".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--tmpfs".into(),
        "/run".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
        "--setenv".into(),
        "HOME".into(),
        "/home/separately".into(),
        "--setenv".into(),
        "XDG_CONFIG_HOME".into(),
        "/home/separately/.config".into(),
        "--setenv".into(),
        "XDG_DATA_HOME".into(),
        "/home/separately/.local/share".into(),
        "--setenv".into(),
        "XDG_CACHE_HOME".into(),
        "/home/separately/.cache".into(),
        "--setenv".into(),
        "XDG_STATE_HOME".into(),
        "/home/separately/.local/state".into(),
        "--setenv".into(),
        "TMPDIR".into(),
        "/tmp".into(),
        "--setenv".into(),
        "TEMP".into(),
        "/tmp".into(),
        "--setenv".into(),
        "TMP".into(),
        "/tmp".into(),
        "--bind".into(),
        home,
        "/home/separately".into(),
        "--bind".into(),
        data.clone(),
        data,
    ];
    if let Some(d) = &i.exe_ro_bind {
        let s = d.to_string_lossy().into_owned();
        a.extend(["--ro-bind".into(), s.clone(), s]);
    }
    for p in &i.extra_binds {
        let s = p.to_string_lossy().into_owned();
        a.extend(["--bind".into(), s.clone(), s]);
    }
    if let Some(w) = &i.wayland {
        let s = w.to_string_lossy().into_owned();
        a.extend(["--bind".into(), s.clone(), s]);
    }
    if i.x11 {
        a.extend([
            "--ro-bind".into(),
            "/tmp/.X11-unix".into(),
            "/tmp/.X11-unix".into(),
        ]);
    }
    if i.dri {
        a.extend(["--ro-bind".into(), "/dev/dri".into(), "/dev/dri".into()]);
    }
    if let (Some(host), Some(sandbox)) = (&i.dbus_host, &i.dbus_sandbox) {
        let h = host.to_string_lossy().into_owned();
        let s = sandbox.to_string_lossy().into_owned();
        a.extend(["--bind".into(), h, s.clone()]);
        a.extend([
            "--setenv".into(),
            "DBUS_SESSION_BUS_ADDRESS".into(),
            format!("unix:path={s}"),
        ]);
    }
    a.extend(["--setenv".into(), "LANG".into(), i.lang.clone()]);
    for (key, value) in &i.env {
        a.extend(["--setenv".into(), key.clone(), value.clone()]);
    }
    a.push("--".into());
    a.push(i.exe.clone());
    a.extend(i.args.clone());
    a
}

fn runtime_uid() -> Option<String> {
    std::env::var("XDG_RUNTIME_DIR").ok().and_then(|d| {
        Path::new(&d)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
    })
}

/// Collects the host-side inputs the sandbox needs and builds the bwrap argv.
pub fn bwrap_plan(
    _recipe: &Recipe,
    data_dir: &Path,
    home: &Path,
    exe: &str,
    args: Vec<String>,
    extra_binds: Vec<PathBuf>,
    env: Vec<(String, String)>,
) -> Vec<String> {
    let runtime = std::env::var("XDG_RUNTIME_DIR").ok().map(PathBuf::from);
    let wayland = match (&runtime, std::env::var("WAYLAND_DISPLAY").ok()) {
        (Some(dir), Some(display)) if !display.is_empty() => Some(dir.join(display)),
        _ => None,
    };
    let x11 = std::env::var("DISPLAY").is_ok() && Path::new("/tmp/.X11-unix").is_dir();
    let dri = Path::new("/dev/dri").is_dir();
    let (dbus_host, dbus_sandbox) = match (
        std::env::var("DBUS_SESSION_BUS_ADDRESS").ok(),
        runtime_uid(),
    ) {
        (Some(addr), Some(uid)) if !addr.is_empty() => (
            Some(data_dir.join("dbus-proxy.sock")),
            Some(PathBuf::from(format!("/run/user/{uid}/bus"))),
        ),
        _ => (None, None),
    };
    let lang = std::env::var("LANG").unwrap_or_else(|_| "C.UTF-8".into());
    let exe_ro_bind = Path::new(exe).parent().and_then(|dir| {
        let s = dir.to_string_lossy();
        let standard = ["/usr", "/bin", "/etc", "/lib", "/opt", "/nix"];
        if standard.iter().any(|p| s.starts_with(p)) {
            None
        } else {
            Some(dir.to_path_buf())
        }
    });
    let inputs = SandboxInputs {
        home: home.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
        exe: exe.to_string(),
        args,
        wayland,
        x11,
        dri,
        dbus_host,
        dbus_sandbox,
        exe_ro_bind,
        extra_binds,
        lang,
        env,
    };
    sandbox_args(&inputs)
}

/// Fail-closed preflight: bwrap must exist and be able to create a sandbox.
pub fn preflight() -> Result<(), Failure> {
    let Some(bwrap) = find_on_path("bwrap") else {
        return Err(Failure::EnvUnsupported {
            missing: "bubblewrap (bwrap) is required for --sandbox".into(),
            fix: "install bubblewrap (Debian/Ubuntu: sudo apt install bubblewrap)".into(),
        });
    };
    let ok = Command::new(&bwrap)
        .args(["--ro-bind", "/", "/", "--", "/bin/true"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        return Err(Failure::EnvUnsupported {
            missing: "bwrap cannot create a sandbox here (user namespaces restricted?)".into(),
            fix: "run sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0, or enable CONFIG_USER_NS".into(),
        });
    }
    Ok(())
}

pub struct DbusProxy {
    child: std::process::Child,
    socket: PathBuf,
}

impl DbusProxy {
    pub fn socket(&self) -> &Path {
        &self.socket
    }
}

impl Drop for DbusProxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.socket);
    }
}

/// Starts a filtered session bus proxy: only the desktop portals and
/// notifications are reachable from inside the sandbox.
pub fn start_dbus_proxy(host_addr: &str, socket: &Path) -> Result<DbusProxy, Failure> {
    let Some(proxy) = find_on_path("xdg-dbus-proxy") else {
        return Err(Failure::EnvUnsupported {
            missing: "xdg-dbus-proxy is required for a filtered session bus".into(),
            fix: "install xdg-dbus-proxy (Debian/Ubuntu: sudo apt install xdg-dbus-proxy)".into(),
        });
    };
    let _ = fs::remove_file(socket);
    let mut cmd = Command::new(&proxy);
    cmd.arg(host_addr).arg(socket).arg("--filter");
    for name in [
        "org.freedesktop.portal.Desktop",
        "org.freedesktop.portal.Documents",
        "org.freedesktop.Notifications",
    ] {
        cmd.arg(format!("--talk={name}"));
    }
    let child = cmd.spawn().map_err(|e| Failure::EnvUnsupported {
        missing: format!("could not start xdg-dbus-proxy: {e}"),
        fix: "check that xdg-dbus-proxy is executable".into(),
    })?;
    let proxy = DbusProxy {
        child,
        socket: socket.to_path_buf(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if UnixStream::connect(socket).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            return Err(Failure::EnvUnsupported {
                missing: "xdg-dbus-proxy did not come up within 5 s".into(),
                fix: "check DBUS_SESSION_BUS_ADDRESS and xdg-dbus-proxy".into(),
            });
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(proxy)
}

pub fn doctor_checks(lines: &mut Vec<String>) -> bool {
    let mut missing = false;
    if let Some(p) = find_on_path("bwrap") {
        lines.push(format!("ok   bwrap: {}", p.display()));
        let ok = Command::new(&p)
            .args(["--ro-bind", "/", "/", "--", "/bin/true"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            lines.push("ok   bwrap probe: sandbox works".to_string());
        } else {
            missing = true;
            lines.push(
                "fail bwrap probe: sandbox failed (hint: enable unprivileged user namespaces)"
                    .to_string(),
            );
        }
    } else {
        missing = true;
        lines.push("fail bwrap: not found on PATH (hint: install bubblewrap)".to_string());
    }
    if let Some(p) = find_on_path("xdg-dbus-proxy") {
        lines.push(format!("ok   dbus-proxy: {}", p.display()));
    } else {
        missing = true;
        lines.push(
            "fail dbus-proxy: xdg-dbus-proxy not found on PATH (hint: install xdg-dbus-proxy)"
                .to_string(),
        );
    }
    match fs::read_to_string("/proc/sys/user/max_user_namespaces") {
        Ok(v) if v.trim() == "0" => {
            missing = true;
            lines.push(
                "fail userns: user namespaces are disabled (hint: enable CONFIG_USER_NS)"
                    .to_string(),
            );
        }
        Ok(_) => lines.push("ok   userns: user namespaces are available".to_string()),
        Err(_) => {
            lines.push("warn userns: cannot read /proc/sys/user/max_user_namespaces".to_string());
        }
    }
    match fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") {
        Ok(v) if v.trim() == "1" => lines.push(
            "warn apparmor: unprivileged user namespaces are restricted (hint: set kernel.apparmor_restrict_unprivileged_userns=0)".to_string(),
        ),
        _ => {}
    }
    missing
}

pub fn run_tray(base: &Path) -> Result<(), Failure> {
    super::linux_tray::run(base)
}
