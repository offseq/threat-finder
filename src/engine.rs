//! Host engine: OS detection, service discovery, binary resolution, version
//! sourcing (package DB first, `--version` probe as fallback), and
//! network-exposure correlation. Pure host interaction — no API types.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::ops::RangeInclusive;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use std::sync::LazyLock as Lazy;

use rayon::prelude::*;
use regex::Regex;
use serde::Serialize;

#[derive(Debug, Clone)]
pub enum LinuxDistro {
    Debian, Ubuntu, Kali, Fedora, Rhel, CentOs, Rocky, Alma,
    Arch, Alpine, OpenSuse, Gentoo, NixOs, Unknown(String),
}

#[derive(Debug, Clone)]
pub enum OsType {
    Linux(LinuxDistro),
    MacOs, FreeBsd, OpenBsd, NetBsd, DragonFlyBsd, Solaris, Illumos,
    Windows(WinOs),
    Unsupported(String),
}

/// Parsed Windows identity, enough to form an NVD-style OS CPE and a display
/// label. Built from the `Windows NT\CurrentVersion` registry view (the only
/// source that yields edition + build + UBR together). Pure data, so it is
/// constructible and testable on any platform.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WinOs {
    /// NVD CPE product token, e.g. `windows_11_23h2` / `windows_server_2022`.
    pub product: String,
    /// Human label for display, e.g. `Windows 11 Pro`.
    pub display_name: String,
    /// Feature update string as reported (`23H2`, `22H2`); may be empty.
    pub feature: String,
    /// Major build number, e.g. 22631.
    pub build: u32,
    /// Update Build Revision (the `.NNNN` after the build), e.g. 3155.
    pub ubr: u32,
    /// True for Server SKUs (changes the CPE product family).
    pub is_server: bool,
    /// Edition id (`Professional`, `ServerDatacenter`, …); display only.
    pub edition: String,
    /// CPE `target_hw`: `x64` / `arm64` / `x86`.
    pub arch: String,
}

impl WinOs {
    /// Full NVD version string for the CPE version field: `10.0.{build}.{ubr}`.
    pub fn version_string(&self) -> String {
        format!("10.0.{}.{}", self.build, self.ubr)
    }
}

/// How an asset's version was sourced (a trust signal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionSource {
    PackageDb,
    Probe,
}

/// How reachable a listening socket is. Ordered least → most exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reachability {
    None,
    Loopback,
    Private,
    Public,
}

impl Reachability {
    pub fn as_str(self) -> &'static str {
        match self {
            Reachability::None => "none",
            Reachability::Loopback => "loopback",
            Reachability::Private => "private",
            Reachability::Public => "public",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServiceInfo {
    pub name:      String,
    /// Owning package name when resolved from the package DB (the real coordinate).
    pub pkg_name:  Option<String>,
    pub version:   String,
    pub exe:       String,
    pub pid:       Option<u32>,
    pub source:    VersionSource,
    pub listeners: Vec<String>,
    pub reach:     Reachability,
    pub exposed:   bool,
    /// The process still runs a binary that was replaced on disk.
    pub restart_pending: bool,
}

#[derive(Serialize)]
pub struct SystemFacts {
    pub kernel_name:    String,
    pub kernel_version: String,
    pub distro_name:    String,
    pub distro_version: String,
}

/// Parse `os-release` (`KEY=value`, optionally single- or double-quoted).
pub fn parse_os_release(content: &str) -> HashMap<String, String> {
    content
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| {
            let v = v.trim();
            let v = v
                .strip_prefix('"').and_then(|x| x.strip_suffix('"'))
                .or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
                .unwrap_or(v);
            (k.trim().to_string(), v.to_string())
        })
        .collect()
}

static OS_RELEASE: Lazy<HashMap<String, String>> = Lazy::new(|| {
    ["/etc/os-release", "/usr/lib/os-release"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .map(|c| parse_os_release(&c))
        .unwrap_or_default()
});

/// A non-empty `os-release` field (e.g. `VERSION_CODENAME`, `VERSION_ID`).
pub fn os_release_field(key: &str) -> Option<String> {
    OS_RELEASE.get(key).filter(|v| !v.is_empty()).cloned()
}

/// Distro from `os-release`: an exact `ID` first, then the `ID_LIKE` family with
/// RHEL ahead of Fedora (Rocky, Alma, Oracle and Amazon all list both).
pub fn distro_from_os_release(f: &HashMap<String, String>) -> Option<LinuxDistro> {
    let by_id = |id: &str| match id {
        "kali" => Some(LinuxDistro::Kali),
        "ubuntu" => Some(LinuxDistro::Ubuntu),
        "debian" => Some(LinuxDistro::Debian),
        "fedora" => Some(LinuxDistro::Fedora),
        "rhel" | "ol" | "amzn" => Some(LinuxDistro::Rhel),
        "centos" => Some(LinuxDistro::CentOs),
        "rocky" => Some(LinuxDistro::Rocky),
        "almalinux" => Some(LinuxDistro::Alma),
        "arch" => Some(LinuxDistro::Arch),
        "alpine" => Some(LinuxDistro::Alpine),
        "gentoo" => Some(LinuxDistro::Gentoo),
        "nixos" => Some(LinuxDistro::NixOs),
        s if s.contains("suse") || s == "sles" => Some(LinuxDistro::OpenSuse),
        _ => None,
    };
    let field = |k: &str| f.get(k).map(|v| v.to_ascii_lowercase()).unwrap_or_default();
    if let Some(d) = by_id(&field("ID")) {
        return Some(d);
    }
    let like = field("ID_LIKE");
    let like: Vec<&str> = like.split_whitespace().collect();
    ["ubuntu", "debian", "rhel", "centos", "fedora", "suse", "opensuse", "arch", "alpine"]
        .into_iter()
        .find(|fam| like.contains(fam))
        .and_then(by_id)
}

pub fn detect_linux_distro() -> LinuxDistro {
    if !OS_RELEASE.is_empty() {
        return distro_from_os_release(&OS_RELEASE)
            .unwrap_or_else(|| LinuxDistro::Unknown(os_release_field("ID").unwrap_or_default().to_lowercase()));
    }
    for (path, distro) in &[
        ("/etc/debian_version", LinuxDistro::Debian),
        ("/etc/fedora-release",  LinuxDistro::Fedora),
        ("/etc/arch-release",    LinuxDistro::Arch),
        ("/etc/alpine-release",  LinuxDistro::Alpine),
    ] {
        if std::path::Path::new(path).exists() { return distro.clone(); }
    }
    LinuxDistro::Unknown("unknown".into())
}

pub fn detect_os() -> OsType {
    match std::env::consts::OS {
        "linux"     => OsType::Linux(detect_linux_distro()),
        "macos"     => OsType::MacOs,
        "freebsd"   => OsType::FreeBsd,
        "openbsd"   => OsType::OpenBsd,
        "netbsd"    => OsType::NetBsd,
        "dragonfly" => OsType::DragonFlyBsd,
        "solaris"   => OsType::Solaris,
        "illumos"   => OsType::Illumos,
        "windows"   => OsType::Windows(crate::windows::detect_win_os()),
        other       => OsType::Unsupported(other.to_string()),
    }
}

/// Human-readable OS label for display (instead of Debug formatting).
pub fn os_label(os: &OsType) -> String {
    match os {
        OsType::Linux(d) => format!("Linux ({})", parse_linux_distro_version(d).0),
        OsType::MacOs => "macOS".into(),
        OsType::FreeBsd => "FreeBSD".into(),
        OsType::OpenBsd => "OpenBSD".into(),
        OsType::NetBsd => "NetBSD".into(),
        OsType::DragonFlyBsd => "DragonFly BSD".into(),
        OsType::Solaris => "Solaris".into(),
        OsType::Illumos => "illumos".into(),
        OsType::Windows(w) => {
            if w.display_name.is_empty() { "Windows".into() } else { w.display_name.clone() }
        }
        OsType::Unsupported(s) => format!("Unsupported ({s})"),
    }
}

pub fn gather_system_info(os: &OsType) -> Option<SystemFacts> {
    // Windows has no `uname`; build the facts from the parsed registry identity.
    if let OsType::Windows(w) = os {
        let distro_version = if w.feature.is_empty() {
            w.version_string()
        } else {
            format!("{} ({})", w.feature, w.version_string())
        };
        return Some(SystemFacts {
            kernel_name: "windows".into(),
            kernel_version: w.version_string(),
            distro_name: if w.display_name.is_empty() { "windows".into() } else { w.display_name.clone() },
            distro_version,
        });
    }

    let kernel_version = run_cmd("uname", &["-r"])
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    if kernel_version.is_empty() {
        return None;
    }

    match os {
        OsType::Linux(distro) => {
            let (distro_name, distro_version) = parse_linux_distro_version(distro);
            Some(SystemFacts {
                kernel_name: "linux".into(),
                kernel_version,
                distro_name,
                distro_version,
            })
        }
        OsType::MacOs => {
            let version = run_cmd("sw_vers", &["-productVersion"])
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            Some(SystemFacts {
                kernel_name: "darwin".into(),
                kernel_version,
                distro_name: "macos".into(),
                distro_version: version,
            })
        }
        OsType::Solaris => {
            let version = run_cmd("uname", &["-v"])
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            Some(SystemFacts {
                kernel_name: "sunos".into(),
                kernel_version,
                distro_name: "solaris".into(),
                distro_version: version,
            })
        }
        OsType::FreeBsd | OsType::DragonFlyBsd | OsType::OpenBsd | OsType::NetBsd | OsType::Illumos => {
            let name = match os {
                OsType::FreeBsd => "freebsd",
                OsType::DragonFlyBsd => "dragonfly",
                OsType::OpenBsd => "openbsd",
                OsType::NetBsd => "netbsd",
                _ => "illumos",
            };
            Some(SystemFacts {
                kernel_name:    name.into(),
                kernel_version: kernel_version.clone(),
                distro_name:    name.into(),
                distro_version: kernel_version,
            })
        }
        // Handled by the early return above; arm present for exhaustiveness.
        OsType::Windows(_) => None,
        OsType::Unsupported(_) => None,
    }
}

#[cfg(target_os = "linux")]
pub struct UnitEntry {
    name: String,
    exe:  String,
    pid:  Option<u32>,
}

/// One unit's `MainPID` / `ExecStart` from a `systemctl show` block.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct UnitProps {
    pub id: String,
    pub pid: Option<u32>,
    pub exec_path: Option<String>,
}

/// Active `.service` unit names from `systemctl list-units --plain --no-legend`.
pub fn parse_unit_list(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|u| u.ends_with(".service"))
        .map(str::to_string)
        .collect()
}

/// Parse `systemctl show -p Id -p MainPID -p ExecStart a b …`: one blank-line
/// separated block per unit; `ExecStart={ path=/usr/sbin/x ; argv[]=… }`.
pub fn parse_unit_props(out: &str) -> Vec<UnitProps> {
    out.split("\n\n")
        .filter_map(|block| {
            let mut p = UnitProps::default();
            for line in block.lines() {
                let Some((k, v)) = line.split_once('=') else { continue };
                match k {
                    "Id" => p.id = v.to_string(),
                    "MainPID" => p.pid = v.trim().parse().ok().filter(|n| *n > 0),
                    "ExecStart" if p.exec_path.is_none() => {
                        p.exec_path = v.split("path=").nth(1)
                            .and_then(|s| s.split([' ', ';']).next())
                            .filter(|s| s.starts_with('/'))
                            .map(str::to_string);
                    }
                    _ => {}
                }
            }
            (!p.id.is_empty()).then_some(p)
        })
        .collect()
}

/// systemd discovery through `systemctl` (two calls total, whatever the unit count).
#[cfg(target_os = "linux")]
pub fn list_systemd_units() -> Vec<UnitEntry> {
    let Some(list) = run_cmd(
        "systemctl",
        &["list-units", "--type=service", "--state=running", "--plain", "--no-legend", "--no-pager"],
    ) else {
        return vec![];
    };
    let units = parse_unit_list(&list);
    if units.is_empty() {
        return vec![];
    }
    let mut args = vec!["show", "--no-pager", "-p", "Id", "-p", "MainPID", "-p", "ExecStart"];
    args.extend(units.iter().map(String::as_str));
    let Some(show) = run_cmd("systemctl", &args) else {
        eprintln!("[!] systemctl show failed; no services discovered via systemd.");
        return vec![];
    };

    parse_unit_props(&show)
        .into_par_iter()
        .filter_map(|u| {
            let unit_name = u.id.trim_end_matches(".service").to_string();
            let exe = resolve_exe(&unit_name, u.pid, u.exec_path.as_deref())?;
            let exe_base = exe.rsplit('/').next().unwrap_or("");
            if exe_base == "true" || exe_base == "false" { return None; }
            Some(UnitEntry { name: unit_name, exe, pid: u.pid })
        })
        .collect()
}

/// Resolve a unit to its absolute binary. PID is kept by the caller for exposure
/// correlation even when the path comes from a non-PID strategy.
#[cfg(target_os = "linux")]
fn resolve_exe(unit_name: &str, pid: Option<u32>, exec_path: Option<&str>) -> Option<String> {
    if let Some(pid_val) = pid {
        if let Ok(resolved) = std::fs::read_link(format!("/proc/{pid_val}/exe")) {
            // strip " (deleted)" suffix left when a binary is updated while running
            let path = resolved.to_string_lossy().trim_end_matches(" (deleted)").to_string();
            if path.starts_with('/') {
                return Some(path);
            }
        }
    }

    if let Some(path) = exec_path.filter(|p| std::path::Path::new(p).exists()) {
        return Some(path.to_string());
    }

    for prefix in &["/usr/lib/systemd/", "/lib/systemd/"] {
        let candidate = format!("{prefix}{unit_name}");
        if std::path::Path::new(&candidate).exists() {
            return Some(candidate);
        }
    }

    if SYSTEMD_ONE_SHOTS.contains(&unit_name) {
        return None;
    }

    if unit_name.starts_with("systemd-") {
        return Some("/usr/lib/systemd/systemd".to_string());
    }

    None
}

pub fn normalize_service_name(name: &str) -> &str {
    match name {
        "ssh"           => "openssh",
        "apache2"       => "apache",
        "httpd"         => "apache",
        "mariadb"       => "mysql",
        "postgres"      => "postgresql",
        _               => name,
    }
}

/// systemd template instance: "postgresql@15-main" -> "postgresql". The instance
/// part is host-specific and never matches an API product name, so it is dropped
/// from the search term (the full name is still kept for display).
pub fn strip_instance(name: &str) -> &str {
    name.split('@').next().unwrap_or(name)
}

pub fn parse_linux_distro_version(distro: &LinuxDistro) -> (String, String) {
    let name = match distro {
        LinuxDistro::Ubuntu   => "ubuntu",
        LinuxDistro::Debian   => "debian",
        LinuxDistro::Kali     => "kali",
        LinuxDistro::Fedora   => "fedora",
        LinuxDistro::Rhel     => "rhel",
        LinuxDistro::CentOs   => "centos",
        LinuxDistro::Rocky    => "rocky",
        LinuxDistro::Alma     => "almalinux",
        LinuxDistro::Arch     => "arch",
        LinuxDistro::Alpine   => "alpine",
        LinuxDistro::OpenSuse => "opensuse",
        LinuxDistro::Gentoo   => "gentoo",
        LinuxDistro::NixOs    => "nixos",
        LinuxDistro::Unknown(s) => s.as_str(),
    };

    (name.to_string(), os_release_field("VERSION_ID").unwrap_or_default())
}

pub const SYSTEMD_ONE_SHOTS: &[&str] = &[
    "systemd-journal-flush", "systemd-tmpfiles-setup",
    "systemd-tmpfiles-setup-dev", "systemd-tmpfiles-setup-dev-early",
    "systemd-udev-trigger", "systemd-update-utmp", "systemd-user-sessions",
    "systemd-remount-fs", "systemd-random-seed", "systemd-binfmt",
    "systemd-modules-load", "systemd-sysctl",
];

pub const SAFE_PATH_DIRS: &[&str] = &[
    "/usr/local/sbin", "/usr/local/bin",
    "/usr/sbin", "/usr/bin", "/sbin", "/bin",
    "/opt/homebrew/bin", "/opt/homebrew/sbin",
    "/usr/pkg/sbin", "/usr/pkg/bin",
];

/// A few service names whose daemon binary is reliably different from the name.
pub fn daemon_alias(service: &str) -> &str {
    match service {
        "ssh" => "sshd",
        _ => service,
    }
}

/// Resolve a service/command name to an absolute binary path by reading the
/// filesystem only (no execution). Tries the name, then a "<name>d" daemon
/// variant, across common bin dirs and any absolute $PATH entries.
pub fn resolve_binary(name: &str) -> Option<String> {
    let first = name.split_whitespace().next().unwrap_or(name);
    if first.starts_with('/') {
        return Path::new(first).is_file().then(|| first.to_string());
    }
    let base = daemon_alias(first.rsplit('/').next().unwrap_or(first));
    if base.is_empty() {
        return None;
    }
    let candidates = [base.to_string(), format!("{base}d")];

    let path_env = std::env::var("PATH").unwrap_or_default();
    let dirs = SAFE_PATH_DIRS.iter().map(|s| s.to_string())
        .chain(path_env.split(':').filter(|d| d.starts_with('/')).map(|s| s.to_string()));

    for dir in dirs {
        for cand in &candidates {
            let p = format!("{dir}/{cand}");
            if Path::new(&p).is_file() {
                return Some(p);
            }
        }
    }
    None
}

static ATOM_VER_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"-(\d[0-9A-Za-z.+~]*)").unwrap());

/// Resolve the owning package's (name, full-version) for a binary, querying the
/// OS package database. The package NAME is the real coordinate (e.g. a unit
/// "ssh" resolves to "openssh-server"), so the purl is built from the true
/// package, not the service alias.
pub fn package_of(exe: &str, os: &OsType) -> Option<(String, String)> {
    let real = fs::canonicalize(exe).ok()?;
    let path = real.to_string_lossy().to_string();

    match os {
        OsType::Linux(distro) => match distro {
            LinuxDistro::Debian | LinuxDistro::Ubuntu | LinuxDistro::Kali => dpkg_of(&path),
            LinuxDistro::Fedora | LinuxDistro::Rhel | LinuxDistro::CentOs | LinuxDistro::Rocky
            | LinuxDistro::Alma | LinuxDistro::OpenSuse => rpm_of(&path),
            LinuxDistro::Arch => pacman_of(&path),
            LinuxDistro::Alpine => apk_of(&path),
            _ => dpkg_of(&path)
                .or_else(|| rpm_of(&path))
                .or_else(|| pacman_of(&path))
                .or_else(|| apk_of(&path)),
        },
        OsType::MacOs => homebrew_of(&path),
        OsType::FreeBsd | OsType::DragonFlyBsd => freebsd_of(&path),
        OsType::OpenBsd => pkg_info_of(&path, false),
        OsType::NetBsd | OsType::Illumos => pkg_info_of(&path, true),
        OsType::Solaris => None, // IPS resolution deferred; falls back to probe
        // Windows packages aren't resolved from an exe path; the registry/winget
        // inventory is itself the coordinate (see the windows module).
        OsType::Windows(_) => None,
        OsType::Unsupported(_) => None,
    }
}

pub fn dpkg_of(path: &str) -> Option<(String, String)> {
    // dpkg-query -S <path> -> "pkg: /path" (or "pkg1, pkg2: /path"), possibly
    // preceded by "diversion by <pkg> from: /path" lines for diverted files.
    let owner = run_cmd("dpkg-query", &["-S", path])
        .or_else(|| run_cmd("dpkg-query", &["-S", unmerged_path(path)?]))?;
    let pkg = dpkg_owner_name(&owner)?;
    // One line per installed arch of a multiarch package; they share a version.
    let ver = run_cmd("dpkg-query", &["-W", "-f=${Version}\\n", &pkg])?
        .lines().next().unwrap_or_default().trim().to_string();
    (!ver.is_empty()).then_some((pkg, ver))
}

/// On merged-/usr systems dpkg can own `/usr/lib/x` under its old name `/lib/x`.
fn unmerged_path(path: &str) -> Option<&str> {
    path.strip_prefix("/usr").filter(|p| p.starts_with('/'))
}

/// Known dpkg architecture tokens. A multiarch (`M-A: same`) package is reported
/// by `dpkg-query -S` with an arch qualifier (`libssl3:amd64`); that suffix must
/// be stripped before it becomes a purl coordinate or the Radar catalog never
/// matches it. We strip only when the part after the last `:` is a real arch, so
/// a name containing a colon for some other reason is left intact.
const DPKG_ARCHES: &[&str] = &[
    "amd64", "arm64", "i386", "armhf", "armel", "ppc64el", "s390x", "riscv64",
    "mips64el", "mipsel", "mips", "powerpc", "ppc64", "x86_64", "all", "any",
    "native",
];

/// Drop a trailing `:<arch>` multiarch qualifier from a dpkg package name when
/// the suffix is a recognised architecture token. `libssl3:amd64` -> `libssl3`;
/// a non-arch colon (`foo:bar`) is preserved.
fn strip_dpkg_arch(name: &str) -> &str {
    match name.rsplit_once(':') {
        Some((base, arch)) if DPKG_ARCHES.contains(&arch) => base,
        _ => name,
    }
}

/// Extract the owning package name from `dpkg-query -S` output. The field
/// separator before the path is `": "`, so we split on the LAST one — names can
/// carry a multiarch suffix (`libssl3:amd64: /path`) that a naive `split(':')`
/// would truncate. Diversion lines are skipped; the first comma-listed name wins.
/// The multiarch arch qualifier is then stripped so the bare name is used as the
/// coordinate (and `dpkg-query -W` accepts it too).
fn dpkg_owner_name(out: &str) -> Option<String> {
    out.lines()
        .filter(|l| !l.starts_with("diversion by ") && !l.starts_with("local diversion "))
        .find_map(|l| l.rsplit_once(": "))
        .map(|(names, _path)| names)
        .and_then(|names| names.split(',').next())
        .map(|s| strip_dpkg_arch(s.trim()).to_string())
        .filter(|s| !s.is_empty())
}

pub fn rpm_of(path: &str) -> Option<(String, String)> {
    let out = run_cmd("rpm", &["-qf", "--queryformat", "%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\n", path])?;
    let line = out.lines().next()?;
    if line.to_lowercase().contains("not owned") {
        return None;
    }
    let mut c = line.split('\t');
    let name = c.next()?.trim().to_string();
    let epoch = c.next().unwrap_or("").trim();
    let version = c.next()?.trim();
    let release = c.next().unwrap_or("").trim();
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let mut evr = String::new();
    if !epoch.is_empty() && epoch != "(none)" {
        evr.push_str(epoch);
        evr.push(':');
    }
    evr.push_str(version);
    if !release.is_empty() && release != "(none)" {
        evr.push('-');
        evr.push_str(release);
    }
    Some((name, evr))
}

pub fn pacman_of(path: &str) -> Option<(String, String)> {
    // pacman -Qo <path> -> "/usr/bin/nginx is owned by nginx 1.27.0-1"
    let out = run_cmd("pacman", &["-Qo", path])?;
    let after = out.split(" is owned by ").nth(1)?;
    let mut it = after.split_whitespace();
    Some((it.next()?.to_string(), it.next()?.to_string()))
}

pub fn apk_of(path: &str) -> Option<(String, String)> {
    // apk info -W <path> -> "<path> is owned by nginx-1.26.2-r0"
    let out = run_cmd("apk", &["info", "-W", path])?;
    atom_split(out.split("owned by ").nth(1)?.trim())
}

pub fn homebrew_of(path: &str) -> Option<(String, String)> {
    // canonicalized brew binaries live at .../Cellar/<name>/<version>/...
    let idx = path.find("/Cellar/")?;
    let rest = &path[idx + "/Cellar/".len()..];
    let mut it = rest.split('/');
    let name = it.next()?.to_string();
    let version = it.next()?.to_string();
    (!name.is_empty() && !version.is_empty()).then_some((name, version))
}

pub fn freebsd_of(path: &str) -> Option<(String, String)> {
    // pkg which -q <path> -> "nginx-1.27.0"
    atom_split(run_cmd("pkg", &["which", "-q", path])?.trim())
}

pub fn pkg_info_of(path: &str, file_flag: bool) -> Option<(String, String)> {
    if file_flag {
        // NetBSD: pkg_info -Fe <path> -> "nginx-1.26.2nb1"
        atom_split(run_cmd("pkg_info", &["-Fe", path])?.split_whitespace().next()?)
    } else {
        atom_split(openbsd_owner(&run_cmd("pkg_info", &["-E", path])?)?)
    }
}

/// The owning package from OpenBSD `pkg_info -E <path>`, which prints
/// "<path>: <pkg>[,<pkg>…]" followed by the package's description.
pub fn openbsd_owner(out: &str) -> Option<&str> {
    out.lines()
        .filter(|l| l.starts_with('/'))
        .find_map(|l| l.rsplit_once(": "))
        .and_then(|(_, pkgs)| pkgs.split(',').next())
        .map(str::trim)
        .filter(|p| !p.is_empty())
}

/// Resolve (owning-package-name, version, source) for a binary: package DB
/// first, then a `--version` probe (no package name) as last resort.
pub fn version_for_binary(exe: &str, os: &OsType) -> Option<(Option<String>, String, VersionSource)> {
    if let Some((name, version)) = package_of(exe, os) {
        return Some((Some(name), version, VersionSource::PackageDb));
    }
    probe_version(exe).map(|v| (None, v, VersionSource::Probe))
}

pub fn make_service(name: &str, exe: &str, pid: Option<u32>, os: &OsType) -> Option<ServiceInfo> {
    let (pkg_name, version, source) = version_for_binary(exe, os)?;
    Some(ServiceInfo {
        name: name.to_string(),
        pkg_name,
        version,
        exe: exe.to_string(),
        pid,
        source,
        listeners: Vec::new(),
        reach: Reachability::None,
        exposed: false,
        restart_pending: pid.is_some_and(exe_replaced),
    })
}

/// Linux marks `/proc/<pid>/exe` " (deleted)" once a package upgrade replaces the
/// running binary: the version read from disk is then not what is running.
fn exe_replaced(pid: u32) -> bool {
    fs::read_link(format!("/proc/{pid}/exe"))
        .is_ok_and(|p| p.to_string_lossy().ends_with(" (deleted)"))
}

/// Build a ServiceInfo from a service name by resolving its binary and version.
pub fn service_from_name(display_name: &str, os: &OsType) -> Option<ServiceInfo> {
    let exe = resolve_binary(display_name)?;
    make_service(display_name, &exe, running_pid(&exe), os)
}

/// The oldest process running `exe`: by process name, then by command line.
fn running_pid(exe: &str) -> Option<u32> {
    run_cmd("pgrep", &["-o", "-x", &binary_basename(exe)])
        .and_then(|o| first_pid(&o))
        .or_else(|| run_cmd("pgrep", &["-o", "-f", &regex::escape(exe)]).and_then(|o| first_pid(&o)))
}

pub fn first_pid(out: &str) -> Option<u32> {
    out.split_whitespace().find_map(|t| t.parse().ok())
}

// Network-exposure correlation

pub fn listening_endpoints(pid: u32) -> Vec<String> {
    let mut eps = if cfg!(target_os = "linux") {
        linux_listeners(pid)
    } else {
        lsof_listeners(pid)
    };
    drop_ephemeral_udp(&mut eps, &ephemeral_ports());
    eps.sort();
    eps.dedup();
    eps
}

/// Unconnected UDP clients (resolvers, NTP) sit on an auto-assigned port and
/// would otherwise read as listeners. Dropped only beside a real listener: a
/// process with nothing else (a VPN on 51820) may be serving on that port.
pub fn drop_ephemeral_udp(eps: &mut Vec<String>, ephemeral: &RangeInclusive<u16>) {
    let is_ephemeral = |ep: &String| {
        ep.strip_prefix("udp ")
            .and_then(|e| e.rsplit_once(':'))
            .and_then(|(_, p)| p.parse().ok())
            .is_some_and(|p| ephemeral.contains(&p))
    };
    if eps.iter().any(|ep| !is_ephemeral(ep)) {
        eps.retain(|ep| !is_ephemeral(ep));
    }
}

/// The port range the OS assigns to unbound client sockets.
fn ephemeral_ports() -> RangeInclusive<u16> {
    if cfg!(target_os = "linux") {
        fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").ok()
            .and_then(|s| parse_port_range(&s))
            .unwrap_or(32768..=60999)
    } else {
        49152..=65535
    }
}

/// Parse `ip_local_port_range` ("32768\t60999").
pub fn parse_port_range(s: &str) -> Option<RangeInclusive<u16>> {
    let mut it = s.split_whitespace().map(str::parse::<u16>);
    let (lo, hi) = (it.next()?.ok()?, it.next()?.ok()?);
    (lo <= hi).then_some(lo..=hi)
}

/// Listening endpoints via `lsof -Fn` field output (macOS/BSD/Solaris).
pub fn lsof_listeners(pid: u32) -> Vec<String> {
    let mut out = Vec::new();
    for ep in lsof_names(pid, &["-iTCP", "-sTCP:LISTEN"]) {
        out.push(format!("tcp {ep}"));
    }
    for ep in lsof_names(pid, &["-iUDP"]) {
        out.push(format!("udp {ep}"));
    }
    out
}

pub fn lsof_names(pid: u32, filter: &[&str]) -> Vec<String> {
    let pid = pid.to_string();
    // `-a` ANDs `-p` with the `-i` filter; lsof ORs selections by default.
    let mut args = vec!["-a", "-nP", "-p", &pid];
    args.extend_from_slice(filter);
    args.push("-Fn");
    run_cmd("lsof", &args)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix('n'))
        .map(|s| s.trim().to_string())
        // A bound listener has a local address; connected sockets contain "->".
        .filter(|s| s.contains(':') && !s.contains("->"))
        .collect()
}

pub fn proc_socket_inodes(pid: u32) -> std::collections::HashSet<String> {
    let mut inodes = std::collections::HashSet::new();
    if let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for fd in fds.flatten() {
            if let Ok(link) = fs::read_link(fd.path()) {
                let s = link.to_string_lossy();
                if let Some(rest) = s.strip_prefix("socket:[") {
                    if let Some(inode) = rest.strip_suffix(']') {
                        inodes.insert(inode.to_string());
                    }
                }
            }
        }
    }
    inodes
}

pub fn linux_listeners(pid: u32) -> Vec<String> {
    let inodes = proc_socket_inodes(pid);
    if inodes.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();

    // TCP: state 0A = LISTEN.
    for (path, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let Ok(file) = fs::File::open(path) else { continue };
        for line in BufReader::new(file).lines().skip(1) {
            let Ok(line) = line else { continue };
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 || cols[3] != "0A" {
                continue;
            }
            if inodes.contains(cols[9]) {
                if let Some(ep) = parse_proc_addr(cols[1], v6) {
                    out.push(format!("tcp {ep}"));
                }
            }
        }
    }

    // UDP: a bound listener has no remote peer (remote port == 0).
    for (path, v6) in [("/proc/net/udp", false), ("/proc/net/udp6", true)] {
        let Ok(file) = fs::File::open(path) else { continue };
        for line in BufReader::new(file).lines().skip(1) {
            let Ok(line) = line else { continue };
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 || !cols[2].ends_with(":0000") {
                continue;
            }
            if inodes.contains(cols[9]) {
                if let Some(ep) = parse_proc_addr(cols[1], v6) {
                    out.push(format!("udp {ep}"));
                }
            }
        }
    }
    out
}

/// Parse a /proc/net hex "addr:port" into "ip:port". The kernel prints each
/// address word as a host-order u32, so its bytes come back in network order.
pub fn parse_proc_addr(s: &str, v6: bool) -> Option<String> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if v6 {
        if addr.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&addr[i * 8..i * 8 + 8], 16).ok()?;
            bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
        }
        Some(format!("[{}]:{port}", std::net::Ipv6Addr::from(bytes)))
    } else {
        if addr.len() != 8 {
            return None;
        }
        let v = u32::from_str_radix(addr, 16).ok()?;
        Some(format!("{}:{port}", std::net::Ipv4Addr::from(v.to_ne_bytes())))
    }
}

/// Bare host of an endpoint (drops a `tcp `/`udp ` prefix, port, and brackets).
pub fn endpoint_host(ep: &str) -> &str {
    let ep = ep.strip_prefix("tcp ").or_else(|| ep.strip_prefix("udp ")).unwrap_or(ep);
    let host = ep.rsplit_once(':').map(|(h, _)| h).unwrap_or(ep);
    host.trim_matches(|c| c == '[' || c == ']')
}

fn classify_v4(v4: std::net::Ipv4Addr) -> Reachability {
    let o = v4.octets();
    if v4.is_loopback() {
        Reachability::Loopback
    } else if v4.is_private()
        || v4.is_link_local()
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
    {
        Reachability::Private
    } else {
        Reachability::Public
    }
}

/// Classify how reachable a listener is: loopback, private (LAN/CGNAT/ULA), or
/// public (routable / wildcard). Sharpens the "internet-exposed" signal.
pub fn endpoint_reachability(ep: &str) -> Reachability {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let host = endpoint_host(ep);
    match host {
        "0.0.0.0" | "::" | "*" => Reachability::Public,
        "127.0.0.1" | "::1" | "localhost" => Reachability::Loopback,
        h => {
            if let Ok(v4) = h.parse::<Ipv4Addr>() {
                classify_v4(v4)
            } else if let Ok(v6) = h.parse::<Ipv6Addr>() {
                // ::ffff:a.b.c.d — classify by the embedded IPv4 (else a
                // loopback/LAN service appears Public).
                if let Some(v4) = v6.to_ipv4_mapped() {
                    classify_v4(v4)
                } else if v6.is_loopback() {
                    Reachability::Loopback
                } else {
                    let seg0 = v6.segments()[0];
                    if (seg0 & 0xfe00) == 0xfc00      // ULA fc00::/7
                        || (seg0 & 0xffc0) == 0xfe80  // link-local fe80::/10
                    {
                        Reachability::Private
                    } else {
                        Reachability::Public
                    }
                }
            } else {
                Reachability::Public // unknown host string: assume worst
            }
        }
    }
}

/// Fill in listening endpoints + reachability for services that resolved to a PID.
pub fn enrich_exposure(services: &mut [ServiceInfo]) {
    for s in services.iter_mut() {
        if let Some(pid) = s.pid {
            let eps = listening_endpoints(pid);
            s.reach = eps.iter().map(|e| endpoint_reachability(e)).max().unwrap_or(Reachability::None);
            s.exposed = s.reach >= Reachability::Private;
            s.listeners = eps;
        }
    }
}

pub static VERSION_EXTRACT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?ix)
        (?:version:\s*)?
        (?:[a-z][a-z0-9_\-]*[/_\s])?
        v?
        (
            \d+
            (?:\.\d+)*
            (?:[a-z]\d*)?
            (?:[-+~][0-9a-z][0-9a-z.+:~_-]*)?
        )
        "
    ).unwrap()
});

/// Whether `path` and every ancestor are owned by root or by us and not writable
/// by anyone else (sticky dirs excepted), so probing it cannot run someone
/// else's code with our privileges.
#[cfg(unix)]
fn trusted_executable(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    path.ancestors().all(|p| {
        let Ok(m) = fs::metadata(p) else { return p.as_os_str().is_empty() };
        let writable_by_others = m.mode() & 0o022 != 0 && !(m.is_dir() && m.mode() & 0o1000 != 0);
        (m.uid() == 0 || m.uid() == euid) && !writable_by_others
    })
}

#[cfg(not(unix))]
fn trusted_executable(_: &Path) -> bool {
    true
}

/// Read a pipe on its own thread so a child that never closes it (a forked
/// daemon inheriting the fd) cannot block the caller past its deadline.
fn drain(mut r: impl Read + Send + 'static) -> std::sync::mpsc::Receiver<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut r).take(64 * 1024).read_to_end(&mut buf);
        let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
    });
    rx
}

pub fn run_timed(exe: &str, flag: &str, timeout: Duration) -> Option<(bool, String, String)> {
    // Only an absolute path to a real, trusted file: this runs discovered
    // binaries, often as root.
    if !exe.starts_with('/') {
        return None;
    }
    // Check and run the resolved target so a symlink cannot swap it after the check.
    let path = fs::canonicalize(exe).ok()?;
    if !path.is_file() || !trusted_executable(&path) {
        return None;
    }

    let mut cmd = Command::new(&path);
    cmd.arg(flag)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Multi-call binaries (busybox) dispatch on argv[0], so keep the name as found.
        cmd.arg0(exe).process_group(0);
    }
    let mut child = cmd.spawn().ok()?;
    let out = drain(child.stdout.take()?);
    let err = drain(child.stderr.take()?);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(30)),
            _ => {
                kill_tree(&mut child);
                return None;
            }
        }
    };
    let grace = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(100));
    let out = out.recv_timeout(grace).unwrap_or_default();
    let err = err.recv_timeout(Duration::from_millis(100)).unwrap_or_default();
    // A `--version` that daemonized must not outlive the probe.
    kill_tree(&mut child);
    Some((status.success(), out, err))
}

/// Kill the child's whole process group (it may have forked) and reap it.
fn kill_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(pgid) = i32::try_from(child.id()) {
        // SAFETY: signalling our own child's process group; failure is harmless.
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
    }
    let _ = child.kill();
    let _ = child.wait();
}

pub fn extract_version(text: &str) -> Option<String> {
    const BAD: &[&str] = &[
        "invalid", "unknown option", "usage:", "error:",
        "must be", "superuser", "permission",
    ];
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()).take(10) {
        let lower = line.to_lowercase();

        if BAD.iter().any(|b| lower.contains(b)) {
            continue;
        }

        if lower.contains("copyright") {
            continue;
        }

        if let Some(cap) = VERSION_EXTRACT_RE.captures(line) {
            let version = cap.get(1)?.as_str().trim().to_string();

            if looks_like_real_version(&version) {
                return Some(version);
            }
        }
    }

    None
}

pub fn looks_like_real_version(version: &str) -> bool {
    if version.is_empty() {
        return false;
    }

    if let Ok(num) = version.parse::<u32>() {
        if (1900..=2100).contains(&num) {
            return false;
        }
    }

    true
}

pub const TIMEOUT: Duration = Duration::from_secs(2);

pub fn probe_version(exe: &str) -> Option<String> {
    let bin_name = exe.rsplit('/').next().unwrap_or(exe);

    // `-v` and a bare `version` start some daemons instead of printing a version.
    for flag in &["--version", "-V"] {
        let Some((success, stdout, stderr)) = run_timed(exe, flag, TIMEOUT) else { continue };

        let candidate = if success {
            if !stdout.is_empty() { stdout } else { stderr }
        } else if stderr.contains(bin_name) {
            stderr
        } else {
            continue;
        };

        if let Some(v) = extract_version(&candidate) {
            return Some(v);
        }
    }
    None
}

pub fn run_cmd(program: &str, args: &[&str]) -> Option<String> {
    Command::new(program).args(args).output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

pub fn scan_sysvinit(os: &OsType) -> Vec<ServiceInfo> {
    let output = run_cmd("service", &["--status-all"])
        .or_else(|| run_cmd("rc-status", &["--all"]));

    let output = match output {
        Some(o) => o,
        None => {
            eprintln!("[!] no init scanner available (tried `service`, `rc-status`)");
            return vec![];
        }
    };

    parse_sysvinit_running(&output)
        .into_par_iter()
        .filter_map(|name| service_from_name(&name, os))
        .collect()
}

/// Parse running service names from `service --status-all` / `rc-status --all`.
pub fn parse_sysvinit_running(output: &str) -> Vec<String> {
    output.lines()
        .filter_map(|line| {
            let t = line.trim();
            if t.starts_with("[ + ]") {
                Some(t.trim_start_matches("[ + ]").trim().to_string())
            } else if t.contains('[') && t.contains("started") {
                Some(t[..t.find('[').unwrap()].trim().to_string())
            } else {
                None
            }
        })
        .filter(|s| !s.is_empty())
        .collect()
}

/// macOS relevance filter. Apple OS components (com.apple.* labels, binaries
/// under the SIP-protected system roots) are NOT scanned per-binary — they are
/// covered by the macOS system-version lookup, and probing hundreds of them with
/// `--version` is both useless (they don't report versions) and a subprocess
/// storm. Only third-party software (Homebrew, /usr/local, /Applications,
/// /Library) is worth a CVE lookup.
pub fn macos_relevant_path(exe: &str) -> bool {
    if exe.starts_with("/opt/")
        || exe.starts_with("/usr/local/")
        || exe.starts_with("/Applications/")
        || exe.starts_with("/Library/")
    {
        return true;
    }
    !(exe.starts_with("/System/")
        || exe.starts_with("/usr/")
        || exe.starts_with("/bin/")
        || exe.starts_with("/sbin/"))
}

pub fn scan_launchctl(os: &OsType) -> Vec<ServiceInfo> {
    // `launchctl list` columns: PID  Status  Label. A numeric PID means running.
    let output = run_cmd("launchctl", &["list"]).unwrap_or_default();

    parse_launchctl_running(&output)
        .into_par_iter()
        .filter_map(|(label, pid)| {
            let exe = run_cmd("ps", &["-p", &pid, "-o", "comm="])
                .map(|s| s.trim().to_string())
                .filter(|s| s.starts_with('/'))?;
            // Only third-party software; skip OS-managed binaries.
            if !macos_relevant_path(&exe) {
                return None;
            }
            let name = homebrew_formula(&exe)
                .or_else(|| friendly_label(&label))
                .unwrap_or_else(|| binary_basename(&exe));
            make_service(&name, &exe, pid.parse::<u32>().ok(), os)
        })
        .collect()
}

/// Parse running (label, pid) pairs from `launchctl list`, skipping non-running
/// entries (PID "-") and Apple system services.
pub fn parse_launchctl_running(output: &str) -> Vec<(String, String)> {
    output.lines().skip(1)
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let pid = cols.next()?.trim().to_string();
            let _status = cols.next()?;
            let label = cols.next()?.trim().to_string();
            if pid == "-" || label.is_empty() || pid.parse::<u32>().is_err() {
                return None;
            }
            if label.starts_with("com.apple.") {
                return None;
            }
            Some((label, pid))
        })
        .collect()
}

pub fn binary_basename(exe: &str) -> String {
    exe.rsplit('/').next().unwrap_or(exe).to_string()
}

/// "/opt/homebrew/Cellar/nginx/1.27.0/bin/nginx" (canonicalized) -> "nginx"
pub fn homebrew_formula(exe: &str) -> Option<String> {
    let real = fs::canonicalize(exe).ok()?;
    let s = real.to_string_lossy();
    let idx = s.find("/Cellar/")?;
    s[idx + "/Cellar/".len()..].split('/').next().map(|x| x.to_string())
}

/// Turn a reverse-DNS launchd label into a friendlier service name, e.g.
/// "homebrew.mxcl.postgresql" -> "postgresql", "org.postgresql.postgres" -> "postgres".
pub fn friendly_label(label: &str) -> Option<String> {
    let last = label.rsplit('.').next()?.trim();
    (!last.is_empty()).then(|| last.to_string())
}

pub fn scan_bsd_rc(os: &OsType) -> Vec<ServiceInfo> {
    // `service -e` prints the enabled rc.d scripts' paths.
    let enabled: Vec<String> = run_cmd("service", &["-e"])
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().rsplit('/').next())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .collect();

    enabled.into_par_iter()
        .filter_map(|name| {
            // Confirm actually running.
            let status = run_cmd("service", &[&name, "status"])?;
            if !status.to_lowercase().contains("running") {
                return None;
            }
            service_from_name(&name, os)
        })
        .collect()
}

pub fn scan_openbsd(os: &OsType) -> Vec<ServiceInfo> {
    let names: Vec<String> = run_cmd("rcctl", &["ls", "started"])
        .unwrap_or_default()
        .lines().map(|l| l.trim().to_string())
        .filter(|s| !s.is_empty()).collect();

    names.into_par_iter()
        .filter_map(|name| service_from_name(&name, os))
        .collect()
}

pub fn scan_netbsd(os: &OsType) -> Vec<ServiceInfo> {
    // NetBSD has no rcctl. Enumerate /etc/rc.d and ask each script its status.
    let names: Vec<String> = match fs::read_dir("/etc/rc.d") {
        Ok(d) => d.filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect(),
        Err(_) => {
            eprintln!("[!] /etc/rc.d not readable; cannot enumerate NetBSD services");
            return vec![];
        }
    };

    names.into_par_iter()
        .filter_map(|name| {
            let script = format!("/etc/rc.d/{name}");
            let status = run_cmd(&script, &["status"])?;
            if !status.to_lowercase().contains("running") {
                return None;
            }
            service_from_name(&name, os)
        })
        .collect()
}

/// Parse online FMRIs from `svcs -H -o state,fmri`.
pub fn parse_svcs_online(output: &str) -> Vec<String> {
    output.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let state = it.next()?;
            let fmri = it.next()?;
            (state == "online").then(|| fmri.to_string())
        })
        .collect()
}

/// (pid, command) of each process `svcs -H -p <fmri>` lists under the service
/// line ("STIME PID CMD").
pub fn parse_svcs_procs(output: &str) -> Vec<(u32, String)> {
    output.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let _stime = it.next()?;
            let pid = it.next()?.parse().ok()?;
            Some((pid, it.next()?.to_string()))
        })
        .collect()
}

/// SMF method scripts are shell scripts that start the daemon, never the daemon.
const SMF_METHOD_DIR: &str = "/lib/svc/method/";

pub fn scan_smf(os: &OsType) -> Vec<ServiceInfo> {
    let output = run_cmd("svcs", &["-H", "-o", "state,fmri"]).unwrap_or_default();
    if output.is_empty() {
        eprintln!("[!] `svcs` returned nothing; SMF may be unavailable");
    }

    parse_svcs_online(&output)
        .into_par_iter()
        .filter_map(|fmri| {
            let procs = run_cmd("svcs", &["-H", "-p", &fmri])?;
            let (pid, exe) = parse_svcs_procs(&procs).into_iter().find_map(|(pid, cmd)| {
                let exe = fs::read_link(format!("/proc/{pid}/path/a.out")).ok()
                    .map(|p| p.to_string_lossy().into_owned())
                    .or_else(|| resolve_binary(&cmd))?;
                (!exe.starts_with(SMF_METHOD_DIR)).then_some((pid, exe))
            })?;

            let display = fmri.trim_start_matches("svc:/")
                .split(':').next().unwrap_or(&fmri)
                .rsplit('/').next().unwrap_or(&fmri)
                .to_string();

            make_service(&display, &exe, Some(pid), os)
        })
        .collect()
}

/// Linux service discovery: systemd, falling back to SysV/OpenRC. The
/// `cfg(not(linux))` body keeps the `OsType::Linux` match arm compiling on
/// macOS/Windows (where it is never actually reached).
#[cfg(target_os = "linux")]
fn scan_linux(os: &OsType) -> Vec<ServiceInfo> {
    let units = list_systemd_units();
    if units.is_empty() {
        return scan_sysvinit(os);
    }
    units.into_par_iter()
        .filter_map(|u| make_service(&u.name, &u.exe, u.pid, os))
        .collect()
}

#[cfg(not(target_os = "linux"))]
fn scan_linux(os: &OsType) -> Vec<ServiceInfo> {
    scan_sysvinit(os)
}

pub fn scan_services(os: &OsType) -> Vec<ServiceInfo> {
    match os {
        OsType::Linux(_)                        => scan_linux(os),
        OsType::MacOs                           => scan_launchctl(os),
        OsType::FreeBsd | OsType::DragonFlyBsd  => scan_bsd_rc(os),
        OsType::OpenBsd                          => scan_openbsd(os),
        OsType::NetBsd                           => scan_netbsd(os),
        OsType::Solaris | OsType::Illumos        => scan_smf(os),
        // Windows discovery (services + exposure + inventory) lives in the
        // dedicated WindowsCollector, which calls the windows module directly.
        OsType::Windows(_)                        => vec![],
        OsType::Unsupported(name) => {
            eprintln!("Unsupported OS: {name}");
            vec![]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release_detects_rhel_clones_and_derivatives() {
        let d = |c: &str| distro_from_os_release(&parse_os_release(c));
        assert!(matches!(d("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\""), Some(LinuxDistro::Rocky)));
        assert!(matches!(d("ID=almalinux\nID_LIKE=\"rhel centos fedora\""), Some(LinuxDistro::Alma)));
        assert!(matches!(d("ID=\"amzn\"\nID_LIKE=\"centos rhel fedora\""), Some(LinuxDistro::Rhel)));
        assert!(matches!(d("ID=\"ol\"\nID_LIKE=\"fedora\""), Some(LinuxDistro::Rhel)));
        assert!(matches!(d("ID=eurolinux\nID_LIKE=\"rhel fedora centos\""), Some(LinuxDistro::Rhel)));
        assert!(matches!(d("ID=linuxmint\nID_LIKE=\"ubuntu debian\""), Some(LinuxDistro::Ubuntu)));
        assert!(matches!(d("ID='opensuse-leap'\nID_LIKE='suse opensuse'"), Some(LinuxDistro::OpenSuse)));
        assert!(matches!(d("ID=fedora"), Some(LinuxDistro::Fedora)));
        assert!(d("ID=void").is_none());
    }

    #[test]
    fn os_release_strips_matching_quotes_only() {
        let f = parse_os_release("A=\"x y\"\nB='z'\nC=plain\nD=\"unterminated\n");
        assert_eq!(f["A"], "x y");
        assert_eq!(f["B"], "z");
        assert_eq!(f["C"], "plain");
        assert_eq!(f["D"], "\"unterminated");
    }

    #[test]
    fn systemctl_unit_list_keeps_services_only() {
        let out = "nginx.service loaded active running A high performance web server\n\
                   ssh.service   loaded active running OpenBSD Secure Shell server\n\
                   dbus.socket   loaded active running D-Bus System Message Bus Socket\n";
        assert_eq!(parse_unit_list(out), vec!["nginx.service", "ssh.service"]);
    }

    #[test]
    fn systemctl_show_blocks_parse_pid_and_exec_path() {
        let out = "MainPID=812\nExecStart={ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g daemon on; ; ignore_errors=no }\nId=nginx.service\n\n\
                   MainPID=0\nExecStart=\nId=cron.service\n";
        let units = parse_unit_props(out);
        assert_eq!(units, vec![
            UnitProps { id: "nginx.service".into(), pid: Some(812), exec_path: Some("/usr/sbin/nginx".into()) },
            UnitProps { id: "cron.service".into(), pid: None, exec_path: None },
        ]);
    }

    #[cfg(unix)]
    use std::path::Path;
    use std::time::Duration;

    #[test]
    fn homebrew_version_from_cellar_path() {
        let p = "/opt/homebrew/Cellar/nginx/1.27.0/bin/nginx";
        assert_eq!(homebrew_of(p), Some(("nginx".into(), "1.27.0".into())));
        assert_eq!(homebrew_formula(p), None); // needs a real canonicalize
        assert_eq!(homebrew_of("/usr/sbin/sshd"), None);
    }

    #[test]
    fn openbsd_pkg_info_e_owner() {
        let out = "/usr/local/sbin/nginx: nginx-1.26.2p0\nInformation for inst:nginx-1.26.2p0\n\nComment:\nrobust and small HTTP server\n";
        assert_eq!(openbsd_owner(out), Some("nginx-1.26.2p0"));
        assert_eq!(openbsd_owner("/usr/local/lib/libx.so.1.0: a-1.0,b-2.0\n"), Some("a-1.0"));
        assert_eq!(openbsd_owner(""), None);
    }

    #[test]
    fn first_pid_from_pgrep() {
        assert_eq!(first_pid("812\n913\n"), Some(812));
        assert_eq!(first_pid(""), None);
    }

    #[test]
    fn friendly_label_extraction() {
        assert_eq!(friendly_label("homebrew.mxcl.postgresql").as_deref(), Some("postgresql"));
        assert_eq!(friendly_label("org.postgresql.postgres").as_deref(), Some("postgres"));
        assert_eq!(friendly_label("com.apple.WindowServer").as_deref(), Some("WindowServer"));
    }

    #[test]
    fn strip_instance_and_normalize() {
        assert_eq!(strip_instance("postgresql@15-main"), "postgresql");
        assert_eq!(strip_instance("nginx"), "nginx");
        assert_eq!(normalize_service_name("ssh"), "openssh");
        assert_eq!(normalize_service_name(strip_instance("ssh@foo")), "openssh");
    }

    // resolve_binary reads Unix $PATH ('/'-rooted, ':'-separated) and is only used
    // by the Unix service-version probe, so the positive case is Unix-only.
    #[cfg(unix)]
    #[test]
    fn resolve_binary_finds_real_tool_and_rejects_garbage() {
        let sh = resolve_binary("sh").expect("sh should resolve");
        assert!(sh.starts_with('/') && Path::new(&sh).is_file());
        assert_eq!(resolve_binary("definitely-not-a-real-binary-xyz"), None);
    }

    #[test]
    fn resolve_binary_rejects_garbage_everywhere() {
        assert_eq!(resolve_binary("definitely-not-a-real-binary-xyz"), None);
    }

    #[test]
    #[cfg(unix)]
    fn probe_refuses_binaries_others_can_replace() {
        use std::os::unix::fs::PermissionsExt;
        assert!(trusted_executable(Path::new("/bin/sh")));
        let dir = std::env::temp_dir().join(format!("tf-probe-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("tool");
        fs::write(&exe, "#!/bin/sh\necho tool 1.2.3\n").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!trusted_executable(&exe), "world-writable parent");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o757)).unwrap();
        assert!(!trusted_executable(&exe), "world-writable file");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn run_timed_refuses_non_absolute() {
        assert!(run_timed("sh", "--version", Duration::from_secs(1)).is_none());
    }

    #[test]
    #[ignore]
    #[cfg(target_os = "macos")]
    fn macos_discovery_finds_services() {
        let mut found = scan_launchctl(&OsType::MacOs);
        assert!(!found.is_empty(), "macOS scan should discover at least one service");
        for s in &found {
            assert!(s.exe.starts_with('/'), "exe should be absolute: {}", s.exe);
            assert!(!s.version.is_empty(), "version should be non-empty for {}", s.name);
        }
        enrich_exposure(&mut found);
        let total_listeners: usize = found.iter().map(|s| s.listeners.len()).sum();
        assert!(total_listeners > 0, "lsof exposure parsing returned no listeners");
        for s in &found {
            for ep in &s.listeners {
                assert!(ep.contains(':'), "listener endpoint should be host:port: {ep}");
            }
        }
    }

    #[test]
    fn reachability_classification() {
        use Reachability::*;
        assert_eq!(endpoint_reachability("tcp 0.0.0.0:443"), Public);
        assert_eq!(endpoint_reachability("[::]:443"), Public);
        assert_eq!(endpoint_reachability("203.0.113.5:22"), Public);
        assert_eq!(endpoint_reachability("192.168.1.5:22"), Private);
        assert_eq!(endpoint_reachability("10.0.0.9:5432"), Private);
        assert_eq!(endpoint_reachability("udp 100.64.0.1:53"), Private);
        assert_eq!(endpoint_reachability("127.0.0.1:8080"), Loopback);
        assert_eq!(endpoint_reachability("[::1]:631"), Loopback);
        // IPv4-mapped IPv6 must classify by the embedded v4 (not fall to Public).
        assert_eq!(endpoint_reachability("[::ffff:127.0.0.1]:8080"), Loopback);
        assert_eq!(endpoint_reachability("[::ffff:192.168.1.1]:443"), Private);
        assert_eq!(endpoint_reachability("[::ffff:203.0.113.5]:443"), Public);
        assert!(Public > Private && Private > Loopback && Loopback > None);
    }

    // Fixtures are little-endian kernel output.
    #[cfg(target_endian = "little")]
    #[test]
    fn proc_addr_parsing() {
        assert_eq!(parse_proc_addr("0100007F:1F90", false).as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(parse_proc_addr("00000000:01BB", false).as_deref(), Some("0.0.0.0:443"));
        assert_eq!(
            parse_proc_addr("00000000000000000000000001000000:0035", true).as_deref(),
            Some("[::1]:53")
        );
    }

    #[test]
    fn ephemeral_udp_clients_are_not_listeners() {
        assert_eq!(parse_port_range("32768\t60999\n"), Some(32768..=60999));
        assert_eq!(parse_port_range("61000 32768"), None);
        assert_eq!(parse_port_range("garbage"), None);

        let mut eps: Vec<String> = [
            "udp 0.0.0.0:53", "udp [::]:123", "udp 0.0.0.0:41234", "udp *:51000",
            "tcp 0.0.0.0:45000",
        ].map(String::from).to_vec();
        drop_ephemeral_udp(&mut eps, &(32768..=60999));
        assert_eq!(eps, ["udp 0.0.0.0:53", "udp [::]:123", "tcp 0.0.0.0:45000"]);

        let mut vpn = vec!["udp 0.0.0.0:51820".to_string()];
        drop_ephemeral_udp(&mut vpn, &(32768..=60999));
        assert_eq!(vpn, ["udp 0.0.0.0:51820"], "a lone high-port UDP socket may be the service");
    }

    #[test]
    fn parse_launchctl_fixture() {
        let out = "PID\tStatus\tLabel\n\
                   653\t0\thomebrew.mxcl.nginx\n\
                   -\t0\tcom.example.stopped\n\
                   42\t0\tcom.apple.something\n\
                   88\t0\torg.postgresql.postgres\n";
        assert_eq!(parse_launchctl_running(out), vec![
            ("homebrew.mxcl.nginx".to_string(), "653".to_string()),
            ("org.postgresql.postgres".to_string(), "88".to_string()),
        ]);
    }

    #[test]
    fn parse_sysvinit_fixture() {
        let out = " [ + ]  ssh\n [ - ]  cups\n nginx        [ started ]\n [ ? ]  weird\n";
        assert_eq!(parse_sysvinit_running(out), vec!["ssh".to_string(), "nginx".to_string()]);
    }

    #[test]
    fn parse_svcs_fixture() {
        let out = "online\tsvc:/network/ssh:default\n\
                   disabled\tsvc:/network/telnet:default\n\
                   online\tsvc:/system/system-log:default\n";
        assert_eq!(parse_svcs_online(out), vec![
            "svc:/network/ssh:default".to_string(),
            "svc:/system/system-log:default".to_string(),
        ]);
    }

    #[test]
    fn parse_svcs_procs_fixture() {
        let out = "online         Aug_01   svc:/network/http:apache24\n\
                   \x20              Aug_01       1021 httpd\n\
                   \x20              10:23:45     1044 httpd\n";
        assert_eq!(parse_svcs_procs(out), vec![(1021, "httpd".to_string()), (1044, "httpd".to_string())]);
        assert!(parse_svcs_procs("online  Aug_01  svc:/network/ssh:default\n").is_empty());
    }
}

// ── Phase 1: full installed-package inventory ────────────────────────────────
//
// Enumerate EVERY installed package (not just those backing a running process)
// so the scanner can match the full Radar catalog. Each list_* shells out once
// and parses with a pure helper (fixture-tested below).

/// Split a package atom like "nginx-1.26.2-r0" / "openssl-3.0.7" into
/// (name, upstream-version). Names may contain hyphens, so anchor on the first
/// "-<digit>" run.
fn atom_split(atom: &str) -> Option<(String, String)> {
    let atom = atom.trim();
    // Anchor on the LAST "-<digit…>" run: the version is the trailing component,
    // so names with embedded numeric segments (e.g. "gtk-3-3.24.0") split right.
    let m = ATOM_VER_RE.find_iter(atom).last()?;
    let name = atom[..m.start()].trim().to_string();
    // Keep the FULL version (incl. -rN / nbN / patchlevel) for ecosystem-native
    // comparison; the upstream-only capture would be lossy.
    let ver = atom[m.start() + 1..].trim().to_string();
    (!name.is_empty() && !ver.is_empty()).then_some((name, ver))
}

pub fn parse_dpkg_list(out: &str) -> Vec<(String, String)> {
    out.lines().filter_map(|l| {
        let mut c = l.split('\t');
        let status = c.next()?;
        let name = strip_dpkg_arch(c.next()?);
        let ver = c.next()?;
        // 2nd status char 'i' = installed/held; drops 'rc' config-only etc.
        if status.chars().nth(1) != Some('i') || name.is_empty() || ver.is_empty() {
            return None;
        }
        Some((name.to_string(), ver.to_string()))
    }).collect()
}

pub fn parse_rpm_list(out: &str) -> Vec<(String, String)> {
    out.lines().filter_map(|l| {
        let mut c = l.split('\t');
        let name = c.next()?;
        let epoch = c.next()?;
        let version = c.next()?;
        let release = c.next().unwrap_or("");
        if name == "gpg-pubkey" || name.is_empty() || version.is_empty() {
            return None;
        }
        // Full EVR so Radar can compare with rpm rules: [epoch:]version-release.
        let mut evr = String::new();
        if !epoch.is_empty() && epoch != "(none)" {
            evr.push_str(epoch);
            evr.push(':');
        }
        evr.push_str(version);
        if !release.is_empty() && release != "(none)" {
            evr.push('-');
            evr.push_str(release);
        }
        Some((name.to_string(), evr))
    }).collect()
}

pub fn parse_pacman_list(out: &str) -> Vec<(String, String)> {
    out.lines().filter_map(|l| {
        let mut it = l.split_whitespace();
        Some((it.next()?.to_string(), it.next()?.to_string()))
    }).collect()
}

pub fn parse_apk_list(out: &str) -> Vec<(String, String)> {
    out.lines().filter_map(|l| atom_split(l.trim())).collect()
}

pub fn parse_brew_list(out: &str) -> Vec<(String, String)> {
    // "name v1 v2 ..." — one entry per kept version.
    out.lines().flat_map(|l| {
        let mut it = l.split_whitespace();
        let name = match it.next() { Some(n) => n.to_string(), None => return Vec::new() };
        it.map(|v| (name.clone(), v.to_string())).collect::<Vec<_>>()
    }).collect()
}

pub fn parse_pkg_query_list(out: &str) -> Vec<(String, String)> {
    // FreeBSD `pkg query '%n %v'`
    out.lines().filter_map(|l| {
        let mut it = l.split_whitespace();
        Some((it.next()?.to_string(), it.next()?.to_string()))
    }).collect()
}

pub fn parse_pkg_info_list(out: &str) -> Vec<(String, String)> {
    // OpenBSD/NetBSD `pkg_info` — first token is the PKGNAME atom.
    out.lines().filter_map(|l| atom_split(l.split_whitespace().next()?)).collect()
}

/// Every installed package as (name, version). Empty when no supported package
/// manager is available (e.g. Solaris IPS).
pub fn list_installed(os: &OsType) -> Vec<(String, String)> {
    let listed = match os {
        OsType::Linux(distro) => match distro {
            LinuxDistro::Debian | LinuxDistro::Ubuntu | LinuxDistro::Kali =>
                run_cmd("dpkg-query", &["-W", "-f=${db:Status-Abbrev}\t${binary:Package}\t${Version}\n"]).map(|o| parse_dpkg_list(&o)),
            LinuxDistro::Fedora | LinuxDistro::Rhel | LinuxDistro::CentOs | LinuxDistro::Rocky
            | LinuxDistro::Alma | LinuxDistro::OpenSuse =>
                run_cmd("rpm", &["-qa", "--qf", "%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\n"]).map(|o| parse_rpm_list(&o)),
            LinuxDistro::Arch => run_cmd("pacman", &["-Q"]).map(|o| parse_pacman_list(&o)),
            LinuxDistro::Alpine => run_cmd("apk", &["info", "-v"]).map(|o| parse_apk_list(&o)),
            _ => None,
        },
        OsType::MacOs => run_cmd("brew", &["list", "--versions"]).map(|o| parse_brew_list(&o)),
        OsType::FreeBsd | OsType::DragonFlyBsd => run_cmd("pkg", &["query", "%n %v"]).map(|o| parse_pkg_query_list(&o)),
        OsType::OpenBsd => run_cmd("pkg_info", &["-q"]).map(|o| parse_pkg_info_list(&o)),
        OsType::NetBsd => run_cmd("pkg_info", &[]).map(|o| parse_pkg_info_list(&o)),
        // Windows inventory is produced as Assets by the WindowsCollector.
        _ => None,
    };
    listed.unwrap_or_default()
}

/// The source package each installed deb or rpm was built from, as a purl's
/// `upstream` value, by (name, version). Debian, Ubuntu and Rocky advisories name
/// source packages. Empty on other systems.
pub fn list_sources(os: &OsType) -> HashMap<(String, String), String> {
    let listed = match os {
        OsType::Linux(LinuxDistro::Debian | LinuxDistro::Ubuntu | LinuxDistro::Kali) =>
            run_cmd("dpkg-query", &["-W", "-f=${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n"]).map(|o| parse_dpkg_sources(&o)),
        OsType::Linux(LinuxDistro::Fedora | LinuxDistro::Rhel | LinuxDistro::CentOs | LinuxDistro::Rocky
            | LinuxDistro::Alma | LinuxDistro::OpenSuse) =>
            run_cmd("rpm", &["-qa", "--qf", "%{SOURCERPM}\t%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\n"]).map(|o| parse_rpm_sources(&o)),
        _ => None,
    };
    listed.unwrap_or_default()
}

fn parse_dpkg_sources(out: &str) -> HashMap<(String, String), String> {
    out.lines().filter_map(|l| {
        let mut c = l.split('\t');
        let (name, version, source, source_version) = (strip_dpkg_arch(c.next()?), c.next()?, c.next()?, c.next()?);
        if source.is_empty() {
            return None;
        }
        let upstream = if source_version == version { source.to_string() } else { format!("{source}@{source_version}") };
        Some(((name.to_string(), version.to_string()), upstream))
    }).collect()
}

fn parse_rpm_sources(out: &str) -> HashMap<(String, String), String> {
    out.lines().filter_map(|l| {
        let (source, package) = l.split_once('\t')?;
        let key = parse_rpm_list(package).pop()?;
        source.ends_with(".src.rpm").then(|| (key, source.to_string()))
    }).collect()
}

#[cfg(test)]
mod inventory_tests {
    use super::*;

    #[test]
    fn dpkg_sources_parse() {
        let out = "libssl3:amd64\t3.0.2-0ubuntu1.10\topenssl\t3.0.2-0ubuntu1.10\n\
                   bsdutils\t1:2.38.1-5+b1\tutil-linux\t2.38.1-5\n\
                   broken\t1.0\t\t\n";
        let sources = parse_dpkg_sources(out);
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[&("libssl3".into(), "3.0.2-0ubuntu1.10".into())], "openssl");
        assert_eq!(sources[&("bsdutils".into(), "1:2.38.1-5+b1".into())], "util-linux@2.38.1-5");
    }

    #[test]
    fn rpm_sources_parse() {
        let out = "openssl-3.0.7-27.el9.src.rpm\topenssl-libs\t1\t3.0.7\t27.el9\n\
                   (none)\tgpg-pubkey\t(none)\tfd431d51\t4ae0493b\n\
                   (none)\tlocal-tool\t(none)\t1.0\t1\n";
        let sources = parse_rpm_sources(out);
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[&("openssl-libs".into(), "1:3.0.7-27.el9".into())], "openssl-3.0.7-27.el9.src.rpm");
    }

    #[test]
    fn dpkg_parse() {
        let out = "ii \topenssl\t3.0.11-1~deb12u2\n\
                   rc \toldpkg\t1.0\n\
                   ii \tlibssl3:amd64\t3.0.11-1~deb12u2\n\
                   ii \tnginx\t1.22.1-9\n";
        assert_eq!(parse_dpkg_list(out), vec![
            ("openssl".into(), "3.0.11-1~deb12u2".into()),
            ("libssl3".into(), "3.0.11-1~deb12u2".into()),
            ("nginx".into(), "1.22.1-9".into()),
        ]);
    }

    #[test]
    fn rpm_parse() {
        let out = "openssl\t1\t3.0.7\t18.el9\tx86_64\n\
                   gpg-pubkey\t(none)\tfd431d51\t4ae0493b\t(none)\n\
                   httpd\t(none)\t2.4.57\t5.el9\tx86_64\n\
                   basesystem\t(none)\t11\t(none)\tnoarch\n";
        assert_eq!(parse_rpm_list(out), vec![
            ("openssl".into(), "1:3.0.7-18.el9".into()),
            ("httpd".into(), "2.4.57-5.el9".into()),
            // literal "(none)" release must not leak into the EVR
            ("basesystem".into(), "11".into()),
        ]);
    }

    #[test]
    fn pacman_parse() {
        assert_eq!(parse_pacman_list("nginx 1.27.0-1\nopenssl 3.3.2-1\n"),
            vec![("nginx".into(), "1.27.0-1".into()), ("openssl".into(), "3.3.2-1".into())]);
    }

    #[test]
    fn apk_and_pkginfo_atoms() {
        assert_eq!(parse_apk_list("nginx-1.26.2-r0\nmusl-1.2.5-r0\n"),
            vec![("nginx".into(), "1.26.2-r0".into()), ("musl".into(), "1.2.5-r0".into())]);
        assert_eq!(parse_pkg_info_list("nginx-1.26.2 web server\nbash-5.2.15nb1 shell\n"),
            vec![("nginx".into(), "1.26.2".into()), ("bash".into(), "5.2.15nb1".into())]);
        // name with an embedded numeric segment splits at the LAST version run
        assert_eq!(parse_pkg_info_list("gtk-3-3.24.0 toolkit\n"), vec![("gtk-3".into(), "3.24.0".into())]);
    }

    #[test]
    fn unmerged_path_drops_only_a_leading_usr() {
        assert_eq!(unmerged_path("/usr/lib/systemd/systemd-logind"), Some("/lib/systemd/systemd-logind"));
        assert_eq!(unmerged_path("/usrlocal/bin/x"), None);
        assert_eq!(unmerged_path("/opt/x"), None);
    }

    #[test]
    fn dpkg_owner_name_handles_multiarch_and_diversions() {
        // Plain owner line.
        assert_eq!(dpkg_owner_name("nginx: /usr/sbin/nginx").as_deref(), Some("nginx"));
        // Multiarch name carries a `:arch` suffix; split on the LAST ": " so the
        // architecture qualifier is NOT mistaken for the field separator, then the
        // arch qualifier is stripped so the bare coordinate matches the catalog.
        assert_eq!(
            dpkg_owner_name("libssl3:amd64: /usr/lib/x86_64-linux-gnu/libssl.so.3").as_deref(),
            Some("libssl3")
        );
        // Multiple owners: the first comma-listed package wins.
        assert_eq!(
            dpkg_owner_name("pkg-a, pkg-b: /shared/path").as_deref(),
            Some("pkg-a")
        );
        // Diversion preamble lines are skipped in favor of the real owner.
        let out = "diversion by libc6 from: /lib/x.so\n\
                   diversion by libc6 to: /lib/x.so.usr-is-merged\n\
                   libc6:amd64: /lib/x.so\n";
        assert_eq!(dpkg_owner_name(out).as_deref(), Some("libc6"));
    }

    #[test]
    fn strip_dpkg_arch_only_strips_known_arches() {
        // Recognised arch qualifiers are removed.
        assert_eq!(strip_dpkg_arch("libssl3:amd64"), "libssl3");
        assert_eq!(strip_dpkg_arch("libc6:arm64"), "libc6");
        assert_eq!(strip_dpkg_arch("foo:all"), "foo");
        // No qualifier at all.
        assert_eq!(strip_dpkg_arch("nginx"), "nginx");
        // A colon that is NOT a known arch is preserved (not mangled).
        assert_eq!(strip_dpkg_arch("foo:bar"), "foo:bar");
        assert_eq!(strip_dpkg_arch("weird:1.0"), "weird:1.0");
    }

    #[test]
    fn brew_multi_version() {
        assert_eq!(parse_brew_list("openssl@3 3.3.1 3.3.2\nnginx 1.27.0\n"),
            vec![("openssl@3".into(), "3.3.1".into()), ("openssl@3".into(), "3.3.2".into()),
                 ("nginx".into(), "1.27.0".into())]);
    }
}
