//! Asset / Collector abstraction.
//!
//! A `Collector` discovers a normalized list of `Asset`s from the host. Running
//! services and installed OS packages are each a collector; future phases
//! (language lockfiles, containers, SBOM) plug in the same way. Assets from all
//! collectors are deduplicated and matched once, with runtime exposure merged on
//! so the "what's actually running and reachable" signal survives the wider
//! inventory.

use std::collections::BTreeMap;

use crate::api::{
    match_to_entry, prune_unconfirmed, search_to_entry, severity_rank, BatchOutcome, MatchQuery,
    ThreatClient, ThreatEntry, ThreatError,
};
use crate::cpe::escape_cpe;
use crate::engine::{
    enrich_exposure, list_installed, list_sources, normalize_service_name, os_release_field, scan_services,
    strip_instance, LinuxDistro, OsType, Reachability, ServiceInfo,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ecosystem {
    Deb,
    Rpm,
    Arch,
    Alpine,
    Homebrew,
    FreeBsdPkg,
    OpenBsdPkg,
    NetBsdPkg,
    /// Cross-ecosystem language managers present on Windows (and elsewhere).
    /// These map to a real Package-URL type → confirmed-coordinate matching.
    Npm,
    PyPI,
    NuGet,
    /// A Windows application from the registry / winget / Appx / Chocolatey /
    /// Scoop. No canonical purl exists, so it matches via a best-effort CPE.
    WinApp,
    /// The Windows operating system itself → an NVD OS CPE.
    WindowsOs,
    Generic,
}

impl Ecosystem {
    pub fn for_os(os: &OsType) -> Ecosystem {
        use crate::engine::LinuxDistro::*;
        match os {
            OsType::Linux(d) => match d {
                Debian | Ubuntu | Kali => Ecosystem::Deb,
                Fedora | Rhel | CentOs | Rocky | Alma | OpenSuse => Ecosystem::Rpm,
                Arch => Ecosystem::Arch,
                Alpine => Ecosystem::Alpine,
                _ => Ecosystem::Generic,
            },
            OsType::MacOs => Ecosystem::Homebrew,
            OsType::FreeBsd | OsType::DragonFlyBsd => Ecosystem::FreeBsdPkg,
            OsType::OpenBsd => Ecosystem::OpenBsdPkg,
            OsType::NetBsd => Ecosystem::NetBsdPkg,
            OsType::Windows(_) => Ecosystem::WinApp,
            _ => Ecosystem::Generic,
        }
    }
}

pub use crate::engine::VersionSource as Source;

/// Runtime facet — present only for assets that back a live process.
#[derive(Debug, Clone)]
pub struct Runtime {
    pub pid: Option<u32>,
    pub listeners: Vec<String>,
    pub reachability: Reachability,
    pub exposed: bool,
    pub restart_pending: bool,
}

#[derive(Debug, Clone)]
pub struct Asset {
    pub ecosystem: Ecosystem,
    /// Display name (service/unit name, or package name).
    pub name: String,
    /// Real owning-package name when known — the authoritative coordinate.
    pub pkg_name: Option<String>,
    pub version: String,
    pub sources: Vec<Source>,
    pub locations: Vec<String>,
    pub runtime: Option<Runtime>,
    /// Pre-built CPE 2.3 string when the source could form one (Windows apps /
    /// the OS). Takes precedence over a purl in `to_match_query`. `None` for
    /// everything matched by coordinate or `?search=`.
    pub cpe: Option<String>,
    /// The source package a deb or rpm was built from, as a purl's `upstream` value.
    pub upstream: Option<String>,
}

impl Asset {
    /// The canonical package name used for BOTH the coordinate (purl) and the
    /// report key, so they never disagree. Prefers the resolved package name;
    /// otherwise normalizes the service alias (ssh -> openssh).
    pub fn coordinate_name(&self) -> String {
        self.pkg_name
            .clone()
            .unwrap_or_else(|| normalize_service_name(strip_instance(&self.name)).to_string())
    }

    /// Stable map key, shared between the coordinate and the results: name@version.
    pub fn report_key(&self) -> String {
        format!("{}@{}", self.coordinate_name(), self.version)
    }

    /// "package-db" if any source is authoritative, else "probe".
    pub fn version_source_label(&self) -> &'static str {
        if self.sources.contains(&Source::PackageDb) {
            "package-db"
        } else {
            "probe"
        }
    }
}

pub trait Collector: Sync {
    /// Never panics; returns an empty Vec on an unhandled OS.
    fn collect(&self, os: &OsType) -> Vec<Asset>;
}

/// Running services (the original discovery), wrapped as a collector. Exposure
/// is enriched here so every Asset is born with its runtime reachability.
pub struct RunningServiceCollector;

impl Collector for RunningServiceCollector {
    fn collect(&self, os: &OsType) -> Vec<Asset> {
        let mut services = scan_services(os);
        enrich_exposure(&mut services);
        let eco = Ecosystem::for_os(os);
        services.into_iter().map(|s| service_to_asset(s, eco)).collect()
    }
}

fn service_to_asset(s: ServiceInfo, eco: Ecosystem) -> Asset {
    Asset {
        ecosystem: eco,
        name: s.name,
        pkg_name: s.pkg_name,
        version: s.version,
        sources: vec![s.source],
        locations: vec![s.exe],
        runtime: Some(Runtime {
            pid: s.pid,
            listeners: s.listeners,
            reachability: s.reach,
            exposed: s.exposed,
            restart_pending: s.restart_pending,
        }),
        cpe: None,
        upstream: None,
    }
}

/// Every installed OS package (Phase 1) — no runtime facet (not necessarily
/// running). Correlation with running services happens in `dedup_and_merge`.
pub struct OsPackageCollector;

impl Collector for OsPackageCollector {
    fn collect(&self, os: &OsType) -> Vec<Asset> {
        let eco = Ecosystem::for_os(os);
        list_installed(os)
            .into_iter()
            .map(|(name, version)| Asset {
                ecosystem: eco,
                name: name.clone(),
                pkg_name: Some(name), // inventory names ARE the package coordinate
                version,
                sources: vec![Source::PackageDb],
                locations: Vec::new(),
                runtime: None,
                cpe: None,
                upstream: None,
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ScanScope {
    /// Only live services (default — quota-friendly).
    Running,
    /// Live services + every installed OS package.
    All,
}

/// Windows discovery, produced as `Asset`s directly (multi-ecosystem: registry/
/// winget/Appx/Chocolatey/Scoop → CPE; npm/pip/nuget → purl; plus the OS CPE and
/// running services with exposure). Self-gates: a no-op on every other OS, so it
/// is always safe to include in the collector set.
pub struct WindowsCollector {
    /// Full inventory (every installed app) vs. running services + OS only.
    pub full: bool,
}

impl Collector for WindowsCollector {
    fn collect(&self, os: &OsType) -> Vec<Asset> {
        match os {
            OsType::Windows(w) => crate::windows::collect_windows(w, self.full),
            _ => Vec::new(),
        }
    }
}

pub fn for_scope(scope: ScanScope) -> Vec<Box<dyn Collector>> {
    let mut collectors: Vec<Box<dyn Collector>> = vec![Box::new(RunningServiceCollector)];
    if scope == ScanScope::All {
        collectors.push(Box::new(OsPackageCollector));
    }
    // Self-gating; on non-Windows hosts this yields nothing.
    collectors.push(Box::new(WindowsCollector { full: scope == ScanScope::All }));
    collectors
}

pub fn collect_assets(os: &OsType, collectors: &[Box<dyn Collector>]) -> Vec<Asset> {
    let mut assets: Vec<Asset> = collectors.iter().flat_map(|c| c.collect(os)).collect();
    let mut sources = None;
    for a in assets.iter_mut().filter(|a| matches!(a.ecosystem, Ecosystem::Deb | Ecosystem::Rpm)) {
        let Some(name) = &a.pkg_name else { continue };
        a.upstream = sources.get_or_insert_with(|| list_sources(os)).get(&(name.clone(), a.version.clone())).cloned();
    }
    assets
}

/// Merge assets sharing a `report_key`: union sources/locations and keep the
/// richest runtime, so a package that also backs a running, exposed process
/// inherits that exposure instead of being double-counted.
pub fn dedup_and_merge(assets: Vec<Asset>) -> Vec<Asset> {
    use std::collections::BTreeMap;
    let mut map: BTreeMap<String, Asset> = BTreeMap::new();
    for asset in assets {
        match map.get_mut(&asset.report_key()) {
            Some(existing) => merge_into(existing, asset),
            None => {
                map.insert(asset.report_key(), asset);
            }
        }
    }
    map.into_values().collect()
}

fn merge_into(dst: &mut Asset, src: Asset) {
    for s in src.sources {
        if !dst.sources.contains(&s) {
            dst.sources.push(s);
        }
    }
    for l in src.locations {
        if !dst.locations.contains(&l) {
            dst.locations.push(l);
        }
    }
    dst.upstream = dst.upstream.take().or(src.upstream);
    match (&dst.runtime, &src.runtime) {
        (None, Some(_)) => dst.runtime = src.runtime,
        (Some(d), Some(s)) if s.reachability > d.reachability => dst.runtime = src.runtime,
        _ => {}
    }
}

// ── Coordinate (purl) construction ───────────────────────────────────────────

/// Percent-encode a purl component value (RFC3986-ish). Keeps `.`/`-`/`~`/`:`/`_`
/// literal (they appear in deb/rpm versions); encodes the reserved characters
/// that would otherwise break the purl/qualifier grammar.
fn pct(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '+' => o.push_str("%2B"),
            '@' => o.push_str("%40"),
            ' ' => o.push_str("%20"),
            '?' => o.push_str("%3F"),
            '#' => o.push_str("%23"),
            '%' => o.push_str("%25"),
            _ => o.push(c),
        }
    }
    o
}

fn deb_namespace(d: &LinuxDistro) -> &'static str {
    match d {
        LinuxDistro::Ubuntu => "ubuntu",
        LinuxDistro::Kali => "kali",
        _ => "debian",
    }
}

fn rpm_namespace(d: &LinuxDistro) -> &'static str {
    match d {
        LinuxDistro::Fedora => "fedora",
        LinuxDistro::OpenSuse => "opensuse",
        LinuxDistro::Rocky => "rocky",
        LinuxDistro::Alma => "almalinux",
        _ => "redhat",
    }
}

const UPSTREAM: &str = "upstream=";

/// Append the source package as the purl's last qualifier.
fn with_upstream(purl: String, a: &Asset) -> String {
    let Some(source) = &a.upstream else { return purl };
    let sep = if purl.contains('?') { '&' } else { '?' };
    format!("{purl}{sep}{UPSTREAM}{}", pct(source))
}

/// A purl as shown to the user: without the source package.
pub fn without_upstream(purl: &str) -> &str {
    purl.split_once(UPSTREAM).map_or(purl, |(p, _)| p.trim_end_matches(['?', '&']))
}

/// Build a Package-URL for an asset, keeping the FULL version (epoch/revision)
/// and adding `?distro=` so Radar compares with the native package rules
/// (a backported-and-fixed build is then correctly NOT flagged). Returns None
/// for ecosystems with no reliable purl type (BSD/generic) — caller falls back.
pub fn build_purl(a: &Asset, os: &OsType) -> Option<String> {
    let ver = pct(&a.version);
    let name = a.coordinate_name();
    match a.ecosystem {
        Ecosystem::Deb => {
            let ns = match os {
                OsType::Linux(d) => deb_namespace(d),
                _ => "debian",
            };
            let mut p = format!("pkg:deb/{ns}/{}@{ver}", pct(&name.to_lowercase()));
            // Ubuntu derivatives (Mint, Pop!_OS) carry the base release in UBUNTU_CODENAME.
            let codename = os_release_field("UBUNTU_CODENAME").filter(|_| ns == "ubuntu")
                .or_else(|| os_release_field("VERSION_CODENAME"));
            if let Some(c) = codename {
                p.push_str(&format!("?distro={}", pct(&c)));
            }
            Some(with_upstream(p, a))
        }
        Ecosystem::Rpm => {
            // rpm names are case-sensitive — do NOT lowercase.
            let ns = match os {
                OsType::Linux(d) => rpm_namespace(d),
                _ => "redhat",
            };
            let mut p = format!("pkg:rpm/{ns}/{}@{ver}", pct(&name));
            // Radar's release check needs a bare major (`9`); `rhel-9.4` disables it
            // and `9.4` would conflict with advisories pinned to `9`.
            if let Some(major) = os_release_field("VERSION_ID").as_deref().and_then(|v| v.split('.').next()) {
                p.push_str(&format!("?distro={}", pct(major)));
            }
            Some(with_upstream(p, a))
        }
        Ecosystem::Alpine => {
            let mut p = format!("pkg:apk/alpine/{}@{ver}", pct(&name.to_lowercase()));
            if let Some(vid) = os_release_field("VERSION_ID") {
                let mm: Vec<&str> = vid.split('.').take(2).collect();
                p.push_str(&format!("?distro=v{}", mm.join(".")));
            }
            Some(p)
        }
        Ecosystem::Arch => Some(format!("pkg:pacman/arch/{}@{ver}", pct(&name.to_lowercase()))),
        Ecosystem::Homebrew => Some(format!("pkg:brew/{}@{ver}", pct(&name))),
        // Cross-ecosystem language managers (npm/pip/nuget global installs).
        Ecosystem::Npm => Some(format!("pkg:npm/{}@{ver}", pct(&name))),
        // PyPI: PEP 503 normalization — lowercase, `_`/`.` → `-`.
        Ecosystem::PyPI => {
            let norm = name.to_lowercase().replace(['_', '.'], "-");
            Some(format!("pkg:pypi/{}@{ver}", pct(&norm)))
        }
        // NuGet ids are case-sensitive — preserve casing.
        Ecosystem::NuGet => Some(format!("pkg:nuget/{}@{ver}", pct(&name))),
        _ => None, // BSD / Generic / Windows apps+OS → CPE or search fallback
    }
}

/// os-release IDs (and threat-finder distro names) Radar's EOL lookup maps to a
/// product: the keys of `OS_PRODUCTS` in server/utils/eol/match.js.
const EOL_OS_VENDORS: &[&str] = &[
    "debian", "ubuntu", "alpine", "redhat", "rhel", "red hat", "rocky", "almalinux", "alma", "fedora", "amzn",
    "amazon", "ol", "oracle", "opensuse", "opensuse-leap", "suse", "sles", "linuxmint", "centos",
];

/// The coordinate Radar's `/eol` resolves to this Linux release, from os-release
/// fields and the detected distro name, as `osTarget` reads a registered OS:
/// Ubuntu derivatives follow their Ubuntu base.
pub fn linux_eol_coordinate(field: impl Fn(&str) -> Option<String>, distro: &str) -> Option<String> {
    let id = field("ID").unwrap_or_default().to_ascii_lowercase();
    let like = field("ID_LIKE").unwrap_or_default().to_ascii_lowercase();
    let (vendor, release) = if id != "ubuntu" && (distro == "ubuntu" || like.split([' ', ',']).any(|l| l == "ubuntu")) {
        let ubuntu_release = |v: &String| {
            let (yy, rest) = v.split_once('.').unwrap_or((v, ""));
            let mm = rest.split('.').next().unwrap_or_default();
            yy.len() == 2 && yy.bytes().all(|b| b.is_ascii_digit()) && (mm == "04" || mm == "10")
        };
        ("ubuntu".to_string(), field("UBUNTU_CODENAME").or_else(|| field("VERSION_ID").filter(ubuntu_release))?)
    } else {
        let vendor = [id.as_str(), distro].into_iter().find(|v| EOL_OS_VENDORS.contains(v))?;
        (vendor.to_string(), field("VERSION_ID")?)
    };
    let kind = match vendor.as_str() {
        "debian" | "ubuntu" => "deb",
        "alpine" => "apk",
        _ => "rpm",
    };
    Some(format!("pkg:{kind}/{}/os?distro={}", pct(&vendor), pct(&release)))
}

/// The coordinate of the host OS release for Radar's `/eol`: Linux from
/// os-release, macOS by its NVD CPE. Windows registers its OS as an asset CPE.
pub fn os_eol_coordinate(os: &OsType, version: &str) -> Option<String> {
    match os {
        OsType::Linux(d) => linux_eol_coordinate(os_release_field, &crate::engine::parse_linux_distro_version(d).0),
        OsType::MacOs if !version.is_empty() => Some(format!("cpe:2.3:o:apple:mac_os_x:{}:*:*:*:*:*:*:*", escape_cpe(version))),
        _ => None,
    }
}

/// A distro package lives as long as its OS release.
pub fn is_distro_package(eco: Ecosystem) -> bool {
    matches!(eco, Ecosystem::Deb | Ecosystem::Rpm | Ecosystem::Alpine | Ecosystem::Arch)
}

/// Drop the epoch and the packaging revision from a native version, leaving the
/// upstream release NVD ranges are written against.
pub fn upstream_version(eco: Ecosystem, version: &str) -> String {
    let v = match version.split_once(':') {
        Some((epoch, rest)) if epoch.chars().all(|c| c.is_ascii_digit()) => rest,
        _ => version,
    };
    let numeric_tail = |v: &str, sep: &str| -> usize {
        match v.rsplit_once(sep) {
            Some((head, tail)) if !head.is_empty() && !tail.is_empty()
                && tail.chars().all(|c| c.is_ascii_digit() || c == '.') => head.len(),
            _ => v.len(),
        }
    };
    let end = match eco {
        Ecosystem::Arch => numeric_tail(v, "-"),
        Ecosystem::Homebrew => numeric_tail(v, "_"),
        Ecosystem::FreeBsdPkg => {
            let v = &v[..numeric_tail(v, ",")];
            numeric_tail(v, "_")
        }
        Ecosystem::OpenBsdPkg => numeric_tail(v, "p"),
        Ecosystem::NetBsdPkg => numeric_tail(v, "nb"),
        _ => v.len(),
    };
    v[..end].to_string()
}

/// Wildcard-vendor CPE for package managers Radar holds no advisories for
/// (pacman, brew, BSD pkg, generic probes), matched against upstream ranges.
fn upstream_cpe(a: &Asset) -> Option<String> {
    let version = upstream_version(a.ecosystem, &a.version);
    if version.is_empty() {
        return None;
    }
    let name = a.coordinate_name().to_lowercase();
    let product = name.split('@').next().unwrap_or(&name);
    Some(format!("cpe:2.3:a:*:{}:{}:*:*:*:*:*:*:*", escape_cpe(product), escape_cpe(&version)))
}

/// Pick the strongest match query for an asset: a pre-built CPE (Windows apps /
/// OS), a distro or language purl, an upstream CPE, else `None` (`?search=`).
fn to_match_query(a: &Asset, os: &OsType) -> Option<MatchQuery> {
    if let Some(cpe) = &a.cpe {
        return Some(MatchQuery::cpe(cpe.clone()));
    }
    match a.ecosystem {
        Ecosystem::Arch | Ecosystem::Homebrew | Ecosystem::FreeBsdPkg | Ecosystem::OpenBsdPkg
        | Ecosystem::NetBsdPkg | Ecosystem::Generic => upstream_cpe(a).map(MatchQuery::cpe),
        _ => build_purl(a, os).map(MatchQuery::purl),
    }
}

/// Collapse duplicate findings (by `cveId`, else Radar `id`) within one asset's
/// already risk-sorted bucket, keeping the FIRST (highest-risk) instance. The same
/// CVE can come back twice for one coordinate — two affected-range rows, or a
/// coordinate+cpe double match — which would otherwise inflate every count.
/// Entries with neither id are always kept.
fn dedup_by_cve(entries: &mut Vec<ThreatEntry>) {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    entries.retain(|e| match e.cve_id.as_ref().or(e.id.as_ref()) {
        Some(id) => seen.insert(id.clone()),
        None => true,
    });
}

/// `?search=` lookups per run; each costs up to `MAX_PAGES` requests of quota.
pub const MAX_FALLBACK_SEARCHES: usize = 25;

fn note(errors: &mut BTreeMap<String, String>, keys: &[String], msg: &str) {
    for k in keys {
        errors.insert(k.clone(), msg.to_string());
    }
}

/// Match a host inventory against Radar by exact coordinate (purl) in batched
/// POSTs, falling back to `?search=` for assets with no buildable coordinate.
/// Confirmed matches go to `results`; coordinate-unconfirmed to `unconfirmed`.
/// A quota exhausted after the batch keeps what was matched and sets `quota`.
pub fn run_scan(
    client: &ThreatClient,
    assets: &[Asset],
    os: &OsType,
    strict: bool,
    severity_floor: u8,
) -> Result<BatchOutcome, ThreatError> {
    let mut queries: Vec<MatchQuery> = Vec::new();
    // (report key, whether the query is a distro purl)
    let mut query_keys: Vec<(String, bool)> = Vec::new();
    let mut fallback: BTreeMap<String, Vec<String>> = BTreeMap::new(); // search-name -> report_keys

    for a in assets {
        match to_match_query(a, os) {
            Some(q) => {
                let distro = a.cpe.is_none() && matches!(a.ecosystem, Ecosystem::Deb | Ecosystem::Rpm | Ecosystem::Alpine);
                queries.push(q);
                query_keys.push((a.report_key(), distro));
            }
            None => fallback.entry(a.coordinate_name()).or_default().push(a.report_key()),
        }
    }

    let mut results: BTreeMap<String, Vec<ThreatEntry>> = BTreeMap::new();
    let mut unconfirmed: BTreeMap<String, Vec<ThreatEntry>> = BTreeMap::new();
    let mut errors: BTreeMap<String, String> = BTreeMap::new();
    let mut rejected: BTreeMap<String, String> = BTreeMap::new();
    let mut upgrades: BTreeMap<String, String> = BTreeMap::new();
    let mut truncated: Vec<String> = Vec::new();
    let mut incomplete: Vec<String> = Vec::new();
    let mut quota = None;

    // Exploited findings (KEV, EUVD, Mirage) survive the severity floor: hiding
    // them would contradict risk ranking and `--fail-on kev|exploited`.
    let keep = |e: &ThreatEntry| e.exploited || severity_rank(e.severity.as_deref()) >= severity_floor;

    if !queries.is_empty() {
        let (mut matched, stopped) = client.match_batch(&queries, strict)?;
        for (key, _) in &query_keys[matched.len()..] {
            errors.insert(key.clone(), "not matched (quota exhausted)".to_string());
        }
        quota = stopped;
        // The candidate budget is per request, so a smaller follow-up batch gets a fresh one.
        let capped: Vec<usize> = (0..matched.len()).filter(|&i| matched[i].candidate_capped()).collect();
        if !capped.is_empty() && quota.is_none() {
            let retry: Vec<MatchQuery> = capped.iter().map(|&i| queries[i].clone()).collect();
            match client.match_batch(&retry, strict) {
                Ok((again, stopped)) => {
                    for (i, r) in capped.into_iter().zip(again) {
                        matched[i] = r;
                    }
                    quota = stopped;
                }
                Err(ThreatError::RateLimitExceeded(q)) => quota = Some(q),
                Err(e) => tracing::warn!(error = %e, "candidate-cap retry failed"),
            }
        }
        for ((key, distro), result) in query_keys.iter().zip(matched) {
            if let Some(e) = &result.error {
                rejected.insert(key.clone(), e.clone());
            }
            if result.candidate_capped() {
                incomplete.push(key.clone());
            } else if result.truncated {
                truncated.push(key.clone());
            }
            if let Some(v) = result.upgrade_to {
                upgrades.insert(key.clone(), v);
            }
            for hit in result.matches {
                let mut entry = match_to_entry(hit);
                // An upstream (NVD) range says nothing about a distro's backported
                // build; Radar only downgrades these for some distros.
                if *distro && entry.match_basis == "cpe" {
                    entry.confirmed = false;
                }
                if !keep(&entry) {
                    continue;
                }
                let bucket = if entry.confirmed { &mut results } else { &mut unconfirmed };
                bucket.entry(key.clone()).or_default().push(entry);
            }
        }
    }

    // One ?search= per unique name; apply to every asset key sharing it.
    let mut fallback = fallback.into_iter();
    for (name, keys) in fallback.by_ref().take(MAX_FALLBACK_SEARCHES) {
        if quota.is_some() {
            note(&mut errors, &keys, "not searched (quota exhausted)");
            continue;
        }
        match client.search_threats(&name) {
            Ok(threats) => {
                let entries: Vec<ThreatEntry> =
                    threats.iter().map(search_to_entry).filter(|e| keep(e)).collect();
                if !entries.is_empty() {
                    for key in keys {
                        unconfirmed.entry(key).or_default().extend(entries.iter().cloned());
                    }
                }
            }
            Err(ThreatError::RateLimitExceeded(q)) => {
                note(&mut errors, &keys, "not searched (quota exhausted)");
                quota = Some(q);
            }
            Err(e) => note(&mut errors, &keys, &e.to_string()),
        }
    }
    // Search hits are unconfirmed and never trip --fail-on, so skipping them must not either.
    for (_, keys) in fallback {
        note(&mut rejected, &keys, &format!("not searched (fallback budget of {MAX_FALLBACK_SEARCHES} searches per run)"));
    }

    for v in results.values_mut().chain(unconfirmed.values_mut()) {
        v.sort_by_key(|e| std::cmp::Reverse(e.risk_key()));
        dedup_by_cve(v);
    }
    prune_unconfirmed(&results, &mut unconfirmed);

    Ok(BatchOutcome { results, unconfirmed, errors, rejected, upgrades, truncated, incomplete, quota })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_eol_coordinate_maps_like_radar_os_target() {
        let coord = |release: &str, distro: &str| {
            let f = crate::engine::parse_os_release(release);
            linux_eol_coordinate(|k| f.get(k).filter(|v| !v.is_empty()).cloned(), distro)
        };
        assert_eq!(coord("ID=ol\nID_LIKE=fedora\nVERSION_ID=9.4", "rhel").as_deref(), Some("pkg:rpm/ol/os?distro=9.4"));
        assert_eq!(coord("ID=amzn\nVERSION_ID=2023", "rhel").as_deref(), Some("pkg:rpm/amzn/os?distro=2023"));
        assert_eq!(
            coord("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=21.3\nUBUNTU_CODENAME=jammy", "ubuntu").as_deref(),
            Some("pkg:deb/ubuntu/os?distro=jammy")
        );
        assert_eq!(coord("ID=pop\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=22.04", "ubuntu").as_deref(), Some("pkg:deb/ubuntu/os?distro=22.04"));
        assert_eq!(coord("ID=zorin\nID_LIKE=ubuntu\nVERSION_ID=17", "ubuntu"), None, "no Ubuntu base known");
        assert_eq!(coord("ID=ubuntu\nVERSION_ID=24.04", "ubuntu").as_deref(), Some("pkg:deb/ubuntu/os?distro=24.04"));
        assert_eq!(coord("ID=alpine\nVERSION_ID=3.20.1", "alpine").as_deref(), Some("pkg:apk/alpine/os?distro=3.20.1"));
        assert_eq!(coord("ID=eurolinux\nVERSION_ID=9.2", "rhel").as_deref(), Some("pkg:rpm/rhel/os?distro=9.2"));
        assert_eq!(coord("ID=arch", "arch"), None, "rolling");
        assert_eq!(coord("ID=debian", "debian"), None, "no release");
        assert_eq!(
            os_eol_coordinate(&OsType::MacOs, "14.5").as_deref(),
            Some("cpe:2.3:o:apple:mac_os_x:14.5:*:*:*:*:*:*:*")
        );
    }

    fn pkg_asset(name: &str, ver: &str) -> Asset {
        Asset { ecosystem: Ecosystem::Deb, name: name.into(), pkg_name: None, version: ver.into(),
            sources: vec![Source::PackageDb], locations: vec![], runtime: None, cpe: None, upstream: None }
    }

    #[test]
    fn keys_normalize() {
        // No resolved package name → fall back to the normalized service alias.
        let a = pkg_asset("ssh", "9.6");
        assert_eq!(a.coordinate_name(), "openssh");
        assert_eq!(a.report_key(), "openssh@9.6");
    }

    #[test]
    fn resolved_package_name_is_the_coordinate() {
        // A running unit "ssh" resolved to the real package "openssh-server".
        let mut a = pkg_asset("ssh", "1:9.6p1-3");
        a.pkg_name = Some("openssh-server".into());
        assert_eq!(a.coordinate_name(), "openssh-server");
        assert_eq!(a.report_key(), "openssh-server@1:9.6p1-3");
        let purl = build_purl(&a, &OsType::Linux(LinuxDistro::Debian)).unwrap();
        assert!(purl.starts_with("pkg:deb/debian/openssh-server@1:9.6p1-3"), "{purl}");
    }

    #[test]
    fn merge_preserves_runtime_and_unions_sources() {
        let running = Asset {
            ecosystem: Ecosystem::Deb, name: "nginx".into(), pkg_name: None, version: "1.24.0".into(),
            sources: vec![Source::Probe], locations: vec!["/usr/sbin/nginx".into()],
            runtime: Some(Runtime { pid: Some(7), listeners: vec!["tcp 0.0.0.0:443".into()],
                reachability: Reachability::Public, exposed: true, restart_pending: false }),
            cpe: None, upstream: None,
        };
        let installed = pkg_asset("nginx", "1.24.0");
        let merged = dedup_and_merge(vec![installed, running]);
        assert_eq!(merged.len(), 1, "same coordinate collapses to one asset");
        let a = &merged[0];
        assert!(a.runtime.as_ref().unwrap().exposed, "runtime/exposure preserved");
        assert!(a.sources.contains(&Source::PackageDb) && a.sources.contains(&Source::Probe));
        assert_eq!(a.version_source_label(), "package-db");
    }

    fn linux(d: LinuxDistro) -> OsType { OsType::Linux(d) }
    fn asset_eco(eco: Ecosystem, name: &str, ver: &str) -> Asset {
        Asset { ecosystem: eco, name: name.into(), pkg_name: Some(name.into()), version: ver.into(),
            sources: vec![Source::PackageDb], locations: vec![], runtime: None, cpe: None, upstream: None }
    }

    #[test]
    fn purl_deb_keeps_full_version() {
        let a = asset_eco(Ecosystem::Deb, "OpenSSL", "1.1.1f-1ubuntu2.16");
        let p = build_purl(&a, &linux(LinuxDistro::Ubuntu)).unwrap();
        assert!(p.starts_with("pkg:deb/ubuntu/openssl@1.1.1f-1ubuntu2.16"), "{p}");
    }

    #[test]
    fn purl_deb_encodes_plus() {
        let a = asset_eco(Ecosystem::Deb, "nginx", "1.18.0-6+deb11u3");
        let p = build_purl(&a, &linux(LinuxDistro::Debian)).unwrap();
        assert!(p.starts_with("pkg:deb/debian/nginx@1.18.0-6%2Bdeb11u3"), "{p}");
    }

    #[test]
    fn purl_rpm_case_and_evr() {
        let a = asset_eco(Ecosystem::Rpm, "NetworkManager", "1:1.42.2-1.el9");
        let p = build_purl(&a, &linux(LinuxDistro::Rhel)).unwrap();
        assert!(p.starts_with("pkg:rpm/redhat/NetworkManager@1:1.42.2-1.el9"), "{p}");
    }

    #[test]
    fn purl_names_the_source_package_last() {
        let mut a = asset_eco(Ecosystem::Deb, "bsdutils", "1:2.38.1-5+b1");
        let plain = build_purl(&a, &linux(LinuxDistro::Debian)).unwrap();
        a.upstream = Some("util-linux@2.38.1-5+deb12u1".into());
        let p = build_purl(&a, &linux(LinuxDistro::Debian)).unwrap();
        assert!(p.ends_with("upstream=util-linux%402.38.1-5%2Bdeb12u1"), "{p}");
        assert_eq!(without_upstream(&p), plain);
        assert_eq!(without_upstream(&plain), plain);

        let mut service = a.clone();
        service.upstream = None;
        assert_eq!(dedup_and_merge(vec![service, a.clone()])[0].upstream, a.upstream);
    }

    #[test]
    fn purl_apk_arch_brew_and_bsd() {
        assert!(build_purl(&asset_eco(Ecosystem::Alpine, "musl", "1.2.5-r0"), &linux(LinuxDistro::Alpine))
            .unwrap().starts_with("pkg:apk/alpine/musl@1.2.5-r0"));
        assert!(build_purl(&asset_eco(Ecosystem::Arch, "nginx", "1.27.0-1"), &linux(LinuxDistro::Arch))
            .unwrap().starts_with("pkg:pacman/arch/nginx@1.27.0-1"));
        assert_eq!(build_purl(&asset_eco(Ecosystem::Homebrew, "openssl@3", "3.3.2"), &OsType::MacOs)
            .unwrap(), "pkg:brew/openssl%403@3.3.2");
        assert_eq!(build_purl(&asset_eco(Ecosystem::FreeBsdPkg, "nginx", "1.27.0"), &OsType::FreeBsd), None);
    }

    #[test]
    fn upstream_versions_drop_epoch_and_packaging_revision() {
        assert_eq!(upstream_version(Ecosystem::Arch, "1:1.27.0-2"), "1.27.0");
        assert_eq!(upstream_version(Ecosystem::Homebrew, "3.3.2_1"), "3.3.2");
        assert_eq!(upstream_version(Ecosystem::FreeBsdPkg, "1.24.0_2,1"), "1.24.0");
        assert_eq!(upstream_version(Ecosystem::OpenBsdPkg, "2.4.58p0"), "2.4.58");
        assert_eq!(upstream_version(Ecosystem::NetBsdPkg, "8.5.0nb3"), "8.5.0");
        assert_eq!(upstream_version(Ecosystem::Generic, "9.6p1"), "9.6p1");
        assert_eq!(upstream_version(Ecosystem::OpenBsdPkg, "1.2pre"), "1.2pre");
    }

    #[test]
    fn non_distro_package_managers_match_by_upstream_cpe() {
        let q = |eco, name: &str, ver: &str, os: &OsType| {
            serde_json::to_value(to_match_query(&asset_eco(eco, name, ver), os).unwrap()).unwrap()
        };
        assert_eq!(q(Ecosystem::Homebrew, "openssl@3", "3.3.2_1", &OsType::MacOs)["cpe"],
            "cpe:2.3:a:*:openssl:3.3.2:*:*:*:*:*:*:*");
        assert_eq!(q(Ecosystem::Arch, "nginx", "1.27.0-1", &linux(LinuxDistro::Arch))["cpe"],
            "cpe:2.3:a:*:nginx:1.27.0:*:*:*:*:*:*:*");
        assert!(q(Ecosystem::Deb, "nginx", "1.22.1-9", &linux(LinuxDistro::Debian)).get("purl").is_some());
    }

    #[test]
    fn pct_encoding() {
        assert_eq!(pct("a+b@c d"), "a%2Bb%40c%20d");
        assert_eq!(pct("1.2.3-4ubuntu5"), "1.2.3-4ubuntu5");
    }

    #[test]
    fn dedup_keeps_highest_risk_per_cve() {
        use crate::api::match_to_entry;
        use serde_json::json;
        // Two rows for the same CVE on one coordinate (e.g. two affected ranges):
        // a low-severity, non-KEV instance and a high-severity KEV instance, plus
        // a distinct CVE. The bucket is risk-sorted then deduped.
        let mk = |cve: &str, sev: &str, kev: bool, range: &str| {
            match_to_entry(serde_json::from_value(json!({
                "cveId": cve, "severity": sev, "kev": kev,
                "matchBasis": "coordinate", "matchedRange": range, "confirmed": true
            })).unwrap())
        };
        let mut v = vec![
            mk("CVE-2024-1", "low", false, "<1.0"),
            mk("CVE-2024-1", "critical", true, "<2.0"),
            mk("CVE-2024-2", "medium", false, "<3.0"),
        ];
        v.sort_by_key(|e| std::cmp::Reverse(e.risk_key()));
        dedup_by_cve(&mut v);
        assert_eq!(v.len(), 2, "duplicate CVE collapsed");
        let kept = v.iter().find(|e| e.cve_id.as_deref() == Some("CVE-2024-1")).unwrap();
        // The surviving instance is the highest-risk one (KEV / critical).
        assert!(kept.kev);
        assert_eq!(kept.severity.as_deref(), Some("critical"));
        assert_eq!(kept.matched_range.as_deref(), Some("<2.0"));
    }

    #[test]
    fn dedup_keeps_entries_without_cve_id() {
        use crate::api::match_to_entry;
        use serde_json::json;
        let mut v = vec![
            match_to_entry(serde_json::from_value(json!({ "matchBasis": "coordinate" })).unwrap()),
            match_to_entry(serde_json::from_value(json!({ "matchBasis": "coordinate" })).unwrap()),
        ];
        dedup_by_cve(&mut v);
        assert_eq!(v.len(), 2, "id-less entries are never collapsed");
    }

    fn win_app(name: &str) -> Asset {
        Asset { ecosystem: Ecosystem::WinApp, name: name.into(), pkg_name: Some(name.into()), version: "1.0".into(),
            sources: vec![Source::PackageDb], locations: vec![], runtime: None, cpe: None, upstream: None }
    }

    #[test]
    fn quota_in_fallback_keeps_batch_results() {
        use crate::api::{http, serve};
        let batch = http(200, r#"{"data":{"results":[{"matches":[{"cveId":"CVE-1","severity":"high","confirmed":true}]}]}}"#);
        let quota = http(429, r#"{"message":"Daily quota reached.","upgrade":{"reason":"api-day","urls":{"checkout":"https://c/o"}}}"#);
        let (client, server) = serve(vec![batch, quota]);
        let assets = [asset_eco(Ecosystem::Deb, "nginx", "1.0"), win_app("Alpha"), win_app("Beta")];
        let out = run_scan(&client, &assets, &linux(LinuxDistro::Debian), false, 0).unwrap();
        assert_eq!(server.join().unwrap().len(), 2, "no search after the quota ran out");
        assert_eq!(out.results["nginx@1.0"][0].cve_id.as_deref(), Some("CVE-1"));
        assert_eq!(out.quota.unwrap().checkout.as_deref(), Some("https://c/o"));
        assert_eq!(out.errors.keys().collect::<Vec<_>>(), ["Alpha@1.0", "Beta@1.0"]);
        assert!(out.errors.values().all(|e| e.contains("quota")));
    }

    #[test]
    fn fallback_searches_are_bounded_per_run() {
        use crate::api::{http, serve};
        let empty = http(200, r#"{"data":{"threats":[]}}"#);
        let (client, server) = serve(vec![empty; MAX_FALLBACK_SEARCHES]);
        let assets: Vec<Asset> = (0..MAX_FALLBACK_SEARCHES + 2).map(|i| win_app(&format!("app{i:02}"))).collect();
        let out = run_scan(&client, &assets, &OsType::Windows(Default::default()), false, 0).unwrap();
        assert_eq!(server.join().unwrap().len(), MAX_FALLBACK_SEARCHES);
        assert!(out.errors.is_empty(), "budget skips never fail --fail-on");
        assert_eq!(out.rejected.len(), 2);
        assert!(out.rejected.values().all(|e| e.contains("fallback budget")), "{:?}", out.rejected);
    }

    #[test]
    fn quota_mid_batch_keeps_matched_chunks() {
        use crate::api::{http, serve, FREE_BATCH};
        let results = vec![r#"{"matches":[]}"#; FREE_BATCH].join(",");
        let first = http(200, &format!(r#"{{"data":{{"results":[{results}]}}}}"#));
        let quota = http(429, r#"{"message":"Daily quota reached.","upgrade":{"reason":"api-day"}}"#);
        let (client, server) = serve(vec![first, quota]);
        let assets: Vec<Asset> = (0..FREE_BATCH + 3).map(|i| asset_eco(Ecosystem::Deb, &format!("p{i:03}"), "1.0")).collect();
        let out = run_scan(&client, &assets, &linux(LinuxDistro::Debian), false, 0).unwrap();
        assert_eq!(server.join().unwrap().len(), 2);
        assert!(out.quota.is_some());
        assert_eq!(out.errors.len(), 3, "only the unsent chunk is unmatched");
        assert!(out.errors.values().all(|e| e.contains("not matched (quota exhausted)")));
    }

    #[test]
    fn candidate_capped_results_are_retried_once() {
        use crate::api::{http, serve};
        let first = http(200, r#"{"data":{"results":[
            {"truncated":true,"candidatesTruncated":true,"totalMatches":1,"matches":[{"cveId":"CVE-1","confirmed":true}]},
            {"truncated":true,"totalMatches":40,"matches":[{"cveId":"CVE-2","confirmed":true}]},
            {"truncated":true,"totalMatches":1,"matches":[{"cveId":"CVE-3","confirmed":true}]}]}}"#);
        let retry = http(200, r#"{"data":{"results":[
            {"truncated":false,"candidatesTruncated":false,"totalMatches":2,"matches":[{"cveId":"CVE-1","confirmed":true},{"cveId":"CVE-4","confirmed":true}]},
            {"truncated":true,"candidatesTruncated":true,"totalMatches":1,"matches":[{"cveId":"CVE-3","confirmed":true}]}]}}"#);
        let (client, server) = serve(vec![first, retry]);
        let assets = ["a", "b", "c"].map(|n| asset_eco(Ecosystem::Deb, n, "1.0"));
        let out = run_scan(&client, &assets, &linux(LinuxDistro::Debian), false, 0).unwrap();
        assert_eq!(server.join().unwrap().len(), 2);
        assert_eq!(out.results["a@1.0"].len(), 2, "retry replaced the capped result");
        assert_eq!(out.truncated, ["b@1.0"]);
        assert_eq!(out.incomplete, ["c@1.0"]);
    }

    #[test]
    fn confirmed_finding_drops_its_unconfirmed_copy() {
        use crate::api::{http, serve};
        let batch = http(200, r#"{"data":{"results":[{"matches":[
            {"cveId":"CVE-1","confirmed":true},{"cveId":"CVE-1","confirmed":false},{"cveId":"CVE-2","confirmed":false}]}]}}"#);
        let (client, server) = serve(vec![batch]);
        let out = run_scan(&client, &[asset_eco(Ecosystem::Deb, "a", "1.0")], &linux(LinuxDistro::Debian), false, 0).unwrap();
        server.join().unwrap();
        let ids: Vec<_> = out.unconfirmed["a@1.0"].iter().map(|e| e.cve_id.as_deref()).collect();
        assert_eq!(ids, [Some("CVE-2")]);
    }
}
