pub mod artifacts;
pub mod mounts;
pub mod packages;
pub mod processes;
pub mod properties;
pub mod services;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::detectors::custom_rules::CompiledRule;
use crate::detectors::{FindingStatus, SourceLocation};
use crate::ingestion::{SectionKind, Vendor};

const MAX_HITS_PER_CUSTOM_RULE: usize = 1;

#[derive(Debug, Clone)]
pub struct CustomRuleHit {
    pub rule_name: String,
    pub pattern: String,
    pub severity: FindingStatus,
    pub snippet: String,
    pub file: String,
    pub line: u64,
    pub timestamp: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PackageMeta {
    pub is_data_app: bool,
    pub installer: String,
    pub first_install_time: Option<String>,
    pub last_update_time: Option<String>,
    pub dangerous_perms: BTreeSet<String>,
    pub location: SourceLocation,
}

#[derive(Debug, Default)]
pub struct ParsedBugreport {
    pub properties: HashMap<String, String>,
    pub property_locations: HashMap<String, SourceLocation>,
    pub cmdline_params: HashMap<String, String>,
    pub kernel_version: Option<String>,
    pub kernel_version_full: Option<String>,
    pub kernel_version_loc: Option<SourceLocation>,
    pub dump_timestamp: Option<String>,
    pub installed_packages: BTreeSet<String>,
    pub package_locations: HashMap<String, SourceLocation>,
    pub package_meta: BTreeMap<String, PackageMeta>,
    pub current_dumpsys_pkg: Option<String>,
    pub mounts: Vec<mounts::MountEntry>,
    pub mounts_source: mounts::MountSource,
    pub process_names: BTreeSet<String>,
    pub enabled_accessibility: BTreeSet<String>,
    pub accessibility_locations: HashMap<String, SourceLocation>,
    pub overlay_packages: BTreeSet<String>,
    pub overlay_locations: HashMap<String, SourceLocation>,
    pub artifact_hits: artifacts::ArtifactHits,
    pub custom_rule_hits: BTreeMap<String, Vec<CustomRuleHit>>,
    pub sections_seen: BTreeSet<String>,
    pub accounts: BTreeSet<(String, String)>,
    pub boot_count: Option<u32>,
    pub app_usage: HashMap<String, AppUsageRecord>,
    pub total_lines: u64,
    pub has_fs_snapshot: bool,
    pub fs_entry_paths: Vec<String>,
    pub ingestion_warnings: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct AppUsageSession {
    pub start: String,
    pub end: String,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Default)]
pub struct AppUsageRecord {
    pub total_secs: u64,
    pub last_used: Option<String>,
    pub open_since: Option<String>,
    pub sessions: Vec<AppUsageSession>,
}

const TRACKED_DANGEROUS_PERMS: &[&str] = &[
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.PACKAGE_USAGE_STATS",
    "android.permission.BIND_VPN_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.INJECT_EVENTS",
    "android.permission.WRITE_SECURE_SETTINGS",
    "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "android.permission.RECEIVE_BOOT_COMPLETED",
];

impl ParsedBugreport {
    pub fn vendor(&self) -> Vendor {
        Vendor::detect(&self.properties)
    }

    pub fn scan_custom_rules(
        &mut self,
        file: &str,
        line_num: u64,
        line: &str,
        compiled_rules: &[CompiledRule],
    ) {
        if compiled_rules.is_empty() || line.is_empty() || artifacts::is_known_false_positive_line(line) {
            return;
        }
        for cr in compiled_rules {
            let bucket = self
                .custom_rule_hits
                .entry(cr.rule.id.clone())
                .or_default();
            if bucket.len() >= MAX_HITS_PER_CUSTOM_RULE {
                continue;
            }
            if cr.matches(line) {
                bucket.push(CustomRuleHit {
                    rule_name: cr.rule.name.clone(),
                    pattern: cr.rule.pattern.clone(),
                    severity: cr.rule.severity,
                    snippet: artifacts::truncate_snippet(line, 180),
                    file: file.to_string(),
                    line: line_num,
                    timestamp: artifacts::extract_timestamp(line),
                });
            }
        }
    }

    pub fn ingest_extra_line(
        &mut self,
        file: &str,
        line_num: u64,
        line: &str,
        compiled_rules: &[CompiledRule],
    ) {
        self.total_lines += 1;
        artifacts::scan_line(file, line_num, line, &mut self.artifact_hits);
        self.scan_custom_rules(file, line_num, line, compiled_rules);
    }

    pub fn ingest_line(
        &mut self,
        file: &str,
        line_num: u64,
        section: &SectionKind,
        line: &str,
        compiled_rules: &[CompiledRule],
    ) {
        self.total_lines += 1;
        self.scan_custom_rules(file, line_num, line, compiled_rules);

        // Capture dump capture timestamp from "== dumpstate: YYYY-MM-DD HH:MM:SS"
        if self.dump_timestamp.is_none() && line.contains("== dumpstate:") {
            if let Some(ts) = artifacts::extract_timestamp(line) {
                self.dump_timestamp = Some(ts);
            }
        }

        // Capture deduplicated device accounts (Google emails, Telegram IDs, etc.)
        if self.accounts.len() < 128 && line.contains("Account {name=") {
            if let Some(start) = line.find("Account {name=") {
                let rest = &line[start + 14..];
                if let Some((name, after_name)) = rest.split_once(", type=") {
                    let acc_type = after_name.split('}').next().unwrap_or("").trim();
                    let acc_name = name.trim();
                    if !acc_name.is_empty() && !acc_type.is_empty() {
                        self.accounts.insert((acc_type.to_string(), acc_name.to_string()));
                    }
                }
            }
        }

        // Capture Android boot_count (number of reboots since last factory reset)
        if self.boot_count.is_none() && line.contains("name:boot_count") && line.contains("value:") {
            if let Some(pos) = line.find("value:") {
                let val_str = line[pos + 6..].split_whitespace().next().unwrap_or("");
                if let Ok(n) = val_str.parse::<u32>() {
                    self.boot_count = Some(n);
                }
            }
        }

        // Capture Android usagestats (app foreground totals + open/close sessions)
        if line.contains("totalTimeUsed=")
            || line.contains("type=ACTIVITY_RESUMED")
            || line.contains("type=ACTIVITY_PAUSED")
            || line.contains("type=ACTIVITY_STOPPED")
            || line.contains("type=MOVE_TO_FOREGROUND")
            || line.contains("type=MOVE_TO_BACKGROUND")
        {
            parse_android_usagestats_line(line, &mut self.app_usage);
        }

        // Capture full kernel version from header or kernel log
        if self.kernel_version_full.is_none() && line.contains("Linux version ") {
            if let Some(idx) = line.find("Linux version ") {
                let full = line[idx..].trim();
                let short = line[idx + 14..].split(" (").next().unwrap_or("").trim();
                if !short.is_empty() {
                    if self.kernel_version.is_none() {
                        self.kernel_version = Some(short.to_string());
                    }
                    self.kernel_version_full = Some(artifacts::truncate_snippet(full, 200));
                    self.kernel_version_loc = Some(SourceLocation {
                        file: file.to_string(),
                        line: line_num,
                    });
                }
            }
        }

        match section {
            SectionKind::Header => {
                properties::parse_header_line(line, &mut self.properties);
                artifacts::scan_line(file, line_num, line, &mut self.artifact_hits);
            }
            SectionKind::SystemProperties => {
                self.sections_seen.insert("SYSTEM PROPERTIES".into());
                if let Some((k, v)) = properties::parse_prop_line_kv(line) {
                    self.properties.insert(k.clone(), v);
                    self.property_locations.insert(
                        k,
                        SourceLocation {
                            file: file.to_string(),
                            line: line_num,
                        },
                    );
                }
            }
            SectionKind::DumpsysPackage => {
                self.sections_seen.insert("DUMPSYS PACKAGE".into());
                if let Some(pkg) = packages::parse_package_name(line) {
                    self.installed_packages.insert(pkg.clone());
                    let loc = SourceLocation {
                        file: file.to_string(),
                        line: line_num,
                    };
                    self.package_locations.entry(pkg.clone()).or_insert_with(|| loc.clone());
                    self.package_meta.entry(pkg.clone()).or_insert(PackageMeta {
                        is_data_app: false,
                        installer: String::new(),
                        first_install_time: None,
                        last_update_time: None,
                        dangerous_perms: BTreeSet::new(),
                        location: loc,
                    });
                    self.current_dumpsys_pkg = Some(pkg);
                } else if let Some(ref cur) = self.current_dumpsys_pkg {
                    if let Some(meta) = self.package_meta.get_mut(cur) {
                        if line.contains("codePath=/data/app/") {
                            meta.is_data_app = true;
                        } else if let Some(idx) = line.find("installerPackageName=") {
                            meta.installer = line[idx + 21..].split_whitespace().next().unwrap_or("").to_string();
                        } else if let Some(idx) = line.find("firstInstallTime=") {
                            let val = line[idx + 17..].trim();
                            if !val.is_empty() && meta.first_install_time.is_none() {
                                meta.first_install_time = Some(val.to_string());
                            }
                        } else if let Some(idx) = line.find("lastUpdateTime=") {
                            let val = line[idx + 15..].trim();
                            if !val.is_empty() {
                                meta.last_update_time = Some(val.to_string());
                            }
                        } else if line.contains("android.permission.") {
                            for &perm in TRACKED_DANGEROUS_PERMS {
                                if line.contains(perm) && !line.contains("granted=false") {
                                    meta.dangerous_perms.insert(perm.trim_start_matches("android.permission.").to_string());
                                }
                            }
                        }
                    }
                }
                artifacts::scan_line(file, line_num, line, &mut self.artifact_hits);
            }
            SectionKind::Mounts => {
                self.sections_seen.insert("MOUNTS".into());
                if let Some(m) = mounts::parse_mount_line(line, file, line_num) {
                    if self.mounts.len() < 4096 {
                        self.mounts.push(m);
                        if self.mounts_source == mounts::MountSource::None {
                            self.mounts_source = mounts::MountSource::TextSection;
                        }
                    }
                }
            }
            SectionKind::ProcessesAndThreads => {
                self.sections_seen.insert("PROCESSES".into());
                processes::parse_process_line(line, &mut self.process_names);
                artifacts::scan_line(file, line_num, line, &mut self.artifact_hits);
            }
            SectionKind::DumpsysAccessibility => {
                self.sections_seen.insert("DUMPSYS ACCESSIBILITY".into());
                let before = self.enabled_accessibility.len();
                services::parse_accessibility_line(line, &mut self.enabled_accessibility);
                if self.enabled_accessibility.len() > before {
                    for svc in &self.enabled_accessibility {
                        self.accessibility_locations
                            .entry(svc.clone())
                            .or_insert(SourceLocation {
                                file: file.to_string(),
                                line: line_num,
                            });
                    }
                }
            }
            SectionKind::DumpsysAppOps => {
                self.sections_seen.insert("DUMPSYS APPOPS".into());
                let before = self.overlay_packages.len();
                services::parse_appops_line(line, &mut self.overlay_packages);
                if self.overlay_packages.len() > before {
                    for pkg in &self.overlay_packages {
                        self.overlay_locations
                            .entry(pkg.clone())
                            .or_insert(SourceLocation {
                                file: file.to_string(),
                                line: line_num,
                            });
                    }
                }
                artifacts::scan_line(file, line_num, line, &mut self.artifact_hits);
            }
            SectionKind::SystemLog | SectionKind::EventLog | SectionKind::KernelLog => {
                let tag = match section {
                    SectionKind::SystemLog => "SYSTEM_LOG",
                    SectionKind::EventLog => "EVENT_LOG",
                    _ => "KERNEL_LOG",
                };
                self.sections_seen.insert(tag.into());
                artifacts::scan_line(file, line_num, line, &mut self.artifact_hits);
            }
            SectionKind::DumpsysWindow
            | SectionKind::DumpsysActivity
            | SectionKind::DumpsysOther(_)
            | SectionKind::Other(_) => {
                artifacts::scan_line(file, line_num, line, &mut self.artifact_hits);
            }
        }
    }
}

fn is_noisy_android_usage_pkg(pkg: &str) -> bool {
    pkg.is_empty()
        || pkg == "android"
        || pkg.starts_with("com.android.systemui")
        || pkg.starts_with("com.android.launcher")
        || pkg.starts_with("com.android.permissioncontroller")
        || pkg.starts_with("com.android.providers.")
        || pkg.starts_with("com.android.adservices")
        || pkg.starts_with("com.android.healthconnect")
        || pkg.starts_with("com.android.incallui")
        || pkg.starts_with("com.android.phone")
        || pkg.starts_with("com.android.server.")
        || pkg.starts_with("com.google.android.gms")
        || pkg.starts_with("com.google.android.gsf")
        || pkg.starts_with("com.google.android.ext.")
        || pkg.starts_with("com.google.android.inputmethod")
        || pkg.starts_with("com.oplus.")
        || pkg.starts_with("com.coloros.")
        || pkg.starts_with("com.heytap.")
        || pkg.starts_with("com.miui.home")
        || pkg.starts_with("com.miui.securitycenter")
        || pkg.starts_with("com.miui.system")
        || pkg.starts_with("com.qualcomm.")
        || pkg.starts_with("com.mediatek.")
}

fn extract_kv_token<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pos = line.find(key)?;
    let rest = &line[pos + key.len()..];
    if let Some(after_q) = rest.strip_prefix('"') {
        let end = after_q.find('"')?;
        Some(&after_q[..end])
    } else {
        rest.split_whitespace().next()
    }
}

fn parse_hms_duration_secs(s: &str) -> u64 {
    let mut total: u64 = 0;
    let mut rest = s.trim();
    if let Some((days_str, after_d)) = rest.split_once('d') {
        if let Ok(d) = days_str.trim().parse::<u64>() {
            total += d * 86_400;
        }
        rest = after_d.trim();
    }
    let parts: Vec<u64> = rest
        .split(':')
        .filter_map(|p| p.trim().parse::<u64>().ok())
        .collect();
    match parts.len() {
        3 => total + parts[0] * 3600 + parts[1] * 60 + parts[2],
        2 => total + parts[0] * 60 + parts[1],
        1 => total + parts[0],
        _ => total,
    }
}

/// Parses `"YYYY-MM-DD HH:MM:SS"` into seconds since epoch (approximate monotonic for diffing).
fn parse_ymd_hms_secs(ts: &str) -> Option<i64> {
    let b = ts.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y: i64 = ts[0..4].parse().ok()?;
    let m: i64 = ts[5..7].parse().ok()?;
    let d: i64 = ts[8..10].parse().ok()?;
    let hh: i64 = ts[11..13].parse().ok()?;
    let mm: i64 = ts[14..16].parse().ok()?;
    let ss: i64 = ts[17..19].parse().ok()?;
    let days = y * 365 + (y / 4) + m * 31 + d;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn parse_android_usagestats_line(line: &str, map: &mut HashMap<String, AppUsageRecord>) {
    let Some(pkg) = extract_kv_token(line, "package=") else {
        return;
    };
    if is_noisy_android_usage_pkg(pkg) || map.len() > 600 && !map.contains_key(pkg) {
        return;
    }

    if let Some(dur_str) = extract_kv_token(line, "totalTimeUsed=") {
        let secs = parse_hms_duration_secs(dur_str);
        let last_used = extract_kv_token(line, "lastTimeUsed=")
            .filter(|t| !t.starts_with("1970-01-01") && t.len() >= 10);
        if secs == 0 && last_used.is_none() {
            return;
        }
        let rec = map.entry(pkg.to_string()).or_default();
        if secs > rec.total_secs {
            rec.total_secs = secs;
        }
        if let Some(lu) = last_used {
            let replace = rec
                .last_used
                .as_deref()
                .map(|cur| lu > cur)
                .unwrap_or(true);
            if replace {
                rec.last_used = Some(lu.to_string());
            }
        }
        return;
    }

    let Some(ts) = extract_kv_token(line, "time=") else {
        return;
    };
    if ts.len() < 19 {
        return;
    }
    if line.contains("type=ACTIVITY_RESUMED") || line.contains("type=MOVE_TO_FOREGROUND") {
        let rec = map.entry(pkg.to_string()).or_default();
        if rec.open_since.is_none() {
            rec.open_since = Some(ts.to_string());
        }
        let replace = rec.last_used.as_deref().map(|cur| ts > cur).unwrap_or(true);
        if replace {
            rec.last_used = Some(ts.to_string());
        }
    } else if line.contains("type=ACTIVITY_PAUSED")
        || line.contains("type=ACTIVITY_STOPPED")
        || line.contains("type=MOVE_TO_BACKGROUND")
    {
        if let Some(rec) = map.get_mut(pkg) {
            if let Some(start_ts) = rec.open_since.take() {
                if let (Some(s0), Some(s1)) = (parse_ymd_hms_secs(&start_ts), parse_ymd_hms_secs(ts)) {
                    let diff = (s1 - s0).max(0) as u64;
                    if diff >= 2 && diff <= 86_400 {
                        if rec.sessions.len() >= 30 {
                            rec.sessions.remove(0);
                        }
                        rec.sessions.push(AppUsageSession {
                            start: start_ts,
                            end: ts.to_string(),
                            duration_secs: diff,
                        });
                        if rec.total_secs == 0 {
                            rec.total_secs += diff;
                        }
                    }
                }
            }
        }
    }
}

pub fn format_duration_human(secs: u64) -> String {
    if secs >= 3600 {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        format!("{h}ч {m}м")
    } else if secs >= 60 {
        let m = secs / 60;
        let s = secs % 60;
        if s > 0 {
            format!("{m}м {s}с")
        } else {
            format!("{m}м")
        }
    } else {
        format!("{secs}с")
    }
}

/// Parses `"YYYY-MM-DD..."` or `"DD.MM.YYYY..."` into approximate days since year 0.
fn parse_date_to_days(s: &str) -> Option<i64> {
    let t = s.trim();
    let b = t.as_bytes();
    if b.len() >= 10 && b[4] == b'-' && b[7] == b'-' {
        let y: i64 = t[0..4].parse().ok()?;
        let m: i64 = t[5..7].parse().ok()?;
        let d: i64 = t[8..10].parse().ok()?;
        return Some(y * 365 + y / 4 + (m - 1) * 30 + d);
    }
    if b.len() >= 10 && b[2] == b'.' && b[5] == b'.' {
        let d: i64 = t[0..2].parse().ok()?;
        let m: i64 = t[3..5].parse().ok()?;
        let y: i64 = t[6..10].parse().ok()?;
        return Some(y * 365 + y / 4 + (m - 1) * 30 + d);
    }
    None
}

/// Returns non-negative days elapsed from `earlier` to `later`.
pub fn days_between_dates(earlier: &str, later: &str) -> Option<u64> {
    let d0 = parse_date_to_days(earlier)?;
    let d1 = parse_date_to_days(later)?;
    if d1 >= d0 {
        Some((d1 - d0) as u64)
    } else {
        None
    }
}
