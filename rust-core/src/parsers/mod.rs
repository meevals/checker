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
    pub total_lines: u64,
    pub has_fs_snapshot: bool,
    pub fs_entry_paths: Vec<String>,
    pub ingestion_warnings: Vec<String>,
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
