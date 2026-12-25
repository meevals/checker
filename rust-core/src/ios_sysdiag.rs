use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::Instant;

use flate2::read::GzDecoder;
use macos_unifiedlogs::filesystem::LogarchiveProvider;
use macos_unifiedlogs::logarchive::{visit_provider_with_options, StringLoading, VisitOptions};
use tar::Archive;

use crate::detectors::custom_rules::CompiledRule;
use crate::detectors::{DetectorResult, EvidenceItem, FindingStatus};
use crate::ingestion::IngestionError;
use crate::parsers::artifacts::truncate_snippet;
use crate::{AnalysisReport, DeviceIdentity};

const IO_BUF_SIZE: usize = 256 * 1024;
const MAX_SINGLE_TEXT_ENTRY: u64 = 32 * 1024 * 1024;
const MAX_LOGARCHIVE_EXTRACT_BYTES: u64 = 450 * 1024 * 1024;
const DEEP_SCAN_SENTINEL: &str = "__DEEP_UNIFIED_LOGS__";

/// RAII temp directory cleanup guard for extracted `system_logs.logarchive`.
struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Fast check (<5 ms) whether a `.tar.gz` file is an Apple iOS `sysdiagnose` archive.
pub fn is_ios_sysdiagnose_tar_gz(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        let low = name.to_ascii_lowercase();
        if low.contains("sysdiagnose") && (low.ends_with(".tar.gz") || low.ends_with(".tgz")) {
            return true;
        }
    }
    let Ok(file) = File::open(path) else {
        return false;
    };
    let gz = GzDecoder::new(BufReader::with_capacity(32 * 1024, file));
    let mut ar = Archive::new(gz);
    let Ok(entries) = ar.entries() else {
        return false;
    };
    for entry in entries.take(24).flatten() {
        if let Ok(p) = entry.path() {
            let s = p.to_string_lossy();
            if s.contains("sysdiagnose_")
                || s.contains("system_logs.logarchive")
                || s.contains("logs/MobileInstallation/")
                || s.contains("ioreg/IODeviceTree.txt")
            {
                return true;
            }
        }
    }
    false
}

/// Read a window of lines `[target_line - radius ..= target_line + radius]` from a `.tar.gz`
/// using PAX-aware `tar::Archive`.
pub fn read_tar_gz_lines_window(
    path: &Path,
    entry_name: &str,
    target_line: u64,
    radius: u64,
) -> Result<Vec<(u64, String)>, IngestionError> {
    let file = File::open(path)?;
    let gz = GzDecoder::new(BufReader::with_capacity(IO_BUF_SIZE, file));
    let mut ar = Archive::new(gz);
    let want = entry_name.trim_start_matches("./").trim_start_matches('/');

    for entry_res in ar.entries()? {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => break,
        };
        let p = match entry.path() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(_) => continue,
        };
        let norm = p.trim_start_matches("./").trim_start_matches('/');
        if norm == want || norm.ends_with(want) {
            let start = target_line.saturating_sub(radius).max(1);
            let end = target_line.saturating_add(radius);
            let mut reader = BufReader::with_capacity(64 * 1024, entry);
            let mut buf = Vec::with_capacity(4096);
            let mut out = Vec::new();
            let mut line_num: u64 = 0;
            loop {
                buf.clear();
                let n = reader.read_until(b'\n', &mut buf)?;
                if n == 0 {
                    break;
                }
                line_num += 1;
                if line_num > end {
                    break;
                }
                if line_num >= start {
                    while matches!(buf.last(), Some(b'\n' | b'\r')) {
                        buf.pop();
                    }
                    out.push((line_num, String::from_utf8_lossy(&buf).into_owned()));
                }
            }
            return Ok(out);
        }
    }
    Ok(Vec::new())
}

#[derive(Default)]
struct IosPassport {
    model_id: Option<String>,
    serial: Option<String>,
    udid: Option<String>,
    region: Option<String>,
    product_name: Option<String>,
    os_version: Option<String>,
    os_build: Option<String>,
    kernel: Option<String>,
    dev_mode: Option<bool>,
    dump_timestamp: Option<String>,
    outer_dump_timestamp: Option<String>,
    factory_reset_ts: Option<String>,
    earliest_lockdown_ts: Option<String>,
    ota_update_ts: Option<String>,
    apple_id_alt_dsid: Option<String>,
    icloud_circle_gen: Option<String>,
    icloud_trusted_count: Option<usize>,
    icloud_peers: Vec<String>,
    ios_app_usage: Vec<IosAppUsage>,
}

#[derive(Default, Clone)]
struct IosAppUsage {
    bundle_id: String,
    name: String,
    week_fg_secs: u64,
    week_bg_secs: u64,
    day_fg_secs: u64,
    day_bg_secs: u64,
    daily_entries: Vec<(usize, u64, u64)>, // (days_ago: 0=today..9, fg_secs, bg_secs)
}

#[derive(Default)]
struct UnifiedLogSummary {
    entries_scanned: u64,
    icloud_active: bool,
    icloud_devices: BTreeSet<String>,
    emails: BTreeSet<String>,
    telegram_hits: BTreeSet<String>,
    dev_mode_enabled: bool,
    dev_mode_snippet: Option<String>,
}

/// Single-pass streaming analyzer for Apple iOS / iPadOS `sysdiagnose` `.tar.gz` archives,
/// with optional deep `.tracev3` Unified Logs decoding via `macos-unifiedlogs`.
pub fn analyze_ios_sysdiagnose<P>(
    path: &Path,
    compiled_rules: &[CompiledRule],
    mut on_progress: P,
) -> Result<AnalysisReport, IngestionError>
where
    P: FnMut(&str, u8),
{
    let started = Instant::now();
    let meta = std::fs::metadata(path)?;
    let file_size = meta.len();

    let deep_unified_logs = compiled_rules
        .iter()
        .any(|r| r.rule.pattern == DEEP_SCAN_SENTINEL);
    let active_rules: Vec<&CompiledRule> = compiled_rules
        .iter()
        .filter(|r| r.rule.pattern != DEEP_SCAN_SENTINEL)
        .collect();

    on_progress("Открытие iOS sysdiagnose", 4);

    let file = File::open(path)?;
    let gz = GzDecoder::new(BufReader::with_capacity(IO_BUF_SIZE, file));
    let mut ar = Archive::new(gz);

    let mut passport = IosPassport::default();
    if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
        passport.outer_dump_timestamp = extract_sysdiag_folder_timestamp(fname);
    }
    let mut total_lines: u64 = 0;
    let mut warnings: Vec<String> = Vec::new();

    let mut root_proc_evidence: Vec<EvidenceItem> = Vec::new();
    let mut dev_lockdown_evidence: Vec<EvidenceItem> = Vec::new();
    let mut timeline_evidence: Vec<EvidenceItem> = Vec::new();
    let mut timeline_seen: HashSet<String> = HashSet::new();

    let mut rule_hits: HashMap<String, (u8, EvidenceItem, FindingStatus)> = HashMap::new();
    let mut lockdown_clients_seen: HashSet<String> = HashSet::new();
    let mut root_procs_seen: HashSet<String> = HashSet::new();

    // Optional temp staging dir for `system_logs.logarchive` when deep `.tracev3` scan is enabled
    let temp_guard = if deep_unified_logs {
        let dir = std::env::temp_dir().join(format!(
            "ios_ula_{}_{}",
            std::process::id(),
            started.elapsed().as_nanos()
        ));
        if fs::create_dir_all(&dir).is_ok() {
            Some(TempDirGuard(dir))
        } else {
            None
        }
    } else {
        None
    };
    let mut extracted_logarchive_bytes: u64 = 0;
    let mut has_tracev3 = false;

    let mut entries_seen: u32 = 0;
    let mut last_pct: u8 = 4;

    let entries = ar.entries()?;
    for entry_res in entries {
        let mut entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                warnings.push(format!("Архив частично повреждён: {e}"));
                break;
            }
        };
        entries_seen += 1;
        if entries_seen % 40 == 0 {
            let max_p = if deep_unified_logs { 55 } else { 86 };
            let pct = (8 + (entries_seen / 14).min(max_p - 8)) as u8;
            if pct > last_pct {
                last_pct = pct;
                on_progress("Потоковый разбор iOS sysdiagnose", pct);
            }
        }

        if !entry.header().entry_type().is_file() {
            continue;
        }
        let size = entry.size();
        if size == 0 {
            continue;
        }

        let full_path = match entry.path() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(_) => continue,
        };
        let norm = full_path.trim_start_matches("./").trim_start_matches('/');
        let file_name = norm.rsplit('/').next().unwrap_or(norm);
        if file_name.starts_with("._") {
            continue;
        }

        if passport.dump_timestamp.is_none() {
            if let Some(ts) = extract_sysdiag_folder_timestamp(norm) {
                passport.dump_timestamp = Some(ts);
            }
        }

        // Capture OTA update date from filename `OTAUpdate-2022-10-10-21-44-43.ips`
        if passport.ota_update_ts.is_none() && file_name.starts_with("OTAUpdate-202") && file_name.len() >= 20 {
            passport.ota_update_ts = Some(file_name[10..20].to_string());
        }

        // Stage `system_logs.logarchive/` support + tracev3 files when deep scan is enabled
        if let Some(ref guard) = temp_guard {
            if let Some(idx) = norm.find("system_logs.logarchive/") {
                let rel_in_la = &norm[idx + "system_logs.logarchive/".len()..];
                let want_la = rel_in_la == "Info.plist"
                    || rel_in_la.starts_with("timesync/")
                    || rel_in_la.starts_with("dsc/")
                    || rel_in_la.starts_with("UUIDText/")
                    || (rel_in_la.starts_with("Persist/") && rel_in_la.ends_with(".tracev3"))
                    || (rel_in_la.starts_with("Special/") && rel_in_la.ends_with(".tracev3"));
                if want_la && extracted_logarchive_bytes + size <= MAX_LOGARCHIVE_EXTRACT_BYTES {
                    let dest = guard.0.join(rel_in_la);
                    if let Some(parent) = dest.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if let Ok(mut out_f) = File::create(&dest) {
                        if std::io::copy(&mut entry, &mut out_f).is_ok() {
                            extracted_logarchive_bytes += size;
                            if rel_in_la.ends_with(".tracev3") {
                                has_tracev3 = true;
                            }
                        }
                    }
                    continue;
                }
            }
        }

        if size > MAX_SINGLE_TEXT_ENTRY {
            continue;
        }

        // 1. Passport files (UTF-8 lossy so binary bytes in IODeviceTree NEVER abort read!)
        if norm.ends_with("ioreg/IODeviceTree.txt") {
            let mut raw = Vec::with_capacity(size.min(1024 * 1024) as usize);
            let _ = (&mut entry).take(1024 * 1024).read_to_end(&mut raw);
            let txt = String::from_utf8_lossy(&raw);
            parse_iodevicetree(&txt, &mut passport);
            total_lines += txt.lines().count() as u64;
            continue;
        }
        if norm.ends_with("logs/SystemVersion/SystemVersion.plist") {
            let mut raw = Vec::new();
            let _ = (&mut entry).take(64 * 1024).read_to_end(&mut raw);
            let txt = String::from_utf8_lossy(&raw);
            parse_system_version_plist(&txt, &mut passport);
            total_lines += txt.lines().count() as u64;
            continue;
        }
        if norm.ends_with("/sysctl.txt") || norm == "sysctl.txt" {
            let mut reader = BufReader::with_capacity(64 * 1024, entry);
            let mut buf = Vec::with_capacity(1024);
            while reader.read_until(b'\n', &mut buf).unwrap_or(0) > 0 {
                total_lines += 1;
                let line = String::from_utf8_lossy(&buf);
                if let Some(val) = line.strip_prefix("kern.version:") {
                    passport.kernel = Some(truncate_snippet(val.trim(), 160));
                }
                buf.clear();
            }
            continue;
        }
        if norm.ends_with("/swcutil_show.txt") || norm == "swcutil_show.txt" {
            let mut reader = BufReader::with_capacity(32 * 1024, entry);
            let mut buf = Vec::with_capacity(512);
            for _ in 0..40 {
                buf.clear();
                if reader.read_until(b'\n', &mut buf).unwrap_or(0) == 0 {
                    break;
                }
                total_lines += 1;
                let low = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                if low.contains("developer mode:") {
                    if low.contains("yes") || low.contains("true") || low.contains("enabled") {
                        passport.dev_mode = Some(true);
                    } else if low.contains("no") || low.contains("false") {
                        passport.dev_mode = Some(false);
                    }
                }
            }
            continue;
        }
        if norm.ends_with("ioreg/IOService.txt") && passport.udid.is_none() {
            let mut reader = BufReader::with_capacity(64 * 1024, entry);
            let mut buf = Vec::with_capacity(1024);
            while reader.read_until(b'\n', &mut buf).unwrap_or(0) > 0 {
                total_lines += 1;
                if buf.windows(14).any(|w| w.eq_ignore_ascii_case(b"uniquedeviceid")) {
                    let line = String::from_utf8_lossy(&buf);
                    if let Some(udid) = parse_ioservice_udid_line(&line) {
                        passport.udid = Some(udid);
                        break;
                    }
                }
                buf.clear();
            }
            continue;
        }
        if norm.ends_with("/security-sysdiagnose.txt") || norm == "security-sysdiagnose.txt" {
            let mut raw = Vec::with_capacity(size.min(8 * 1024 * 1024) as usize);
            let _ = (&mut entry).take(8 * 1024 * 1024).read_to_end(&mut raw);
            let txt = String::from_utf8_lossy(&raw);
            total_lines += txt.lines().count() as u64;
            parse_security_sysdiagnose(&txt, &mut passport);
            continue;
        }
        if norm.ends_with("/otctl_status.txt") || norm == "otctl_status.txt" {
            let mut raw = Vec::with_capacity(size.min(512 * 1024) as usize);
            let _ = (&mut entry).take(512 * 1024).read_to_end(&mut raw);
            let txt = String::from_utf8_lossy(&raw);
            total_lines += txt.lines().count() as u64;
            parse_otctl_status(&txt, &mut passport);
            continue;
        }
        if norm.ends_with("BatteryUISysdiagnose.plist") && passport.ios_app_usage.is_empty() {
            let mut raw = Vec::with_capacity(size.min(4 * 1024 * 1024) as usize);
            let _ = (&mut entry).take(4 * 1024 * 1024).read_to_end(&mut raw);
            let txt = String::from_utf8_lossy(&raw);
            total_lines += txt.lines().count() as u64;
            passport.ios_app_usage = parse_battery_ui_plist(&txt);
            continue;
        }

        // 2. Targeted high-signal forensic text files ONLY
        let source_kind = classify_ios_target(norm);
        if source_kind == IosTarget::Ignore {
            continue;
        }

        let priority = source_kind.priority();
        let mut reader = BufReader::with_capacity(64 * 1024, entry);
        let mut raw_buf = Vec::with_capacity(4096);
        let mut line_num: u64 = 0;

        loop {
            raw_buf.clear();
            let n = reader.read_until(b'\n', &mut raw_buf)?;
            if n == 0 {
                break;
            }
            line_num += 1;
            total_lines += 1;
            while matches!(raw_buf.last(), Some(b'\n' | b'\r')) {
                raw_buf.pop();
            }
            if raw_buf.is_empty() {
                continue;
            }
            let line = String::from_utf8_lossy(&raw_buf);

            match source_kind {
                IosTarget::Ps => {
                    check_ps_root_app(
                        &line,
                        norm,
                        line_num,
                        &mut root_procs_seen,
                        &mut root_proc_evidence,
                    );
                }
                IosTarget::MobileInstallation => {
                    extract_mobile_install_timeline(
                        &line,
                        norm,
                        line_num,
                        &mut timeline_seen,
                        &mut timeline_evidence,
                    );
                }
                IosTarget::MobileLockdown => {
                    check_lockdown_first_boot(&line, &mut passport);
                    check_lockdown_sideloader(
                        &line,
                        norm,
                        line_num,
                        &mut lockdown_clients_seen,
                        &mut dev_lockdown_evidence,
                    );
                }
                _ => {}
            }

            if !active_rules.is_empty() {
                let line_lower = line.to_ascii_lowercase();
                for rule in &active_rules {
                    if let Some((existing_prio, _, _)) = rule_hits.get(&rule.rule.id) {
                        if *existing_prio >= priority {
                            continue;
                        }
                    }
                    if !ios_rule_matches(rule, &line, &line_lower) {
                        continue;
                    }
                    let ts = extract_ios_line_timestamp(&line, source_kind)
                        .or_else(|| passport.dump_timestamp.as_ref().map(|d| format!("Дамп: {d}")));
                    let status_prefix = ios_status_tag(&line, source_kind);
                    let label = if status_prefix.is_empty() {
                        rule.rule.name.clone()
                    } else {
                        format!("{} [{}]", rule.rule.name, status_prefix)
                    };
                    let ev = EvidenceItem::new(
                        label,
                        truncate_snippet(line.trim(), 220),
                        format!("Совпадение '{}' в {}", rule.rule.pattern, short_ios_path(norm)),
                    )
                    .with_file_line(norm, line_num)
                    .with_timestamp(ts.as_deref());
                    rule_hits.insert(rule.rule.id.clone(), (priority, ev, rule.rule.severity));
                }
            }
        }
    }

    // 3. Optional deep `.tracev3` Unified Logs scan via `macos-unifiedlogs`
    let mut ula_summary = UnifiedLogSummary::default();
    if let (Some(ref guard), true) = (&temp_guard, has_tracev3) {
        on_progress("Глубокий скан UnifiedLogs (.tracev3)", 65);
        scan_unified_logs(
            &guard.0,
            &active_rules,
            &mut rule_hits,
            &mut ula_summary,
        );
        total_lines += ula_summary.entries_scanned;
    }

    on_progress("Формирование iOS-отчёта", 92);

    let mut detectors: Vec<DetectorResult> = Vec::new();

    // 1. Custom / Rules DB matches
    if !active_rules.is_empty() {
        let mut status = FindingStatus::Clean;
        let mut evidence: Vec<EvidenceItem> = Vec::new();
        let mut sorted: Vec<_> = rule_hits.into_values().collect();
        sorted.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.0.cmp(&a.0)));
        for (_, ev, sev) in sorted {
            if sev > status {
                status = sev;
            }
            evidence.push(ev);
        }
        detectors.push(DetectorResult {
            id: "custom_rules".into(),
            title: "База сигнатур iOS".into(),
            status,
            summary: if evidence.is_empty() {
                format!("Проверено {} правил iOS; совпадений нет", active_rules.len())
            } else {
                format!("Найдено {} совпадений по базе iOS", evidence.len())
            },
            evidence,
            visibility_limitations: if deep_unified_logs {
                "Проверены структурированные логи sysdiagnose и потоковый разбор UnifiedLogs (.tracev3)."
                    .into()
            } else {
                "Проверены MobileInstallation, MobileContainerManager, MobileLockdown, CrashReporter, ps.txt, RunningBoard и индекс UnifiedLogs."
                    .into()
            },
        });
    }

    // 2. Root-privileged user apps in ps.txt
    detectors.push(DetectorResult {
        id: "ios_root_processes".into(),
        title: "Приложения с правами root (ps.txt)".into(),
        status: if root_proc_evidence.is_empty() {
            FindingStatus::Clean
        } else {
            FindingStatus::Danger
        },
        summary: if root_proc_evidence.is_empty() {
            "Пользовательских .app процессов от root (uid 0) не обнаружено".into()
        } else {
            format!(
                "Обнаружено {} пользовательских процессов от root (uid 0)",
                root_proc_evidence.len()
            )
        },
        evidence: root_proc_evidence,
        visibility_limitations: "Анализируется снимок процессов ps.txt на момент снятия sysdiagnose.".into(),
    });

    // 3. Developer Mode & PC Sideloaders
    if passport.dev_mode == Some(true) || ula_summary.dev_mode_enabled {
        let obs = ula_summary
            .dev_mode_snippet
            .clone()
            .unwrap_or_else(|| "Developer Mode: yes".into());
        dev_lockdown_evidence.insert(
            0,
            EvidenceItem::new(
                "Режим разработчика включён (Developer Mode)",
                obs,
                "На устройстве активен режим разработчика (разрешён запуск подписанных/сторонних IPA и отладка).",
            )
            .with_file_line("swcutil_show.txt", 6)
            .with_timestamp(passport.dump_timestamp.as_deref()),
        );
    }
    detectors.push(DetectorResult {
        id: "ios_developer_mode".into(),
        title: "Режим разработчика и ПК-сайлоадеры".into(),
        status: if dev_lockdown_evidence.is_empty() {
            FindingStatus::Clean
        } else {
            FindingStatus::Danger
        },
        summary: if dev_lockdown_evidence.is_empty() {
            match passport.dev_mode {
                Some(false) => "Режим разработчика выключен; подключений сайлоадеров в lockdownd не найдено".into(),
                _ => "Подозрительных подключений в lockdownd не найдено".into(),
            }
        } else {
            format!(
                "Обнаружены признаки режима разработчика / ПК-сайлоадера ({})",
                dev_lockdown_evidence.len()
            )
        },
        evidence: dev_lockdown_evidence,
        visibility_limitations: "Источники: swcutil_show.txt, lockdownd.log и UnifiedLogs (.tracev3).".into(),
    });

    // 4. Clean Install / Uninstall Timeline
    detectors.push(DetectorResult {
        id: "ios_install_timeline".into(),
        title: "Хронология установок и удалений".into(),
        status: FindingStatus::Clean,
        summary: format!(
            "Зафиксировано {} событий сторонних приложений (системные com.apple.* отфильтрованы)",
            timeline_evidence.len()
        ),
        evidence: timeline_evidence,
        visibility_limitations: "Источник: logs/MobileInstallation/mobile_installation.log.*".into(),
    });

    // 4.2. iOS App Usage Analytics (from BatteryUISysdiagnose.plist)
    if !passport.ios_app_usage.is_empty() {
        let total_week_fg: u64 = passport.ios_app_usage.iter().map(|a| a.week_fg_secs).sum();
        let usage_items: Vec<EvidenceItem> = passport
            .ios_app_usage
            .iter()
            .take(80)
            .map(|a| {
                let week_fg = crate::parsers::format_duration_human(a.week_fg_secs);
                let day_fg = crate::parsers::format_duration_human(a.day_fg_secs);
                let summary_line = if a.day_fg_secs > 0 {
                    format!("{week_fg} (10 дн.) · {day_fg} (24ч)")
                } else {
                    format!("{week_fg} (10 дн.)")
                };
                let mut details = vec![
                    format!(
                        "За 10 дней: экран {} · фон {}",
                        week_fg,
                        crate::parsers::format_duration_human(a.week_bg_secs)
                    ),
                    format!(
                        "За 24 часа: экран {} · фон {}",
                        day_fg,
                        crate::parsers::format_duration_human(a.day_bg_secs)
                    ),
                ];
                if !a.daily_entries.is_empty() {
                    details.push(format!("Активность по дням ({}):", a.daily_entries.len()));
                    for &(days_ago, fg, bg) in a.daily_entries.iter().take(10) {
                        let day_label = match days_ago {
                            0 => "День дампа (сегодня)".to_string(),
                            1 => "Вчера (-1 дн.)".to_string(),
                            n => format!("-{n} дн. до дампа"),
                        };
                        details.push(format!(
                            "• {}: экран {} · фон {}",
                            day_label,
                            crate::parsers::format_duration_human(fg),
                            crate::parsers::format_duration_human(bg)
                        ));
                    }
                }
                let display = if a.name.is_empty() { &a.bundle_id } else { &a.name };
                EvidenceItem::new(
                    format!("{display}|{}", a.bundle_id),
                    summary_line,
                    details.join("\n"),
                )
            })
            .collect();

        detectors.push(DetectorResult {
            id: "app_usage_analytics".into(),
            title: "Аналитика использования приложений".into(),
            status: FindingStatus::Clean,
            summary: format!(
                "{} активных приложений · Экран за 10 дн.: {}",
                usage_items.len(),
                crate::parsers::format_duration_human(total_week_fg)
            ),
            evidence: usage_items,
            visibility_limitations: "Источник: logs/BatteryUIPlist/BatteryUISysdiagnose.plist (iOS).".into(),
        });
    }

    // 4.3. iOS Device Authenticity / Anti-Burner ("не тот девайс / пустышка") check
    {
        let mut risk_score: u32 = 0;
        let mut signals: Vec<EvidenceItem> = Vec::new();
        let mut summary_parts: Vec<String> = Vec::new();

        // Check for other active devices on the same Apple ID
        let self_sn = passport.serial.as_deref().unwrap_or("");
        let other_active_peers: Vec<&String> = passport
            .icloud_peers
            .iter()
            .filter(|p| {
                let is_active = p.contains("[Активно]") || p.contains("[Octagon Peer]");
                let is_self = !self_sn.is_empty() && p.contains(self_sn);
                is_active && !is_self
            })
            .collect();
        if !other_active_peers.is_empty() {
            risk_score += 40;
            signals.push(EvidenceItem::new(
                format!("Другие активные устройства на Apple ID ({})", other_active_peers.len()),
                other_active_peers
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
                "На этом же Apple ID активно другое устройство — проверь, не принесли ли запасной аппарат вместо основного.",
            ));
        } else if let Some(cnt) = passport.icloud_trusted_count {
            if cnt > 1 {
                risk_score += 25;
                signals.push(EvidenceItem::new(
                    format!("Несколько доверенных устройств на Apple ID ({cnt})"),
                    format!("machineIDsAllowed = {cnt} в otctl_status.txt"),
                    "К этому Apple ID привязано больше одного доверенного устройства.",
                ));
            }
        }

        // Check age since factory reset
        if let (Some(ref reset_ts), Some(ref dump_ts)) = (
            passport.factory_reset_ts.as_ref().or(passport.earliest_lockdown_ts.as_ref()),
            &passport.dump_timestamp,
        ) {
            if let Some(age_days) = crate::parsers::days_between_dates(reset_ts, dump_ts) {
                summary_parts.push(format!("возраст: {age_days} дн."));
                if age_days <= 7 {
                    risk_score += 35;
                    signals.push(EvidenceItem::new(
                        "Свежий сброс / активация iOS",
                        format!("Первый запуск {reset_ts} ({age_days} дн. до дампа)"),
                        "Устройство было сброшено до заводских менее 7 дней назад.",
                    ));
                }
            }
        }

        // Check 10-day screen activity from BatteryUISysdiagnose
        if !passport.ios_app_usage.is_empty() {
            let app_cnt = passport.ios_app_usage.len();
            let total_week_fg: u64 = passport.ios_app_usage.iter().map(|a| a.week_fg_secs).sum();
            summary_parts.push(format!("приложений: {app_cnt}"));
            summary_parts.push(format!(
                "экран 10д: {}",
                crate::parsers::format_duration_human(total_week_fg)
            ));
            if app_cnt <= 8 || total_week_fg < 10_800 {
                risk_score += 30;
                signals.push(EvidenceItem::new(
                    "Очень низкая активность за 10 дней",
                    format!(
                        "Активных приложений: {app_cnt} · Экранное время за 10 дн.: {}",
                        crate::parsers::format_duration_human(total_week_fg)
                    ),
                    "На основном iPhone/iPad обычно десятки приложений и много часов экранного времени за 10 дней.",
                ));
            }
        }

        let status = if risk_score >= 50 {
            FindingStatus::Warning
        } else {
            FindingStatus::Clean
        };
        let summary = if risk_score >= 50 {
            format!(
                "Подозрение на подставной / запасной девайс (риск {risk_score}/100 · {})",
                summary_parts.join(" · ")
            )
        } else {
            format!(
                "Устройство выглядит основным ({})",
                if summary_parts.is_empty() {
                    "признаков пустышки не выявлено".to_string()
                } else {
                    summary_parts.join(" · ")
                }
            )
        };
        detectors.push(DetectorResult {
            id: "device_authenticity".into(),
            title: "Подлинность устройства (анти-пустышка)".into(),
            status,
            summary,
            evidence: signals,
            visibility_limitations: "Оценка по вторым устройствам Apple ID, дате сброса и 10-дневной активности BatteryUISysdiagnose.".into(),
        });
    }

    // 4.5. Anti-tamper check: outer filename timestamp vs inner sysdiagnose folder timestamp (iMazing rename bypass)
    if let (Some(outer_ts), Some(inner_ts)) = (
        passport.outer_dump_timestamp.as_deref(),
        passport.dump_timestamp.as_deref(),
    ) {
        if outer_ts != inner_ts {
            detectors.push(DetectorResult {
                id: "dump_integrity".into(),
                title: "Целостность sysdiagnose (антиподмена)".into(),
                status: FindingStatus::Warning,
                summary: format!(
                    "Имя файла ({outer_ts}) не совпадает с внутренней папкой ({inner_ts}) — возможна подмена через iMazing"
                ),
                evidence: vec![EvidenceItem::new(
                    "Несовпадение даты архива и внутренней папки",
                    format!("Файл: {outer_ts} ≠ Внутри tar: {inner_ts}"),
                    "Признак переименованного или заранее подготовленного sysdiagnose (обход через iMazing).",
                )],
                visibility_limitations: "Сравнение имени архива с корневой папкой sysdiagnose_YYYY.MM.DD_HH-MM-SS внутри tar.".into(),
            });
        }
    }

    // 5. Device Accounts, iCloud Linked Devices, UDID, Telegram & Factory Reset / First Boot
    {
        let mut acc_evidence: Vec<EvidenceItem> = Vec::new();
        if let Some(ref udid) = passport.udid {
            acc_evidence.push(EvidenceItem::new(
                "UDID устройства",
                udid.clone(),
                "Уникальный идентификатор iOS-устройства из ioreg/IOService.txt (для проверки сертификатов).",
            ));
        }

        if let Some(ref reset_ts) = passport.factory_reset_ts {
            let ota = passport
                .ota_update_ts
                .as_deref()
                .map(|o| format!(" · OTA: {o}"))
                .unwrap_or_default();
            acc_evidence.push(EvidenceItem::new(
                "Сброс / Первый запуск",
                format!("{reset_ts}{ota}"),
                "Точная дата первой инициализации после сброса до заводских (data_ark.plist / pair_records в lockdownd.log).",
            ));
        } else if let Some(ref earliest) = passport.earliest_lockdown_ts {
            acc_evidence.push(EvidenceItem::new(
                "Первый зафиксированный запуск",
                earliest.clone(),
                "Самая ранняя запись запуска lockdownd.log на устройстве.",
            ));
        }

        // Merge linked devices from security-sysdiagnose.txt, otctl_status.txt, and .tracev3
        let mut all_linked: Vec<String> = passport.icloud_peers.clone();
        for d in &ula_summary.icloud_devices {
            if !all_linked.iter().any(|x| x.contains(d.as_str())) {
                all_linked.push(d.clone());
            }
        }

        let icloud_attached = passport.apple_id_alt_dsid.is_some()
            || passport.icloud_circle_gen.is_some()
            || !passport.icloud_peers.is_empty()
            || ula_summary.icloud_active
            || !ula_summary.icloud_devices.is_empty();

        let mut icloud_header_parts: Vec<String> = Vec::new();
        if icloud_attached {
            icloud_header_parts.push("Привязан (Apple ID активен)".into());
        } else {
            icloud_header_parts.push("Не обнаружен в security-sysdiagnose / otctl".into());
        }
        if let Some(ref dsid) = passport.apple_id_alt_dsid {
            icloud_header_parts.push(format!("altDSID: {dsid}"));
        }
        if let Some(ref gen) = passport.icloud_circle_gen {
            icloud_header_parts.push(format!("круг от {gen}"));
        }
        if let Some(cnt) = passport.icloud_trusted_count {
            icloud_header_parts.push(format!("доверенных устройств: {cnt}"));
        }
        acc_evidence.push(EvidenceItem::new(
            "Статус iCloud / Apple ID",
            icloud_header_parts.join(" · "),
            if deep_unified_logs {
                format!(
                    "Источники: security-sysdiagnose.txt, otctl_status.txt и UnifiedLogs (.tracev3, {} записей).",
                    ula_summary.entries_scanned
                )
            } else {
                "Источники: security-sysdiagnose.txt (All values in decoded form) и otctl_status.txt.".into()
            },
        ));

        if !all_linked.is_empty() {
            acc_evidence.push(EvidenceItem::new(
                format!("Привязанные устройства Apple ID ({})", all_linked.len()),
                all_linked.join("\n"),
                "Список устройств в круге Apple ID / iCloud (имя, тип, билд iOS, серийный номер и статус √ активно / — вышло).",
            ));
        }

        if !ula_summary.emails.is_empty() {
            acc_evidence.push(EvidenceItem::new(
                format!("Почты / Apple ID ({})", ula_summary.emails.len()),
                ula_summary.emails.iter().cloned().collect::<Vec<_>>().join(", "),
                "Уникальные незамаскированные email из логов устройства.",
            ));
        }
        if !ula_summary.telegram_hits.is_empty() {
            acc_evidence.push(EvidenceItem::new(
                format!("Telegram ({})", ula_summary.telegram_hits.len()),
                ula_summary.telegram_hits.iter().cloned().collect::<Vec<_>>().join(", "),
                "Уникальные упоминания / ID Telegram в логах.",
            ));
        }

        let apple_id_count = usize::from(icloud_attached);
        let total_unique = apple_id_count + ula_summary.emails.len() + ula_summary.telegram_hits.len();
        let mut count_parts: Vec<String> = Vec::new();
        if icloud_attached {
            count_parts.push("Apple ID / iCloud: 1".into());
        }
        if !ula_summary.emails.is_empty() {
            count_parts.push(format!("Почт: {}", ula_summary.emails.len()));
        }
        if !ula_summary.telegram_hits.is_empty() {
            count_parts.push(format!("Telegram: {}", ula_summary.telegram_hits.len()));
        }
        acc_evidence.push(EvidenceItem::new(
            format!("Всего уникальных аккаунтов: {total_unique}"),
            if count_parts.is_empty() {
                "На iOS открытых аккаунтов в дампе не обнаружено".into()
            } else {
                count_parts.join(" · ")
            },
            "Суммарное количество уникальных аккаунтов без повторений (Apple ID + почты + Telegram).",
        ));

        detectors.push(DetectorResult {
            id: "device_accounts".into(),
            title: "Аккаунты, iCloud и первый запуск".into(),
            status: FindingStatus::Clean,
            summary: format!(
                "Сброс/1-й запуск: {} · iCloud устройств: {}",
                passport
                    .factory_reset_ts
                    .as_deref()
                    .or(passport.earliest_lockdown_ts.as_deref())
                    .unwrap_or("не определено"),
                all_linked.len()
            ),
            evidence: acc_evidence,
            visibility_limitations: "Источники: security-sysdiagnose.txt, otctl_status.txt, IOService.txt, lockdownd.log и UnifiedLogs (.tracev3).".into(),
        });
    }

    // Fill fallback dump timestamp
    if let Some(ref dump_ts) = passport.dump_timestamp {
        let fallback = format!("Дамп: {dump_ts}");
        for det in &mut detectors {
            for ev in &mut det.evidence {
                if ev.timestamp.is_none() {
                    ev.timestamp = Some(fallback.clone());
                }
            }
        }
    }

    let overall_status = detectors
        .iter()
        .map(|d| d.status)
        .max()
        .unwrap_or(FindingStatus::Clean);

    let model_id = passport.model_id.unwrap_or_else(|| "iOS Device".into());
    let friendly = map_apple_model(&model_id);
    let region_suffix = passport
        .region
        .as_deref()
        .map(|r| format!(" · {r}"))
        .unwrap_or_default();
    let device_name = format!("{friendly} ({model_id}{region_suffix})");
    let os_ver = passport.os_version.unwrap_or_else(|| "Unknown".into());
    let os_build = passport.os_build.unwrap_or_default();
    let is_ipad = model_id.starts_with("iPad");
    let os_label = if is_ipad {
        format!("iPadOS {os_ver}")
    } else {
        format!("iOS {os_ver}")
    };
    let firmware = if os_build.is_empty() {
        os_label.clone()
    } else {
        format!("{os_label} ({os_build})")
    };

    let device = DeviceIdentity {
        device_name,
        build_model: model_id.clone(),
        serial: passport.serial.unwrap_or_else(|| "Unknown".into()),
        manufacturer: "Apple".into(),
        brand: "Apple".into(),
        model: model_id,
        android_release: os_label,
        sdk_int: os_build,
        firmware,
        kernel: passport.kernel.unwrap_or_else(|| "Darwin arm64".into()),
        fingerprint: passport.dump_timestamp.unwrap_or_default(),
        vendor_profile: "Apple iOS".into(),
    };

    on_progress("Готово", 100);

    Ok(AnalysisReport {
        input_format: if deep_unified_logs {
            "iOS sysdiagnose + UnifiedLogs".into()
        } else {
            "iOS sysdiagnose (TAR.GZ)".into()
        },
        file_size_bytes: file_size,
        total_lines_scanned: total_lines,
        has_fs_snapshot: true,
        overall_status,
        device,
        ingestion_warnings: warnings,
        detectors,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

/// Fast budgeted streaming scan of Apple Unified Logs (`.tracev3`) using `macos-unifiedlogs`.
/// Filters strictly by subsystem/process BEFORE formatting `.message()` to stay blazing fast
/// and cap RAM at 24 MB on mobile devices.
fn scan_unified_logs(
    logarchive_dir: &Path,
    active_rules: &[&CompiledRule],
    rule_hits: &mut HashMap<String, (u8, EvidenceItem, FindingStatus)>,
    summary: &mut UnifiedLogSummary,
) {
    let provider = LogarchiveProvider::new(logarchive_dir);
    let opts = VisitOptions {
        string_loading: StringLoading::Budgeted(24 * 1024 * 1024),
    };

    let _ = visit_provider_with_options(&provider, opts, |entry| {
        summary.entries_scanned += 1;
        // Safety cap so gigantic 1M+ entry archives stay responsive on phones
        if summary.entries_scanned > 1_200_000 {
            return ControlFlow::Break(());
        }

        let sub = entry.subsystem.unwrap_or("");
        let proc_path = entry.process.unwrap_or("");
        let proc_base = proc_path.rsplit('/').next().unwrap_or(proc_path);

        let is_icloud_sub = sub.starts_with("com.apple.ids")
            || sub.starts_with("com.apple.rapport")
            || sub.starts_with("com.apple.appleaccount")
            || sub.starts_with("com.apple.accounts")
            || sub.starts_with("com.apple.cloudd")
            || sub.starts_with("com.apple.authkit")
            || matches!(proc_base, "identityservicesd" | "rapportd" | "accountsd" | "akd" | "cloudd");

        let is_security_sub = sub.starts_with("com.apple.amfi")
            || sub.starts_with("com.apple.CoreDevice")
            || sub.starts_with("com.apple.mobileinstallation")
            || sub.starts_with("com.apple.containermanager")
            || matches!(proc_base, "amfid" | "installd" | "misagent" | "lockdownd");

        let is_user_app = proc_path.contains("/Bundle/Application/");

        if !is_icloud_sub && !is_security_sub && !is_user_app {
            return ControlFlow::Continue(());
        }

        let msg_rc = entry.message();
        let msg: &str = msg_rc.as_str();
        if msg.is_empty() {
            return ControlFlow::Continue(());
        }

        if is_icloud_sub {
            if msg.contains("iCloud") || msg.contains("AppleAccount") || msg.contains("IDSDevice") {
                summary.icloud_active = true;
            }
            if summary.icloud_devices.len() < 24 {
                extract_apple_models_from_msg(msg, &mut summary.icloud_devices);
            }
            if summary.emails.len() < 24 && msg.contains('@') {
                extract_emails_from_msg(msg, &mut summary.emails);
            }
        }

        if is_security_sub && !summary.dev_mode_enabled {
            let low = msg.to_ascii_lowercase();
            if low.contains("developer mode is enabled")
                || low.contains("developermodeenabled = 1")
                || low.contains("developer_mode_status: enabled")
            {
                summary.dev_mode_enabled = true;
                summary.dev_mode_snippet = Some(truncate_snippet(msg, 180));
            }
        }

        if proc_base.eq_ignore_ascii_case("Telegram") || msg.contains("ph.telegra.Telegraph") {
            if summary.telegram_hits.len() < 12 {
                extract_emails_from_msg(msg, &mut summary.emails);
                if msg.contains("userId") || msg.contains("accountId") {
                    summary.telegram_hits.insert(truncate_snippet(msg, 80));
                }
            }
        }

        // Run rules_db.txt on decoded UnifiedLog messages (catches Sileo, FxL, Relaxin, etc.)
        if !active_rules.is_empty() {
            let combined = if is_user_app {
                format!("{proc_base}: {msg}")
            } else {
                msg.to_string()
            };
            let low = combined.to_ascii_lowercase();
            for rule in active_rules {
                // Priority 3 for UnifiedLogs (keeps ps.txt/MobileInstallation if already matched)
                if let Some((prio, _, _)) = rule_hits.get(&rule.rule.id) {
                    if *prio >= 3 {
                        continue;
                    }
                }
                if ios_rule_matches(rule, &combined, &low) {
                    let ev = EvidenceItem::new(
                        format!("{} [UnifiedLogs]", rule.rule.name),
                        truncate_snippet(&combined, 220),
                        format!("Найдено в UnifiedLogs (.tracev3 · {proc_base})"),
                    )
                    .with_file_line("system_logs.logarchive (.tracev3)", summary.entries_scanned);
                    rule_hits.insert(rule.rule.id.clone(), (3, ev, rule.rule.severity));
                }
            }
        }

        ControlFlow::Continue(())
    });
}

fn extract_apple_models_from_msg(msg: &str, out: &mut BTreeSet<String>) {
    for prefix in ["iPhone", "iPad", "MacBook", "iMac", "Watch", "AppleTV"] {
        let mut search = msg;
        while let Some(pos) = search.find(prefix) {
            let tail = &search[pos..];
            let token: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == ',')
                .collect();
            if token.contains(',') && token.len() >= prefix.len() + 3 && token.len() <= 16 {
                let friendly = map_apple_model(&token);
                if friendly != "Apple Device" && friendly != "iPhone" && friendly != "iPad" {
                    out.insert(format!("{friendly} ({token})"));
                } else {
                    out.insert(token);
                }
            }
            search = &tail[prefix.len()..];
        }
    }
}

fn extract_emails_from_msg(msg: &str, out: &mut BTreeSet<String>) {
    for word in msg.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ',' | ';' | '(' | ')' | '[' | ']')) {
        if let Some((local, domain)) = word.split_once('@') {
            if local.len() >= 2
                && domain.contains('.')
                && !domain.contains("apple.com")
                && !word.contains("private")
                && domain.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            {
                out.insert(word.to_string());
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IosTarget {
    Ignore,
    Ps,
    MobileInstallation,
    MobileContainerManager,
    MobileLockdown,
    CrashesSummary,
    RunningBoard,
    LogdataStats,
}

impl IosTarget {
    fn priority(self) -> u8 {
        match self {
            IosTarget::Ps => 7,
            IosTarget::MobileInstallation => 6,
            IosTarget::MobileLockdown => 5,
            IosTarget::MobileContainerManager => 4,
            IosTarget::RunningBoard => 3,
            IosTarget::LogdataStats => 2,
            IosTarget::CrashesSummary => 1,
            IosTarget::Ignore => 0,
        }
    }
}

fn classify_ios_target(norm: &str) -> IosTarget {
    let low = norm.to_ascii_lowercase();
    if low.ends_with("/ps.txt") || low == "ps.txt" {
        IosTarget::Ps
    } else if low.contains("logs/mobileinstallation/mobile_installation.log") {
        IosTarget::MobileInstallation
    } else if low.contains("logs/mobilecontainermanager/containermanagerd.log") {
        IosTarget::MobileContainerManager
    } else if low.contains("logs/mobilelockdown/lockdownd.log") {
        IosTarget::MobileLockdown
    } else if low.ends_with("summaries/crashes_and_spins.log") {
        IosTarget::CrashesSummary
    } else if low.ends_with("runningboard/runningboard_state.log") {
        IosTarget::RunningBoard
    } else if low.ends_with("system_logs.logarchive/extra/logdata.statistics.0.txt") {
        IosTarget::LogdataStats
    } else {
        IosTarget::Ignore
    }
}

fn short_ios_path(norm: &str) -> &str {
    if let Some(pos) = norm.find('/') {
        &norm[pos + 1..]
    } else {
        norm
    }
}

fn ios_rule_matches(rule: &CompiledRule, line: &str, line_lower: &str) -> bool {
    if let Some(ref re) = rule.regex {
        return re.is_match(line);
    }
    let pat = &rule.literal_lower;
    if pat.is_empty() {
        return false;
    }
    let Some(idx) = line_lower.find(pat.as_str()) else {
        return false;
    };
    if !pat.contains('.') && !pat.contains('/') && pat.len() <= 10 {
        let bytes = line_lower.as_bytes();
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphabetic();
        let end = idx + pat.len();
        let after_ok = end >= bytes.len() || !bytes[end].is_ascii_alphabetic();
        return before_ok && after_ok;
    }
    true
}

fn ios_status_tag(line: &str, kind: IosTarget) -> &'static str {
    match kind {
        IosTarget::Ps => {
            if line.contains(" root ") || line.starts_with("root ") {
                "Запущено (root)"
            } else {
                "Запущено"
            }
        }
        IosTarget::MobileInstallation => {
            if line.contains("Uninstall") || line.contains("Destroying container") {
                "Удалено"
            } else if line.contains("Install of ") || line.contains("Installing ") {
                "Установлено"
            } else {
                "MobileInstallation"
            }
        }
        IosTarget::CrashesSummary => "Краш-лог",
        IosTarget::MobileLockdown => "ПК-подключение",
        IosTarget::LogdataStats => "UnifiedLogs",
        IosTarget::RunningBoard => "RunningBoard",
        IosTarget::MobileContainerManager => "Контейнер",
        IosTarget::Ignore => "",
    }
}

fn check_lockdown_first_boot(line: &str, passport: &mut IosPassport) {
    let ts = extract_ios_line_timestamp(line, IosTarget::MobileLockdown);
    if let Some(ref t) = ts {
        if passport.earliest_lockdown_ts.is_none() && line.contains("main: Starting Up") {
            passport.earliest_lockdown_ts = Some(format_lockdown_ts(t));
        }
        // `data_ark.plist` / `pair_records/` only fail to exist on FIRST BOOT right after factory reset!
        if passport.factory_reset_ts.is_none()
            && (line.contains("Failed to load /private/var/root/Library/Lockdown/data_ark.plist")
                || line.contains("Failed to open /private/var/root/Library/Lockdown/pair_records/"))
        {
            passport.factory_reset_ts = Some(format_lockdown_ts(t));
        }
    }
}

fn format_lockdown_ts(raw: &str) -> String {
    // Convert "08/25/24 05:18:48" -> "25.08.2024 05:18:48"
    if raw.len() >= 17 && raw.as_bytes()[2] == b'/' && raw.as_bytes()[5] == b'/' {
        let mm = &raw[0..2];
        let dd = &raw[3..5];
        let yy = &raw[6..8];
        let time = &raw[9..17];
        return format!("{dd}.{mm}.20{yy} {time}");
    }
    raw.to_string()
}

fn check_ps_root_app(
    line: &str,
    entry: &str,
    line_num: u64,
    seen: &mut HashSet<String>,
    out: &mut Vec<EvidenceItem>,
) {
    if !line.contains("/var/containers/Bundle/Application/") {
        return;
    }
    let trimmed = line.trim_start();
    let is_root = trimmed.starts_with("root ")
        || trimmed.starts_with("root\t")
        || line.contains(" root               0 ")
        || line.contains(" root 0 ");
    if !is_root {
        return;
    }
    let app_name = line
        .split("/Bundle/Application/")
        .nth(1)
        .and_then(|rest| rest.split('/').nth(1))
        .unwrap_or("unknown.app");
    if !seen.insert(app_name.to_string()) {
        return;
    }
    out.push(
        EvidenceItem::new(
            format!("Root-процесс: {app_name} [Запущено (root)]"),
            truncate_snippet(trimmed, 220),
            "Пользовательское iOS-приложение запущено с правами root (uid 0) — признак TrollStore/jailbreak-инструмента.",
        )
        .with_file_line(entry, line_num),
    );
}

fn check_lockdown_sideloader(
    line: &str,
    entry: &str,
    line_num: u64,
    seen: &mut HashSet<String>,
    out: &mut Vec<EvidenceItem>,
) {
    let low = line.to_ascii_lowercase();
    const CLIENTS: &[(&str, &str)] = &[
        ("sideloadly", "Sideloadly (ПК-сайлоадер)"),
        ("altserver", "AltServer (ПК-сайлоадер)"),
        ("sideserver", "SideServer (ПК-сайлоадер)"),
        ("3utools", "3uTools"),
        ("impactor", "Impactor (ПК-сайлоадер)"),
        ("trollrestore", "TrollRestore (SparseRestore)"),
    ];
    for (needle, label) in CLIENTS {
        if low.contains(needle) && seen.insert((*needle).to_string()) {
            let ts = extract_ios_line_timestamp(line, IosTarget::MobileLockdown);
            out.push(
                EvidenceItem::new(
                    format!("{label} [ПК-подключение]"),
                    truncate_snippet(line.trim(), 220),
                    "Зафиксировано подключение ПК-инструмента к lockdownd на устройстве.",
                )
                .with_file_line(entry, line_num)
                .with_timestamp(ts.as_deref()),
            );
        }
    }
}

fn extract_mobile_install_timeline(
    line: &str,
    entry: &str,
    line_num: u64,
    seen: &mut HashSet<String>,
    out: &mut Vec<EvidenceItem>,
) {
    if out.len() >= 40 {
        return;
    }
    let is_uninstall = line.contains("Uninstall requested by") || line.contains("Uninstalling identifier ");
    let is_install = line.contains("Install of \"") && line.contains(".app\"");
    if !is_uninstall && !is_install {
        return;
    }

    let pkg = if is_uninstall {
        if let Some(pos) = line.find("Uninstalling identifier ") {
            line[pos + 24..].split_whitespace().next().unwrap_or("")
        } else if let Some(pos) = line.find("identity [") {
            line[pos + 10..].split(['/', ']']).next().unwrap_or("")
        } else if let Some(pos) = line.find("identities:") {
            line[pos..]
                .split('[')
                .nth(1)
                .and_then(|s| s.split(['/', ']']).next())
                .unwrap_or("")
        } else {
            ""
        }
    } else {
        line.split(".app\"")
            .next()
            .and_then(|s| s.rsplit('/').next())
            .unwrap_or("")
    };

    let clean = pkg.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-' && c != '_' && c != ' ');
    if clean.is_empty()
        || clean.chars().all(|c| c.is_ascii_digit())
        || clean.starts_with("com.apple.")
        || clean.starts_with("systemgroup.")
        || clean.eq_ignore_ascii_case("extract")
    {
        return;
    }

    let action = if is_uninstall { "Удалено" } else { "Установлено" };
    let key = format!("{action}:{clean}");
    if !seen.insert(key) {
        return;
    }
    let ts = extract_ios_line_timestamp(line, IosTarget::MobileInstallation);
    out.push(
        EvidenceItem::new(
            format!("{action}: {clean}"),
            truncate_snippet(line.trim(), 180),
            format!("Событие {action} в MobileInstallation"),
        )
        .with_file_line(entry, line_num)
        .with_timestamp(ts.as_deref()),
    );
}

fn extract_sysdiag_folder_timestamp(path: &str) -> Option<String> {
    let root = path.split('/').next()?;
    let rest = root.strip_prefix("sysdiagnose_")?;
    if rest.len() >= 19 {
        let date = &rest[0..10].replace('.', "-");
        let time = &rest[11..19].replace('-', ":");
        if date.chars().nth(4) == Some('-') && time.chars().nth(2) == Some(':') {
            return Some(format!("{date} {time}"));
        }
    }
    None
}

fn extract_ios_line_timestamp(line: &str, kind: IosTarget) -> Option<String> {
    match kind {
        IosTarget::MobileInstallation | IosTarget::MobileContainerManager => {
            if line.len() >= 24 && line.as_bytes()[3] == b' ' && line.as_bytes()[7] == b' ' {
                let prefix = line[0..24].trim();
                if prefix.contains(':') {
                    return Some(prefix.to_string());
                }
            }
            None
        }
        IosTarget::MobileLockdown => {
            if line.len() >= 17 && line.as_bytes()[2] == b'/' && line.as_bytes()[5] == b'/' {
                return Some(line[0..17].to_string());
            }
            None
        }
        IosTarget::CrashesSummary => {
            for token in line.split(['/', ',', ' ']) {
                if let Some(pos) = token.find("-202") {
                    let tail = &token[pos + 1..];
                    if tail.len() >= 10 {
                        return Some(tail[0..10].to_string());
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn parse_iodevicetree(text: &str, passport: &mut IosPassport) {
    for line in text.lines() {
        if passport.model_id.is_none() && line.contains("\"model\" = ") {
            if let Some(v) = extract_quoted_or_hex(line) {
                if v.starts_with("iPhone") || v.starts_with("iPad") || v.starts_with("iPod") {
                    passport.model_id = Some(v);
                }
            }
        } else if passport.serial.is_none() && line.contains("\"serial-number\" = ") {
            if let Some(v) = extract_quoted_or_hex(line) {
                passport.serial = Some(v);
            }
        } else if passport.region.is_none() && line.contains("\"region-info\" = ") {
            if let Some(v) = extract_quoted_or_hex(line) {
                passport.region = Some(v);
            }
        }
    }
}

fn extract_quoted_or_hex(line: &str) -> Option<String> {
    let rhs = line.split_once('=')?.1.trim();
    if let Some(rest) = rhs.strip_prefix("<\"") {
        let s = rest.split('"').next()?.trim();
        if !s.is_empty() {
            return Some(s.to_string());
        }
    } else if let Some(rest) = rhs.strip_prefix('<') {
        let hex = rest.split('>').next()?.trim();
        let mut bytes = Vec::with_capacity(hex.len() / 2);
        let chars: Vec<u8> = hex.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
        for pair in chars.chunks_exact(2) {
            let hi = hex_nibble(pair[0])?;
            let lo = hex_nibble(pair[1])?;
            let b = (hi << 4) | lo;
            if b == 0 {
                break;
            }
            bytes.push(b);
        }
        let s = String::from_utf8_lossy(&bytes).trim().to_string();
        if !s.is_empty() {
            return Some(s);
        }
    } else if let Some(rest) = rhs.strip_prefix('"') {
        let s = rest.split('"').next()?.trim();
        if !s.is_empty() {
            return Some(s.to_string());
        }
    }
    None
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_system_version_plist(xml: &str, passport: &mut IosPassport) {
    let mut last_key: Option<&str> = None;
    for line in xml.lines() {
        let t = line.trim();
        if let Some(k) = t.strip_prefix("<key>").and_then(|s| s.strip_suffix("</key>")) {
            last_key = Some(k);
        } else if let Some(v) = t
            .strip_prefix("<string>")
            .and_then(|s| s.strip_suffix("</string>"))
        {
            match last_key {
                Some("ProductName") => passport.product_name = Some(v.to_string()),
                Some("ProductVersion") => passport.os_version = Some(v.to_string()),
                Some("ProductBuildVersion") => passport.os_build = Some(v.to_string()),
                _ => {}
            }
            last_key = None;
        }
    }
}

fn parse_ioservice_udid_line(line: &str) -> Option<String> {
    let idx = line.to_ascii_lowercase().find("uniquedeviceid")?;
    let after = &line[idx + "uniquedeviceid".len()..];
    let eq = after.find('=')?;
    let val = after[eq + 1..].trim().trim_matches('"').trim();
    let clean: String = val
        .chars()
        .take_while(|c| c.is_ascii_hexdigit() || *c == '-')
        .collect();
    if clean.len() >= 20 && clean.len() <= 60 {
        Some(clean)
    } else {
        None
    }
}

fn extract_bracket_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let marker = format!("[{key}:");
    let start = line.find(&marker)? + marker.len();
    let rest = &line[start..];
    let end = rest.find(']')?;
    let val = rest[..end].trim();
    if val.is_empty() || val.eq_ignore_ascii_case("unknown") {
        None
    } else {
        Some(val)
    }
}

fn parse_security_sysdiagnose(txt: &str, passport: &mut IosPassport) {
    let section = match txt.find("All values in decoded form") {
        Some(idx) => &txt[idx..],
        None => return,
    };
    let mut seen: HashSet<String> = HashSet::new();
    for line in section.lines().take(500) {
        let t = line.trim();
        if passport.icloud_circle_gen.is_none() {
            if let Some(pos) = t.find("gen:'[") {
                let rest = &t[pos + 6..];
                if let Some(end) = rest.find(']') {
                    let g = rest[..end].trim();
                    if !g.is_empty() {
                        passport.icloud_circle_gen = Some(g.to_string());
                    }
                }
            }
        }
        if t.starts_with("<PI@") {
            let name = extract_bracket_field(t, "name").unwrap_or("Устройство");
            let dev_type = extract_bracket_field(t, "type");
            let os = extract_bracket_field(t, "os");
            let serial = extract_bracket_field(t, "serial");
            let active = t.ends_with('√') || t.contains(" √");
            let status_tag = if active { "Активно" } else { "Вышло / архив" };

            let mut parts: Vec<String> = vec![name.to_string()];
            if let Some(dt) = dev_type {
                if !name.eq_ignore_ascii_case(dt) {
                    parts.push(dt.to_string());
                }
            }
            if let Some(o) = os {
                parts.push(format_ios_build(o, passport.os_build.as_deref(), passport.os_version.as_deref()));
            }
            if let Some(sn) = serial {
                parts.push(format!("SN: {sn}"));
            }
            let entry = format!("{} [{}]", parts.join(" · "), status_tag);
            if seen.insert(entry.clone()) && !passport.icloud_peers.contains(&entry) {
                passport.icloud_peers.push(entry);
            }
        }
    }
}

fn format_ios_build(build: &str, self_build: Option<&str>, self_ver: Option<&str>) -> String {
    let b = build.trim();
    if let (Some(sb), Some(sv)) = (self_build, self_ver) {
        if sb.eq_ignore_ascii_case(b) {
            return format!("iOS {sv} ({b})");
        }
    }
    let exact = match b {
        "19D50" => Some("15.3"),
        "19E241" => Some("15.4"),
        "19E258" => Some("15.4.1"),
        "19F77" => Some("15.5"),
        "19G71" => Some("15.6"),
        "19G82" => Some("15.6.1"),
        "20A362" => Some("16.0"),
        "20A380" => Some("16.0.2"),
        "20A392" => Some("16.0.3"),
        "20B82" => Some("16.1"),
        "20B101" => Some("16.1.1"),
        "20B110" => Some("16.1.2"),
        "20C65" => Some("16.2"),
        "20D47" => Some("16.3"),
        "20D67" => Some("16.3.1"),
        "20E247" => Some("16.4"),
        "20E252" => Some("16.4.1"),
        "20F66" => Some("16.5"),
        "20F75" => Some("16.5.1"),
        "20G75" => Some("16.6"),
        "20G81" => Some("16.6.1"),
        "21A329" => Some("17.0"),
        _ => None,
    };
    if let Some(v) = exact {
        return format!("iOS {v} ({b})");
    }
    let bytes = b.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_digit() && bytes[1].is_ascii_digit() && bytes[2].is_ascii_alphabetic() {
        let major_num: u8 = (bytes[0] - b'0') * 10 + (bytes[1] - b'0');
        let ios_major = match major_num {
            17 => Some(13),
            18 => Some(14),
            19 => Some(15),
            20 => Some(16),
            21 => Some(17),
            22 => Some(18),
            23 => Some(26),
            _ => None,
        };
        let minor_ch = bytes[2].to_ascii_uppercase();
        if let (Some(maj), b'A'..=b'H') = (ios_major, minor_ch) {
            let minor = minor_ch - b'A';
            return format!("iOS {maj}.{minor} ({b})");
        }
    }
    format!("iOS ({b})")
}

fn extract_json_str_val<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let pos = line.find(&needle)?;
    let after = &line[pos + needle.len()..];
    let colon = after.find(':')?;
    let rest = after[colon + 1..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

fn parse_otctl_status(txt: &str, passport: &mut IosPassport) {
    // 1. activeAccount altDSID
    if passport.apple_id_alt_dsid.is_none() {
        if let Some(pos) = txt.find("altDSID:") {
            let rest = &txt[pos + "altDSID:".len()..];
            let id: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .collect();
            if id.len() >= 8 {
                passport.apple_id_alt_dsid = Some(id);
            }
        }
    }

    // 2. Count machineIDsAllowed entries
    if let Some(pos) = txt.find("\"machineIDsAllowed\"") {
        let rest = &txt[pos..];
        if let (Some(lb), Some(rb)) = (rest.find('['), rest.find(']')) {
            if rb > lb {
                let inner = &rest[lb + 1..rb];
                let count = inner
                    .lines()
                    .map(str::trim)
                    .filter(|l| l.starts_with('"') && l.len() > 6)
                    .count();
                if count > 0 {
                    passport.icloud_trusted_count = Some(count);
                }
            }
        }
    }

    // 3. Extract any peer model_id + os_version + device_name + serial_number from `peers` array
    if let Some(pos) = txt.find("\"peers\"") {
        let rest = &txt[pos..];
        if let Some(lb) = rest.find('[') {
            // Find matching closing bracket at depth 0
            let mut depth = 0i32;
            let mut end_idx = None;
            for (i, ch) in rest[lb..].char_indices() {
                match ch {
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                        if depth == 0 {
                            end_idx = Some(lb + i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(end) = end_idx {
                let peers_block = &rest[lb + 1..end];
                let mut cur_model: Option<String> = None;
                let mut cur_os: Option<String> = None;
                let mut cur_name: Option<String> = None;
                let mut cur_serial: Option<String> = None;
                let flush_peer = |m: &mut Option<String>,
                                  o: &mut Option<String>,
                                  n: &mut Option<String>,
                                  s: &mut Option<String>,
                                  out: &mut Vec<String>| {
                    if m.is_some() || s.is_some() {
                        let mut parts: Vec<String> = Vec::new();
                        if let Some(name) = n.take() {
                            parts.push(name);
                        }
                        if let Some(mid) = m.take() {
                            let friendly = map_apple_model(&mid);
                            if friendly != "Apple Device" {
                                parts.push(format!("{friendly} ({mid})"));
                            } else {
                                parts.push(mid);
                            }
                        }
                        if let Some(os) = o.take() {
                            parts.push(os);
                        }
                        if let Some(sn) = s.take() {
                            parts.push(format!("SN: {sn}"));
                        }
                        let entry = format!("{} [Octagon Peer]", parts.join(" · "));
                        if !out.contains(&entry) {
                            out.push(entry);
                        }
                    } else {
                        *n = None;
                        *o = None;
                    }
                };
                for line in peers_block.lines() {
                    if line.contains("\"peerID\"") {
                        flush_peer(
                            &mut cur_model,
                            &mut cur_os,
                            &mut cur_name,
                            &mut cur_serial,
                            &mut passport.icloud_peers,
                        );
                    }
                    if let Some(v) = extract_json_str_val(line, "model_id") {
                        cur_model = Some(v.to_string());
                    }
                    if let Some(v) = extract_json_str_val(line, "os_version") {
                        cur_os = Some(v.to_string());
                    }
                    if let Some(v) = extract_json_str_val(line, "device_name") {
                        cur_name = Some(v.to_string());
                    }
                    if let Some(v) = extract_json_str_val(line, "serial_number") {
                        cur_serial = Some(v.to_string());
                    }
                }
                flush_peer(
                    &mut cur_model,
                    &mut cur_os,
                    &mut cur_name,
                    &mut cur_serial,
                    &mut passport.icloud_peers,
                );
            }
        }
    }
}

fn xml_tag_value<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = line.find(&open)? + open.len();
    let rest = &line[start..];
    let end = rest.find(&close)?;
    Some(rest[..end].trim())
}

fn parse_plist_num_secs(line: &str) -> Option<u64> {
    let v = xml_tag_value(line, "real").or_else(|| xml_tag_value(line, "integer"))?;
    v.parse::<f64>().ok().map(|f| f.max(0.0).round() as u64)
}

fn parse_battery_ui_plist(xml: &str) -> Vec<IosAppUsage> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Day,
        Week,
        WeekTap,
    }

    let mut map: HashMap<String, IosAppUsage> = HashMap::new();
    let mut section = Section::None;
    let mut week_tap_day_idx: usize = 0;
    let mut in_app_array = false;
    let mut dict_depth_in_app: i32 = 0;

    let mut last_key: Option<&str> = None;
    let mut cur_bundle = String::new();
    let mut cur_name = String::new();
    let mut cur_fg: u64 = 0;
    let mut cur_bg: u64 = 0;

    let mut flush_app = |sec: Section,
                         day_idx: usize,
                         bundle: &mut String,
                         name: &mut String,
                         fg: &mut u64,
                         bg: &mut u64| {
        if !bundle.is_empty() && (*fg > 0 || *bg >= 30) {
            let low = bundle.to_ascii_lowercase();
            let noisy = low == "poorcellcondition"
                || low == "homescreen"
                || low == "lockscreen"
                || low == "siri"
                || low == "recentlydeletedapp"
                || low.starts_with("com.apple.springboard");
            if !noisy {
                let entry = map.entry(bundle.clone()).or_insert_with(|| IosAppUsage {
                    bundle_id: bundle.clone(),
                    name: name.clone(),
                    ..Default::default()
                });
                if entry.name.is_empty() && !name.is_empty() {
                    entry.name = name.clone();
                }
                match sec {
                    Section::Day => {
                        entry.day_fg_secs = entry.day_fg_secs.max(*fg);
                        entry.day_bg_secs = entry.day_bg_secs.max(*bg);
                    }
                    Section::Week => {
                        entry.week_fg_secs = entry.week_fg_secs.max(*fg);
                        entry.week_bg_secs = entry.week_bg_secs.max(*bg);
                    }
                    Section::WeekTap => {
                        if *fg > 0 {
                            entry.daily_entries.push((day_idx, *fg, *bg));
                        }
                    }
                    Section::None => {}
                }
            }
        }
        bundle.clear();
        name.clear();
        *fg = 0;
        *bg = 0;
    };

    for raw_line in xml.lines() {
        let t = raw_line.trim();
        if let Some(k) = xml_tag_value(t, "key") {
            match k {
                "PLBatteryUIQueryRangeDayKey" => {
                    section = Section::Day;
                    in_app_array = false;
                }
                "PLBatteryUIQueryRangeWeekKey" => {
                    section = Section::Week;
                    in_app_array = false;
                }
                "PLBatteryUIQueryRangeWeekTapKey" => {
                    section = Section::WeekTap;
                    week_tap_day_idx = 0;
                    in_app_array = false;
                }
                "PLBatteryUIQueryRangeDayTapKey" | "Graph" | "PLBatteryUISuggestionArrayKey" => {
                    section = Section::None;
                    in_app_array = false;
                }
                "PLBatteryUIAppArrayKey" if section != Section::None => {
                    in_app_array = true;
                    dict_depth_in_app = 0;
                }
                _ => {}
            }
            last_key = Some(k);
            continue;
        }

        if !in_app_array {
            continue;
        }

        if t == "</array>" && dict_depth_in_app == 0 {
            in_app_array = false;
            if section == Section::WeekTap {
                week_tap_day_idx += 1;
            }
            continue;
        }
        if t == "<dict>" {
            dict_depth_in_app += 1;
            continue;
        }
        if t == "</dict>" {
            dict_depth_in_app -= 1;
            if dict_depth_in_app == 0 {
                flush_app(
                    section,
                    week_tap_day_idx,
                    &mut cur_bundle,
                    &mut cur_name,
                    &mut cur_fg,
                    &mut cur_bg,
                );
            }
            continue;
        }

        if dict_depth_in_app == 1 {
            match last_key {
                Some("PLBatteryUIAppBundleIDKey") => {
                    if let Some(v) = xml_tag_value(t, "string") {
                        cur_bundle = v.to_string();
                    }
                }
                Some("PLBatteryUIAppNameKey") => {
                    if let Some(v) = xml_tag_value(t, "string") {
                        cur_name = v.replace("&amp;", "&").replace("&apos;", "'");
                    }
                }
                Some("PLBatteryUIAppForegroundRuntimeKey") => {
                    if let Some(secs) = parse_plist_num_secs(t) {
                        cur_fg = secs;
                    }
                }
                Some("PLBatteryUIAppBackgroundRuntimeKey") => {
                    if let Some(secs) = parse_plist_num_secs(t) {
                        cur_bg = secs;
                    }
                }
                _ => {}
            }
            last_key = None;
        }
    }

    // In PLBatteryUIQueryRangeWeekTapKey, Apple orders days oldest..newest (index 0..9 -> 9..0 days ago)
    let total_days = week_tap_day_idx.max(1);
    let mut list: Vec<IosAppUsage> = map
        .into_values()
        .filter(|a| a.week_fg_secs > 0 || a.day_fg_secs > 0)
        .map(|mut a| {
            // Convert 0..total_days-1 (oldest..newest) into days_ago (0=today..9) and sort newest first
            for item in &mut a.daily_entries {
                item.0 = total_days.saturating_sub(1).saturating_sub(item.0);
            }
            a.daily_entries.sort_by_key(|x| x.0);
            if a.week_fg_secs == 0 {
                a.week_fg_secs = a.day_fg_secs;
            }
            a
        })
        .collect();
    list.sort_by(|a, b| {
        b.week_fg_secs
            .cmp(&a.week_fg_secs)
            .then_with(|| b.day_fg_secs.cmp(&a.day_fg_secs))
    });
    list
}

fn map_apple_model(id: &str) -> &'static str {
    match id {
        "iPhone11,2" => "iPhone XS",
        "iPhone11,4" | "iPhone11,6" => "iPhone XS Max",
        "iPhone11,8" => "iPhone XR",
        "iPhone12,1" => "iPhone 11",
        "iPhone12,3" => "iPhone 11 Pro",
        "iPhone12,5" => "iPhone 11 Pro Max",
        "iPhone12,8" => "iPhone SE 2",
        "iPhone13,1" => "iPhone 12 mini",
        "iPhone13,2" => "iPhone 12",
        "iPhone13,3" => "iPhone 12 Pro",
        "iPhone13,4" => "iPhone 12 Pro Max",
        "iPhone14,2" => "iPhone 13 Pro",
        "iPhone14,3" => "iPhone 13 Pro Max",
        "iPhone14,4" => "iPhone 13 mini",
        "iPhone14,5" => "iPhone 13",
        "iPhone14,6" => "iPhone SE 3",
        "iPhone14,7" => "iPhone 14",
        "iPhone14,8" => "iPhone 14 Plus",
        "iPhone15,2" => "iPhone 14 Pro",
        "iPhone15,3" => "iPhone 14 Pro Max",
        "iPhone15,4" => "iPhone 15",
        "iPhone15,5" => "iPhone 15 Plus",
        "iPhone16,1" => "iPhone 15 Pro",
        "iPhone16,2" => "iPhone 15 Pro Max",
        "iPhone17,1" => "iPhone 16 Pro",
        "iPhone17,2" => "iPhone 16 Pro Max",
        "iPhone17,3" => "iPhone 16",
        "iPhone17,4" => "iPhone 16 Plus",
        "iPad7,11" | "iPad7,12" => "iPad 7",
        "iPad11,6" | "iPad11,7" => "iPad 8",
        "iPad12,1" | "iPad12,2" => "iPad 9",
        "iPad13,18" | "iPad13,19" => "iPad 10",
        "iPad13,1" | "iPad13,2" => "iPad Air 4",
        "iPad13,16" | "iPad13,17" => "iPad Air 5",
        "iPad14,1" | "iPad14,2" => "iPad mini 6",
        "iPad14,3" | "iPad14,4" => "iPad Pro 11\" M2",
        "iPad14,5" | "iPad14,6" => "iPad Pro 12.9\" M2",
        _ if id.starts_with("iPad") => "iPad",
        _ if id.starts_with("iPhone") => "iPhone",
        _ => "Apple Device",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::custom_rules::CustomRule;

    #[test]
    #[ignore]
    fn bench_real_ios_sysdiagnose_archives() {
        let rules_txt = std::fs::read_to_string("../app/src/main/assets/rules_db.txt").unwrap();
        let mut in_ios = false;
        let mut sev = FindingStatus::Danger;
        let mut rules = Vec::new();
        for (idx, line) in rules_txt.lines().enumerate() {
            let t = line.trim();
            if t == "[IOS:CRITICAL]" {
                in_ios = true;
                sev = FindingStatus::Danger;
                continue;
            } else if t == "[IOS:WARNING]" {
                in_ios = true;
                sev = FindingStatus::Warning;
                continue;
            } else if t.starts_with('[') {
                in_ios = false;
                continue;
            }
            if !in_ios || t.is_empty() || t.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = t.split('|').map(|s| s.trim()).collect();
            if parts.is_empty() {
                continue;
            }
            rules.push(CustomRule {
                id: format!("ios_{idx}"),
                name: parts.get(1).copied().unwrap_or(parts[0]).to_string(),
                pattern: parts[0].to_string(),
                is_regex: false,
                case_sensitive: false,
                severity: sev,
            });
        }
        // Enable deep `.tracev3` UnifiedLogs scan for benchmark
        rules.push(CustomRule {
            id: "deep_flag".into(),
            name: "deep".into(),
            pattern: DEEP_SCAN_SENTINEL.into(),
            is_regex: false,
            case_sensitive: true,
            severity: FindingStatus::Clean,
        });
        let compiled: Vec<CompiledRule> = rules
            .into_iter()
            .filter_map(|r| CompiledRule::compile(r).ok())
            .collect();

        for p in [
            "/home/antigravity/.gemini/jetski/brain/v1/default/jetski_remote_agents_3p_devbox/25a11c37-ad4b-4117-b940-5e7350190da2/scratch/ios_sysdiag/sys1.tar.gz",
            "/home/antigravity/.gemini/jetski/brain/v1/default/jetski_remote_agents_3p_devbox/25a11c37-ad4b-4117-b940-5e7350190da2/scratch/ios_sysdiag/sys2.tar.gz",
        ] {
            let path = Path::new(p);
            if !path.exists() {
                continue;
            }
            let rep = analyze_ios_sysdiagnose(path, &compiled, |_, _| {}).unwrap();
            println!("\n=== {} ===", p.rsplit('/').next().unwrap());
            println!(
                "Duration: {} ms | Lines: {} | Device: {} | Serial: {} | OS: {}",
                rep.duration_ms,
                rep.total_lines_scanned,
                rep.device.device_name,
                rep.device.serial,
                rep.device.firmware
            );
            for d in &rep.detectors {
                println!("  [{}] {:?} ({}): {}", d.id, d.status, d.evidence.len(), d.summary);
                if d.id == "device_accounts" {
                    for ev in &d.evidence {
                        println!("    * {} => {}", ev.label, ev.observed);
                    }
                }
            }
        }
    }
}
