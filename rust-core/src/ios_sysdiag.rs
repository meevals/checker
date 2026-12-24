use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::time::Instant;

use flate2::read::GzDecoder;
use tar::Archive;

use crate::detectors::custom_rules::CompiledRule;
use crate::detectors::{DetectorResult, EvidenceItem, FindingStatus};
use crate::ingestion::IngestionError;
use crate::parsers::artifacts::truncate_snippet;
use crate::{AnalysisReport, DeviceIdentity};

const IO_BUF_SIZE: usize = 256 * 1024;
const MAX_SINGLE_TEXT_ENTRY: u64 = 32 * 1024 * 1024;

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
/// using PAX-aware `tar::Archive` (works cleanly with iOS `sysdiagnose` long paths).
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
    region: Option<String>,
    product_name: Option<String>,
    os_version: Option<String>,
    os_build: Option<String>,
    kernel: Option<String>,
    dev_mode: Option<bool>,
    dump_timestamp: Option<String>,
}

/// Single-pass streaming analyzer for Apple iOS / iPadOS `sysdiagnose` `.tar.gz` archives.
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

    on_progress("Открытие iOS sysdiagnose", 5);

    let file = File::open(path)?;
    let gz = GzDecoder::new(BufReader::with_capacity(IO_BUF_SIZE, file));
    let mut ar = Archive::new(gz);

    let mut passport = IosPassport::default();
    let mut total_lines: u64 = 0;
    let mut warnings: Vec<String> = Vec::new();

    // Findings buckets
    let mut root_proc_evidence: Vec<EvidenceItem> = Vec::new();
    let mut dev_lockdown_evidence: Vec<EvidenceItem> = Vec::new();
    let mut timeline_evidence: Vec<EvidenceItem> = Vec::new();
    let mut timeline_seen: HashSet<String> = HashSet::new();

    // Rule hits deduplicated by rule_id (max 1 hit per rule, keeping highest-priority source)
    let mut rule_hits: HashMap<String, (u8, EvidenceItem, FindingStatus)> = HashMap::new();
    let mut lockdown_clients_seen: HashSet<String> = HashSet::new();
    let mut root_procs_seen: HashSet<String> = HashSet::new();

    let mut entries_seen: u32 = 0;
    let mut last_pct: u8 = 5;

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
            let pct = (10 + (entries_seen / 12).min(76)) as u8;
            if pct > last_pct {
                last_pct = pct;
                on_progress("Потоковый разбор iOS sysdiagnose", pct);
            }
        }

        if !entry.header().entry_type().is_file() {
            continue;
        }
        let size = entry.size();
        if size == 0 || size > MAX_SINGLE_TEXT_ENTRY {
            continue;
        }

        let full_path = match entry.path() {
            Ok(p) => p.to_string_lossy().into_owned(),
            Err(_) => continue,
        };
        let norm = full_path.trim_start_matches("./").trim_start_matches('/');
        let file_name = norm.rsplit('/').next().unwrap_or(norm);
        // Skip macOS AppleDouble metadata files
        if file_name.starts_with("._") {
            continue;
        }

        // Capture dump timestamp from root folder name `sysdiagnose_2025.02.04_20-05-49...`
        if passport.dump_timestamp.is_none() {
            if let Some(ts) = extract_sysdiag_folder_timestamp(norm) {
                passport.dump_timestamp = Some(ts);
            }
        }

        // 1. Passport files
        if norm.ends_with("ioreg/IODeviceTree.txt") {
            let mut buf = String::new();
            let _ = (&mut entry).take(256 * 1024).read_to_string(&mut buf);
            parse_iodevicetree(&buf, &mut passport);
            total_lines += buf.lines().count() as u64;
            continue;
        }
        if norm.ends_with("logs/SystemVersion/SystemVersion.plist") {
            let mut buf = String::new();
            let _ = (&mut entry).take(64 * 1024).read_to_string(&mut buf);
            parse_system_version_plist(&buf, &mut passport);
            total_lines += buf.lines().count() as u64;
            continue;
        }
        if norm.ends_with("/sysctl.txt") || norm == "sysctl.txt" {
            let mut reader = BufReader::with_capacity(64 * 1024, entry);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                total_lines += 1;
                if let Some(val) = line.strip_prefix("kern.version:") {
                    passport.kernel = Some(truncate_snippet(val.trim(), 160));
                }
                line.clear();
            }
            continue;
        }
        if norm.ends_with("/swcutil_show.txt") || norm == "swcutil_show.txt" {
            let mut reader = BufReader::with_capacity(32 * 1024, entry);
            let mut line = String::new();
            for _ in 0..40 {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                total_lines += 1;
                let low = line.to_ascii_lowercase();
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

        // 2. Targeted high-signal forensic text files ONLY (zero binary false positives!)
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

            // Specialized structured extractors per source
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

            // Evaluate compiled iOS rules (word/context safe)
            if !compiled_rules.is_empty() {
                let line_lower = line.to_ascii_lowercase();
                for rule in compiled_rules {
                    // Skip if we already have a hit of equal or higher priority for this rule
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

    on_progress("Формирование iOS-отчёта", 92);

    let mut detectors: Vec<DetectorResult> = Vec::new();

    // 1. Custom / Rules DB matches (primary iOS findings)
    if !compiled_rules.is_empty() {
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
                format!("Проверено {} правил iOS; совпадений нет", compiled_rules.len())
            } else {
                format!("Найдено {} совпадений по базе iOS", evidence.len())
            },
            evidence,
            visibility_limitations:
                "Проверены MobileInstallation, MobileContainerManager, MobileLockdown, CrashReporter, ps.txt, RunningBoard и индекс UnifiedLogs."
                    .into(),
        });
    }

    // 2. Root-privileged user apps in ps.txt (like UIcache -hud running as root)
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

    // 3. Developer Mode & PC Sideloaders (lockdownd.log + swcutil_show.txt)
    if passport.dev_mode == Some(true) {
        dev_lockdown_evidence.insert(
            0,
            EvidenceItem::new(
                "Режим разработчика включён (Developer Mode)",
                "Developer Mode: yes",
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
        visibility_limitations: "Источники: swcutil_show.txt и logs/MobileLockdown/lockdownd.log.".into(),
    });

    // 4. Clean Install / Uninstall Timeline (filtered from Apple system apps)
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

    // Fill fallback dump timestamp where missing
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
        input_format: "iOS sysdiagnose (TAR.GZ)".into(),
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
    // Guard short plain words (like "esign", "ksign", "fxl", "sileo", "filza", "gbox")
    // with ASCII identifier boundaries so "batteryDesignCapacity" or "RKSigning" NEVER false-positive!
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

fn check_ps_root_app(
    line: &str,
    entry: &str,
    line_num: u64,
    seen: &mut HashSet<String>,
    out: &mut Vec<EvidenceItem>,
) {
    // Detect any user app in /var/containers/Bundle/Application/ running as uid 0 (root)!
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
            line[pos..].split('[').nth(1).and_then(|s| s.split(['/', ']']).next()).unwrap_or("")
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
    // e.g. sysdiagnose_2025.02.04_20-05-49+0300_iPhone-OS_iPhone_20A392/...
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
            // "Tue Feb  4 19:15:17 2025 [5764] ..."
            if line.len() >= 24 && line.as_bytes()[3] == b' ' && line.as_bytes()[7] == b' ' {
                let prefix = line[0..24].trim();
                if prefix.contains(':') {
                    return Some(prefix.to_string());
                }
            }
            None
        }
        IosTarget::MobileLockdown => {
            // "12/12/24 16:37:25.682009 pid=73 ..."
            if line.len() >= 17 && line.as_bytes()[2] == b'/' && line.as_bytes()[5] == b'/' {
                return Some(line[0..17].to_string());
            }
            None
        }
        IosTarget::CrashesSummary => {
            // ".../ESign-2025-01-05-174449.000.ips"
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
        let compiled: Vec<CompiledRule> = rules
            .into_iter()
            .filter_map(|r| CompiledRule::compile(r).ok())
            .collect();
        println!("Loaded {} iOS rules", compiled.len());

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
                "Duration: {} ms | Size: {} MB | Lines: {} | Status: {:?}",
                rep.duration_ms,
                rep.file_size_bytes / (1024 * 1024),
                rep.total_lines_scanned,
                rep.overall_status
            );
            println!(
                "Device: {} | OS: {} | Serial: {} | Dump: {}",
                rep.device.device_name,
                rep.device.firmware,
                rep.device.serial,
                rep.device.fingerprint
            );
            for d in &rep.detectors {
                println!("  [{}] {:?} ({} items): {}", d.id, d.status, d.evidence.len(), d.summary);
                for ev in d.evidence.iter().take(12) {
                    println!(
                        "    - {} | ts={:?} | {}:{}",
                        ev.label,
                        ev.timestamp,
                        ev.source_file.as_deref().unwrap_or(""),
                        ev.line_number.unwrap_or(0)
                    );
                }
            }
        }
    }
}
