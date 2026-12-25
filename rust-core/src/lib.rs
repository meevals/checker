pub mod detectors;
pub mod ffi;
pub mod ingestion;
pub mod ios_sysdiag;
pub mod parsers;

use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use detectors::custom_rules::{CompiledRule, CustomRule};
use detectors::{all_detectors, DetectorResult, EvidenceItem, FindingStatus};
use ingestion::{open_source, IngestionError, SectionReader, VendorProfile};
use parsers::mounts::{parse_mounts_text, MountSource};
use parsers::properties::parse_cmdline;
use parsers::services::reset_parser_state;
use parsers::ParsedBugreport;

uniffi::setup_scaffolding!();

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub device_name: String,
    pub build_model: String,
    pub serial: String,
    pub manufacturer: String,
    pub brand: String,
    pub model: String,
    pub android_release: String,
    pub sdk_int: String,
    pub firmware: String,
    pub kernel: String,
    pub fingerprint: String,
    pub vendor_profile: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub input_format: String,
    pub file_size_bytes: u64,
    pub total_lines_scanned: u64,
    pub has_fs_snapshot: bool,
    pub overall_status: FindingStatus,
    pub device: DeviceIdentity,
    pub ingestion_warnings: Vec<String>,
    pub detectors: Vec<DetectorResult>,
    pub duration_ms: u64,
}

pub fn analyze_bugreport_file<P>(
    path: &Path,
    on_progress: P,
) -> Result<AnalysisReport, IngestionError>
where
    P: FnMut(&str, u8),
{
    analyze_bugreport_file_with_rules(path, &[], on_progress)
}

/// Core streaming analyzer supporting bugreports and arbitrary files/archives + custom search rules.
pub fn analyze_bugreport_file_with_rules<P>(
    path: &Path,
    custom_rules: &[CustomRule],
    mut on_progress: P,
) -> Result<AnalysisReport, IngestionError>
where
    P: FnMut(&str, u8),
{
    let started = Instant::now();
    reset_parser_state();
    on_progress("Определение формата файла", 2);

    // Compile user custom rules once before streaming
    let mut compiled_rules = Vec::with_capacity(custom_rules.len());
    let mut compile_warnings = Vec::new();
    for rule in custom_rules {
        match CompiledRule::compile(rule.clone()) {
            Ok(cr) => compiled_rules.push(cr),
            Err(err) => compile_warnings.push(err),
        }
    }

    // Fast single-pass path for Apple iOS / iPadOS sysdiagnose (.tar.gz)
    if ios_sysdiag::is_ios_sysdiagnose_tar_gz(path) {
        let mut report = ios_sysdiag::analyze_ios_sysdiagnose(path, &compiled_rules, on_progress)?;
        report.ingestion_warnings.extend(compile_warnings);
        return Ok(report);
    }

    let mut source = open_source(path)?;
    let file_size = source.file_size_bytes();
    let format_name = source.format().display_name().to_string();
    let main_entry = source.main_entry_name();

    let mut parsed = ParsedBugreport {
        has_fs_snapshot: source.has_fs_snapshot(),
        fs_entry_paths: source.fs_entry_paths().to_vec(),
        ingestion_warnings: source.ingestion_warnings().to_vec(),
        ..Default::default()
    };
    parsed.ingestion_warnings.extend(compile_warnings);

    // 1. Read key FS/ snapshot files if present (bounded reads)
    if source.has_fs_snapshot() {
        on_progress("Inspecting FS/ snapshot", 10);
        for candidate in ["proc/self/mountinfo", "proc/1/mountinfo", "proc/mounts"] {
            if parsed.mounts.is_empty() {
                if let Some(txt) = source.read_fs_file(candidate, 2 * 1024 * 1024)? {
                    let entries = parse_mounts_text(&txt, &format!("FS/{candidate}"));
                    if !entries.is_empty() {
                        parsed.mounts = entries;
                        parsed.mounts_source = MountSource::FsSnapshot;
                    }
                }
            }
        }
        if let Some(cmdline) = source.read_fs_file("proc/cmdline", 64 * 1024)? {
            parse_cmdline(&cmdline, &mut parsed.cmdline_params);
        }
        if let Some(ver) = source.read_fs_file("proc/version", 16 * 1024)? {
            let clean = ver.trim();
            if !clean.is_empty() {
                let short = clean
                    .strip_prefix("Linux version ")
                    .unwrap_or(clean)
                    .split(" (")
                    .next()
                    .unwrap_or(clean)
                    .trim();
                parsed.kernel_version = Some(short.to_string());
                parsed.kernel_version_full = Some(parsers::artifacts::truncate_snippet(clean, 200));
                parsed.kernel_version_loc = Some(detectors::SourceLocation {
                    file: "FS/proc/version".to_string(),
                    line: 1,
                });
            }
        }
    }

    // 2. Single streaming pass over primary text entry
    on_progress("Streaming primary file", 15);
    let mut last_pct: u8 = 15;
    SectionReader::read_all(
        source.as_mut(),
        |section, line_num, line| {
            parsed.ingest_line(&main_entry, line_num, section, line, &compiled_rules)
        },
        |bytes_read, _lines| {
            let pct = if file_size > 0 {
                let ratio = (bytes_read as f64 / (file_size.max(1) as f64)).min(1.0);
                (15.0 + ratio * 65.0) as u8
            } else {
                50
            };
            if pct > last_pct {
                last_pct = pct;
                on_progress("Streaming primary file", pct);
            }
        },
    )?;

    // 3. Stream extra text entries inside archives (configs, logs, json, FS/ files)
    on_progress("Scanning archive files", 82);
    source.stream_extra_text_entries(&mut |entry_name, line_num, line| {
        parsed.ingest_extra_line(entry_name, line_num, line, &compiled_rules);
    })?;

    for w in source.ingestion_warnings() {
        if !parsed.ingestion_warnings.contains(w) {
            parsed.ingestion_warnings.push(w.clone());
        }
    }

    // 4. Identify vendor & run all modular detectors
    on_progress("Evaluating detectors", 88);
    let vendor = parsed.vendor();
    let vendor_profile = VendorProfile::for_vendor(vendor.clone());
    let mut detectors: Vec<DetectorResult> = all_detectors()
        .into_iter()
        .map(|d| d.evaluate(&parsed, &vendor_profile))
        .collect();

    // 5. Append Custom Rules detector card if user supplied any custom rules
    if !compiled_rules.is_empty() {
        let mut custom_status = FindingStatus::Clean;
        let mut custom_evidence = Vec::new();
        for hits in parsed.custom_rule_hits.values() {
            for hit in hits {
                if hit.severity > custom_status {
                    custom_status = hit.severity;
                }
                custom_evidence.push(
                    EvidenceItem::new(
                        format!("Rule: {}", hit.rule_name),
                        hit.snippet.clone(),
                        format!("Matched custom pattern '{}'", hit.pattern),
                    )
                    .with_file_line(&hit.file, hit.line)
                    .with_timestamp(hit.timestamp.as_deref()),
                );
            }
        }
        let summary = if custom_evidence.is_empty() {
            format!(
                "Evaluated {} custom rule(s); no matches found",
                compiled_rules.len()
            )
        } else {
            format!(
                "Matched {} hit(s) across {} custom rule(s)",
                custom_evidence.len(),
                compiled_rules.len()
            )
        };
        detectors.insert(
            0,
            DetectorResult {
                id: "custom_rules".into(),
                title: "Custom Rules & Signatures".into(),
                status: custom_status,
                summary,
                evidence: custom_evidence,
                visibility_limitations:
                    "Custom rules scan all primary text lines and text-based archive entries (.txt, .log, .json, .xml, .cfg, .conf, .prop, etc.) up to 16 MB per extra entry."
                        .into(),
            },
        );
    }

    // 5b. Android Accounts (deduplicated emails, Telegram IDs) + Factory Reset / Boot Count
    {
        let mut acc_evidence: Vec<EvidenceItem> = Vec::new();
        let mut emails: Vec<String> = Vec::new();
        let mut tg_ids: Vec<String> = Vec::new();
        let mut other_accounts: Vec<String> = Vec::new();

        for (acc_type, acc_name) in &parsed.accounts {
            let t_low = acc_type.to_ascii_lowercase();
            if t_low.contains("telegram")
                || t_low.contains("challegram")
                || t_low.contains("nekogram")
                || t_low.contains("ayugram")
                || t_low.contains("ime.android")
            {
                tg_ids.push(format!("{acc_name} ({acc_type})"));
            } else if acc_name.contains('@') || t_low == "com.google" {
                emails.push(acc_name.clone());
            } else {
                other_accounts.push(format!("{acc_name} ({acc_type})"));
            }
        }

        // Earliest user app install time >= 2020-01-01 as first-setup / post-reset estimate
        let mut user_installs: Vec<(String, String, String, u64)> = Vec::new();
        for (pkg, meta) in &parsed.package_meta {
            if !meta.is_data_app {
                continue;
            }
            let p_low = pkg.to_ascii_lowercase();
            if p_low.starts_with("com.android.")
                || p_low.starts_with("com.google.")
                || p_low.starts_with("com.miui.")
                || p_low.starts_with("com.xiaomi.")
                || p_low.starts_with("com.oplus.")
                || p_low.starts_with("com.coloros.")
                || p_low.starts_with("com.samsung.")
                || p_low.starts_with("com.qualcomm.")
                || p_low.starts_with("com.mediatek.")
            {
                continue;
            }
            if let Some(ref ts) = meta.first_install_time {
                if ts.as_str() >= "2020-01-01" {
                    user_installs.push((
                        ts.clone(),
                        pkg.clone(),
                        meta.location.file.clone(),
                        meta.location.line,
                    ));
                }
            }
        }
        user_installs.sort_by(|a, b| b.0.cmp(&a.0)); // newest first

        let earliest_setup = user_installs.last().map(|x| x.0.clone());
        if let Some(ref first_ts) = earliest_setup {
            let boot_info = parsed
                .boot_count
                .map(|n| format!(" · перезагрузок после сброса: {n}"))
                .unwrap_or_default();
            acc_evidence.push(EvidenceItem::new(
                "Сброс / Первый запуск",
                format!("{first_ts}{boot_info}"),
                "Самая ранняя установка пользовательского ПО после сброса/настройки + счётчик boot_count.",
            ));
        } else if let Some(n) = parsed.boot_count {
            acc_evidence.push(EvidenceItem::new(
                "Сброс / Первый запуск",
                format!("Перезагрузок после сброса (boot_count): {n}"),
                "Счётчик загрузок системы после последнего сброса до заводских настроек.",
            ));
        }

        if !emails.is_empty() {
            acc_evidence.push(EvidenceItem::new(
                format!("Почты / Google ({})", emails.len()),
                emails.join(", "),
                "Уникальные почтовые аккаунты из dumpsys account.",
            ));
        }
        if !tg_ids.is_empty() {
            acc_evidence.push(EvidenceItem::new(
                format!("Telegram ({})", tg_ids.len()),
                tg_ids.join(", "),
                "Аккаунты и ID Telegram из dumpsys account.",
            ));
        }
        let total_unique = parsed.accounts.len();
        if total_unique > 0 {
            let extra = if other_accounts.is_empty() {
                String::new()
            } else {
                format!(" · прочие: {}", other_accounts.iter().take(6).cloned().collect::<Vec<_>>().join(", "))
            };
            acc_evidence.push(EvidenceItem::new(
                format!("Всего уникальных аккаунтов: {total_unique}"),
                format!("Почт: {}, Telegram: {}, прочих: {}{extra}", emails.len(), tg_ids.len(), other_accounts.len()),
                "Суммарное количество уникальных аккаунтов на устройстве без повторений.",
            ));
        }

        if !acc_evidence.is_empty() {
            detectors.push(DetectorResult {
                id: "device_accounts".into(),
                title: "Аккаунты, Telegram и первый запуск".into(),
                status: FindingStatus::Clean,
                summary: format!("Уникальных аккаунтов: {total_unique} (почт: {}, Telegram: {})", emails.len(), tg_ids.len()),
                evidence: acc_evidence,
                visibility_limitations: "Извлекается из dumpsys account, settings (boot_count) и firstInstallTime.".into(),
            });
        }

        // Clean recent installs timeline (top 25 newest non-system apps)
        if !user_installs.is_empty() {
            let tl_items: Vec<EvidenceItem> = user_installs
                .into_iter()
                .take(25)
                .map(|(ts, pkg, file, line)| {
                    EvidenceItem::new(
                        format!("Установлено: {pkg}"),
                        format!("firstInstallTime={ts}"),
                        "Стороннее приложение (/data/app/)",
                    )
                    .with_file_line(&file, line)
                    .with_timestamp(Some(&ts))
                })
                .collect();
            detectors.push(DetectorResult {
                id: "android_install_timeline".into(),
                title: "Хронология установок (сторонние APK)".into(),
                status: FindingStatus::Clean,
                summary: format!("Последние {} сторонних установок (системные пакеты отфильтрованы)", tl_items.len()),
                evidence: tl_items,
                visibility_limitations: "Источник: dumpsys package (только /data/app/).".into(),
            });
        }

        // App usage analytics (top 80 apps sorted by total foreground time, with open/close sessions)
        if !parsed.app_usage.is_empty() {
            let mut usage_list: Vec<(&String, &parsers::AppUsageRecord)> = parsed
                .app_usage
                .iter()
                .filter(|(_, r)| r.total_secs > 0 || !r.sessions.is_empty())
                .collect();
            usage_list.sort_by(|a, b| {
                b.1.total_secs
                    .cmp(&a.1.total_secs)
                    .then_with(|| b.1.sessions.len().cmp(&a.1.sessions.len()))
            });
            let total_screen_secs: u64 = usage_list.iter().map(|(_, r)| r.total_secs).sum();
            let usage_items: Vec<EvidenceItem> = usage_list
                .into_iter()
                .take(80)
                .map(|(pkg, rec)| {
                    let dur_human = parsers::format_duration_human(rec.total_secs);
                    let sess_info = if rec.sessions.is_empty() {
                        String::new()
                    } else {
                        format!(" · {} сессий", rec.sessions.len())
                    };
                    let last_info = rec
                        .last_used
                        .as_deref()
                        .map(|t| format!(" · Посл.: {t}"))
                        .unwrap_or_default();

                    let mut details = Vec::new();
                    if let Some(pinfo) = parsed.package_meta.get(pkg) {
                        if let Some(ref fi) = pinfo.first_install_time {
                            details.push(format!("Установлено: {fi}"));
                        }
                    }
                    if let Some(ref lu) = rec.last_used {
                        details.push(format!("Последний запуск: {lu}"));
                    }
                    details.push(format!("Экранное время: {dur_human}"));
                    if !rec.sessions.is_empty() {
                        details.push(format!("Сессии за 24ч ({}):", rec.sessions.len()));
                        for s in rec.sessions.iter().rev().take(25) {
                            let end_short = if s.end.len() >= 19 && s.start.len() >= 10 && s.end[..10] == s.start[..10] {
                                &s.end[11..19]
                            } else {
                                s.end.as_str()
                            };
                            details.push(format!(
                                "• {} → {} ({})",
                                s.start,
                                end_short,
                                parsers::format_duration_human(s.duration_secs)
                            ));
                        }
                    }
                    let short_name = pkg.rsplit('.').next().unwrap_or(pkg);
                    EvidenceItem::new(
                        format!("{short_name}|{pkg}"),
                        format!("{dur_human}{sess_info}{last_info}"),
                        details.join("\n"),
                    )
                    .with_timestamp(rec.last_used.as_deref())
                })
                .collect();

            if !usage_items.is_empty() {
                detectors.push(DetectorResult {
                    id: "app_usage_analytics".into(),
                    title: "Аналитика использования приложений".into(),
                    status: FindingStatus::Clean,
                    summary: format!(
                        "{} активных приложений · Всего экран: {}",
                        usage_items.len(),
                        parsers::format_duration_human(total_screen_secs)
                    ),
                    evidence: usage_items,
                    visibility_limitations: "Источник: DUMP OF SERVICE usagestats (Android).".into(),
                });
            }
        }

        // Device authenticity / anti-burner ("не тот девайс / пустышка") check for full Android dumps
        if parsed.total_lines > 5000 && !parsed.package_meta.is_empty() {
            let mut risk_score: u32 = 0;
            let mut signals: Vec<EvidenceItem> = Vec::new();
            let mut summary_parts: Vec<String> = Vec::new();

            let user_app_count = parsed
                .package_meta
                .values()
                .filter(|m| m.is_data_app)
                .count();
            summary_parts.push(format!("сторонних APK: {user_app_count}"));
            if user_app_count <= 12 {
                risk_score += 25;
                signals.push(EvidenceItem::new(
                    "Мало пользовательских приложений",
                    format!("Установлено всего {user_app_count} сторонних приложений (/data/app/)"),
                    "На основном телефоне обычно 35–150 приложений; малое количество — признак запасного/подставного девайса.",
                ));
            }

            if let (Some(ref first_ts), Some(ref dump_ts)) = (earliest_setup, &parsed.dump_timestamp) {
                if let Some(age_days) = parsers::days_between_dates(first_ts, dump_ts) {
                    summary_parts.push(format!("возраст: {age_days} дн."));
                    if age_days <= 7 {
                        risk_score += 35;
                        signals.push(EvidenceItem::new(
                            "Свежий сброс / настройка устройства",
                            format!("Первый запуск {first_ts} ({age_days} дн. до дампа)"),
                            "Устройство настроено или сброшено до заводских менее 7 дней назад.",
                        ));
                    }
                }
            }

            if let Some(bc) = parsed.boot_count {
                if bc <= 5 {
                    risk_score += 20;
                    signals.push(EvidenceItem::new(
                        "Низкий счётчик перезагрузок (boot_count)",
                        format!("boot_count = {bc}"),
                        "Устройство почти не перезагружалось с момента сброса — признак свежесброшенного или запасного аппарата.",
                    ));
                }
            }

            let active_usage_apps = parsed
                .app_usage
                .values()
                .filter(|r| r.total_secs > 0 || !r.sessions.is_empty())
                .count();
            let total_screen_secs: u64 = parsed.app_usage.values().map(|r| r.total_secs).sum();
            if !parsed.app_usage.is_empty() {
                summary_parts.push(format!(
                    "экран: {}",
                    parsers::format_duration_human(total_screen_secs)
                ));
                if active_usage_apps <= 5 || total_screen_secs < 7200 {
                    risk_score += 25;
                    signals.push(EvidenceItem::new(
                        "Очень низкая экранная активность",
                        format!(
                            "Активных приложений: {active_usage_apps} · Экранное время: {}",
                            parsers::format_duration_human(total_screen_secs)
                        ),
                        "Минимальная история использования в usagestats — возможно, телефон лежит на полке как второй девайс.",
                    ));
                }
            }

            let has_messenger = parsed.installed_packages.iter().any(|p| {
                let l = p.to_ascii_lowercase();
                l.contains("telegram")
                    || l.contains("whatsapp")
                    || l.contains("viber")
                    || l.contains("discord")
                    || l.contains("instagram")
                    || l.contains("vkontakte")
                    || l.contains("musically")
                    || l.contains("tiktok")
            });
            if !has_messenger {
                risk_score += 15;
                signals.push(EvidenceItem::new(
                    "Нет основных мессенджеров / соцсетей",
                    "Не найдены Telegram, WhatsApp, Discord, Instagram, TikTok",
                    "Отсутствие базовых повседневных приложений характерно для «пустышки» или второго девайса.",
                ));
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
                    summary_parts.join(" · ")
                )
            };
            detectors.push(DetectorResult {
                id: "device_authenticity".into(),
                title: "Подлинность устройства (анти-пустышка)".into(),
                status,
                summary,
                evidence: signals,
                visibility_limitations: "Оценка по возрасту сброса, числу сторонних APK, boot_count, usagestats и наличию мессенджеров.".into(),
            });
        }

        // Anti-fake dump integrity check (for ZIP/full bugreports)
        if parsed.total_lines > 5000 {
            let mut missing = Vec::new();
            if !parsed.sections_seen.contains("SYSTEM PROPERTIES") {
                missing.push("SYSTEM PROPERTIES");
            }
            if !parsed.sections_seen.contains("DUMPSYS PACKAGE") {
                missing.push("DUMPSYS PACKAGE");
            }
            if !parsed.sections_seen.contains("PROCESSES") {
                missing.push("PROCESSES");
            }
            if !missing.is_empty() {
                detectors.push(DetectorResult {
                    id: "dump_integrity".into(),
                    title: "Целостность дампа (анти-фейк)".into(),
                    status: FindingStatus::Warning,
                    summary: format!("Отсутствуют ключевые секции: {}", missing.join(", ")),
                    evidence: vec![EvidenceItem::new(
                        "Обрезанный / изменённый дамп",
                        format!("Не найдены секции: {}", missing.join(", ")),
                        "В полноценном Android bugreport эти секции всегда присутствуют; возможно, файл был отредактирован или обрезан.",
                    )],
                    visibility_limitations: "Проверяется наличие базовых секций dumpstate.".into(),
                });
            }
        }
    }

    // 6. Fill fallback dump capture date on snapshot/static findings that don't have a per-line timestamp
    if let Some(ref dump_ts) = parsed.dump_timestamp {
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
        .unwrap_or(FindingStatus::Unsupported);

    let prop_opt = |keys: &[&str]| -> Option<String> {
        for k in keys {
            if let Some(v) = parsed.properties.get(*k) {
                if !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
        None
    };

    let manufacturer = prop_opt(&["ro.product.manufacturer", "ro.product.vendor.manufacturer"])
        .unwrap_or_else(|| "Unknown".into());
    let brand = prop_opt(&["ro.product.brand", "ro.product.vendor.brand"])
        .unwrap_or_else(|| "Unknown".into());
    let model = prop_opt(&["ro.product.model", "ro.product.vendor.model"])
        .unwrap_or_else(|| "Unknown".into());
    let codename = prop_opt(&["ro.product.device", "ro.product.vendor.device"]).unwrap_or_default();
    let build_id = prop_opt(&["ro.build.id"]).unwrap_or_default();

    let market_name = prop_opt(&[
        "ro.product.marketname",
        "ro.product.vendor.marketname",
        "ro.vendor.oplus.market.name",
        "ro.product.odm.marketname",
    ]);
    let device_name = market_name.unwrap_or_else(|| {
        if brand != "Unknown" && !model.to_ascii_lowercase().starts_with(&brand.to_ascii_lowercase()) {
            format!("{brand} {model}")
        } else {
            model.clone()
        }
    });

    let build_model = match (codename.is_empty(), build_id.is_empty()) {
        (false, false) => format!("{model} ({codename}) · {build_id}"),
        (false, true) => format!("{model} ({codename})"),
        (true, false) => format!("{model} · {build_id}"),
        (true, true) => model.clone(),
    };

    let serial = prop_opt(&["ro.serialno", "ro.boot.serialno", "ro.ril.oem.sno"])
        .unwrap_or_else(|| "Unknown".into());

    let firmware = vendor_profile
        .get_prop(&parsed.properties, "os_version_skin")
        .map(|(_, v)| v.to_string())
        .or_else(|| prop_opt(&["ro.build.display.id", "ro.build.version.incremental"]))
        .unwrap_or_else(|| "Unknown".into());

    let kernel = parsed
        .kernel_version
        .clone()
        .unwrap_or_else(|| "Не указано".into());

    let device = DeviceIdentity {
        device_name,
        build_model,
        serial,
        manufacturer,
        brand,
        model,
        android_release: prop_opt(&["ro.build.version.release"]).unwrap_or_else(|| "Unknown".into()),
        sdk_int: prop_opt(&["ro.build.version.sdk"]).unwrap_or_else(|| "Unknown".into()),
        firmware,
        kernel,
        fingerprint: prop_opt(&["ro.build.fingerprint"]).unwrap_or_else(|| "Unknown".into()),
        vendor_profile: vendor.display_name(),
    };

    on_progress("Complete", 100);

    Ok(AnalysisReport {
        input_format: format_name,
        file_size_bytes: file_size,
        total_lines_scanned: parsed.total_lines,
        has_fs_snapshot: parsed.has_fs_snapshot,
        overall_status,
        device,
        ingestion_warnings: parsed.ingestion_warnings,
        detectors,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use tempfile::NamedTempFile;
    use zip::write::SimpleFileOptions;

    fn sample_clean_coloros_text() -> String {
        r#"========================================================
== dumpstate: 2026-12-13 10:00:00
========================================================
Build fingerprint: 'OPPO/CPH2581/OP594DL1:14/UKQ1.230924.001/U.18e4:user/release-keys'

------ SYSTEM PROPERTIES (getprop) ------
[ro.product.manufacturer]: [OPPO]
[ro.product.brand]: [OPPO]
[ro.product.model]: [CPH2581]
[ro.product.model_for_attestation]: [CPH2581]
[ro.build.version.release]: [14]
[ro.build.version.sdk]: [34]
[ro.build.tags]: [release-keys]
[ro.build.type]: [user]
[ro.boot.verifiedbootstate]: [green]
[ro.boot.vbmeta.device_state]: [locked]
[ro.boot.veritymode]: [enforcing]
[ro.oem_unlock_supported]: [1]
[ro.secure]: [1]
[ro.debuggable]: [0]

------ PROCESSES AND THREADS (ps -A -T) ------
u0_a123 1234 1235 1000 100 0 0 S ADB-JDWP Connect
u0_a123 1234 1236 1000 100 0 0 S com.tencent.ig

------ SYSTEM LOG (logcat) ------
12-13 10:00:01.000 1000 1001 I AlarmManager: AlarmManagerService$Injector initialized
12-13 10:00:02.000 1000 1001 I OplusSys: OplusCommonInjector hooked
12-13 10:00:03.000 1000 1001 I Kernel: idle_inject thread active
12-13 10:00:04.000 1000 1001 I AppUI: {"button":"Execute","enabled":true}
"#
        .to_string()
    }

    #[test]
    fn clean_plain_text_without_extension_marks_mounts_unsupported_and_no_false_positives() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(sample_clean_coloros_text().as_bytes()).unwrap();

        let report = analyze_bugreport_file(tmp.path(), |_, _| {}).unwrap();
        assert_eq!(report.input_format, "Plain text bugreport");
        assert!(!report.has_fs_snapshot);

        let mounts = report.detectors.iter().find(|d| d.id == "mounts").unwrap();
        assert_eq!(mounts.status, FindingStatus::Unsupported);

        let bootloader = report.detectors.iter().find(|d| d.id == "bootloader").unwrap();
        assert_eq!(bootloader.status, FindingStatus::Clean);
        assert!(bootloader.evidence.iter().all(|e| e.line_number.is_some()));

        let inj = report.detectors.iter().find(|d| d.id == "injection_overlay").unwrap();
        assert_eq!(inj.status, FindingStatus::Clean);
    }

    #[test]
    fn custom_rules_and_line_window_work_across_zip_entries() {
        let tmp = NamedTempFile::new().unwrap();
        {
            let mut zw = zip::ZipWriter::new(tmp.reopen().unwrap());
            let opts = SimpleFileOptions::default();

            zw.start_file("bugreport-CPH2581-2026.txt", opts).unwrap();
            zw.write_all(sample_clean_coloros_text().as_bytes()).unwrap();

            zw.start_file("configs/aim_profile.json", opts).unwrap();
            zw.write_all(b"{\n  \"mode\": \"stealth\",\n  \"aimbot_fov\": 45\n}\n")
                .unwrap();

            zw.start_file("FS/proc/mounts", opts).unwrap();
            zw.write_all(
                b"oplus_overlay /system/app overlay ro,lowerdir=/my_product/app:/system/app 0 0\n\
                  tmpfs /system/bin tmpfs rw,seclabel 0 0\n",
            )
            .unwrap();
            zw.finish().unwrap();
        }

        let rules = vec![CustomRule {
            id: "r1".into(),
            name: "Aimbot config".into(),
            pattern: "aimbot_fov".into(),
            is_regex: false,
            case_sensitive: false,
            severity: FindingStatus::Danger,
        }];

        let report = analyze_bugreport_file_with_rules(tmp.path(), &rules, |_, _| {}).unwrap();
        let custom = report.detectors.iter().find(|d| d.id == "custom_rules").unwrap();
        assert_eq!(custom.status, FindingStatus::Danger);
        assert_eq!(custom.evidence.len(), 1);
        assert_eq!(custom.evidence[0].source_file.as_deref(), Some("configs/aim_profile.json"));
        assert_eq!(custom.evidence[0].line_number, Some(3));

        // Verify streaming line window reader jumps directly to line 3 of configs/aim_profile.json
        let mut src = open_source(tmp.path()).unwrap();
        let window = src.read_lines_window("configs/aim_profile.json", 3, 2).unwrap();
        assert!(window.iter().any(|(ln, txt)| *ln == 3 && txt.contains("aimbot_fov")));
    }

    #[test]
    fn truncated_corrupted_zip_recovers_partially_without_failing() {
        let tmp = NamedTempFile::new().unwrap();
        let mut raw_zip = Vec::new();
        {
            let cursor = std::io::Cursor::new(&mut raw_zip);
            let mut zw = zip::ZipWriter::new(cursor);
            let opts = SimpleFileOptions::default();
            zw.start_file("bugreport-truncated.txt", opts).unwrap();
            zw.write_all(sample_clean_coloros_text().as_bytes()).unwrap();
            zw.write_all(b"\n------ SYSTEM LOG ------\n12-13 10:02:00 100 100 E su: exec /data/adb/ksu/bin/su\n")
                .unwrap();
            zw.finish().unwrap();
        }
        raw_zip.truncate(raw_zip.len() - 60);
        std::fs::write(tmp.path(), &raw_zip).unwrap();

        let report = analyze_bugreport_file(tmp.path(), |_, _| {}).unwrap();
        assert_eq!(report.input_format, "ZIP archive (partial recovery)");
        let su = report.detectors.iter().find(|d| d.id == "su_binaries").unwrap();
        assert_eq!(su.status, FindingStatus::Danger);
        assert!(su.evidence[0].line_number.is_some());
    }

    #[test]
    fn gzip_text_bugreport_detected_by_magic_bytes() {
        let tmp = NamedTempFile::new().unwrap();
        {
            let mut enc = GzEncoder::new(tmp.reopen().unwrap(), Compression::fast());
            enc.write_all(sample_clean_coloros_text().as_bytes()).unwrap();
            enc.finish().unwrap();
        }
        let report = analyze_bugreport_file(tmp.path(), |_, _| {}).unwrap();
        assert_eq!(report.input_format, "GZIP compressed text");
    }
}
