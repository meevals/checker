use crate::ingestion::VendorProfile;
use crate::parsers::ParsedBugreport;

use super::{Detector, DetectorResult, EvidenceItem, FindingStatus};

pub const REMOTE_OR_VIRTUAL_PATTERNS: &[(&str, &str)] = &[
    ("rustdesk", "Удалённое управление (RustDesk)"),
    ("teamviewer", "Удалённое управление (TeamViewer)"),
    ("autoclicker", "Автокликер"),
    ("perfectclick", "Автокликер (PerfectClick)"),
    ("io.github.sds100.keymapper", "KeyMapper (макросы / переназначение ввода)"),
    ("crosshair", "Оверлейный прицел поверх игры"),
    ("dualspace", "Виртуальное пространство (DualSpace)"),
    ("vmos", "Виртуальная машина (VMOS)"),
    ("vphonegaga", "Виртуальная машина (VPhoneGaGa)"),
    ("twoyi", "Виртуальная машина (TwoYi)"),
    ("f1vm", "Виртуальная машина (F1VM)"),
    ("x8sandbox", "Виртуальная песочница (X8 Sandbox)"),
    ("shizuku", "Привилегированный ADB-мост (Shizuku)"),
    ("bin.mt.plus", "MT Manager (модификация APK/smali)"),
    ("com.np.manager", "NP Manager (модификация APK/DEX)"),
    ("ru.maximoff.apktool", "APKTool M (декомпиляция APK)"),
    ("com.termux", "Termux (Linux-терминал)"),
    ("flar2.exkernelmanager", "EX Kernel Manager (менеджер ядра)"),
    ("com.github.capntrips.kernelflashe", "Kernel Flasher"),
    ("io.github.a13e300.tools.stethox", "StethoX (инструмент дебага приложений)"),
    ("hyde.android.launcher3", "Hyde Launcher (скрытый лаунчер)"),
    ("me.piebridge.brevent", "Brevent (запуск shell-скриптов)"),
    ("com.draco.ladb", "LADB (локальный ADB)"),
    ("in.sunilpaulmathew.ashell", "aShell (ADB через Shizuku)"),
    ("com.ddm.qute", "Qute (локальный shell/ADB)"),
    ("com.rezone.gvortex", "GVortex (гейм-бустер с ADB)"),
    ("com.pipidistrtop.hzunlocker", "HzUnlocker (анлокер FPS / герцовки)"),
    ("io.github.samolego.canta", "Canta (удаление системных APK через Shizuku)"),
    ("com.netvor.settings.database.editor", "SetEdit (редактор системных настроек)"),
    ("io.github.muntashirakon.setedit", "SetEdit OSS (редактор системных настроек)"),
];

pub struct InteractionPermissionsDetector;

impl Detector for InteractionPermissionsDetector {
    fn id(&self) -> &'static str {
        "interaction_permissions"
    }

    fn title(&self) -> &'static str {
        "Взаимодействие, права и вывод экрана"
    }

    fn evaluate(&self, parsed: &ParsedBugreport, vendor: &VendorProfile) -> DetectorResult {
        let mut status = FindingStatus::Clean;
        let mut evidence = Vec::new();
        let mut escalate = |s: FindingStatus| {
            if s > status {
                status = s;
            }
        };

        // 1. MediaProjection / Active Overlay Window / Localhost Web Cast & Open Ports
        for (marker, samples) in &parsed.artifact_hits.web_cast_and_ports {
            escalate(FindingStatus::Warning);
            if let Some(m) = samples.first() {
                let (label, rationale) = if marker == "PROJECT_MEDIA" {
                    (
                        "Захват экрана (PROJECT_MEDIA)".to_string(),
                        "Приложению выдано право захвата экрана (стрим в браузер / удалённый просмотр / захват кадра).",
                    )
                } else if marker == "ACTIVE_OVERLAY_WINDOW" {
                    (
                        "Активное окно поверх экрана".to_string(),
                        "В dumpsys window зафиксировано активное окно TYPE_APPLICATION_OVERLAY.",
                    )
                } else if marker.contains("hzunlocker") || marker.contains("setedit") || marker.contains("settings.database.editor") {
                    (
                        format!("След удалённого инструмента: {marker}"),
                        "Пакет зафиксирован в журнале безопасности / истории удалений Android.",
                    )
                } else {
                    (
                        format!("Локальный веб-порт / браузер: {marker}"),
                        "Открытый локальный порт или переход в браузер на localhost (возможна веб-панель / радар / Frida).",
                    )
                };
                evidence.push(
                    EvidenceItem::new(label, m.snippet.clone(), rationale)
                        .with_file_line(&m.file, m.line)
                        .with_timestamp(m.timestamp.as_deref()),
                );
            }
        }

        // 2. Sideloaded packages with suspicious permission profiles OR remote/virtual/clicker tools
        for (pkg, meta) in &parsed.package_meta {
            if vendor.is_trusted_oem_package(pkg) {
                continue;
            }
            let pkg_lower = pkg.to_ascii_lowercase();
            let install_ts = meta
                .first_install_time
                .as_deref()
                .map(|t| format!("Установлен: {t}"));

            // Known remote/virtual/clicker/crosshair/mod tools
            if let Some((_, desc)) = REMOTE_OR_VIRTUAL_PATTERNS
                .iter()
                .find(|(pat, _)| pkg_lower.contains(*pat))
            {
                escalate(FindingStatus::Warning);
                evidence.push(
                    EvidenceItem::new(
                        format!("Инструмент / оверлей: {pkg}"),
                        *desc,
                        "Установлен инструмент удалённого управления, автокликер, прицел, виртуалка или модификатор APK.",
                    )
                    .with_location(Some(&meta.location))
                    .with_timestamp(install_ts.as_deref()),
                );
                continue;
            }

            // Dangerous permission profile on sideloaded (non-Play-Store) APKs
            let is_sideloaded = meta.is_data_app
                && !meta.installer.is_empty()
                && meta.installer != "com.android.vending"
                && !meta.installer.contains("xiaomi.mipicks")
                && !meta.installer.contains("heytap.market");

            if is_sideloaded && !meta.dangerous_perms.is_empty() {
                let has_sms_or_admin = meta.dangerous_perms.contains("READ_SMS")
                    || meta.dangerous_perms.contains("RECEIVE_SMS")
                    || meta.dangerous_perms.contains("SEND_SMS")
                    || meta.dangerous_perms.contains("BIND_DEVICE_ADMIN")
                    || meta.dangerous_perms.contains("INJECT_EVENTS");

                let has_overlay_bg = meta.dangerous_perms.contains("SYSTEM_ALERT_WINDOW")
                    && (meta.dangerous_perms.contains("REQUEST_IGNORE_BATTERY_OPTIMIZATIONS")
                        || meta.dangerous_perms.contains("RECEIVE_BOOT_COMPLETED")
                        || meta.dangerous_perms.contains("MANAGE_EXTERNAL_STORAGE"));

                if has_sms_or_admin || has_overlay_bg {
                    escalate(if has_sms_or_admin {
                        FindingStatus::Danger
                    } else {
                        FindingStatus::Warning
                    });
                    let perms_str = meta
                        .dangerous_perms
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ");
                    evidence.push(
                        EvidenceItem::new(
                            format!("Подозрительные права у sideload APK: {pkg}"),
                            perms_str,
                            format!(
                                "Установлено вне Play Store ({}) и запрашивает опасную связку системных прав.",
                                meta.installer
                            ),
                        )
                        .with_location(Some(&meta.location))
                        .with_timestamp(install_ts.as_deref()),
                    );
                }
            }
        }

        if evidence.is_empty() && parsed.total_lines == 0 {
            return DetectorResult {
                id: self.id().into(),
                title: self.title().into(),
                status: FindingStatus::Unsupported,
                summary: "Нет данных для анализа прав и взаимодействия".into(),
                evidence: vec![],
                visibility_limitations:
                    "В файле отсутствуют dumpsys package / window / appops.".into(),
            };
        }

        let summary = match status {
            FindingStatus::Danger => format!("Выявлены критичные профили прав ({})", evidence.len()),
            FindingStatus::Warning => format!("Найдено {} риск(ов) взаимодействия, прав или вывода экрана", evidence.len()),
            _ => "Подозрительных прав, захвата экрана и локальных веб-портов не найдено".into(),
        };

        DetectorResult {
            id: self.id().into(),
            title: self.title().into(),
            status,
            summary,
            evidence,
            visibility_limitations:
                "Анализируются разрешения из dumpsys package/appops, активные окна и открытые порты на момент снятия дампа."
                    .into(),
        }
    }
}
