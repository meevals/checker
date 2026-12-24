use std::path::Path;
use std::sync::Arc;

use crate::analyze_bugreport_file_with_rules;
use crate::detectors::custom_rules::CustomRule;
use crate::detectors::FindingStatus;
use crate::ingestion::open_source;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CheckerError {
    #[error("Analysis failed: {reason}")]
    AnalysisFailed { reason: String },
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum FfiFindingStatus {
    Clean,
    Unsupported,
    Warning,
    Danger,
    Error,
}

impl From<FindingStatus> for FfiFindingStatus {
    fn from(s: FindingStatus) -> Self {
        match s {
            FindingStatus::Clean => FfiFindingStatus::Clean,
            FindingStatus::Unsupported => FfiFindingStatus::Unsupported,
            FindingStatus::Warning => FfiFindingStatus::Warning,
            FindingStatus::Danger => FfiFindingStatus::Danger,
            FindingStatus::Error => FfiFindingStatus::Error,
        }
    }
}

impl From<FfiFindingStatus> for FindingStatus {
    fn from(s: FfiFindingStatus) -> Self {
        match s {
            FfiFindingStatus::Clean => FindingStatus::Clean,
            FfiFindingStatus::Unsupported => FindingStatus::Unsupported,
            FfiFindingStatus::Warning => FindingStatus::Warning,
            FfiFindingStatus::Danger => FindingStatus::Danger,
            FfiFindingStatus::Error => FindingStatus::Error,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCustomRule {
    pub id: String,
    pub name: String,
    pub pattern: String,
    pub is_regex: bool,
    pub case_sensitive: bool,
    pub severity: FfiFindingStatus,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiEvidenceItem {
    pub label: String,
    pub observed: String,
    pub rationale: String,
    pub source_file: Option<String>,
    pub line_number: Option<u64>,
    pub timestamp: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiDetectorResult {
    pub id: String,
    pub title: String,
    pub status: FfiFindingStatus,
    pub summary: String,
    pub evidence: Vec<FfiEvidenceItem>,
    pub visibility_limitations: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiDeviceIdentity {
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

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAnalysisReport {
    pub input_format: String,
    pub file_size_bytes: u64,
    pub total_lines_scanned: u64,
    pub has_fs_snapshot: bool,
    pub overall_status: FfiFindingStatus,
    pub device: FfiDeviceIdentity,
    pub ingestion_warnings: Vec<String>,
    pub detectors: Vec<FfiDetectorResult>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiFileLine {
    pub line_number: u64,
    pub text: String,
}

#[uniffi::export(callback_interface)]
pub trait ProgressCallback: Send + Sync {
    fn on_progress(&self, stage: String, percent: u8);
}

#[uniffi::export]
pub fn analyze_bugreport(
    file_path: String,
    custom_rules: Vec<FfiCustomRule>,
    callback: Option<Box<dyn ProgressCallback>>,
) -> Result<FfiAnalysisReport, CheckerError> {
    let cb: Option<Arc<dyn ProgressCallback>> = callback.map(Arc::from);
    let rules: Vec<CustomRule> = custom_rules
        .into_iter()
        .map(|r| CustomRule {
            id: r.id,
            name: r.name,
            pattern: r.pattern,
            is_regex: r.is_regex,
            case_sensitive: r.case_sensitive,
            severity: r.severity.into(),
        })
        .collect();

    let report = analyze_bugreport_file_with_rules(Path::new(&file_path), &rules, |stage, pct| {
        if let Some(ref c) = cb {
            c.on_progress(stage.to_string(), pct);
        }
    })
    .map_err(|e| CheckerError::AnalysisFailed {
        reason: e.to_string(),
    })?;

    Ok(FfiAnalysisReport {
        input_format: report.input_format,
        file_size_bytes: report.file_size_bytes,
        total_lines_scanned: report.total_lines_scanned,
        has_fs_snapshot: report.has_fs_snapshot,
        overall_status: report.overall_status.into(),
        device: FfiDeviceIdentity {
            device_name: report.device.device_name,
            build_model: report.device.build_model,
            serial: report.device.serial,
            manufacturer: report.device.manufacturer,
            brand: report.device.brand,
            model: report.device.model,
            android_release: report.device.android_release,
            sdk_int: report.device.sdk_int,
            firmware: report.device.firmware,
            kernel: report.device.kernel,
            fingerprint: report.device.fingerprint,
            vendor_profile: report.device.vendor_profile,
        },
        ingestion_warnings: report.ingestion_warnings,
        detectors: report
            .detectors
            .into_iter()
            .map(|d| FfiDetectorResult {
                id: d.id,
                title: d.title,
                status: d.status.into(),
                summary: d.summary,
                evidence: d
                    .evidence
                    .into_iter()
                    .map(|e| FfiEvidenceItem {
                        label: e.label,
                        observed: e.observed,
                        rationale: e.rationale,
                        source_file: e.source_file,
                        line_number: e.line_number,
                        timestamp: e.timestamp,
                    })
                    .collect(),
                visibility_limitations: d.visibility_limitations,
            })
            .collect(),
        duration_ms: report.duration_ms,
    })
}

/// Streams a window of lines `[target_line - radius ..= target_line + radius]` from any
/// supported file or archive entry for the jump-to-line viewer.
#[uniffi::export]
pub fn read_file_lines_around(
    file_path: String,
    entry_name: String,
    target_line: u64,
    radius: u64,
) -> Result<Vec<FfiFileLine>, CheckerError> {
    let path = Path::new(&file_path);
    if crate::ios_sysdiag::is_ios_sysdiagnose_tar_gz(path) {
        let lines = crate::ios_sysdiag::read_tar_gz_lines_window(path, &entry_name, target_line, radius)
            .map_err(|e| CheckerError::AnalysisFailed {
                reason: e.to_string(),
            })?;
        return Ok(lines
            .into_iter()
            .map(|(line_number, text)| FfiFileLine { line_number, text })
            .collect());
    }
    let mut source = open_source(path).map_err(|e| CheckerError::AnalysisFailed {
        reason: e.to_string(),
    })?;
    let lines = source
        .read_lines_window(&entry_name, target_line, radius)
        .map_err(|e| CheckerError::AnalysisFailed {
            reason: e.to_string(),
        })?;
    Ok(lines
        .into_iter()
        .map(|(line_number, text)| FfiFileLine { line_number, text })
        .collect())
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiBuiltinSignature {
    pub category: String,
    pub pattern: String,
    pub description: String,
    pub severity: FfiFindingStatus,
}

/// Returns the complete built-in signature database compiled into the Rust engine
/// so users can inspect every built-in rule directly inside the app.
#[uniffi::export]
pub fn get_builtin_signatures() -> Vec<FfiBuiltinSignature> {
    use crate::detectors::interaction_permissions::REMOTE_OR_VIRTUAL_PATTERNS;
    use crate::detectors::root_managers::KNOWN_ROOT_PACKAGES;

    let mut out = Vec::new();

    // 1. Active runtime, kernel & hiding markers
    let runtime_markers: &[(&str, &str)] = &[
        ("/data/adb/rezygisk/*", "Активные сокеты и файлы ReZygisk"),
        ("/data/adb/modules/*", "Установленные модули Magisk / KernelSU / APatch"),
        ("/data/adb/ksud", "Демон KernelSU (ksud)"),
        ("libksud.so / libmagisk*.so / libapd.so / libriru.so / libzn_loader.so", "Нативные root-библиотеки и загрузчик Zygisk-Next (с фильтром фейк-рута)"),
        ("zygiskd / zn-daemon / neozygisk / machikado / unshare_lock_file", "Активный демон Zygisk-Next v1.5.3 / NeoZygisk и его SELinux-тип"),
        ("/data/adb/zygisksu/* / .zn_cleanup.sh", "Служебные файлы Zygisk-Next (znctx, modules_info)"),
        ("org.lsposed.lspd.Main", "Активный процесс LSPosed"),
        ("ksu_susfs / susfs4ksu / KernelSU: susfs", "Ядро с патчем скрытия SUSFS"),
        ("NoHello / Shamiko / Mountify / meta_overlayfs / bindhosts", "Модули скрытия Zygisk и маскировки маунтов"),
        ("TrickyStore / TrickyAddon / TEESimulator / IntegrityBox / YuriKeybox / AutoPIF", "Модули спуфа keybox и Play Integrity"),
        ("BRENE / COPG-VD / kpatch", "Модули скрытия root, загрузчика и KernelPatch"),
        ("Кастомное ядро (-Wild / SukiSU / KSU / -dirty / runner@fv-az)", "Аномалии ядра и нестоковый сборщик в /proc/version"),
    ];
    for (pat, desc) in runtime_markers {
        out.push(FfiBuiltinSignature {
            category: "Runtime и демоны".into(),
            pattern: (*pat).into(),
            description: (*desc).into(),
            severity: FfiFindingStatus::Danger,
        });
    }

    // 2. Cheats, loaders & instrumentation
    let cheat_markers: &[(&str, &str)] = &[
        ("data/data/tv.pluto.android/files", "Скрытый каталог файлов лоадера/чита (Pluto mask)"),
        ("com.hikitoku.aquantium", "Чит / лоадер (Aquantium)"),
        ("com.android.empasisloader", "Чит-лоадер (Empasis Loader)"),
        ("com.wergity.elysiumcrack", "Чит / кряк (Elysium)"),
        ("com.ildar.pidoras", "Чит-пакет"),
        ("com.impulse.loader", "Чит-лоадер (Impulse)"),
        ("com.anarchy.cc", "Чит / лоадер (Anarchy)"),
        ("com.flux.new", "Чит / мод (Flux)"),
        ("polarmods.patcher", "PolarMods Patcher"),
        ("frida-server / frida-gadget / gum-js-loop", "Frida (динамический инжект)"),
        ("com.gameguardian / catch_.me_.if_.you_.can", "GameGuardian (редактор памяти)"),
        ("com.chelpus.lackypatch", "Lucky Patcher"),
    ];
    for (pat, desc) in cheat_markers {
        out.push(FfiBuiltinSignature {
            category: "Читы и лоадеры".into(),
            pattern: (*pat).into(),
            description: (*desc).into(),
            severity: FfiFindingStatus::Danger,
        });
    }

    // 3. Root managers & hiding/spoofing modules
    for (pkg, desc) in KNOWN_ROOT_PACKAGES {
        let is_danger = pkg.contains("hma")
            || pkg.contains("hidemyapplist")
            || pkg.contains("lsposed")
            || pkg.contains("libxposed")
            || pkg.contains("ghostlock")
            || pkg.contains("bootloaderspoof")
            || pkg.contains("zygisk")
            || pkg.contains("vbmetafix")
            || pkg.contains("keybox")
            || pkg.contains("lunadetector")
            || pkg.contains("settingsfirewall")
            || pkg.contains("imeimasker")
            || pkg.contains("knoxpatch")
            || pkg.contains("ksuwebui")
            || pkg.contains("rikka.sui");
        out.push(FfiBuiltinSignature {
            category: "Root и модули".into(),
            pattern: (*pkg).into(),
            description: (*desc).into(),
            severity: if is_danger {
                FfiFindingStatus::Danger
            } else {
                FfiFindingStatus::Warning
            },
        });
    }

    // 4. Software, overlays, remote access & ADB tools
    for (pat, desc) in REMOTE_OR_VIRTUAL_PATTERNS {
        out.push(FfiBuiltinSignature {
            category: "Инструменты и оверлеи".into(),
            pattern: (*pat).into(),
            description: (*desc).into(),
            severity: FfiFindingStatus::Warning,
        });
    }

    out
}
