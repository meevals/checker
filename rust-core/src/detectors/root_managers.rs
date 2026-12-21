use crate::ingestion::VendorProfile;
use crate::parsers::ParsedBugreport;

use super::{Detector, DetectorResult, EvidenceItem, FindingStatus};

pub const KNOWN_ROOT_PACKAGES: &[(&str, &str)] = &[
    // Modern root managers
    ("com.topjohnwu.magisk", "Magisk Manager"),
    ("io.github.vvb2060.magisk", "Magisk Alpha"),
    ("io.github.huskydg.magisk", "Kitsune Mask (Magisk Delta)"),
    ("me.weishu.kernelsu", "KernelSU Manager"),
    ("com.rifsxd.ksunext", "KernelSU Next"),
    ("com.kernelsu.next", "KernelSU Next"),
    ("com.twj.wksu", "Wild KernelSU"),
    ("io.github.a13e300.mksu", "MKSU (KernelSU fork)"),
    ("com.sukisu.ultra", "SukiSU Ultra"),
    ("com.sukisu.ultra.magica", "SukiSU Ultra (Magica)"),
    ("com.resukisu.resukisu", "ReSukiSU / BakaSU"),
    ("me.bmax.apatch", "APatch Manager"),
    ("me.bmax.apatch.mod", "APatch Mod"),
    ("io.github.a13e300.ksuwebui", "KSU WebUI Standalone"),
    ("com.dergoogler.mmrl", "MMRL (Менеджер root-модулей Magisk/KSU/APatch)"),
    ("com.shark.kty", "Shark Temp-Root (эксплойт временного root без разблокировки BL)"),
    ("com.ghostlock.app", "GhostLock (Temp-Root / Locked-BL exploit)"),
    // Modern hiding, spoofing & Xposed modules
    ("com.jhc.detach", "Zygisk Detach"),
    ("org.lsposed.manager", "LSPosed Manager"),
    ("org.lsposed.lspatch", "LSPatch (Rootless Xposed APK Patcher)"),
    ("org.lsposed", "LSPosed Framework"),
    ("io.github.lsposed.disableflagsecure", "Disable FLAG_SECURE (LSPosed)"),
    ("io.github.mhmrdd.libxposed.ps.passit", "LibXposed PassIt"),
    ("com.tsng.hidemyapplist", "Hide My Applist (HMA)"),
    ("org.frknkrc44.hma_oss", "Hide My Applist OSS"),
    ("es.chiteroman.bootloaderspoofer", "Bootloader Spoofer"),
    ("ru.blays.bootloaderspoofer", "Bootloader Spoofer (Blays)"),
    ("com.reveny.vbmetafix.service", "VBMeta Fix"),
    ("com.reveny.lunadetector.bypass", "LunaDetector Bypass (LSPosed)"),
    ("com.meowna.keybox", "Keybox / System Props Spoofer"),
    ("top.canyie.settingsfirewall", "Settings Firewall (скрытие приложений)"),
    ("ml.pyshivam.imeimasker", "IMEI Masker / Spoofer"),
    ("io.mesalabs.knoxpatch", "KnoxPatch Spoofer"),
    ("io.github.a13e300.fusefixer", "FuseFixer (StethoX)"),
    ("rikka.sui", "Rikka Sui (root-интерфейс)"),
    ("xzr.hkf", "Horizon Kernel Flasher (скрытие кастомного ядра)"),
];

pub struct RootManagersDetector;

impl Detector for RootManagersDetector {
    fn id(&self) -> &'static str {
        "root_managers"
    }

    fn title(&self) -> &'static str {
        "Root, ядро и модули скрытия"
    }

    fn evaluate(&self, parsed: &ParsedBugreport, _vendor: &VendorProfile) -> DetectorResult {
        let mut evidence = Vec::new();
        let mut has_active_root = false;
        let mut has_manager_only = false;

        // 1. Hard active root runtime evidence (ReZygisk, NeoZygisk, NoHello, Mountify, ksud, /data/adb/modules, SUSFS, TrickyStore)
        for (marker, samples) in &parsed.artifact_hits.active_root_runtime {
            has_active_root = true;
            if let Some(m) = samples.first() {
                evidence.push(
                    EvidenceItem::new(
                        format!("Активный root-артефакт: {marker}"),
                        m.snippet.clone(),
                        "Подтверждённый активный сокет, демон или модуль в /data/adb.",
                    )
                    .with_file_line(&m.file, m.line)
                    .with_timestamp(m.timestamp.as_deref()),
                );
            }
        }

        // 2. Native root libraries (real usage, not unprivileged avc: denied)
        for (lib, samples) in &parsed.artifact_hits.root_libs {
            has_active_root = true;
            if let Some(m) = samples.first() {
                evidence.push(
                    EvidenceItem::new(
                        format!("Нативная root-библиотека: {lib}"),
                        m.snippet.clone(),
                        "Обнаружена нативная библиотека Magisk/KernelSU/APatch/Riru.",
                    )
                    .with_file_line(&m.file, m.line)
                    .with_timestamp(m.timestamp.as_deref()),
                );
            }
        }

        // 3. Installed root manager / hiding packages
        for pkg in &parsed.installed_packages {
            if let Some((_, desc)) = KNOWN_ROOT_PACKAGES
                .iter()
                .find(|(known, _)| pkg == *known || pkg.starts_with("org.lsposed."))
            {
                let is_hiding_or_exploit = pkg.contains("hma")
                    || pkg.contains("hidemyapplist")
                    || pkg.contains("lsposed")
                    || pkg.contains("ghostlock")
                    || pkg.contains("bootloaderspoof")
                    || pkg.contains("vbmetafix")
                    || pkg.contains("keybox")
                    || pkg.contains("lunadetector")
                    || pkg.contains("settingsfirewall");
                if is_hiding_or_exploit {
                    has_active_root = true;
                } else {
                    has_manager_only = true;
                }
                let install_ts = parsed
                    .package_meta
                    .get(pkg)
                    .and_then(|pm| pm.first_install_time.as_deref())
                    .map(|t| format!("Установлен: {t}"));
                evidence.push(
                    EvidenceItem::new(
                        format!("Установлен пакет: {pkg}"),
                        *desc,
                        if is_hiding_or_exploit {
                            "Установлен модуль скрытия, Xposed-фреймворк или temp-root утилита."
                        } else {
                            "Установлен APK root-менеджера (проверь наличие активного рута в runtime)."
                        },
                    )
                    .with_location(parsed.package_locations.get(pkg))
                    .with_timestamp(install_ts.as_deref()),
                );
            }
        }

        // 4. Historical / log references (UsageStats, PackageWatchdog — catches uninstalled managers too!)
        for (pkg, samples) in &parsed.artifact_hits.root_packages_in_logs {
            if !parsed.installed_packages.contains(pkg) {
                has_active_root = true;
                if let Some(m) = samples.first() {
                    evidence.push(
                        EvidenceItem::new(
                            format!("След пакета в системе/логах: {pkg}"),
                            m.snippet.clone(),
                            "Пакет root-менеджера или модуля скрытия зафиксирован в системных логах / UsageStats.",
                        )
                        .with_file_line(&m.file, m.line)
                        .with_timestamp(m.timestamp.as_deref()),
                    );
                }
            }
        }

        // 5. Fake-root / unprivileged probe (e.g. libksud.so getting avc: denied from untrusted_app)
        if !has_active_root {
            for (lib, samples) in &parsed.artifact_hits.fake_root_probes {
                has_manager_only = true;
                if let Some(m) = samples.first() {
                    evidence.push(
                        EvidenceItem::new(
                            format!("Непривилегированная проба ({lib})"),
                            m.snippet.clone(),
                            "Библиотека менеджера получила отказ SELinux (avc: denied в untrusted_app) — признак фейк-рута / APK без реальных прав root.",
                        )
                        .with_file_line(&m.file, m.line)
                        .with_timestamp(m.timestamp.as_deref()),
                    );
                }
            }
        }

        if evidence.is_empty() && parsed.installed_packages.is_empty() && parsed.total_lines == 0 {
            return DetectorResult {
                id: self.id().into(),
                title: self.title().into(),
                status: FindingStatus::Unsupported,
                summary: "Нет данных пакетов или логов".into(),
                evidence: vec![],
                visibility_limitations:
                    "В файле отсутствуют DUMPSYS PACKAGE и системные логи.".into(),
            };
        }

        let (status, summary) = if has_active_root {
            (
                FindingStatus::Danger,
                format!("Подтверждены активные следы root / скрытия ({})", evidence.len()),
            )
        } else if has_manager_only {
            (
                FindingStatus::Warning,
                "Установлен APK менеджера без подтверждённого активного root (возможен фейк-рут)".into(),
            )
        } else {
            (
                FindingStatus::Clean,
                "Активных следов root-менеджеров и модулей скрытия не найдено".into(),
            )
        };

        DetectorResult {
            id: self.id().into(),
            title: self.title().into(),
            status,
            summary,
            evidence,
            visibility_limitations:
                "Перепакованные пакеты с рандомным именем могут не определяться по packageName, но обычно оставляют следы в /data/adb, сокетах и mountinfo."
                    .into(),
        }
    }
}
