use crate::ingestion::VendorProfile;
use crate::parsers::ParsedBugreport;

use super::{Detector, DetectorResult, EvidenceItem, FindingStatus};

pub struct InjectionOverlayDetector;

impl Detector for InjectionOverlayDetector {
    fn id(&self) -> &'static str {
        "injection_overlay"
    }

    fn title(&self) -> &'static str {
        "Injection, Overlays & Accessibility"
    }

    fn evaluate(&self, parsed: &ParsedBugreport, vendor: &VendorProfile) -> DetectorResult {
        let mut status = FindingStatus::Clean;
        let mut evidence = Vec::new();
        let mut escalate = |s: FindingStatus| {
            if s > status {
                status = s;
            }
        };

        for (marker, samples) in &parsed.artifact_hits.cheat_injection {
            escalate(FindingStatus::Danger);
            if let Some(m) = samples.first() {
                evidence.push(
                    EvidenceItem::new(
                        format!("Instrumentation / patcher marker: {marker}"),
                        m.snippet.clone(),
                        "Known dynamic instrumentation, memory editor, or patching framework signature detected.",
                    )
                    .with_file_line(&m.file, m.line)
                    .with_timestamp(m.timestamp.as_deref()),
                );
            }
        }

        for component in &parsed.enabled_accessibility {
            let pkg = component.split('/').next().unwrap_or(component);
            if !vendor.is_trusted_oem_package(pkg) {
                escalate(FindingStatus::Warning);
                evidence.push(
                    EvidenceItem::new(
                        "Third-party Accessibility service",
                        component.clone(),
                        "Enabled non-OEM accessibility service can read screen content and synthesize touch input.",
                    )
                    .with_location(parsed.accessibility_locations.get(component)),
                );
            }
        }

        const SAFE_OVERLAY_APPS: &[&str] = &[
            "com.discord",
            "org.telegram.messenger",
            "org.telegram.messenger.web",
            "com.whatsapp",
            "com.viber.voip",
            "com.vkontakte.android",
            "com.instagram.android",
            "com.zhiliaoapp.musically",
            "com.ss.android.ugc.trill",
            "com.spotify.music",
            "tv.twitch.android.app",
            "com.twitch.android.app",
            "com.yandex.",
            "ru.ozon.",
        ];

        let mut third_party_overlays: Vec<&String> = parsed
            .overlay_packages
            .iter()
            .filter(|pkg| {
                if vendor.is_trusted_oem_package(pkg) {
                    return false;
                }
                if SAFE_OVERLAY_APPS.iter().any(|s| pkg.as_str() == *s || pkg.starts_with(s)) {
                    return false;
                }
                // If we have PackageMeta, skip regular Play Store / OEM Store apps (keep only sideloaded / unknown installer)
                if let Some(meta) = parsed.package_meta.get(*pkg) {
                    if !meta.is_data_app {
                        return false;
                    }
                    if meta.installer == "com.android.vending"
                        || meta.installer.contains("heytap.market")
                        || meta.installer.contains("xiaomi.mipicks")
                        || meta.installer.contains("oplus.sau")
                    {
                        return false;
                    }
                }
                true
            })
            .collect();
        third_party_overlays.sort();

        for pkg in third_party_overlays.iter().take(20) {
            escalate(FindingStatus::Warning);
            let install_ts = parsed
                .package_meta
                .get(*pkg)
                .and_then(|pm| pm.first_install_time.as_deref())
                .map(|t| format!("Установлен: {t}"));
            evidence.push(
                EvidenceItem::new(
                    "Сторонний оверлей (SYSTEM_ALERT_WINDOW)",
                    (*pkg).clone(),
                    "Приложение (установлено вне Play Store) имеет право рисовать поверх экрана.",
                )
                .with_location(parsed.overlay_locations.get(*pkg))
                .with_timestamp(install_ts.as_deref()),
            );
        }

        if status == FindingStatus::Clean && parsed.total_lines == 0 {
            return DetectorResult {
                id: self.id().into(),
                title: self.title().into(),
                status: FindingStatus::Unsupported,
                summary: "No readable text available for injection/overlay scan".into(),
                evidence: vec![],
                visibility_limitations:
                    "No logs, processes, or dumpsys sections were present.".into(),
            };
        }

        let summary = match status {
            FindingStatus::Danger => "Detected instrumentation/patching framework signatures".into(),
            FindingStatus::Warning => format!(
                "Found {} third-party overlay or accessibility risk(s)",
                evidence.len()
            ),
            _ => "No instrumentation frameworks, third-party accessibility services, or suspicious overlays found".into(),
        };

        DetectorResult {
            id: self.id().into(),
            title: self.title().into(),
            status,
            summary,
            evidence,
            visibility_limitations:
                "ADB-JDWP Connect listener threads and stock OEM Injector classes are intentionally excluded to avoid false positives. In-memory modifications leaving no log/dumpsys/package trace cannot be seen offline."
                    .into(),
        }
    }
}
