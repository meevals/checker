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

        let mut third_party_overlays: Vec<&String> = parsed
            .overlay_packages
            .iter()
            .filter(|pkg| !vendor.is_trusted_oem_package(pkg))
            .collect();
        third_party_overlays.sort();

        for pkg in third_party_overlays.iter().take(20) {
            escalate(FindingStatus::Warning);
            evidence.push(
                EvidenceItem::new(
                    "Third-party SYSTEM_ALERT_WINDOW",
                    (*pkg).clone(),
                    "App holds draw-over-other-apps permission.",
                )
                .with_location(parsed.overlay_locations.get(*pkg)),
            );
        }
        if third_party_overlays.len() > 20 {
            evidence.push(EvidenceItem::new(
                "Additional overlay apps",
                format!("+{} more third-party package(s)", third_party_overlays.len() - 20),
                "Truncated list of packages with SYSTEM_ALERT_WINDOW=allow.",
            ));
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
