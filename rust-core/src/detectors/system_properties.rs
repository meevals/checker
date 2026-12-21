use crate::ingestion::VendorProfile;
use crate::parsers::ParsedBugreport;

use super::{Detector, DetectorResult, EvidenceItem, FindingStatus};

pub struct SystemPropertiesDetector;

impl Detector for SystemPropertiesDetector {
    fn id(&self) -> &'static str {
        "system_properties"
    }

    fn title(&self) -> &'static str {
        "System Properties & Spoofing"
    }

    fn evaluate(&self, parsed: &ParsedBugreport, _vendor: &VendorProfile) -> DetectorResult {
        if parsed.properties.is_empty() {
            return DetectorResult {
                id: self.id().into(),
                title: self.title().into(),
                status: FindingStatus::Unsupported,
                summary: "No SYSTEM PROPERTIES section found".into(),
                evidence: vec![],
                visibility_limitations:
                    "SYSTEM PROPERTIES section was absent; cannot inspect ro.secure, ro.debuggable, emulator flags, or attestation property consistency."
                        .into(),
            };
        }

        let mut status = FindingStatus::Clean;
        let mut evidence = Vec::new();
        let mut escalate = |s: FindingStatus| {
            if s > status {
                status = s;
            }
        };

        match parsed.properties.get("ro.secure").map(String::as_str) {
            Some("0") => {
                escalate(FindingStatus::Danger);
                evidence.push(
                    EvidenceItem::new(
                        "ro.secure",
                        "0",
                        "ro.secure=0 disables adbd security restrictions and grants root shell over ADB.",
                    )
                    .with_location(parsed.property_locations.get("ro.secure")),
                );
            }
            None => {
                evidence.push(EvidenceItem::new(
                    "ro.secure",
                    "<absent>",
                    "Atypical: ro.secure not present in property dump (informational on user builds, not proof of tampering).",
                ));
            }
            Some(_) => {}
        }

        match parsed.properties.get("ro.debuggable").map(String::as_str) {
            Some("1") => {
                escalate(FindingStatus::Danger);
                evidence.push(
                    EvidenceItem::new(
                        "ro.debuggable",
                        "1",
                        "ro.debuggable=1 allows attaching debuggers and running as root on any process.",
                    )
                    .with_location(parsed.property_locations.get("ro.debuggable")),
                );
            }
            None => {
                evidence.push(EvidenceItem::new(
                    "ro.debuggable",
                    "<absent>",
                    "Atypical: ro.debuggable absent from dump (informational on user builds, not proof of tampering).",
                ));
            }
            Some(_) => {}
        }

        for key in ["ro.kernel.qemu", "ro.boot.qemu"] {
            if let Some(val) = parsed.properties.get(key) {
                if val == "1" || val.eq_ignore_ascii_case("true") {
                    escalate(FindingStatus::Danger);
                    evidence.push(
                        EvidenceItem::new(
                            key,
                            val.clone(),
                            "QEMU emulator environment detected.",
                        )
                        .with_location(parsed.property_locations.get(key)),
                    );
                }
            }
        }

        if let Some(val) = parsed.properties.get("persist.sys.test_harness") {
            if val == "1" || val.eq_ignore_ascii_case("true") {
                escalate(FindingStatus::Warning);
                evidence.push(
                    EvidenceItem::new(
                        "persist.sys.test_harness",
                        val.clone(),
                        "Android Test Harness mode is enabled.",
                    )
                    .with_location(parsed.property_locations.get("persist.sys.test_harness")),
                );
            }
        }

        const ATTESTATION_PAIRS: &[(&str, &str)] = &[
            ("ro.product.brand", "ro.product.brand_for_attestation"),
            ("ro.product.device", "ro.product.device_for_attestation"),
            ("ro.product.manufacturer", "ro.product.manufacturer_for_attestation"),
            ("ro.product.model", "ro.product.model_for_attestation"),
            ("ro.product.name", "ro.product.name_for_attestation"),
        ];

        for (base_key, att_key) in ATTESTATION_PAIRS {
            if let (Some(base_val), Some(att_val)) = (
                parsed.properties.get(*base_key),
                parsed.properties.get(*att_key),
            ) {
                if !base_val.is_empty() && !att_val.is_empty() && !base_val.eq_ignore_ascii_case(att_val) {
                    escalate(FindingStatus::Warning);
                    evidence.push(
                        EvidenceItem::new(
                            format!("Property mismatch: {base_key} vs {att_key}"),
                            format!("{base_val} != {att_val}"),
                            "Discrepancy between runtime product identity and attestation identity; may indicate fingerprint/device spoofing.",
                        )
                        .with_location(parsed.property_locations.get(*att_key)),
                    );
                }
            }
        }

        let summary = match status {
            FindingStatus::Danger => "Critical system property anomaly (debuggable/insecure/emulator)".into(),
            FindingStatus::Warning => "Suspicious system property or attestation identity mismatch".into(),
            _ => format!("Checked {} system properties; no tampering indicators", parsed.properties.len()),
        };

        DetectorResult {
            id: self.id().into(),
            title: self.title().into(),
            status,
            summary,
            evidence,
            visibility_limitations:
                "getprop values reflect userspace property state at dump time and can be altered by resetprop; some OEMs omit ro.secure/ro.debuggable on stock user builds."
                    .into(),
        }
    }
}
