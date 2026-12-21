use crate::ingestion::VendorProfile;
use crate::parsers::ParsedBugreport;

use super::{Detector, DetectorResult, EvidenceItem, FindingStatus};

pub struct BootloaderDetector;

impl Detector for BootloaderDetector {
    fn id(&self) -> &'static str {
        "bootloader"
    }

    fn title(&self) -> &'static str {
        "Bootloader & Verified Boot"
    }

    fn evaluate(&self, parsed: &ParsedBugreport, vendor: &VendorProfile) -> DetectorResult {
        if parsed.properties.is_empty() && parsed.cmdline_params.is_empty() {
            return DetectorResult {
                id: self.id().into(),
                title: self.title().into(),
                status: FindingStatus::Unsupported,
                summary: "No system properties or kernel cmdline found".into(),
                evidence: vec![],
                visibility_limitations:
                    "SYSTEM PROPERTIES section and FS/proc/cmdline were both absent; verified boot state could not be inspected."
                        .into(),
            };
        }

        let mut status = FindingStatus::Clean;
        let mut evidence = Vec::new();
        let mut escalate = |new_status: FindingStatus| {
            if new_status > status {
                status = new_status;
            }
        };

        if let Some(tags) = parsed.properties.get("ro.build.tags") {
            let loc = parsed.property_locations.get("ro.build.tags");
            if tags.contains("test-keys") || tags.contains("dev-keys") {
                escalate(FindingStatus::Danger);
                evidence.push(
                    EvidenceItem::new(
                        "ro.build.tags",
                        tags.clone(),
                        "Non-release signing keys (test-keys/dev-keys) indicate a custom or self-signed ROM build.",
                    )
                    .with_location(loc),
                );
            } else {
                evidence.push(
                    EvidenceItem::new("ro.build.tags", tags.clone(), "Release signing keys observed.")
                        .with_location(loc),
                );
            }
        }

        if let Some(build_type) = parsed.properties.get("ro.build.type") {
            let loc = parsed.property_locations.get("ro.build.type");
            if build_type != "user" {
                escalate(FindingStatus::Danger);
                evidence.push(
                    EvidenceItem::new(
                        "ro.build.type",
                        build_type.clone(),
                        "Non-user build (userdebug/eng) allows elevated debugging and root shells.",
                    )
                    .with_location(loc),
                );
            } else {
                evidence.push(
                    EvidenceItem::new("ro.build.type", build_type.clone(), "Production user build.")
                        .with_location(loc),
                );
            }
        }

        let vb_state = vendor
            .get_prop(&parsed.properties, "verified_boot_state")
            .map(|(k, v)| (k.to_string(), v.to_string(), parsed.property_locations.get(k)))
            .or_else(|| {
                parsed
                    .cmdline_params
                    .get("androidboot.verifiedbootstate")
                    .map(|v| ("cmdline:androidboot.verifiedbootstate".to_string(), v.clone(), None))
            });

        if let Some((key, val, loc)) = vb_state {
            let lower = val.to_ascii_lowercase();
            if lower == "orange"
                || lower == "red"
                || lower == "unlocked"
                || (lower == "0" && key.contains("flash.locked"))
            {
                escalate(FindingStatus::Danger);
                evidence.push(
                    EvidenceItem::new(
                        key,
                        val,
                        "Verified boot state indicates an unlocked bootloader or unverified boot chain.",
                    )
                    .with_location(loc),
                );
            } else if lower == "yellow" {
                escalate(FindingStatus::Warning);
                evidence.push(
                    EvidenceItem::new(
                        key,
                        val,
                        "Yellow verified boot state indicates a custom root of trust / self-signed boot image.",
                    )
                    .with_location(loc),
                );
            } else {
                evidence.push(
                    EvidenceItem::new(key, val, "Locked / green verified boot state.")
                        .with_location(loc),
                );
            }
        }

        let vbmeta_state = vendor
            .get_prop(&parsed.properties, "vbmeta_device_state")
            .map(|(k, v)| (k.to_string(), v.to_string(), parsed.property_locations.get(k)))
            .or_else(|| {
                parsed
                    .cmdline_params
                    .get("androidboot.vbmeta.device_state")
                    .map(|v| ("cmdline:androidboot.vbmeta.device_state".to_string(), v.clone(), None))
            });

        if let Some((key, val, loc)) = vbmeta_state {
            let lower = val.to_ascii_lowercase();
            if lower == "unlocked" || (key.contains("flash.locked") && lower == "0") {
                escalate(FindingStatus::Danger);
                evidence.push(
                    EvidenceItem::new(key, val, "VBMeta reports device state as unlocked.")
                        .with_location(loc),
                );
            } else {
                evidence.push(
                    EvidenceItem::new(key, val, "VBMeta device state is locked.")
                        .with_location(loc),
                );
            }
        }

        let verity = vendor
            .get_prop(&parsed.properties, "verity_mode")
            .map(|(k, v)| (k.to_string(), v.to_string(), parsed.property_locations.get(k)))
            .or_else(|| {
                parsed
                    .cmdline_params
                    .get("androidboot.veritymode")
                    .map(|v| ("cmdline:androidboot.veritymode".to_string(), v.clone(), None))
            });

        if let Some((key, val, loc)) = verity {
            let lower = val.to_ascii_lowercase();
            if lower == "disabled" || lower == "logging" || lower == "eio" {
                escalate(FindingStatus::Warning);
                evidence.push(
                    EvidenceItem::new(
                        key,
                        val,
                        "dm-verity is not in enforcing mode; system partition integrity enforcement is weakened.",
                    )
                    .with_location(loc),
                );
            } else {
                evidence.push(
                    EvidenceItem::new(key, val, "dm-verity enforcing mode reported.")
                        .with_location(loc),
                );
            }
        }

        if let Some((key, val)) = vendor.get_prop(&parsed.properties, "oem_unlock_supported") {
            let loc = parsed.property_locations.get(key);
            evidence.push(
                EvidenceItem::new(
                    key,
                    val,
                    "Informational only: indicates hardware/OEM option support, NOT that the bootloader is unlocked.",
                )
                .with_location(loc),
            );
        }

        let summary = match status {
            FindingStatus::Danger => "Bootloader unlocked or non-production build detected".into(),
            FindingStatus::Warning => "Weakened verified boot / dm-verity state detected".into(),
            _ => "Verified boot properties appear locked and production-signed".into(),
        };

        DetectorResult {
            id: self.id().into(),
            title: self.title().into(),
            status,
            summary,
            evidence,
            visibility_limitations:
                "System properties can be spoofed by kernel/Magisk resetprop hooks. Clean properties alone do not guarantee hardware-locked boot state without Key Attestation."
                    .into(),
        }
    }
}
