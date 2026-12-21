use crate::ingestion::VendorProfile;
use crate::parsers::mounts::MountSource;
use crate::parsers::ParsedBugreport;

use super::{Detector, DetectorResult, EvidenceItem, FindingStatus};

const PROTECTED_PREFIXES: &[&str] = &[
    "/system",
    "/vendor",
    "/product",
    "/odm",
    "/system_ext",
];

pub struct MountsDetector;

impl Detector for MountsDetector {
    fn id(&self) -> &'static str {
        "mounts"
    }

    fn title(&self) -> &'static str {
        "Mount & Overlay Anomalies"
    }

    fn evaluate(&self, parsed: &ParsedBugreport, vendor: &VendorProfile) -> DetectorResult {
        if parsed.mounts.is_empty() {
            let reason = if !parsed.has_fs_snapshot {
                "Unsupported: no FS snapshot (FS/proc/mounts or mountinfo unavailable)"
            } else {
                "Unsupported: no mount table found in FS/ snapshot or text"
            };
            return DetectorResult {
                id: self.id().into(),
                title: self.title().into(),
                status: FindingStatus::Unsupported,
                summary: reason.into(),
                evidence: vec![],
                visibility_limitations:
                    "Mount-table analysis requires FS/proc/mounts, FS/proc/self/mountinfo, or an inline MOUNTS section. Missing data is never treated as Clean."
                        .into(),
            };
        }

        let mut evidence = Vec::new();
        let mut status = FindingStatus::Clean;
        let mut oem_allowlisted_count = 0usize;

        for m in &parsed.mounts {
            let fs_lower = m.fs_type.to_ascii_lowercase();
            let is_overlay_or_tmpfs = fs_lower == "overlay" || fs_lower == "tmpfs";
            let is_magisk_or_ksu = m.source.to_ascii_lowercase().contains("magisk")
                || m.source.to_ascii_lowercase().contains("ksu")
                || m.source.to_ascii_lowercase().contains("apatch")
                || m.options.to_ascii_lowercase().contains("/data/adb/");

            if is_magisk_or_ksu {
                status = FindingStatus::Danger;
                evidence.push(
                    EvidenceItem::new(
                        format!("Root mount on {}", m.mount_point),
                        format!("{} {} ({})", m.source, m.fs_type, m.options),
                        "Mount source or options explicitly reference Magisk, KernelSU, APatch, or /data/adb.",
                    )
                    .with_file_line(&m.source_file, m.line_number),
                );
                continue;
            }

            let targets_protected = PROTECTED_PREFIXES
                .iter()
                .any(|p| m.mount_point == *p || m.mount_point.starts_with(&format!("{p}/")));

            if is_overlay_or_tmpfs && targets_protected {
                if vendor.is_legitimate_oem_overlay(&m.source, &m.mount_point, &m.options) {
                    oem_allowlisted_count += 1;
                    continue;
                }

                if status < FindingStatus::Warning {
                    status = FindingStatus::Warning;
                }
                evidence.push(
                    EvidenceItem::new(
                        format!("Unrecognized {} over {}", m.fs_type, m.mount_point),
                        format!("src={} opts={}", m.source, m.options),
                        "Non-allowlisted overlay/tmpfs mount covering a read-only system partition; commonly used for module injection or file hiding.",
                    )
                    .with_file_line(&m.source_file, m.line_number),
                );
            }
        }

        let source_label = match parsed.mounts_source {
            MountSource::FsSnapshot => "FS/ snapshot",
            MountSource::TextSection => "inline text section",
            MountSource::None => "unknown",
        };

        let summary = match status {
            FindingStatus::Danger => format!(
                "Detected {} explicit root mount(s) (source: {source_label})",
                evidence.len()
            ),
            FindingStatus::Warning => format!(
                "Detected {} non-allowlisted overlay/tmpfs mount(s) over system partitions (ignored {oem_allowlisted_count} OEM overlay(s))",
                evidence.len()
            ),
            _ => format!(
                "Inspected {} mounts from {source_label}; no suspicious overlays (allowlisted {oem_allowlisted_count} OEM overlay(s))",
                parsed.mounts.len()
            ),
        };

        DetectorResult {
            id: self.id().into(),
            title: self.title().into(),
            status,
            summary,
            evidence,
            visibility_limitations:
                "Dumpstate mount snapshots reflect dumpstate's mount namespace. Per-process unmount (Zygisk/KernelSU umount) may hide mounts from individual namespaces."
                    .into(),
        }
    }
}
