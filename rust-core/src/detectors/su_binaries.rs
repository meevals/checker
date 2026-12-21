use crate::ingestion::VendorProfile;
use crate::parsers::ParsedBugreport;

use super::{Detector, DetectorResult, EvidenceItem, FindingStatus};

pub struct SuBinariesDetector;

impl Detector for SuBinariesDetector {
    fn id(&self) -> &'static str {
        "su_binaries"
    }

    fn title(&self) -> &'static str {
        "SU Binaries & /data/adb Paths"
    }

    fn evaluate(&self, parsed: &ParsedBugreport, _vendor: &VendorProfile) -> DetectorResult {
        let mut evidence = Vec::new();
        let mut status = FindingStatus::Clean;

        for path in &parsed.fs_entry_paths {
            if path.contains("/data/adb/")
                || path.ends_with("/bin/su")
                || path.ends_with("/xbin/su")
                || path.ends_with("/sbin/su")
            {
                status = FindingStatus::Danger;
                evidence.push(
                    EvidenceItem::new(
                        "FS snapshot path",
                        path.clone(),
                        "su binary or /data/adb root data path present in archive FS/ snapshot.",
                    )
                    .with_file_line(path, 1),
                );
            }
        }

        for (path, samples) in &parsed.artifact_hits.su_paths {
            status = FindingStatus::Danger;
            if let Some(m) = samples.first() {
                evidence.push(
                    EvidenceItem::new(
                        format!("Path reference: {path}"),
                        m.snippet.clone(),
                        "Reference to su binary or /data/adb root directory found in input text.",
                    )
                    .with_file_line(&m.file, m.line)
                    .with_timestamp(m.timestamp.as_deref()),
                );
            }
        }

        if status == FindingStatus::Clean && parsed.total_lines == 0 && !parsed.has_fs_snapshot {
            return DetectorResult {
                id: self.id().into(),
                title: self.title().into(),
                status: FindingStatus::Unsupported,
                summary: "No readable text or FS snapshot available".into(),
                evidence: vec![],
                visibility_limitations:
                    "Input contained neither readable text nor FS/ entries.".into(),
            };
        }

        let summary = if status == FindingStatus::Danger {
            format!("Found {} su / /data/adb indicator(s)", evidence.len())
        } else {
            "No su binaries or /data/adb paths observed (weak negative evidence)".into()
        };

        DetectorResult {
            id: self.id().into(),
            title: self.title().into(),
            status,
            summary,
            evidence,
            visibility_limitations:
                "Weak evidence when negative: modern root solutions (KernelSU, APatch, Magisk DenyList/Shamiko) hide /data/adb and su binaries from standard dumpstate output."
                    .into(),
        }
    }
}
