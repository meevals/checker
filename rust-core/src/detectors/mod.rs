pub mod bootloader;
pub mod custom_rules;
pub mod injection_overlay;
pub mod interaction_permissions;
pub mod kernel_integrity;
pub mod mounts;
pub mod root_managers;
pub mod su_binaries;
pub mod system_properties;

use serde::{Deserialize, Serialize};

use crate::ingestion::VendorProfile;
use crate::parsers::ParsedBugreport;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FindingStatus {
    Clean,
    Unsupported,
    Warning,
    Danger,
    Error,
}

impl FindingStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingStatus::Clean => "Clean",
            FindingStatus::Unsupported => "Unsupported",
            FindingStatus::Warning => "Warning",
            FindingStatus::Danger => "Danger",
            FindingStatus::Error => "Error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceLocation {
    pub file: String,
    pub line: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub label: String,
    pub observed: String,
    pub rationale: String,
    pub source_file: Option<String>,
    pub line_number: Option<u64>,
    pub timestamp: Option<String>,
}

impl EvidenceItem {
    pub fn new(
        label: impl Into<String>,
        observed: impl Into<String>,
        rationale: impl Into<String>,
    ) -> Self {
        Self {
            label: label.into(),
            observed: observed.into(),
            rationale: rationale.into(),
            source_file: None,
            line_number: None,
            timestamp: None,
        }
    }

    pub fn with_location(mut self, loc: Option<&SourceLocation>) -> Self {
        if let Some(l) = loc {
            self.source_file = Some(l.file.clone());
            self.line_number = Some(l.line);
        }
        self
    }

    pub fn with_file_line(mut self, file: impl Into<String>, line: u64) -> Self {
        self.source_file = Some(file.into());
        self.line_number = Some(line);
        self
    }

    pub fn with_timestamp(mut self, ts: Option<&str>) -> Self {
        if let Some(t) = ts {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                self.timestamp = Some(trimmed.to_string());
            }
        }
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorResult {
    pub id: String,
    pub title: String,
    pub status: FindingStatus,
    pub summary: String,
    pub evidence: Vec<EvidenceItem>,
    pub visibility_limitations: String,
}

pub trait Detector {
    fn id(&self) -> &'static str;
    fn title(&self) -> &'static str;
    fn evaluate(&self, parsed: &ParsedBugreport, vendor: &VendorProfile) -> DetectorResult;
}

pub fn all_detectors() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(bootloader::BootloaderDetector),
        Box::new(kernel_integrity::KernelIntegrityDetector),
        Box::new(root_managers::RootManagersDetector),
        Box::new(su_binaries::SuBinariesDetector),
        Box::new(mounts::MountsDetector),
        Box::new(system_properties::SystemPropertiesDetector),
        Box::new(injection_overlay::InjectionOverlayDetector),
        Box::new(interaction_permissions::InteractionPermissionsDetector),
    ]
}
