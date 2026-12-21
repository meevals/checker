use once_cell::sync::Lazy;
use regex::Regex;

use super::source::{BugreportSource, IngestionError};

static SECTION_HEADER_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^------\s+([A-Za-z0-9][A-Za-z0-9 _/().:-]*?)\s*-{4,}\s*$")
        .expect("valid section header regex")
});

static DUMPSYS_SERVICE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^DUMP OF SERVICE\s+(?:CRITICAL\s+|HIGH\s+)?([A-Za-z0-9_.-]+):")
        .expect("valid dumpsys service regex")
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SectionKind {
    Header,
    SystemProperties,
    ProcessesAndThreads,
    Mounts,
    SystemLog,
    EventLog,
    KernelLog,
    DumpsysPackage,
    DumpsysAccessibility,
    DumpsysAppOps,
    DumpsysWindow,
    DumpsysActivity,
    DumpsysOther(String),
    Other(String),
}

impl SectionKind {
    pub fn classify(header_title: &str) -> Self {
        let upper = header_title.to_ascii_uppercase();
        if upper.starts_with("SYSTEM PROPERTIES") || upper.contains("GETPROP") {
            SectionKind::SystemProperties
        } else if upper.starts_with("PROCESSES AND THREADS") || upper == "PROCESSES" {
            SectionKind::ProcessesAndThreads
        } else if upper.contains("MOUNT") && !upper.contains("DUMPSYS") {
            SectionKind::Mounts
        } else if upper.starts_with("SYSTEM LOG") || upper.starts_with("MAIN LOG") {
            SectionKind::SystemLog
        } else if upper.starts_with("EVENT LOG") {
            SectionKind::EventLog
        } else if upper.starts_with("KERNEL LOG") || upper.starts_with("LAST KMSG") {
            SectionKind::KernelLog
        } else if upper.starts_with("DUMPSYS PACKAGE") {
            SectionKind::DumpsysPackage
        } else if upper.starts_with("DUMPSYS ACCESSIBILITY") {
            SectionKind::DumpsysAccessibility
        } else if upper.starts_with("DUMPSYS APPOPS") {
            SectionKind::DumpsysAppOps
        } else if upper.starts_with("DUMPSYS WINDOW") {
            SectionKind::DumpsysWindow
        } else if upper.starts_with("DUMPSYS ACTIVITY") {
            SectionKind::DumpsysActivity
        } else if upper.starts_with("DUMPSYS") {
            SectionKind::DumpsysOther(header_title.to_string())
        } else {
            SectionKind::Other(header_title.to_string())
        }
    }

    pub fn from_dumpsys_service(service: &str) -> Self {
        match service.to_ascii_lowercase().as_str() {
            "package" => SectionKind::DumpsysPackage,
            "accessibility" => SectionKind::DumpsysAccessibility,
            "appops" => SectionKind::DumpsysAppOps,
            "window" => SectionKind::DumpsysWindow,
            "activity" => SectionKind::DumpsysActivity,
            other => SectionKind::DumpsysOther(other.to_string()),
        }
    }
}

/// Streams a `BugreportSource` once, classifying sections by stable regex headers
/// and passing exact `(section, line_number, line)` to the consumer.
pub struct SectionReader;

impl SectionReader {
    pub fn read_all<F, P>(
        source: &mut dyn BugreportSource,
        mut on_line: F,
        mut on_progress: P,
    ) -> Result<u64, IngestionError>
    where
        F: FnMut(&SectionKind, u64, &str),
        P: FnMut(u64, u64),
    {
        let mut current_section = SectionKind::Header;

        source.stream_main_text(&mut |line, line_num, bytes_read| {
            if line.starts_with("------ ") {
                if let Some(caps) = SECTION_HEADER_RE.captures(line) {
                    let raw_title = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                    let title = raw_title
                        .split('(')
                        .next()
                        .unwrap_or(raw_title)
                        .trim();
                    current_section = SectionKind::classify(title);
                    if line_num % 4096 == 0 {
                        on_progress(bytes_read, line_num);
                    }
                    return;
                }
            } else if line.starts_with("DUMP OF SERVICE ") {
                if let Some(caps) = DUMPSYS_SERVICE_RE.captures(line) {
                    if let Some(svc) = caps.get(1) {
                        current_section = SectionKind::from_dumpsys_service(svc.as_str());
                        return;
                    }
                }
            }

            on_line(&current_section, line_num, line);

            if line_num % 4096 == 0 {
                on_progress(bytes_read, line_num);
            }
        })
    }
}
