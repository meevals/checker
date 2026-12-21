use std::collections::BTreeSet;

use once_cell::sync::Lazy;
use regex::Regex;

static ENABLED_ACCESSIBILITY_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)Enabled\s+services\s*:\s*\{([^}]+)\}").expect("valid accessibility regex")
});

static COMPONENT_PKG_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)/[a-zA-Z0-9_.$]+").expect("valid component regex")
});

static APPOPS_PKG_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*Package\s+([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+):").expect("valid appops pkg regex")
});

static CURRENT_APPOPS_PKG: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn parse_accessibility_line(line: &str, enabled_services: &mut BTreeSet<String>) {
    if line.contains("Enabled services:") || line.contains("enabledServices=") {
        if let Some(caps) = ENABLED_ACCESSIBILITY_RE.captures(line) {
            if let Some(inner) = caps.get(1) {
                for m in COMPONENT_PKG_RE.find_iter(inner.as_str()) {
                    enabled_services.insert(m.as_str().to_string());
                }
            }
            return;
        }
        for m in COMPONENT_PKG_RE.find_iter(line) {
            enabled_services.insert(m.as_str().to_string());
        }
    }
}

/// Stateful line parser for `dumpsys appops` to find packages with `SYSTEM_ALERT_WINDOW: allow`.
pub fn parse_appops_line(line: &str, overlay_packages: &mut BTreeSet<String>) {
    if let Some(caps) = APPOPS_PKG_RE.captures(line) {
        if let Some(pkg) = caps.get(1) {
            if let Ok(mut guard) = CURRENT_APPOPS_PKG.lock() {
                *guard = Some(pkg.as_str().to_string());
            }
        }
        return;
    }

    if line.contains("SYSTEM_ALERT_WINDOW") && line.contains("allow") && !line.contains("ignore") && !line.contains("deny") {
        if let Ok(guard) = CURRENT_APPOPS_PKG.lock() {
            if let Some(ref pkg) = *guard {
                overlay_packages.insert(pkg.clone());
            }
        }
    }
}

pub fn reset_parser_state() {
    if let Ok(mut guard) = CURRENT_APPOPS_PKG.lock() {
        *guard = None;
    }
}
