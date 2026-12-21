use once_cell::sync::Lazy;
use regex::Regex;

static PACKAGE_DECL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*Package \[([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)\]").expect("valid pkg regex")
});

pub fn parse_package_name(line: &str) -> Option<String> {
    if !line.contains("Package [") {
        return None;
    }
    PACKAGE_DECL_RE
        .captures(line)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}
