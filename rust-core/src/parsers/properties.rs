use std::collections::HashMap;

use once_cell::sync::Lazy;
use regex::Regex;

static PROP_LINE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\[([^\]]+)\]:\s*\[(.*)\]\s*$").expect("valid prop regex"));

pub fn parse_prop_line_kv(line: &str) -> Option<(String, String)> {
    if !line.starts_with('[') {
        return None;
    }
    let caps = PROP_LINE_RE.captures(line)?;
    let k = caps.get(1)?.as_str().trim().to_string();
    let v = caps.get(2)?.as_str().trim().to_string();
    Some((k, v))
}

pub fn parse_header_line(line: &str, props: &mut HashMap<String, String>) {
    if let Some(rest) = line.strip_prefix("Build fingerprint:") {
        let val = rest.trim().trim_matches('\'');
        if !val.is_empty() {
            props
                .entry("ro.build.fingerprint".to_string())
                .or_insert_with(|| val.to_string());
        }
    } else if let Some(rest) = line.strip_prefix("Command line:") {
        parse_cmdline(rest, props);
    }
}

pub fn parse_cmdline(cmdline: &str, out: &mut HashMap<String, String>) {
    for token in cmdline.split_whitespace() {
        if let Some((k, v)) = token.split_once('=') {
            if k.starts_with("androidboot.") {
                out.insert(k.to_string(), v.to_string());
            }
        }
    }
}
