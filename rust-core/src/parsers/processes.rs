use std::collections::BTreeSet;

/// Extracts process/command names from `ps -A -T` / `PROCESSES AND THREADS` lines.
pub fn parse_process_line(line: &str, process_names: &mut BTreeSet<String>) {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with("USER ") || trimmed.starts_with("PID ") {
        return;
    }
    // Typical `ps -A` / `ps -A -T` has command/process name in the last column
    if let Some(last) = trimmed.split_whitespace().last() {
        if last.len() >= 2 && last.len() <= 128 && process_names.len() < 4096 {
            // Skip normal ADB-JDWP listener threads (noise during debugging)
            if last.eq_ignore_ascii_case("ADB-JDWP")
                || last.contains("JDWP")
                || trimmed.contains("ADB-JDWP Connect")
            {
                return;
            }
            process_names.insert(last.to_string());
        }
    }
}
