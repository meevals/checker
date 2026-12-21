use serde::{Deserialize, Serialize};

use crate::detectors::FindingStatus;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub name: String,
    pub pattern: String,
    pub is_regex: bool,
    pub case_sensitive: bool,
    pub severity: FindingStatus,
}

pub struct CompiledRule {
    pub rule: CustomRule,
    pub regex: Option<regex::Regex>,
    pub literal_lower: String,
}

impl CompiledRule {
    pub fn compile(rule: CustomRule) -> Result<Self, String> {
        if rule.pattern.trim().is_empty() {
            return Err(format!("Rule '{}' has an empty pattern", rule.name));
        }
        let regex = if rule.is_regex {
            let pat = if rule.case_sensitive {
                rule.pattern.clone()
            } else {
                format!("(?i){}", rule.pattern)
            };
            Some(regex::Regex::new(&pat).map_err(|e| format!("Invalid regex in '{}': {e}", rule.name))?)
        } else {
            None
        };
        let literal_lower = rule.pattern.to_ascii_lowercase();
        Ok(Self {
            rule,
            regex,
            literal_lower,
        })
    }

    pub fn matches(&self, line: &str) -> bool {
        if let Some(ref re) = self.regex {
            re.is_match(line)
        } else if self.rule.case_sensitive {
            line.contains(&self.rule.pattern)
        } else {
            line.to_ascii_lowercase().contains(&self.literal_lower)
        }
    }
}
