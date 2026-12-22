package dev.meevals.checker.core.report

import dev.meevals.checker.core.evidence.CustomRule
import dev.meevals.checker.core.evidence.FindingStatus
import kotlinx.serialization.Serializable

@Serializable
enum class RulePlatform(val label: String) {
    ANDROID("Android"),
    IOS("iOS"),
}

@Serializable
data class DbRuleEntry(
    val id: String,
    val platform: RulePlatform,
    val severity: FindingStatus,
    val category: String,
    val pattern: String,
    val description: String,
    val isRegex: Boolean = false,
    val enabled: Boolean = true,
)

data class ParsedRulesDb(
    val rules: List<DbRuleEntry>,
    val ignorePatterns: List<String>,
)

/**
 * Parses and serializes the unified human-editable `rules_db.txt` format:
 *
 * ```
 * [ANDROID:CRITICAL]
 * pattern | Описание | Категория
 * regex:expr | Описание | Категория
 *
 * [ANDROID:WARNING]
 * ...
 *
 * [IOS:CRITICAL]
 * ...
 *
 * [IOS:WARNING]
 * ...
 *
 * [IGNORE]
 * queriesPackages=
 * ```
 */
object RulesDbParser {

    fun parse(content: String): ParsedRulesDb {
        val rules = mutableListOf<DbRuleEntry>()
        val ignores = mutableListOf<String>()

        var currentPlatform = RulePlatform.ANDROID
        var currentSeverity = FindingStatus.DANGER
        var inIgnore = false
        var lineIndex = 0

        for (rawLine in content.lines()) {
            lineIndex++
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue

            if (line.startsWith("[") && line.endsWith("]")) {
                val section = line.substring(1, line.length - 1).trim().uppercase()
                when (section) {
                    "ANDROID:CRITICAL", "ANDROID:DANGER" -> {
                        inIgnore = false
                        currentPlatform = RulePlatform.ANDROID
                        currentSeverity = FindingStatus.DANGER
                    }
                    "ANDROID:WARNING", "ANDROID:WARN" -> {
                        inIgnore = false
                        currentPlatform = RulePlatform.ANDROID
                        currentSeverity = FindingStatus.WARNING
                    }
                    "IOS:CRITICAL", "IOS:DANGER" -> {
                        inIgnore = false
                        currentPlatform = RulePlatform.IOS
                        currentSeverity = FindingStatus.DANGER
                    }
                    "IOS:WARNING", "IOS:WARN" -> {
                        inIgnore = false
                        currentPlatform = RulePlatform.IOS
                        currentSeverity = FindingStatus.WARNING
                    }
                    "IGNORE", "SKIP", "WHITELIST" -> {
                        inIgnore = true
                    }
                }
                continue
            }

            if (inIgnore) {
                ignores.add(line)
                continue
            }

            // Support both "pattern | description | category" and simple "pattern"
            val parts = line.split("|").map { it.trim() }
            var pat = parts[0]
            var isRegex = false
            var sev = currentSeverity

            if (pat.startsWith("warn:", ignoreCase = true)) {
                sev = FindingStatus.WARNING
                pat = pat.substring(5).trim()
            } else if (pat.startsWith("danger:", ignoreCase = true)) {
                sev = FindingStatus.DANGER
                pat = pat.substring(7).trim()
            }

            if (pat.startsWith("regex:", ignoreCase = true)) {
                isRegex = true
                pat = pat.substring(6).trim()
            }

            if (pat.isEmpty()) continue

            val desc = parts.getOrNull(1)?.takeIf { it.isNotEmpty() } ?: pat
            val cat = parts.getOrNull(2)?.takeIf { it.isNotEmpty() } ?: "Общее"

            rules.add(
                DbRuleEntry(
                    id = "${currentPlatform.name}_${sev.name}_${lineIndex}_${pat.hashCode()}",
                    platform = currentPlatform,
                    severity = sev,
                    category = cat,
                    pattern = pat,
                    description = desc,
                    isRegex = isRegex,
                    enabled = true,
                ),
            )
        }

        return ParsedRulesDb(rules = rules, ignorePatterns = ignores)
    }

    fun toCustomRules(entries: List<DbRuleEntry>, platformFilter: RulePlatform? = null): List<CustomRule> =
        entries
            .filter { it.enabled && (platformFilter == null || it.platform == platformFilter) }
            .map { e ->
                CustomRule(
                    id = e.id,
                    name = "${e.description} [${e.category}]",
                    pattern = e.pattern,
                    isRegex = e.isRegex,
                    caseSensitive = false,
                    severity = e.severity,
                    enabled = true,
                )
            }

    fun appendRuleToText(
        existingText: String,
        platform: RulePlatform,
        severity: FindingStatus,
        pattern: String,
        description: String,
        category: String,
        isRegex: Boolean,
    ): String {
        val header = when {
            platform == RulePlatform.ANDROID && severity == FindingStatus.DANGER -> "[ANDROID:CRITICAL]"
            platform == RulePlatform.ANDROID -> "[ANDROID:WARNING]"
            platform == RulePlatform.IOS && severity == FindingStatus.DANGER -> "[IOS:CRITICAL]"
            else -> "[IOS:WARNING]"
        }
        val cleanPat = if (isRegex) "regex:${pattern.trim()}" else pattern.trim()
        val cleanDesc = description.trim().ifEmpty { pattern.trim() }
        val cleanCat = category.trim().ifEmpty { "Пользовательские" }
        val newLine = "$cleanPat | $cleanDesc | $cleanCat"

        val lines = existingText.lines().toMutableList()
        val idx = lines.indexOfFirst { it.trim().equals(header, ignoreCase = true) }
        return if (idx >= 0) {
            // Insert right after the section header (and any immediate comment lines)
            var insertAt = idx + 1
            while (insertAt < lines.size && lines[insertAt].trim().startsWith("#")) {
                insertAt++
            }
            lines.add(insertAt, newLine)
            lines.joinToString("\n")
        } else {
            buildString {
                append(existingText.trimEnd())
                appendLine()
                appendLine()
                appendLine(header)
                appendLine(newLine)
            }
        }
    }
}
