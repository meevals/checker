package dev.meevals.checker.core.report

import dev.meevals.checker.core.evidence.CustomRule
import dev.meevals.checker.core.evidence.DetectorResult
import dev.meevals.checker.core.evidence.DeviceIdentity
import dev.meevals.checker.core.evidence.FindingStatus
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.UUID

@Serializable
data class AnalysisReport(
    val id: String = UUID.randomUUID().toString(),
    val timestampMs: Long = System.currentTimeMillis(),
    val note: String = "",
    val fileName: String,
    val inputFormat: String,
    val fileSizeBytes: Long,
    val totalLinesScanned: Long,
    val hasFsSnapshot: Boolean,
    val overallStatus: FindingStatus,
    val device: DeviceIdentity,
    val ingestionWarnings: List<String>,
    val detectors: List<DetectorResult>,
    val durationMs: Long,
)

object ReportExporter {
    private val prettyJson = Json {
        prettyPrint = true
        encodeDefaults = true
        ignoreUnknownKeys = true
    }

    private data class ReportFinding(
        val status: FindingStatus,
        val title: String,
        val location: String,
        val timestamp: String,
        val line: String,
        val reason: String,
    )

    fun toJson(report: AnalysisReport): String = prettyJson.encodeToString(report)

    fun fromJson(json: String): AnalysisReport = prettyJson.decodeFromString(json)

    /**
     * Standalone monochrome black-and-white HTML report.
     * Matches [toPlainText] 1:1 in structure and fields.
     */
    fun toHtml(report: AnalysisReport): String {
        val statusDot = statusDotColor(report.overallStatus)
        val statusHeadline = statusHeadline(report)
        val osLabel = osFieldLabel(report.device)
        val osValue = formatOs(report.device)
        val dumpTime = extractDumpTime(report)
        val checkTime = formatNowTime(report.timestampMs)
        val findings = collectFindings(report)
        val isUnknownSerial = isUnknownSerial(report.device.serial)

        val findingsHtml = if (findings.isEmpty()) {
            """
            <div class="card empty">
              Находок не обнаружено.
            </div>
            """.trimIndent()
        } else {
            findings.mapIndexed { idx, f ->
                val badgeColor = statusDotColor(f.status)
                val metaParts = listOfNotNull(
                    f.timestamp.takeIf { it.isNotBlank() },
                    f.location.takeIf { it.isNotBlank() },
                )
                val metaHtml = if (metaParts.isNotEmpty()) {
                    """<span class="loc">${esc(metaParts.joinToString(" · "))}</span>"""
                } else {
                    ""
                }
                """
                <div class="card finding">
                  <div class="finding-head">
                    <div class="finding-title">
                      <span class="dot-sm" style="background:$badgeColor"></span>
                      <span>${idx + 1}. ${esc(f.title)}</span>
                    </div>
                    $metaHtml
                  </div>
                  <div class="code-line">${esc(f.line)}</div>
                  <div class="reason">${esc(f.reason)}</div>
                </div>
                """.trimIndent()
            }.joinToString("\n")
        }

        val noteHtml = if (report.note.isNotBlank()) {
            """<div class="kv"><span class="k">Заметка:</span> <span class="v">${esc(report.note)}</span></div>"""
        } else {
            ""
        }
        val dumpHtml = if (dumpTime.isNotBlank()) {
            """<div class="kv"><span class="k">Дамп снят:</span> <span class="v mono">${esc(dumpTime)}</span></div>"""
        } else {
            ""
        }
        val isIos = isIosDevice(report.device)
        val firmwareHtml = if (!isIos) {
            """<div class="kv"><span class="k">Прошивка:</span> <span class="v">${esc(report.device.firmware)}</span></div>"""
        } else {
            ""
        }
        val accountsItems = collectAccountsSummary(report)
        val accountsHtml = if (accountsItems.isNotEmpty()) {
            val rows = accountsItems.joinToString("\n") { (k, v) ->
                """<div class="kv"><span class="k">${esc(k)}:</span> <span class="v mono">${esc(v)}</span></div>"""
            }
            """
            <div class="card passport">
              $rows
            </div>
            """.trimIndent()
        } else {
            ""
        }
        val serialClass = if (isUnknownSerial) "v mono warn" else "v mono"

        return """
<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Отчёт проверки — ${esc(report.fileName)}</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 20px 14px 36px;
      background: #0F0F11;
      color: #F4F4F5;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      -webkit-font-smoothing: antialiased;
    }
    .wrap { max-width: 780px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px; }
    .header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding-bottom: 14px;
      border-bottom: 1px solid #27272C;
    }
    .status { display: flex; align-items: center; gap: 10px; font-size: 15px; font-weight: 700; }
    .dot { width: 10px; height: 10px; border-radius: 999px; flex-shrink: 0; }
    .dot-sm { width: 7px; height: 7px; border-radius: 999px; flex-shrink: 0; display: inline-block; }
    .file { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #9CA3AF; word-break: break-all; }
    .card {
      background: #1D1D21;
      border-radius: 22px;
      padding: 16px;
    }
    .passport {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 10px 18px;
      font-size: 13px;
    }
    .kv { line-height: 1.45; }
    .k { color: #A1A1AA; }
    .v { color: #F4F4F5; font-weight: 500; }
    .warn { color: #FFDFA0; background: #47330B; padding: 1px 7px; border-radius: 999px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; word-break: break-word; }
    .findings { display: flex; flex-direction: column; gap: 10px; }
    .finding { display: flex; flex-direction: column; gap: 8px; }
    .finding-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; font-size: 13px; }
    .finding-title { display: flex; align-items: center; gap: 8px; font-weight: 600; color: #FFFFFF; }
    .loc { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; color: #A1A1AA; }
    .code-line {
      background: #141417;
      border-left: 3px solid #EF4444;
      border-radius: 10px;
      padding: 9px 12px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      color: #E4E4E7;
      word-break: break-all;
      white-space: pre-wrap;
    }
    .reason { font-size: 12.5px; color: #A1A1AA; line-height: 1.45; }
    .empty { text-align: center; color: #A1A1AA; font-size: 13px; padding: 24px 16px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div class="status">
        <span class="dot" style="background:$statusDot"></span>
        <span>${esc(statusHeadline)}</span>
      </div>
      <span class="file">${esc(report.fileName)}</span>
    </div>

    <div class="card passport">
      <div class="kv"><span class="k">Устройство:</span> <span class="v">${esc(report.device.deviceName)}</span></div>
      <div class="kv"><span class="k">Серийка:</span> <span class="$serialClass">${esc(displaySerial(report.device.serial))}</span></div>
      <div class="kv"><span class="k">Модель / Билд:</span> <span class="v mono">${esc(report.device.buildModel)}</span></div>
      <div class="kv"><span class="k">$osLabel:</span> <span class="v">${esc(osValue)}</span></div>
      $firmwareHtml
      <div class="kv"><span class="k">Ядро:</span> <span class="v mono">${esc(report.device.kernel)}</span></div>
      $dumpHtml
      <div class="kv"><span class="k">Проверено:</span> <span class="v mono">${esc(checkTime)}</span></div>
      $noteHtml
    </div>

    <div class="findings">
      $findingsHtml
    </div>

    $accountsHtml
  </div>
</body>
</html>
        """.trimIndent()
    }

    /**
     * Plain-text report matching [toHtml] 1:1 in structure, header fields, and numbered findings.
     */
    fun toPlainText(report: AnalysisReport): String = buildString {
        val findings = collectFindings(report)
        val statusHeadline = statusHeadline(report)
        val osLabel = osFieldLabel(report.device)
        val osValue = formatOs(report.device)
        val dumpTime = extractDumpTime(report)
        val checkTime = formatNowTime(report.timestampMs)
        val isIos = isIosDevice(report.device)

        appendLine("$statusHeadline  |  ${report.fileName}")
        appendLine("────────────────────────────────────────────────────────")
        appendLine("Устройство:     ${report.device.deviceName}")
        appendLine("Серийка:        ${displaySerial(report.device.serial)}")
        appendLine("Модель / Билд:  ${report.device.buildModel}")
        appendLine("${(osLabel + ":").padEnd(15)} $osValue")
        if (!isIos) {
            appendLine("Прошивка:       ${report.device.firmware}")
        }
        appendLine("Ядро:           ${report.device.kernel}")
        if (dumpTime.isNotBlank()) {
            appendLine("Дамп снят:      $dumpTime")
        }
        appendLine("Проверено:      $checkTime")
        if (report.note.isNotBlank()) {
            appendLine("Заметка:        ${report.note}")
        }
        appendLine("────────────────────────────────────────────────────────")

        if (findings.isEmpty()) {
            appendLine()
            appendLine("Находок не обнаружено.")
        } else {
            findings.forEachIndexed { idx, f ->
                appendLine()
                val locSuffix = if (f.location.isNotBlank()) "  (${f.location})" else ""
                appendLine("${idx + 1}. ${f.title}$locSuffix")
                if (f.timestamp.isNotBlank()) {
                    appendLine("   Дата:    ${f.timestamp}")
                }
                appendLine("   Строка:  ${f.line}")
                appendLine("   Причина: ${f.reason}")
            }
        }

        val accountsItems = collectAccountsSummary(report)
        if (accountsItems.isNotEmpty()) {
            appendLine()
            appendLine("────────────────────────────────────────────────────────")
            accountsItems.forEach { (k, v) ->
                appendLine("$k: $v")
            }
        }
    }

    fun isIosDevice(device: DeviceIdentity): Boolean =
        device.vendorProfile.contains("iOS", ignoreCase = true) ||
            device.androidRelease.startsWith("iOS") ||
            device.androidRelease.startsWith("iPadOS")

    fun collectAccountsSummary(report: AnalysisReport): List<Pair<String, String>> {
        val det = report.detectors.firstOrNull { it.id == "device_accounts" } ?: return emptyList()
        return det.evidence.map { it.label to it.observed }
    }

    /**
     * Compact 1-tap verdict block for pasting into chat (no nickname, no bloat).
     */
    fun toChatSummary(report: AnalysisReport): String = buildString {
        val findings = collectFindings(report)
        val dumpTime = extractDumpTime(report)
        val resetRow = collectAccountsSummary(report)
            .firstOrNull { (k, _) -> k.contains("Сброс", ignoreCase = true) || k.contains("Первый", ignoreCase = true) }
            ?.second
            .orEmpty()
        appendLine("Устройство: ${report.device.deviceName}")
        appendLine("${osFieldLabel(report.device)}: ${formatOs(report.device)}")
        appendLine("Серийный: ${displaySerial(report.device.serial)}")
        if (dumpTime.isNotBlank()) appendLine("Дамп: $dumpTime")
        if (resetRow.isNotBlank()) appendLine("Сброс: $resetRow")
        if (report.note.isNotBlank()) appendLine("Заметка: ${report.note.trim()}")
        val verdictTag = when {
            findings.isEmpty() -> "CLEAN"
            report.overallStatus == FindingStatus.DANGER -> "DANGER (${findings.size})"
            report.overallStatus == FindingStatus.WARNING -> "WARNING (${findings.size})"
            else -> "${report.overallStatus.name} (${findings.size})"
        }
        appendLine("Вердикт: $verdictTag")
        if (findings.isNotEmpty()) {
            val uniqueNames = findings
                .map { it.title.removePrefix("Rule: ").trim() }
                .distinct()
                .take(15)
            append("Найдено: ${uniqueNames.joinToString(", ")}")
        }
    }.trimEnd()

    /**
     * Compact single-line entry for `checks_db.txt`:
     * `Дата | Серийка | Устройство (ОС) | Статус | Найдено [| Заметка]`
     */
    fun toMiniDbLine(report: AnalysisReport): String {
        val findings = collectFindings(report)
        val dateStr = formatNowTime(report.timestampMs)
        val serial = displaySerial(report.device.serial).replace("|", "/")
        val dev = "${report.device.deviceName} (${formatOs(report.device)})".replace("|", "/")
        val status = when (report.overallStatus) {
            FindingStatus.DANGER -> "CRITICAL"
            FindingStatus.WARNING -> "WARNING"
            FindingStatus.CLEAN -> "CLEAN"
            FindingStatus.UNSUPPORTED -> "PARTIAL"
            FindingStatus.ERROR -> "ERROR"
        }
        val summary = if (findings.isEmpty()) {
            "Чисто"
        } else {
            findings.take(8).joinToString(", ") { f ->
                f.title.removePrefix("Rule: ").replace("|", "/").take(42)
            }
        }
        val notePart = report.note.trim().replace("|", "/").replace("\n", " ")
        return if (notePart.isNotEmpty()) {
            "$dateStr | $serial | $dev | $status | $summary | Заметка: $notePart"
        } else {
            "$dateStr | $serial | $dev | $status | $summary"
        }
    }

    fun extractDumpTime(report: AnalysisReport): String {
        if (report.device.vendorProfile.contains("iOS", ignoreCase = true) && report.device.fingerprint.isNotBlank()) {
            return report.device.fingerprint
        }
        for (d in report.detectors) {
            for (e in d.evidence) {
                val ts = e.timestamp ?: continue
                if (ts.startsWith("Дамп: ")) {
                    return ts.removePrefix("Дамп: ").trim()
                }
            }
        }
        return ""
    }

    fun isUnknownSerial(serial: String): Boolean {
        val t = serial.trim()
        return t.isEmpty() || t.equals("Unknown", ignoreCase = true) || t.equals("Не указан", ignoreCase = true)
    }

    fun displaySerial(serial: String): String = if (isUnknownSerial(serial)) "Unknown" else serial.trim()

    fun formatOs(device: DeviceIdentity): String {
        val rel = device.androidRelease.ifBlank { "Unknown" }
        val sdk = device.sdkInt.ifBlank { "Unknown" }
        if (device.vendorProfile.contains("iOS", ignoreCase = true) || rel.startsWith("iOS") || rel.startsWith("iPadOS")) {
            return if (sdk != "Unknown" && sdk.isNotBlank()) "$rel ($sdk)" else rel
        }
        return if (sdk != "Unknown") "Android $rel (SDK $sdk)" else "Android $rel"
    }

    private fun osFieldLabel(device: DeviceIdentity): String =
        if (device.vendorProfile.contains("iOS", ignoreCase = true) || device.androidRelease.startsWith("iOS") || device.androidRelease.startsWith("iPadOS")) {
            "Система"
        } else {
            "Android"
        }

    private fun formatNowTime(timestampMs: Long): String {
        val fmt = java.text.SimpleDateFormat("dd.MM.yyyy HH:mm", java.util.Locale.getDefault())
        return fmt.format(java.util.Date(timestampMs))
    }

    private fun collectFindings(report: AnalysisReport): List<ReportFinding> {
        val out = mutableListOf<ReportFinding>()
        val sortedDetectors = report.detectors
            .filter { it.status == FindingStatus.DANGER || it.status == FindingStatus.WARNING || it.status == FindingStatus.ERROR }
            .sortedByDescending { it.status.priority }

        for (d in sortedDetectors) {
            if (d.evidence.isEmpty()) {
                out.add(
                    ReportFinding(
                        status = d.status,
                        title = d.title,
                        location = "",
                        timestamp = "",
                        line = d.summary,
                        reason = d.summary,
                    ),
                )
            } else {
                for (e in d.evidence) {
                    val src = e.sourceFile
                    val loc = when {
                        src != null && e.lineNumber != null -> "$src:${e.lineNumber}"
                        src != null -> src
                        else -> ""
                    }
                    out.add(
                        ReportFinding(
                            status = d.status,
                            title = e.label,
                            location = loc,
                            timestamp = e.timestamp.orEmpty(),
                            line = e.observed,
                            reason = e.rationale,
                        ),
                    )
                }
            }
        }
        return out
    }

    private fun statusHeadline(report: AnalysisReport): String {
        val findings = collectFindings(report)
        return when (report.overallStatus) {
            FindingStatus.DANGER -> "Критические находки (${findings.size})"
            FindingStatus.WARNING -> "Предупреждения (${findings.size})"
            FindingStatus.CLEAN -> "Чисто"
            FindingStatus.UNSUPPORTED -> "Частичная проверка"
            FindingStatus.ERROR -> "Ошибка анализа"
        }
    }

    private fun statusDotColor(status: FindingStatus): String = when (status) {
        FindingStatus.DANGER, FindingStatus.ERROR -> "#EF4444"
        FindingStatus.WARNING -> "#F59E0B"
        FindingStatus.CLEAN -> "#22C55E"
        FindingStatus.UNSUPPORTED -> "#71717A"
    }

    private fun esc(s: String): String = s
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
}

/**
 * Parses user-supplied rule lists from either:
 * 1. JSON array of [CustomRule]
 * 2. Plain text (one pattern per line; `#` comments ignored; optional prefixes `warn:`, `danger:`, `regex:`)
 */
object CustomRulesParser {
    private val json = Json {
        prettyPrint = true
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    fun toJson(rules: List<CustomRule>): String = json.encodeToString(rules)

    fun parse(content: String): List<CustomRule> {
        val trimmed = content.trim()
        if (trimmed.isEmpty()) return emptyList()

        if (trimmed.startsWith("[")) {
            runCatching {
                return json.decodeFromString<List<CustomRule>>(trimmed)
            }
        }

        val result = mutableListOf<CustomRule>()
        for (rawLine in trimmed.lines()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue

            var severity = FindingStatus.DANGER
            var isRegex = false
            var body = line

            if (body.startsWith("warn:", ignoreCase = true)) {
                severity = FindingStatus.WARNING
                body = body.substring(5).trim()
            } else if (body.startsWith("danger:", ignoreCase = true)) {
                severity = FindingStatus.DANGER
                body = body.substring(7).trim()
            }

            if (body.startsWith("regex:", ignoreCase = true)) {
                isRegex = true
                body = body.substring(6).trim()
            }

            if (body.isNotEmpty()) {
                result.add(
                    CustomRule(
                        id = UUID.randomUUID().toString(),
                        name = body.take(40),
                        pattern = body,
                        isRegex = isRegex,
                        caseSensitive = false,
                        severity = severity,
                        enabled = true,
                    ),
                )
            }
        }
        return result
    }
}
