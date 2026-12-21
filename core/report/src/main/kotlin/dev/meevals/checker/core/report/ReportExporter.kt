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
        val androidStr = formatAndroid(report.device)
        val findings = collectFindings(report)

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
      background: #000000;
      color: #FAFAFA;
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
      border-bottom: 1px solid #1E1E24;
    }
    .status { display: flex; align-items: center; gap: 10px; font-size: 15px; font-weight: 700; }
    .dot { width: 10px; height: 10px; border-radius: 999px; flex-shrink: 0; }
    .dot-sm { width: 7px; height: 7px; border-radius: 999px; flex-shrink: 0; display: inline-block; }
    .file { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #71717A; word-break: break-all; }
    .card {
      background: #0F0F12;
      border: 1px solid #1E1E24;
      border-radius: 16px;
      padding: 16px;
    }
    .passport {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 10px 18px;
      font-size: 13px;
    }
    .kv { line-height: 1.45; }
    .k { color: #71717A; }
    .v { color: #FAFAFA; font-weight: 500; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; word-break: break-word; }
    .findings { display: flex; flex-direction: column; gap: 10px; }
    .finding { display: flex; flex-direction: column; gap: 8px; }
    .finding-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; font-size: 13px; }
    .finding-title { display: flex; align-items: center; gap: 8px; font-weight: 600; color: #FFFFFF; }
    .loc { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; color: #A1A1AA; }
    .code-line {
      background: #16161B;
      border: 1px solid #24242C;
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
      <div class="kv"><span class="k">Серийка:</span> <span class="v mono">${esc(report.device.serial)}</span></div>
      <div class="kv"><span class="k">Модель / Билд:</span> <span class="v mono">${esc(report.device.buildModel)}</span></div>
      <div class="kv"><span class="k">Android:</span> <span class="v">${esc(androidStr)}</span></div>
      <div class="kv"><span class="k">Прошивка:</span> <span class="v">${esc(report.device.firmware)}</span></div>
      <div class="kv"><span class="k">Ядро:</span> <span class="v mono">${esc(report.device.kernel)}</span></div>
      $noteHtml
    </div>

    <div class="findings">
      $findingsHtml
    </div>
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
        val androidStr = formatAndroid(report.device)

        appendLine("${statusHeadline}  |  ${report.fileName}")
        appendLine("────────────────────────────────────────────────────────")
        appendLine("Устройство:     ${report.device.deviceName}")
        appendLine("Серийка:        ${report.device.serial}")
        appendLine("Модель / Билд:  ${report.device.buildModel}")
        appendLine("Android:        $androidStr")
        appendLine("Прошивка:       ${report.device.firmware}")
        appendLine("Ядро:           ${report.device.kernel}")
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

    private fun formatAndroid(device: DeviceIdentity): String {
        val rel = device.androidRelease.ifBlank { "Unknown" }
        val sdk = device.sdkInt.ifBlank { "Unknown" }
        return if (sdk != "Unknown") "Android $rel (SDK $sdk)" else "Android $rel"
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
