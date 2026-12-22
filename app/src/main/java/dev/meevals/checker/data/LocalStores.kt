package dev.meevals.checker.data

import android.content.Context
import dev.meevals.checker.core.evidence.CustomRule
import dev.meevals.checker.core.report.AnalysisReport
import dev.meevals.checker.core.report.CustomRulesParser
import dev.meevals.checker.core.report.ReportExporter
import java.io.File

class RulesDbStore(private val context: Context) {
    private val file = File(context.filesDir, "rules_db.txt")

    fun loadRawText(): String {
        if (!file.isFile || file.length() == 0L) {
            val defaultText = loadBundledDefault()
            file.writeText(defaultText)
            return defaultText
        }
        return runCatching { file.readText() }.getOrElse { loadBundledDefault() }
    }

    fun saveRawText(content: String) {
        file.writeText(content)
    }

    fun resetToDefault(): String {
        val defaultText = loadBundledDefault()
        file.writeText(defaultText)
        return defaultText
    }

    private fun loadBundledDefault(): String = runCatching {
        context.assets.open("rules_db.txt").bufferedReader().use { it.readText() }
    }.getOrDefault("[ANDROID:CRITICAL]\n\n[ANDROID:WARNING]\n\n[IOS:CRITICAL]\n\n[IOS:WARNING]\n\n[IGNORE]\n")
}

class CustomRulesStore(context: Context) {
    private val file = File(context.filesDir, "custom_rules.json")

    fun load(): List<CustomRule> {
        if (!file.isFile) return emptyList()
        return runCatching { CustomRulesParser.parse(file.readText()) }.getOrDefault(emptyList())
    }

    fun save(rules: List<CustomRule>) {
        file.writeText(CustomRulesParser.toJson(rules))
    }
}

class SavedChecksStore(context: Context) {
    private val dir = File(context.filesDir, "saved_checks").apply { mkdirs() }

    fun loadAll(): List<AnalysisReport> {
        val files = dir.listFiles { f -> f.isFile && f.name.endsWith(".json") }.orEmpty()
        return files
            .mapNotNull { f -> runCatching { ReportExporter.fromJson(f.readText()) }.getOrNull() }
            .sortedByDescending { it.timestampMs }
    }

    fun save(report: AnalysisReport) {
        val safeId = report.id.replace(Regex("[^a-zA-Z0-9_-]"), "_")
        File(dir, "$safeId.json").writeText(ReportExporter.toJson(report))
    }

    fun delete(reportId: String) {
        val safeId = reportId.replace(Regex("[^a-zA-Z0-9_-]"), "_")
        File(dir, "$safeId.json").delete()
    }
}
