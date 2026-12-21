package dev.meevals.checker.data

import android.content.Context
import dev.meevals.checker.core.evidence.CustomRule
import dev.meevals.checker.core.report.AnalysisReport
import dev.meevals.checker.core.report.CustomRulesParser
import dev.meevals.checker.core.report.ReportExporter
import java.io.File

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
