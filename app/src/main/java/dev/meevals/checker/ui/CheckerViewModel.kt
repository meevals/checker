package dev.meevals.checker.ui

import android.content.Context
import android.net.Uri
import android.os.SystemClock
import android.provider.OpenableColumns
import androidx.compose.runtime.Immutable
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.meevals.checker.core.bridge.BugreportAnalyzerBridge
import dev.meevals.checker.core.evidence.CustomRule
import dev.meevals.checker.core.evidence.EvidenceItem
import dev.meevals.checker.core.evidence.FileLine
import dev.meevals.checker.core.evidence.FindingStatus
import dev.meevals.checker.core.report.AnalysisReport
import dev.meevals.checker.core.report.DbRuleEntry
import dev.meevals.checker.core.report.ReportExporter
import dev.meevals.checker.core.report.RulePlatform
import dev.meevals.checker.core.report.RulesDbParser
import dev.meevals.checker.data.RulesDbStore
import dev.meevals.checker.data.SavedChecksStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream

enum class AppTab { OVERVIEW, LOGS, RULES, HISTORY }

enum class ExportFormat(val ext: String, val mimeType: String) {
    HTML("html", "text/html"),
    TXT("txt", "text/plain"),
    JSON("json", "application/json"),
}

@Immutable
data class LineViewerState(
    val sourceFile: String,
    val targetLine: Long,
    val lines: List<FileLine> = emptyList(),
    val isLoading: Boolean = true,
    val error: String? = null,
)

@Immutable
data class CheckerUiState(
    val activeTab: AppTab = AppTab.OVERVIEW,
    val isAnalyzing: Boolean = false,
    val progressStage: String = "",
    val progressPercent: Int = 0,
    val report: AnalysisReport? = null,
    val dismissedFindingKeys: Set<String> = emptySet(),
    val isCurrentReportSaved: Boolean = false,
    val canJumpToSourceFile: Boolean = false,
    val errorMessage: String? = null,
    val selectedFilter: FindingStatus? = null,
    val expandedDetectorIds: Set<String> = emptySet(),
    val rulesDbText: String = "",
    val dbRules: List<DbRuleEntry> = emptyList(),
    val ignorePatterns: List<String> = emptyList(),
    val scanPlatformFilter: RulePlatform? = null, // null = Auto (Android + iOS)
    val deepUnifiedLogs: Boolean = true,
    val savedChecks: List<AnalysisReport> = emptyList(),
    val miniDbText: String = "",
    val lineViewer: LineViewerState? = null,
    val toastMessage: String? = null,
)

fun findingDismissKey(item: EvidenceItem): String =
    "${item.label}|${item.sourceFile.orEmpty()}|${item.lineNumber ?: -1L}"

class CheckerViewModel : ViewModel() {

    private val _uiState = MutableStateFlow(CheckerUiState())
    val uiState: StateFlow<CheckerUiState> = _uiState.asStateFlow()

    private var initialized = false
    private var activeStagedFile: File? = null

    fun ensureLoaded(context: Context) {
        if (initialized) return
        initialized = true
        val appCtx = context.applicationContext
        viewModelScope.launch(Dispatchers.IO) {
            val rawDb = RulesDbStore(appCtx).loadRawText()
            val parsed = RulesDbParser.parse(rawDb)
            val checksStore = SavedChecksStore(appCtx)
            val saved = checksStore.loadAll()
            val miniDb = checksStore.readMiniDbText()
            _uiState.update {
                it.copy(
                    rulesDbText = rawDb,
                    dbRules = parsed.rules,
                    ignorePatterns = parsed.ignorePatterns,
                    savedChecks = saved,
                    miniDbText = miniDb,
                )
            }
        }
    }

    fun selectTab(tab: AppTab) {
        _uiState.update { it.copy(activeTab = tab) }
    }

    fun selectScanPlatform(platform: RulePlatform?) {
        _uiState.update { it.copy(scanPlatformFilter = platform) }
    }

    fun setDeepUnifiedLogs(enabled: Boolean) {
        _uiState.update { it.copy(deepUnifiedLogs = enabled) }
    }

    fun clearToast() {
        _uiState.update { it.copy(toastMessage = null) }
    }

    fun dismissFinding(key: String) {
        _uiState.update { it.copy(dismissedFindingKeys = it.dismissedFindingKeys + key) }
    }

    fun restoreDismissedFindings() {
        _uiState.update { it.copy(dismissedFindingKeys = emptySet()) }
    }

    fun analyzeUri(context: Context, uri: Uri) {
        if (_uiState.value.isAnalyzing) return

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    activeTab = AppTab.OVERVIEW,
                    isAnalyzing = true,
                    progressStage = "Подготовка потока файла…",
                    progressPercent = 2,
                    errorMessage = null,
                )
            }

            val appContext = context.applicationContext
            activeStagedFile?.delete()
            activeStagedFile = null

            try {
                val displayName = resolveDisplayName(appContext, uri)
                val stagedFile = stageUriToTempFile(appContext, uri)
                activeStagedFile = stagedFile

                var lastUiEmitMs = 0L
                val st = _uiState.value
                val autoPlatform = st.scanPlatformFilter ?: detectPlatformFromFilename(displayName)
                val baseRules = RulesDbParser.toCustomRules(st.dbRules, autoPlatform)
                val activeRules = if (st.deepUnifiedLogs) {
                    baseRules + CustomRule(
                        id = "deep_unified_logs_sentinel",
                        name = "deep_unified_logs",
                        pattern = "__DEEP_UNIFIED_LOGS__",
                        isRegex = false,
                        caseSensitive = true,
                        severity = FindingStatus.CLEAN,
                    )
                } else {
                    baseRules
                }
                val ignores = st.ignorePatterns

                val rawReport = BugreportAnalyzerBridge.analyze(
                    filePath = stagedFile.absolutePath,
                    displayFileName = displayName,
                    customRules = activeRules,
                    onProgress = { stage, percent ->
                        val now = SystemClock.elapsedRealtime()
                        if (percent >= 100 || now - lastUiEmitMs >= 80L) {
                            lastUiEmitMs = now
                            _uiState.update { state ->
                                state.copy(
                                    progressStage = stage,
                                    progressPercent = percent.coerceIn(0, 100),
                                )
                            }
                        }
                    },
                )

                val report = applyIgnoreAndDedupe(rawReport, ignores)

                val autoExpand = report.detectors
                    .filter { it.status == FindingStatus.DANGER || it.status == FindingStatus.WARNING }
                    .map { it.id }
                    .toSet()

                _uiState.update {
                    it.copy(
                        isAnalyzing = false,
                        progressStage = "Готово",
                        progressPercent = 100,
                        report = report,
                        dismissedFindingKeys = emptySet(),
                        isCurrentReportSaved = false,
                        canJumpToSourceFile = true,
                        errorMessage = null,
                        selectedFilter = null,
                        expandedDetectorIds = autoExpand,
                    )
                }
            } catch (e: Throwable) {
                activeStagedFile?.delete()
                activeStagedFile = null
                _uiState.update {
                    it.copy(
                        isAnalyzing = false,
                        canJumpToSourceFile = false,
                        errorMessage = e.message ?: e::class.java.simpleName,
                    )
                }
            }
        }
    }

    private fun detectPlatformFromFilename(name: String): RulePlatform? {
        val low = name.lowercase()
        return when {
            low.endsWith(".ips") || low.endsWith(".plist") || low.endsWith(".ndjson") || low.contains("sysdiagnose") ->
                RulePlatform.IOS
            low.startsWith("bugreport") -> RulePlatform.ANDROID
            else -> null // scan both Android + iOS rules on generic files
        }
    }

    private fun applyIgnoreAndDedupe(report: AnalysisReport, ignores: List<String>): AnalysisReport {
        val seenLines = mutableSetOf<String>()
        val cleanedDetectors = report.detectors.map { det ->
            val filtered = det.evidence.filter { ev ->
                val text = "${ev.label} ${ev.observed}"
                val ignored = ignores.any { ig -> ig.isNotBlank() && text.contains(ig, ignoreCase = true) }
                if (ignored) return@filter false
                val locKey = "${ev.sourceFile.orEmpty()}:${ev.lineNumber ?: -1L}:${ev.observed.take(60)}"
                if (det.id == "custom_rules" && locKey in seenLines) {
                    false
                } else {
                    seenLines.add(locKey)
                    true
                }
            }
            val newStatus = if (filtered.isEmpty() && (det.status == FindingStatus.DANGER || det.status == FindingStatus.WARNING)) {
                FindingStatus.CLEAN
            } else {
                det.status
            }
            det.copy(evidence = filtered, status = newStatus)
        }
        val newOverall = cleanedDetectors.maxByOrNull { it.status.priority }?.status ?: report.overallStatus
        return report.copy(detectors = cleanedDetectors, overallStatus = newOverall)
    }

    fun openLineViewer(sourceFile: String, lineNumber: Long) {
        val staged = activeStagedFile
        if (staged == null || !staged.isFile) {
            _uiState.update {
                it.copy(
                    lineViewer = LineViewerState(
                        sourceFile = sourceFile,
                        targetLine = lineNumber,
                        isLoading = false,
                        error = "Исходный файл сейчас не загружен. Откройте файл повторно для просмотра контекста строк.",
                    ),
                )
            }
            return
        }

        _uiState.update {
            it.copy(
                lineViewer = LineViewerState(
                    sourceFile = sourceFile,
                    targetLine = lineNumber,
                    isLoading = true,
                ),
            )
        }

        viewModelScope.launch {
            try {
                val lines = BugreportAnalyzerBridge.readLinesAround(
                    filePath = staged.absolutePath,
                    entryName = sourceFile,
                    targetLine = lineNumber,
                    radius = 40L,
                )
                _uiState.update { state ->
                    state.copy(
                        lineViewer = state.lineViewer?.copy(
                            lines = lines,
                            isLoading = false,
                            error = if (lines.isEmpty()) "Строки по этому адресу не найдены." else null,
                        ),
                    )
                }
            } catch (e: Throwable) {
                _uiState.update { state ->
                    state.copy(
                        lineViewer = state.lineViewer?.copy(
                            isLoading = false,
                            error = e.message ?: "Не удалось прочитать строки файла",
                        ),
                    )
                }
            }
        }
    }

    fun closeLineViewer() {
        _uiState.update { it.copy(lineViewer = null) }
    }

    fun saveCurrentReport(context: Context, note: String = "") {
        val current = filteredReportForExport() ?: return
        val updated = current.copy(note = note.trim())
        val appCtx = context.applicationContext
        viewModelScope.launch(Dispatchers.IO) {
            val store = SavedChecksStore(appCtx)
            store.save(updated)
            val all = store.loadAll()
            val miniDb = store.readMiniDbText()
            _uiState.update {
                it.copy(
                    report = updated,
                    dismissedFindingKeys = emptySet(),
                    isCurrentReportSaved = true,
                    savedChecks = all,
                    miniDbText = miniDb,
                    toastMessage = "Занесено в мини-БД (checks_db.txt)",
                )
            }
        }
    }

    fun openSavedReport(report: AnalysisReport) {
        val autoExpand = report.detectors
            .filter { it.status == FindingStatus.DANGER || it.status == FindingStatus.WARNING }
            .map { it.id }
            .toSet()
        _uiState.update {
            it.copy(
                activeTab = AppTab.OVERVIEW,
                report = report,
                dismissedFindingKeys = emptySet(),
                isCurrentReportSaved = true,
                canJumpToSourceFile = false,
                selectedFilter = null,
                expandedDetectorIds = autoExpand,
                errorMessage = null,
            )
        }
    }

    fun deleteSavedReport(context: Context, reportId: String) {
        val appCtx = context.applicationContext
        viewModelScope.launch(Dispatchers.IO) {
            val store = SavedChecksStore(appCtx)
            store.delete(reportId)
            val all = store.loadAll()
            val miniDb = store.readMiniDbText()
            _uiState.update { state ->
                state.copy(
                    savedChecks = all,
                    miniDbText = miniDb,
                    isCurrentReportSaved = if (state.report?.id == reportId) false else state.isCurrentReportSaved,
                )
            }
        }
    }

    fun deleteDbRule(context: Context, pattern: String) {
        val target = pattern.trim()
        if (target.isEmpty()) return
        val lines = _uiState.value.rulesDbText.lines()
        val filtered = lines.filterNot { line ->
            val t = line.trim()
            if (t.isEmpty() || t.startsWith("#") || t.startsWith("[")) {
                false
            } else {
                val first = t.split("|").first().trim().removePrefix("regex:").trim()
                first.equals(target, ignoreCase = true)
            }
        }
        saveRulesDbText(context, filtered.joinToString("\n"))
    }

    fun addIgnorePattern(context: Context, pattern: String) {
        val clean = pattern.trim()
        if (clean.isEmpty()) return
        val cur = _uiState.value.rulesDbText
        val updated = if (cur.contains("[IGNORE]")) {
            cur.trimEnd() + "\n" + clean + "\n"
        } else {
            cur.trimEnd() + "\n\n[IGNORE]\n" + clean + "\n"
        }
        saveRulesDbText(context, updated)
    }

    fun exportMiniDbFile(context: Context): File {
        val exportDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val outFile = File(exportDir, "checks_db.txt")
        outFile.writeText(_uiState.value.miniDbText.ifBlank { SavedChecksStore(context.applicationContext).readMiniDbText() })
        return outFile
    }

    fun buildChatSummary(): String? {
        val report = filteredReportForExport() ?: return null
        return ReportExporter.toChatSummary(report)
    }

    fun showToast(message: String) {
        _uiState.update { it.copy(toastMessage = message) }
    }

    fun saveRulesDbText(context: Context, newText: String) {
        val appCtx = context.applicationContext
        viewModelScope.launch(Dispatchers.IO) {
            RulesDbStore(appCtx).saveRawText(newText)
            val parsed = RulesDbParser.parse(newText)
            _uiState.update {
                it.copy(
                    rulesDbText = newText,
                    dbRules = parsed.rules,
                    ignorePatterns = parsed.ignorePatterns,
                    toastMessage = "База .txt сохранена (${parsed.rules.size} правил)",
                )
            }
        }
    }

    fun addDbRule(
        context: Context,
        platform: RulePlatform,
        severity: FindingStatus,
        pattern: String,
        description: String,
        category: String,
        isRegex: Boolean,
    ) {
        if (pattern.isBlank()) return
        val updatedText = RulesDbParser.appendRuleToText(
            existingText = _uiState.value.rulesDbText,
            platform = platform,
            severity = severity,
            pattern = pattern,
            description = description,
            category = category,
            isRegex = isRegex,
        )
        saveRulesDbText(context, updatedText)
    }

    fun importRulesDbFromUri(context: Context, uri: Uri) {
        val appCtx = context.applicationContext
        viewModelScope.launch(Dispatchers.IO) {
            val text = runCatching {
                appCtx.contentResolver.openInputStream(uri)
                    ?.bufferedReader()
                    ?.use { it.readText() }
                    .orEmpty()
            }.getOrDefault("")

            if (text.isBlank()) {
                _uiState.update { it.copy(toastMessage = "Файл пустой или не читается") }
                return@launch
            }
            val parsed = RulesDbParser.parse(text)
            if (parsed.rules.isEmpty() && parsed.ignorePatterns.isEmpty()) {
                _uiState.update { it.copy(toastMessage = "Подходящих правил в файле не найдено") }
                return@launch
            }
            RulesDbStore(appCtx).saveRawText(text)
            _uiState.update {
                it.copy(
                    rulesDbText = text,
                    dbRules = parsed.rules,
                    ignorePatterns = parsed.ignorePatterns,
                    toastMessage = "Загружена база: ${parsed.rules.size} правил",
                )
            }
        }
    }

    fun resetRulesDbToDefault(context: Context) {
        val appCtx = context.applicationContext
        viewModelScope.launch(Dispatchers.IO) {
            val raw = RulesDbStore(appCtx).resetToDefault()
            val parsed = RulesDbParser.parse(raw)
            _uiState.update {
                it.copy(
                    rulesDbText = raw,
                    dbRules = parsed.rules,
                    ignorePatterns = parsed.ignorePatterns,
                    toastMessage = "База сброшена к стандартной (${parsed.rules.size} правил)",
                )
            }
        }
    }

    fun exportRulesDbFile(context: Context): File {
        val exportDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val outFile = File(exportDir, "rules_db.txt")
        outFile.writeText(_uiState.value.rulesDbText)
        return outFile
    }

    fun selectFilter(status: FindingStatus?) {
        _uiState.update { it.copy(selectedFilter = status) }
    }

    fun toggleDetectorExpanded(id: String) {
        _uiState.update { state ->
            val next = if (id in state.expandedDetectorIds) {
                state.expandedDetectorIds - id
            } else {
                state.expandedDetectorIds + id
            }
            state.copy(expandedDetectorIds = next)
        }
    }

    private fun filteredReportForExport(): AnalysisReport? {
        val report = _uiState.value.report ?: return null
        val dismissed = _uiState.value.dismissedFindingKeys
        if (dismissed.isEmpty()) return report
        val nextDetectors = report.detectors.map { det ->
            val kept = det.evidence.filterNot { findingDismissKey(it) in dismissed }
            val nextStatus = if (kept.isEmpty() && (det.status == FindingStatus.DANGER || det.status == FindingStatus.WARNING)) {
                FindingStatus.CLEAN
            } else {
                det.status
            }
            det.copy(evidence = kept, status = nextStatus)
        }
        val nextOverall = nextDetectors.maxByOrNull { it.status.priority }?.status ?: FindingStatus.CLEAN
        return report.copy(detectors = nextDetectors, overallStatus = nextOverall)
    }

    fun exportReportFile(context: Context, format: ExportFormat): File? {
        val report = filteredReportForExport() ?: return null
        val exportDir = File(context.cacheDir, "exports").apply { mkdirs() }
        val safeBase = report.fileName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val outFile = File(exportDir, "report_${safeBase}.${format.ext}")
        val content = when (format) {
            ExportFormat.HTML -> ReportExporter.toHtml(report)
            ExportFormat.TXT -> ReportExporter.toPlainText(report)
            ExportFormat.JSON -> ReportExporter.toJson(report)
        }
        outFile.writeText(content)
        return outFile
    }

    override fun onCleared() {
        super.onCleared()
        activeStagedFile?.delete()
        activeStagedFile = null
    }

    private fun resolveDisplayName(context: Context, uri: Uri): String {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) {
                        return cursor.getString(idx) ?: "input_file"
                    }
                }
            }
        return uri.lastPathSegment ?: "input_file"
    }

    private suspend fun stageUriToTempFile(context: Context, uri: Uri): File =
        withContext(Dispatchers.IO) {
            val outFile = File.createTempFile("checker_in_", ".bin", context.cacheDir)
            context.contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(outFile).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        output.write(buffer, 0, read)
                    }
                }
            } ?: error("Не удалось открыть выбранный файл")
            outFile
        }
}
