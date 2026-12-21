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
import dev.meevals.checker.core.evidence.FileLine
import dev.meevals.checker.core.evidence.FindingStatus
import dev.meevals.checker.core.report.AnalysisReport
import dev.meevals.checker.core.report.CustomRulesParser
import dev.meevals.checker.core.report.ReportExporter
import dev.meevals.checker.data.CustomRulesStore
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
import java.util.UUID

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
    val isCurrentReportSaved: Boolean = false,
    val canJumpToSourceFile: Boolean = false,
    val errorMessage: String? = null,
    val selectedFilter: FindingStatus? = null,
    val expandedDetectorIds: Set<String> = emptySet(),
    val builtinSignatures: List<dev.meevals.checker.core.evidence.BuiltinSignature> = emptyList(),
    val customRules: List<CustomRule> = emptyList(),
    val savedChecks: List<AnalysisReport> = emptyList(),
    val lineViewer: LineViewerState? = null,
    val toastMessage: String? = null,
)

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
            val rules = CustomRulesStore(appCtx).load()
            val saved = SavedChecksStore(appCtx).loadAll()
            val builtins = runCatching { BugreportAnalyzerBridge.loadBuiltinSignatures() }.getOrDefault(emptyList())
            _uiState.update {
                it.copy(
                    builtinSignatures = builtins,
                    customRules = rules,
                    savedChecks = saved,
                )
            }
        }
    }

    fun selectTab(tab: AppTab) {
        _uiState.update { it.copy(activeTab = tab) }
    }

    fun clearToast() {
        _uiState.update { it.copy(toastMessage = null) }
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
                val rules = _uiState.value.customRules
                val report = BugreportAnalyzerBridge.analyze(
                    filePath = stagedFile.absolutePath,
                    displayFileName = displayName,
                    customRules = rules,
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
        val current = _uiState.value.report ?: return
        val updated = current.copy(note = note.trim())
        val appCtx = context.applicationContext
        viewModelScope.launch(Dispatchers.IO) {
            val store = SavedChecksStore(appCtx)
            store.save(updated)
            val all = store.loadAll()
            _uiState.update {
                it.copy(
                    report = updated,
                    isCurrentReportSaved = true,
                    savedChecks = all,
                    toastMessage = "Результат сохранён в историю",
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
            _uiState.update { state ->
                state.copy(
                    savedChecks = all,
                    isCurrentReportSaved = if (state.report?.id == reportId) false else state.isCurrentReportSaved,
                )
            }
        }
    }

    fun addCustomRule(
        context: Context,
        name: String,
        pattern: String,
        isRegex: Boolean,
        severity: FindingStatus,
    ) {
        if (pattern.isBlank()) return
        val newRule = CustomRule(
            id = UUID.randomUUID().toString(),
            name = name.trim().ifEmpty { pattern.trim().take(40) },
            pattern = pattern.trim(),
            isRegex = isRegex,
            caseSensitive = false,
            severity = severity,
            enabled = true,
        )
        persistRules(context, _uiState.value.customRules + newRule, "Правило добавлено")
    }

    fun toggleCustomRule(context: Context, ruleId: String) {
        val updated = _uiState.value.customRules.map {
            if (it.id == ruleId) it.copy(enabled = !it.enabled) else it
        }
        persistRules(context, updated, null)
    }

    fun deleteCustomRule(context: Context, ruleId: String) {
        val updated = _uiState.value.customRules.filterNot { it.id == ruleId }
        persistRules(context, updated, null)
    }

    fun importRulesFromUri(context: Context, uri: Uri) {
        val appCtx = context.applicationContext
        viewModelScope.launch(Dispatchers.IO) {
            val imported = runCatching {
                val text = appCtx.contentResolver.openInputStream(uri)
                    ?.bufferedReader()
                    ?.use { it.readText() }
                    .orEmpty()
                CustomRulesParser.parse(text)
            }.getOrDefault(emptyList())

            if (imported.isEmpty()) {
                _uiState.update { it.copy(toastMessage = "Подходящих правил в файле не найдено") }
                return@launch
            }
            val merged = _uiState.value.customRules + imported
            CustomRulesStore(appCtx).save(merged)
            _uiState.update {
                it.copy(
                    customRules = merged,
                    toastMessage = "Импортировано правил: ${imported.size}",
                )
            }
        }
    }

    private fun persistRules(context: Context, rules: List<CustomRule>, toast: String?) {
        val appCtx = context.applicationContext
        viewModelScope.launch(Dispatchers.IO) {
            CustomRulesStore(appCtx).save(rules)
            _uiState.update { it.copy(customRules = rules, toastMessage = toast) }
        }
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

    fun exportReportFile(context: Context, format: ExportFormat): File? {
        val report = _uiState.value.report ?: return null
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
