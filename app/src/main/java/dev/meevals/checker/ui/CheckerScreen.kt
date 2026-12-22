package dev.meevals.checker.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Bookmark
import androidx.compose.material.icons.filled.BookmarkBorder
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.IosShare
import androidx.compose.material.icons.filled.ListAlt
import androidx.compose.material.icons.filled.Rule
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import dev.meevals.checker.core.evidence.DetectorResult
import dev.meevals.checker.core.evidence.EvidenceItem
import dev.meevals.checker.core.evidence.FindingStatus
import dev.meevals.checker.core.report.AnalysisReport
import dev.meevals.checker.core.report.DbRuleEntry
import dev.meevals.checker.core.report.RulePlatform
import dev.meevals.checker.ui.theme.MonoPalette
import dev.meevals.checker.ui.theme.StatusColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CheckerScreen(
    state: CheckerUiState,
    onSelectTab: (AppTab) -> Unit,
    onSelectScanPlatform: (RulePlatform?) -> Unit,
    onPickFile: () -> Unit,
    onImportRulesTxt: () -> Unit,
    onExportRulesTxt: () -> Unit,
    onSaveRulesTxt: (String) -> Unit,
    onResetRulesTxt: () -> Unit,
    onAddDbRule: (RulePlatform, FindingStatus, String, String, String, Boolean) -> Unit,
    onSelectFilter: (FindingStatus?) -> Unit,
    onToggleDetector: (String) -> Unit,
    onDismissFinding: (String) -> Unit,
    onRestoreDismissed: () -> Unit,
    onJumpToLine: (String, Long) -> Unit,
    onCloseLineViewer: () -> Unit,
    onSaveReport: (String) -> Unit,
    onOpenSavedReport: (AnalysisReport) -> Unit,
    onDeleteSavedReport: (String) -> Unit,
    onExport: (ExportFormat) -> Unit,
    onClearToast: () -> Unit,
) {
    val snackbarHostState = remember { SnackbarHostState() }
    var showSaveDialog by remember { mutableStateOf(false) }
    var showExportSheet by remember { mutableStateOf(false) }

    LaunchedEffect(state.toastMessage) {
        val msg = state.toastMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            onClearToast()
        }
    }

    Scaffold(
        containerColor = MonoPalette.Black,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MonoPalette.Black,
                    titleContentColor = MonoPalette.TextPrimary,
                    actionIconContentColor = MonoPalette.TextPrimary,
                ),
                title = {
                    Column {
                        Text(
                            text = "meevals.cc",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold,
                            color = MonoPalette.White,
                        )
                        Text(
                            text = when (state.activeTab) {
                                AppTab.OVERVIEW -> "Обзор проверки"
                                AppTab.LOGS -> "Структурированные логи"
                                AppTab.RULES -> "База правил (.txt)"
                                AppTab.HISTORY -> "История проверок"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MonoPalette.TextMuted,
                        )
                    }
                },
                actions = {
                    if ((state.activeTab == AppTab.OVERVIEW || state.activeTab == AppTab.LOGS) &&
                        state.report != null && !state.isAnalyzing
                    ) {
                        IconButton(onClick = { showExportSheet = true }) {
                            Icon(Icons.Default.IosShare, contentDescription = "Экспорт и сохранение")
                        }
                        IconButton(onClick = onPickFile) {
                            Icon(Icons.Default.FolderOpen, contentDescription = "Открыть другой файл")
                        }
                    }
                },
            )
        },
        bottomBar = {
            Column {
                HorizontalDivider(color = MonoPalette.Border, thickness = 1.dp)
                NavigationBar(
                    containerColor = MonoPalette.Black,
                    tonalElevation = 0.dp,
                ) {
                    val navColors = NavigationBarItemDefaults.colors(
                        selectedIconColor = MonoPalette.Black,
                        selectedTextColor = MonoPalette.White,
                        indicatorColor = MonoPalette.White,
                        unselectedIconColor = MonoPalette.TextMuted,
                        unselectedTextColor = MonoPalette.TextMuted,
                    )
                    NavigationBarItem(
                        selected = state.activeTab == AppTab.OVERVIEW,
                        onClick = { onSelectTab(AppTab.OVERVIEW) },
                        icon = { Icon(Icons.Default.Dashboard, contentDescription = "Обзор") },
                        label = { Text("Обзор", maxLines = 1) },
                        colors = navColors,
                    )
                    NavigationBarItem(
                        selected = state.activeTab == AppTab.LOGS,
                        onClick = { onSelectTab(AppTab.LOGS) },
                        icon = { Icon(Icons.Default.ListAlt, contentDescription = "Логи") },
                        label = { Text("Логи", maxLines = 1) },
                        colors = navColors,
                    )
                    NavigationBarItem(
                        selected = state.activeTab == AppTab.RULES,
                        onClick = { onSelectTab(AppTab.RULES) },
                        icon = { Icon(Icons.Default.Rule, contentDescription = "База") },
                        label = {
                            val total = state.dbRules.size
                            Text(if (total > 0) "База ($total)" else "База", maxLines = 1)
                        },
                        colors = navColors,
                    )
                    NavigationBarItem(
                        selected = state.activeTab == AppTab.HISTORY,
                        onClick = { onSelectTab(AppTab.HISTORY) },
                        icon = { Icon(Icons.Default.History, contentDescription = "История") },
                        label = {
                            val n = state.savedChecks.size
                            Text(if (n > 0) "История ($n)" else "История", maxLines = 1)
                        },
                        colors = navColors,
                    )
                }
            }
        },
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(MonoPalette.Black)
                .padding(innerPadding),
        ) {
            when (state.activeTab) {
                AppTab.OVERVIEW -> {
                    when {
                        state.isAnalyzing -> LiveScanOverlay(
                            stage = state.progressStage,
                            percent = state.progressPercent,
                        )
                        state.errorMessage != null && state.report == null -> ErrorEmptyState(
                            message = state.errorMessage,
                            onPickFile = onPickFile,
                        )
                        state.report == null -> WelcomeEmptyState(
                            activeRulesCount = state.dbRules.size,
                            selectedPlatform = state.scanPlatformFilter,
                            onSelectPlatform = onSelectScanPlatform,
                            onPickFile = onPickFile,
                            onOpenRules = { onSelectTab(AppTab.RULES) },
                        )
                        else -> OverviewTab(
                            report = state.report,
                            dismissedKeys = state.dismissedFindingKeys,
                            isSaved = state.isCurrentReportSaved,
                            canJumpToSource = state.canJumpToSourceFile,
                            onDismissFinding = onDismissFinding,
                            onRestoreDismissed = onRestoreDismissed,
                            onJumpToLine = onJumpToLine,
                            onOpenAllLogs = { onSelectTab(AppTab.LOGS) },
                            onOpenExport = { showExportSheet = true },
                            onSaveClick = { showSaveDialog = true },
                        )
                    }
                }

                AppTab.LOGS -> {
                    when {
                        state.isAnalyzing -> LiveScanOverlay(
                            stage = state.progressStage,
                            percent = state.progressPercent,
                        )
                        state.report == null -> LogsEmptyState(
                            onGoOverview = { onSelectTab(AppTab.OVERVIEW) },
                        )
                        else -> LogsTab(
                            report = state.report,
                            canJumpToSource = state.canJumpToSourceFile,
                            selectedFilter = state.selectedFilter,
                            expandedIds = state.expandedDetectorIds,
                            onSelectFilter = onSelectFilter,
                            onToggleDetector = onToggleDetector,
                            onJumpToLine = onJumpToLine,
                        )
                    }
                }

                AppTab.RULES -> RulesTab(
                    rawDbText = state.rulesDbText,
                    dbRules = state.dbRules,
                    ignoreCount = state.ignorePatterns.size,
                    onImportTxt = onImportRulesTxt,
                    onExportTxt = onExportRulesTxt,
                    onSaveRawTxt = onSaveRulesTxt,
                    onResetDefault = onResetRulesTxt,
                    onAddRule = onAddDbRule,
                )

                AppTab.HISTORY -> HistoryTab(
                    savedChecks = state.savedChecks,
                    onOpen = onOpenSavedReport,
                    onDelete = onDeleteSavedReport,
                )
            }
        }
    }

    if (showExportSheet && state.report != null) {
        ExportBottomSheet(
            isSaved = state.isCurrentReportSaved,
            onDismiss = { showExportSheet = false },
            onSaveToHistory = {
                showExportSheet = false
                showSaveDialog = true
            },
            onExport = { fmt ->
                showExportSheet = false
                onExport(fmt)
            },
        )
    }

    if (showSaveDialog && state.report != null) {
        SaveReportDialog(
            initialNote = state.report.note,
            onDismiss = { showSaveDialog = false },
            onConfirm = { note ->
                showSaveDialog = false
                onSaveReport(note)
            },
        )
    }

    state.lineViewer?.let { viewer ->
        LineViewerDialog(
            state = viewer,
            onDismiss = onCloseLineViewer,
        )
    }
}

@Composable
private fun MonoCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    content: @Composable () -> Unit,
) {
    val shape = RoundedCornerShape(16.dp)
    val base = modifier
        .fillMaxWidth()
        .clip(shape)
        .background(MonoPalette.Card)
        .border(1.dp, MonoPalette.Border, shape)
    Box(
        modifier = if (onClick != null) base.clickable(onClick = onClick) else base,
    ) {
        content()
    }
}

@Composable
private fun StatusDot(color: Color, sizeDp: Int = 9) {
    Box(
        modifier = Modifier
            .size(sizeDp.dp)
            .clip(CircleShape)
            .background(color),
    )
}

@Composable
private fun WelcomeEmptyState(
    activeRulesCount: Int,
    selectedPlatform: RulePlatform?,
    onSelectPlatform: (RulePlatform?) -> Unit,
    onPickFile: () -> Unit,
    onOpenRules: () -> Unit,
) {
    val chipColors = FilterChipDefaults.filterChipColors(
        selectedContainerColor = MonoPalette.White,
        selectedLabelColor = MonoPalette.Black,
        containerColor = MonoPalette.CardElevated,
        labelColor = MonoPalette.TextSecondary,
    )
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        MonoCard {
            Column(
                modifier = Modifier.padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(
                    modifier = Modifier
                        .size(56.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(MonoPalette.CardElevated)
                        .border(1.dp, MonoPalette.BorderSubtle, RoundedCornerShape(16.dp)),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Default.FolderOpen,
                        contentDescription = null,
                        modifier = Modifier.size(28.dp),
                        tint = MonoPalette.White,
                    )
                }
                Spacer(Modifier.height(16.dp))
                Text(
                    text = "Анализ файлов и архивов",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = MonoPalette.White,
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = "Android багрепорты (.zip, вложенные архивы), iOS логи (sysdiagnose, .ips, .plist, .ndjson) и любые текстовые файлы (.txt, .log, .json).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MonoPalette.TextSecondary,
                )
                Spacer(Modifier.height(14.dp))
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    FilterChip(
                        selected = selectedPlatform == null,
                        onClick = { onSelectPlatform(null) },
                        label = { Text("Авто") },
                        colors = chipColors,
                        modifier = Modifier.weight(1f),
                    )
                    FilterChip(
                        selected = selectedPlatform == RulePlatform.ANDROID,
                        onClick = { onSelectPlatform(RulePlatform.ANDROID) },
                        label = { Text("Android") },
                        colors = chipColors,
                        modifier = Modifier.weight(1f),
                    )
                    FilterChip(
                        selected = selectedPlatform == RulePlatform.IOS,
                        onClick = { onSelectPlatform(RulePlatform.IOS) },
                        label = { Text("iOS") },
                        colors = chipColors,
                        modifier = Modifier.weight(1f),
                    )
                }
                Spacer(Modifier.height(16.dp))
                Button(
                    onClick = onPickFile,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MonoPalette.White,
                        contentColor = MonoPalette.Black,
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                ) {
                    Icon(Icons.Default.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Выбрать файл", fontWeight = FontWeight.SemiBold)
                }
                Spacer(Modifier.height(10.dp))
                OutlinedButton(
                    onClick = onOpenRules,
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(1.dp, MonoPalette.BorderSubtle),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MonoPalette.TextPrimary),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(44.dp),
                ) {
                    Icon(Icons.Default.Rule, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("База правил .txt ($activeRulesCount)")
                }
            }
        }
    }
}

@Composable
private fun LogsEmptyState(onGoOverview: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            text = "Логи пока пусты",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
            color = MonoPalette.White,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            text = "Выберите файл на вкладке «Обзор», чтобы увидеть разбор по всем модулям и строкам.",
            style = MaterialTheme.typography.bodySmall,
            color = MonoPalette.TextMuted,
        )
        Spacer(Modifier.height(16.dp))
        OutlinedButton(
            onClick = onGoOverview,
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(1.dp, MonoPalette.BorderSubtle),
            colors = ButtonDefaults.outlinedButtonColors(contentColor = MonoPalette.White),
        ) {
            Text("Перейти в Обзор")
        }
    }
}

@Composable
private fun ErrorEmptyState(message: String, onPickFile: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        MonoCard {
            Column(
                modifier = Modifier.padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Icon(
                    imageVector = Icons.Default.ErrorOutline,
                    contentDescription = null,
                    modifier = Modifier.size(44.dp),
                    tint = StatusColors.Error,
                )
                Spacer(Modifier.height(12.dp))
                Text(
                    text = "Не удалось прочитать файл",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = MonoPalette.White,
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodySmall,
                    color = MonoPalette.TextSecondary,
                )
                Spacer(Modifier.height(20.dp))
                Button(
                    onClick = onPickFile,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MonoPalette.White,
                        contentColor = MonoPalette.Black,
                    ),
                ) {
                    Text("Выбрать другой файл", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
private fun LiveScanOverlay(stage: String, percent: Int) {
    val animatedProgress by animateFloatAsState(
        targetValue = (percent / 100f).coerceIn(0.02f, 1f),
        animationSpec = tween(durationMillis = 240),
        label = "scan_progress",
    )

    val infiniteTransition = rememberInfiniteTransition(label = "scan_anim")
    val shimmerOffset by infiniteTransition.animateFloat(
        initialValue = -0.4f,
        targetValue = 1.4f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1200, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "shimmer_offset",
    )
    val pulseAlpha by infiniteTransition.animateFloat(
        initialValue = 0.35f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 650, easing = LinearEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "pulse_alpha",
    )

    val pipeline = listOf(
        10 to "Распаковка архива и поиск FS/",
        28 to "Паспорт устройства и загрузчик",
        52 to "Mountinfo, SELinux и ядро",
        76 to "База рут-менеджеров и модулей скрытия",
        92 to "Оверлеи, права и пользовательские правила",
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(20.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        MonoCard {
            Column(
                modifier = Modifier.padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(9.dp)
                                .alpha(pulseAlpha)
                                .clip(CircleShape)
                                .background(MonoPalette.White),
                        )
                        Text(
                            text = stage.ifBlank { "Сканирование…" },
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MonoPalette.White,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Text(
                        text = "$percent%",
                        style = MaterialTheme.typography.titleSmall,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = MonoPalette.White,
                    )
                }

                // Shimmer progress bar
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .clip(RoundedCornerShape(999.dp))
                        .background(MonoPalette.CardElevated)
                        .border(1.dp, MonoPalette.BorderSubtle, RoundedCornerShape(999.dp)),
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxHeight()
                            .fillMaxWidth(animatedProgress)
                            .clip(RoundedCornerShape(999.dp))
                            .background(
                                Brush.horizontalGradient(
                                    colorStops = arrayOf(
                                        (shimmerOffset - 0.3f).coerceIn(0f, 1f) to Color(0xFFB4B4BC),
                                        shimmerOffset.coerceIn(0f, 1f) to Color(0xFFFFFFFF),
                                        (shimmerOffset + 0.3f).coerceIn(0f, 1f) to Color(0xFFB4B4BC),
                                    ),
                                ),
                            ),
                    )
                }

                HorizontalDivider(color = MonoPalette.Border)

                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    pipeline.forEachIndexed { idx, (threshold, label) ->
                        val prevThreshold = if (idx == 0) 0 else pipeline[idx - 1].first
                        val isDone = percent >= threshold
                        val isActive = !isDone && percent >= prevThreshold
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            when {
                                isDone -> Icon(
                                    imageVector = Icons.Default.Check,
                                    contentDescription = null,
                                    tint = StatusColors.Clean,
                                    modifier = Modifier.size(16.dp),
                                )
                                isActive -> Box(
                                    modifier = Modifier
                                        .size(16.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(8.dp)
                                            .alpha(pulseAlpha)
                                            .clip(CircleShape)
                                            .background(MonoPalette.White),
                                    )
                                }
                                else -> Box(
                                    modifier = Modifier.size(16.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(6.dp)
                                            .clip(CircleShape)
                                            .background(MonoPalette.BorderSubtle),
                                    )
                                }
                            }
                            Text(
                                text = label,
                                style = MaterialTheme.typography.bodySmall,
                                color = when {
                                    isDone -> MonoPalette.TextPrimary
                                    isActive -> MonoPalette.White
                                    else -> MonoPalette.TextMuted
                                },
                                fontWeight = if (isActive) FontWeight.SemiBold else FontWeight.Normal,
                            )
                        }
                    }
                }
            }
        }
    }
}

private data class FlatFinding(
    val status: FindingStatus,
    val item: EvidenceItem,
)

@Composable
private fun OverviewTab(
    report: AnalysisReport,
    dismissedKeys: Set<String>,
    isSaved: Boolean,
    canJumpToSource: Boolean,
    onDismissFinding: (String) -> Unit,
    onRestoreDismissed: () -> Unit,
    onJumpToLine: (String, Long) -> Unit,
    onOpenAllLogs: () -> Unit,
    onOpenExport: () -> Unit,
    onSaveClick: () -> Unit,
) {
    val allFindings = remember(report) {
        report.detectors
            .filter { it.status == FindingStatus.DANGER || it.status == FindingStatus.WARNING || it.status == FindingStatus.ERROR }
            .sortedByDescending { it.status.priority }
            .flatMap { d -> d.evidence.map { FlatFinding(d.status, it) } }
    }
    val visibleFindings = remember(allFindings, dismissedKeys) {
        allFindings.filterNot { findingDismissKey(it.item) in dismissedKeys }
    }
    val hiddenCount = allFindings.size - visibleFindings.size

    val effectiveStatus = remember(visibleFindings, report.overallStatus) {
        visibleFindings.maxByOrNull { it.status.priority }?.status ?: FindingStatus.CLEAN
    }
    val statusDot = StatusColors.forStatus(effectiveStatus)
    val headline = when (effectiveStatus) {
        FindingStatus.DANGER -> "Критические находки (${visibleFindings.size})"
        FindingStatus.WARNING -> "Предупреждения (${visibleFindings.size})"
        FindingStatus.CLEAN -> "Чисто"
        FindingStatus.UNSUPPORTED -> "Частичная проверка"
        FindingStatus.ERROR -> "Ошибка анализа"
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Status & Actions card
        item(key = "overview_header") {
            MonoCard {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        StatusDot(color = statusDot, sizeDp = 10)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = headline,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = MonoPalette.White,
                            )
                            Text(
                                text = report.fileName,
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = MonoPalette.TextMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }

                    Text(
                        text = "${report.inputFormat} · ${formatSize(report.fileSizeBytes)} · ${report.totalLinesScanned} строк · ${report.durationMs} мс",
                        style = MaterialTheme.typography.labelSmall,
                        color = MonoPalette.TextSecondary,
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = onOpenExport,
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MonoPalette.White,
                                contentColor = MonoPalette.Black,
                            ),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Default.IosShare, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Экспорт", fontWeight = FontWeight.SemiBold)
                        }
                        OutlinedButton(
                            onClick = onSaveClick,
                            shape = RoundedCornerShape(999.dp),
                            border = BorderStroke(1.dp, MonoPalette.BorderSubtle),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = MonoPalette.TextPrimary),
                        ) {
                            Icon(
                                imageVector = if (isSaved) Icons.Default.Bookmark else Icons.Default.BookmarkBorder,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(if (isSaved) "Сохранено" else "Сохранить")
                        }
                    }
                }
            }
        }

        // 6-Field Device Passport Card (1:1 with HTML/TXT report)
        item(key = "device_passport") {
            MonoCard {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "Паспорт устройства",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.SemiBold,
                        color = MonoPalette.White,
                    )
                    HorizontalDivider(color = MonoPalette.Border)
                    PassportRow("Устройство", report.device.deviceName, mono = false)
                    PassportRow("Серийка", report.device.serial, mono = true)
                    PassportRow("Модель / Билд", report.device.buildModel, mono = true)
                    val androidStr = if (report.device.sdkInt != "Unknown" && report.device.sdkInt.isNotBlank()) {
                        "Android ${report.device.androidRelease} (SDK ${report.device.sdkInt})"
                    } else {
                        "Android ${report.device.androidRelease}"
                    }
                    PassportRow("Android", androidStr, mono = false)
                    PassportRow("Прошивка", report.device.firmware, mono = false)
                    PassportRow("Ядро", report.device.kernel, mono = true)
                    if (report.note.isNotBlank()) {
                        PassportRow("Заметка", report.note, mono = false)
                    }
                }
            }
        }

        // Findings List (1:1 with HTML/TXT report)
        if (visibleFindings.isEmpty()) {
            item(key = "no_findings") {
                MonoCard {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(24.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = "Находок не обнаружено.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MonoPalette.TextSecondary,
                        )
                    }
                }
            }
        } else {
            itemsIndexed(visibleFindings, key = { idx, f -> "${idx}_${findingDismissKey(f.item)}" }) { idx, f ->
                FindingCard(
                    index = idx + 1,
                    status = f.status,
                    item = f.item,
                    canJumpToSource = canJumpToSource,
                    onDismiss = { onDismissFinding(findingDismissKey(f.item)) },
                    onJumpToLine = onJumpToLine,
                )
            }
        }

        if (hiddenCount > 0) {
            item(key = "restore_hidden") {
                OutlinedButton(
                    onClick = onRestoreDismissed,
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(1.dp, MonoPalette.BorderSubtle),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MonoPalette.TextSecondary),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("Вернуть скрытые находки ($hiddenCount)")
                }
            }
        }

        item(key = "open_all_logs") {
            OutlinedButton(
                onClick = onOpenAllLogs,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(1.dp, MonoPalette.BorderSubtle),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = MonoPalette.TextPrimary),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Открыть все модули проверки (${report.detectors.size})")
            }
        }
    }
}

@Composable
private fun PassportRow(label: String, value: String, mono: Boolean) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            text = "$label:",
            style = MaterialTheme.typography.bodySmall,
            color = MonoPalette.TextMuted,
            modifier = Modifier.width(114.dp),
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
            color = MonoPalette.TextPrimary,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
private fun FindingCard(
    index: Int,
    status: FindingStatus,
    item: EvidenceItem,
    canJumpToSource: Boolean,
    onDismiss: () -> Unit,
    onJumpToLine: (String, Long) -> Unit,
) {
    MonoCard {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                StatusDot(color = StatusColors.forStatus(status), sizeDp = 7)
                Text(
                    text = "$index. ${item.label}",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MonoPalette.White,
                    modifier = Modifier.weight(1f),
                )
                IconButton(
                    onClick = onDismiss,
                    modifier = Modifier.size(28.dp),
                ) {
                    Icon(
                        imageVector = Icons.Default.Close,
                        contentDescription = "Скрыть из отчёта",
                        tint = MonoPalette.TextMuted,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }

            if (!item.timestamp.isNullOrBlank()) {
                Text(
                    text = item.timestamp!!,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = MonoPalette.TextMuted,
                )
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(MonoPalette.CardElevated)
                    .border(1.dp, MonoPalette.BorderSubtle, RoundedCornerShape(10.dp))
                    .padding(horizontal = 10.dp, vertical = 8.dp),
            ) {
                Text(
                    text = item.observed,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.5.sp,
                    color = Color(0xFFE4E4E7),
                )
            }

            Text(
                text = item.rationale,
                style = MaterialTheme.typography.bodySmall,
                color = MonoPalette.TextSecondary,
            )

            if (item.sourceFile != null && item.lineNumber != null) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "${item.sourceFile}:${item.lineNumber}",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MonoPalette.TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(Modifier.width(8.dp))
                    OutlinedButton(
                        onClick = { onJumpToLine(item.sourceFile!!, item.lineNumber!!) },
                        enabled = canJumpToSource,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(1.dp, MonoPalette.BorderSubtle),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 2.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = MonoPalette.White),
                    ) {
                        Icon(Icons.Default.Code, contentDescription = null, modifier = Modifier.size(13.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Строка ${item.lineNumber}", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
    }
}

@Composable
private fun LogsTab(
    report: AnalysisReport,
    canJumpToSource: Boolean,
    selectedFilter: FindingStatus?,
    expandedIds: Set<String>,
    onSelectFilter: (FindingStatus?) -> Unit,
    onToggleDetector: (String) -> Unit,
    onJumpToLine: (String, Long) -> Unit,
) {
    val filteredDetectors = if (selectedFilter == null) {
        report.detectors
    } else {
        report.detectors.filter { it.status == selectedFilter }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item(key = "filter_chips") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val chipColors = FilterChipDefaults.filterChipColors(
                    selectedContainerColor = MonoPalette.White,
                    selectedLabelColor = MonoPalette.Black,
                    containerColor = MonoPalette.Card,
                    labelColor = MonoPalette.TextSecondary,
                )
                FilterChip(
                    selected = selectedFilter == null,
                    onClick = { onSelectFilter(null) },
                    label = { Text("Все (${report.detectors.size})") },
                    colors = chipColors,
                )
                listOf(
                    FindingStatus.DANGER,
                    FindingStatus.WARNING,
                    FindingStatus.UNSUPPORTED,
                    FindingStatus.CLEAN,
                ).forEach { status ->
                    val count = report.detectors.count { it.status == status }
                    if (count > 0) {
                        FilterChip(
                            selected = selectedFilter == status,
                            onClick = { onSelectFilter(if (selectedFilter == status) null else status) },
                            label = { Text("${StatusColors.labelRu(status)} ($count)") },
                            colors = chipColors,
                        )
                    }
                }
            }
        }

        items(filteredDetectors, key = { it.id }) { detector ->
            DetectorCard(
                detector = detector,
                expanded = detector.id in expandedIds,
                canJumpToSource = canJumpToSource,
                onToggle = { onToggleDetector(detector.id) },
                onJumpToLine = onJumpToLine,
            )
        }
    }
}

@Composable
private fun DetectorCard(
    detector: DetectorResult,
    expanded: Boolean,
    canJumpToSource: Boolean,
    onToggle: () -> Unit,
    onJumpToLine: (String, Long) -> Unit,
) {
    val dotColor = StatusColors.forStatus(detector.status)
    MonoCard(onClick = onToggle) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                StatusDot(color = dotColor, sizeDp = 8)
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = detector.title,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MonoPalette.White,
                    )
                    Text(
                        text = detector.summary,
                        style = MaterialTheme.typography.bodySmall,
                        color = MonoPalette.TextSecondary,
                    )
                }
                Icon(
                    imageVector = if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                    contentDescription = null,
                    tint = MonoPalette.TextMuted,
                )
            }

            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier.padding(top = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    HorizontalDivider(color = MonoPalette.Border)
                    val ruComment = detectorRussianComment(detector.id)
                    if (ruComment != null) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(MonoPalette.Black)
                                .border(1.dp, MonoPalette.Border, RoundedCornerShape(10.dp))
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                        ) {
                            Text(
                                text = "Комментарий: $ruComment",
                                style = MaterialTheme.typography.labelSmall,
                                color = MonoPalette.TextMuted,
                            )
                        }
                    }
                    if (detector.evidence.isEmpty()) {
                        Text(
                            text = "Событий по этому модулю не зафиксировано.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MonoPalette.TextMuted,
                        )
                    } else {
                        detector.evidence.forEach { item ->
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(MonoPalette.CardElevated)
                                    .border(1.dp, MonoPalette.BorderSubtle, RoundedCornerShape(10.dp))
                                    .padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Text(
                                    text = item.label,
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MonoPalette.White,
                                )
                                if (!item.timestamp.isNullOrBlank()) {
                                    Text(
                                        text = item.timestamp!!,
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                        color = MonoPalette.TextMuted,
                                    )
                                }
                                Text(
                                    text = item.observed,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp,
                                    color = Color(0xFFE4E4E7),
                                )
                                Text(
                                    text = item.rationale,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MonoPalette.TextSecondary,
                                )
                                if (item.sourceFile != null && item.lineNumber != null) {
                                    Spacer(Modifier.height(4.dp))
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(
                                            text = "${item.sourceFile}:${item.lineNumber}",
                                            style = MaterialTheme.typography.labelSmall,
                                            fontFamily = FontFamily.Monospace,
                                            color = MonoPalette.TextMuted,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f),
                                        )
                                        Spacer(Modifier.width(8.dp))
                                        OutlinedButton(
                                            onClick = { onJumpToLine(item.sourceFile!!, item.lineNumber!!) },
                                            enabled = canJumpToSource,
                                            shape = RoundedCornerShape(999.dp),
                                            border = BorderStroke(1.dp, MonoPalette.BorderSubtle),
                                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp),
                                            colors = ButtonDefaults.outlinedButtonColors(contentColor = MonoPalette.White),
                                        ) {
                                            Icon(Icons.Default.Code, contentDescription = null, modifier = Modifier.size(13.dp))
                                            Spacer(Modifier.width(4.dp))
                                            Text("Строка ${item.lineNumber}", style = MaterialTheme.typography.labelSmall)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun detectorRussianComment(detectorId: String): String? = when (detectorId) {
    "bootloader" -> "Проверяет состояние загрузчика (locked/unlocked), Verified Boot (green/orange/red), VBMeta и подпись прошивки."
    "kernel_integrity" -> "Проверяет аномалии ядра: кастомные/патченые теги (-Wild, SukiSU, KSU, SUSFS, -dirty), нестоковый хост сборки (GitHub Actions runner@fv-az и др.) и ослабление SELinux в cmdline."
    "root_managers" -> "Ищет активные сокеты/демоны (/data/adb, ReZygisk, NeoZygisk, NoHello, Mountify, zygiskd64, ksud, SUSFS, TrickyStore), пакеты рут-менеджеров и модули скрытия, отделяя фейк-рут (avc: denied)."
    "su_binaries" -> "Ищет бинарники su и прямые пути в /data/adb, /system/bin/su, /sbin/su в логах и процессах."
    "mounts" -> "Анализирует FS/proc/1/mountinfo и /proc/mounts на подмену системных разделов (overlay/tmpfs/magic mount), отсеивая штатные OEM-маунты."
    "system_properties" -> "Проверяет системные проперти (ro.debuggable, ro.secure, test-keys, теги сборки и признаки подмены/спуфа)."
    "injection_overlay" -> "Ищет читы, лоадеры, Frida, GameGuardian, сервисы Accessibility и приложения с правом рисования поверх экрана (SYSTEM_ALERT_WINDOW)."
    "interaction_permissions" -> "Проверяет захват экрана (PROJECT_MEDIA), активные оверлей-окна, локальные веб-порты (localhost), удалёнку, автокликеры, виртуалки и опасные связки прав у сторонних APK."
    "custom_rules" -> "Ищет совпадения по твоим собственным правилам и импортированным спискам сигнатур."
    else -> null
}

@Composable
private fun DbRuleRow(
    rule: DbRuleEntry,
    showCategory: Boolean,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 6.dp, vertical = 4.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            StatusDot(color = StatusColors.forStatus(rule.severity), sizeDp = 7)
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = if (rule.isRegex) "[regex] ${rule.pattern}" else rule.pattern,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Medium,
                    color = MonoPalette.White,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = if (showCategory) "${rule.description} · ${rule.category}" else rule.description,
                    style = MaterialTheme.typography.labelSmall,
                    color = MonoPalette.TextSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        Spacer(Modifier.height(6.dp))
        HorizontalDivider(color = MonoPalette.Border, thickness = 0.5.dp)
    }
}

private enum class RulesSubTab { ANDROID, IOS, EDITOR }

@Composable
private fun RulesTab(
    rawDbText: String,
    dbRules: List<DbRuleEntry>,
    ignoreCount: Int,
    onImportTxt: () -> Unit,
    onExportTxt: () -> Unit,
    onSaveRawTxt: (String) -> Unit,
    onResetDefault: () -> Unit,
    onAddRule: (RulePlatform, FindingStatus, String, String, String, Boolean) -> Unit,
) {
    var subTab by remember { mutableStateOf(RulesSubTab.ANDROID) }
    var searchQuery by remember { mutableStateOf("") }
    var expandedGroups by remember { mutableStateOf<Set<String>>(emptySet()) }
    var showAddForm by remember { mutableStateOf(false) }

    // Quick add form state
    var newPattern by remember { mutableStateOf("") }
    var newDesc by remember { mutableStateOf("") }
    var newCategory by remember { mutableStateOf("") }
    var newIsRegex by remember { mutableStateOf(false) }
    var newIsDanger by remember { mutableStateOf(true) }

    // Raw .txt editor state
    var editorText by remember(rawDbText) { mutableStateOf(rawDbText) }

    val androidRules = remember(dbRules) { dbRules.filter { it.platform == RulePlatform.ANDROID } }
    val iosRules = remember(dbRules) { dbRules.filter { it.platform == RulePlatform.IOS } }

    val activeList = if (subTab == RulesSubTab.IOS) iosRules else androidRules
    val groupedBySevCat = remember(activeList) {
        activeList
            .sortedByDescending { it.severity.priority }
            .groupBy { "${if (it.severity == FindingStatus.DANGER) "Критично" else "Внимание"} · ${it.category}" }
            .entries
            .toList()
    }

    val trimmedQuery = searchQuery.trim()
    val searchResults = remember(activeList, trimmedQuery) {
        if (trimmedQuery.isEmpty()) {
            emptyList()
        } else {
            val q = trimmedQuery.lowercase()
            activeList.filter { r ->
                r.pattern.lowercase().contains(q) ||
                    r.description.lowercase().contains(q) ||
                    r.category.lowercase().contains(q)
            }
        }
    }

    val chipColors = FilterChipDefaults.filterChipColors(
        selectedContainerColor = MonoPalette.White,
        selectedLabelColor = MonoPalette.Black,
        containerColor = MonoPalette.Card,
        labelColor = MonoPalette.TextSecondary,
    )

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        item(key = "subtab_switcher", contentType = "switcher") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                FilterChip(
                    selected = subTab == RulesSubTab.ANDROID,
                    onClick = { subTab = RulesSubTab.ANDROID },
                    label = { Text("Android (${androidRules.size})", maxLines = 1) },
                    colors = chipColors,
                    modifier = Modifier.weight(1f),
                )
                FilterChip(
                    selected = subTab == RulesSubTab.IOS,
                    onClick = { subTab = RulesSubTab.IOS },
                    label = { Text("iOS (${iosRules.size})", maxLines = 1) },
                    colors = chipColors,
                    modifier = Modifier.weight(1f),
                )
                FilterChip(
                    selected = subTab == RulesSubTab.EDITOR,
                    onClick = { subTab = RulesSubTab.EDITOR },
                    label = { Text(".TXT", maxLines = 1) },
                    colors = chipColors,
                )
            }
        }

        if (subTab == RulesSubTab.EDITOR) {
            item(key = "editor_actions", contentType = "actions") {
                MonoCard {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            text = "Единый файл базы: rules_db.txt",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MonoPalette.White,
                        )
                        Text(
                            text = "Секции: [ANDROID:CRITICAL], [ANDROID:WARNING], [IOS:CRITICAL], [IOS:WARNING], [IGNORE] ($ignoreCount). Формат: паттерн | Описание | Категория. Можно править прямо здесь или выгрузить в MT Manager.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MonoPalette.TextSecondary,
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            Button(
                                onClick = { onSaveRawTxt(editorText) },
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MonoPalette.White,
                                    contentColor = MonoPalette.Black,
                                ),
                                modifier = Modifier.weight(1f),
                            ) {
                                Text("Сохранить", fontWeight = FontWeight.SemiBold)
                            }
                            OutlinedButton(
                                onClick = onExportTxt,
                                shape = RoundedCornerShape(999.dp),
                                border = BorderStroke(1.dp, MonoPalette.BorderSubtle),
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = MonoPalette.White),
                            ) {
                                Text("Экспорт")
                            }
                            OutlinedButton(
                                onClick = onImportTxt,
                                shape = RoundedCornerShape(999.dp),
                                border = BorderStroke(1.dp, MonoPalette.BorderSubtle),
                                colors = ButtonDefaults.outlinedButtonColors(contentColor = MonoPalette.White),
                            ) {
                                Text("Импорт")
                            }
                        }
                        TextButton(onClick = onResetDefault) {
                            Text("Сбросить к стандартной базе", color = MonoPalette.TextMuted, style = MaterialTheme.typography.labelSmall)
                        }
                    }
                }
            }

            item(key = "raw_txt_field", contentType = "editor") {
                OutlinedTextField(
                    value = editorText,
                    onValueChange = { editorText = it },
                    textStyle = MaterialTheme.typography.bodySmall.copy(
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.5.sp,
                        color = MonoPalette.TextPrimary,
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(420.dp),
                )
            }
        } else {
            val activePlatform = if (subTab == RulesSubTab.IOS) RulePlatform.IOS else RulePlatform.ANDROID

            item(key = "quick_bar", contentType = "actions") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = { showAddForm = !showAddForm },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MonoPalette.White,
                            contentColor = MonoPalette.Black,
                        ),
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(if (showAddForm) "Скрыть" else "Добавить", fontWeight = FontWeight.SemiBold)
                    }
                    OutlinedButton(
                        onClick = onExportTxt,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(1.dp, MonoPalette.BorderSubtle),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = MonoPalette.White),
                    ) {
                        Text("Экспорт .txt")
                    }
                    OutlinedButton(
                        onClick = onImportTxt,
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(1.dp, MonoPalette.BorderSubtle),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = MonoPalette.White),
                    ) {
                        Icon(Icons.Default.UploadFile, contentDescription = null, modifier = Modifier.size(15.dp))
                    }
                }
            }

            if (showAddForm) {
                item(key = "quick_add_card", contentType = "add_form") {
                    MonoCard {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text(
                                text = "Добавить в [${activePlatform.label}]",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                                color = MonoPalette.White,
                            )
                            OutlinedTextField(
                                value = newPattern,
                                onValueChange = { newPattern = it },
                                label = { Text("Паттерн (пакет, .so, .dylib, путь)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = newDesc,
                                onValueChange = { newDesc = it },
                                label = { Text("Описание (необязательно)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            OutlinedTextField(
                                value = newCategory,
                                onValueChange = { newCategory = it },
                                label = { Text("Категория (напр. Лоадеры / Виртуалки)") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Checkbox(checked = newIsRegex, onCheckedChange = { newIsRegex = it })
                                    Text("Regex", style = MaterialTheme.typography.bodySmall, color = MonoPalette.TextPrimary)
                                }
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    FilterChip(
                                        selected = newIsDanger,
                                        onClick = { newIsDanger = true },
                                        label = { Text("Критично") },
                                        colors = chipColors,
                                    )
                                    FilterChip(
                                        selected = !newIsDanger,
                                        onClick = { newIsDanger = false },
                                        label = { Text("Внимание") },
                                        colors = chipColors,
                                    )
                                }
                            }
                            Button(
                                onClick = {
                                    if (newPattern.isNotBlank()) {
                                        onAddRule(
                                            activePlatform,
                                            if (newIsDanger) FindingStatus.DANGER else FindingStatus.WARNING,
                                            newPattern,
                                            newDesc,
                                            newCategory,
                                            newIsRegex,
                                        )
                                        newPattern = ""
                                        newDesc = ""
                                        newCategory = ""
                                        showAddForm = false
                                    }
                                },
                                enabled = newPattern.isNotBlank(),
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MonoPalette.White,
                                    contentColor = MonoPalette.Black,
                                ),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("Сохранить в rules_db.txt", fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
            }

            item(key = "db_search", contentType = "search") {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    label = { Text("Поиск по ${activePlatform.label}…") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            if (trimmedQuery.isNotEmpty()) {
                if (searchResults.isEmpty()) {
                    item(key = "no_hits", contentType = "empty") {
                        Text(
                            text = "По запросу ничего не найдено.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MonoPalette.TextMuted,
                            modifier = Modifier.padding(horizontal = 4.dp, vertical = 8.dp),
                        )
                    }
                } else {
                    items(
                        items = searchResults,
                        key = { r -> "sr_${r.id}" },
                        contentType = { "sig_row" },
                    ) { rule ->
                        DbRuleRow(rule = rule, showCategory = true)
                    }
                }
            } else {
                groupedBySevCat.forEach { (groupTitle, itemsInGroup) ->
                    val groupKey = "${activePlatform.name}_$groupTitle"
                    val isExpanded = groupKey in expandedGroups
                    item(key = "grp_$groupKey", contentType = "cat_header") {
                        MonoCard(
                            onClick = {
                                expandedGroups = if (isExpanded) {
                                    expandedGroups - groupKey
                                } else {
                                    expandedGroups + groupKey
                                }
                            },
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 13.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    val isDanger = itemsInGroup.any { it.severity == FindingStatus.DANGER }
                                    StatusDot(
                                        color = if (isDanger) StatusColors.Danger else StatusColors.Warning,
                                        sizeDp = 8,
                                    )
                                    Text(
                                        text = "$groupTitle (${itemsInGroup.size})",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold,
                                        color = MonoPalette.White,
                                    )
                                }
                                Icon(
                                    imageVector = if (isExpanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                                    contentDescription = null,
                                    tint = MonoPalette.TextMuted,
                                )
                            }
                        }
                    }

                    if (isExpanded) {
                        items(
                            items = itemsInGroup,
                            key = { r -> "gr_${r.id}" },
                            contentType = { "sig_row" },
                        ) { rule ->
                            DbRuleRow(rule = rule, showCategory = false)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HistoryTab(
    savedChecks: List<AnalysisReport>,
    onOpen: (AnalysisReport) -> Unit,
    onDelete: (String) -> Unit,
) {
    if (savedChecks.isEmpty()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(
                text = "История проверок пуста",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = MonoPalette.White,
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = "После проверки файла нажмите «Сохранить», чтобы оставить результат в истории.",
                style = MaterialTheme.typography.bodySmall,
                color = MonoPalette.TextMuted,
            )
        }
        return
    }

    val fmt = remember { SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault()) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        items(savedChecks, key = { it.id }) { report ->
            MonoCard(onClick = { onOpen(report) }) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    StatusDot(color = StatusColors.forStatus(report.overallStatus), sizeDp = 9)
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = report.device.deviceName.ifBlank { report.fileName },
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MonoPalette.White,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = "${report.fileName} · ${fmt.format(Date(report.timestampMs))}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MonoPalette.TextMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        if (report.note.isNotBlank()) {
                            Text(
                                text = report.note,
                                style = MaterialTheme.typography.bodySmall,
                                color = MonoPalette.TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    IconButton(onClick = { onDelete(report.id) }) {
                        Icon(Icons.Default.Delete, contentDescription = "Удалить", tint = MonoPalette.TextMuted)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ExportBottomSheet(
    isSaved: Boolean,
    onDismiss: () -> Unit,
    onSaveToHistory: () -> Unit,
    onExport: (ExportFormat) -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MonoPalette.Card,
        contentColor = MonoPalette.TextPrimary,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = "Экспорт и сохранение",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                color = MonoPalette.White,
            )

            ExportOptionRow(
                title = if (isSaved) "Обновить заметку в истории" else "Сохранить в историю",
                subtitle = "Локальное сохранение внутри приложения",
                onClick = onSaveToHistory,
            )
            ExportOptionRow(
                title = "Отчёт .HTML",
                subtitle = "Чёрно-белый автономный документ для браузера",
                onClick = { onExport(ExportFormat.HTML) },
            )
            ExportOptionRow(
                title = "Отчёт .TXT (1:1 с HTML)",
                subtitle = "Точная текстовая копия — удобно отправлять в чат",
                onClick = { onExport(ExportFormat.TXT) },
            )
            ExportOptionRow(
                title = "Сырые данные .JSON",
                subtitle = "Полный структурированный дамп проверки",
                onClick = { onExport(ExportFormat.JSON) },
            )
            Spacer(Modifier.height(16.dp))
        }
    }
}

@Composable
private fun ExportOptionRow(
    title: String,
    subtitle: String,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(MonoPalette.CardElevated)
            .border(1.dp, MonoPalette.BorderSubtle, RoundedCornerShape(12.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(
            imageVector = Icons.Default.Description,
            contentDescription = null,
            tint = MonoPalette.White,
            modifier = Modifier.size(20.dp),
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = MonoPalette.White,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelSmall,
                color = MonoPalette.TextMuted,
            )
        }
    }
}

@Composable
private fun SaveReportDialog(
    initialNote: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var note by remember { mutableStateOf(initialNote) }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MonoPalette.Card,
        titleContentColor = MonoPalette.White,
        textContentColor = MonoPalette.TextSecondary,
        title = { Text("Сохранить результат") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "При желании добавьте короткую заметку к проверке:",
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(
                    value = note,
                    onValueChange = { note = it },
                    label = { Text("Заметка (необязательно)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(note) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = MonoPalette.White,
                    contentColor = MonoPalette.Black,
                ),
            ) {
                Text("Сохранить", fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Отмена", color = MonoPalette.TextSecondary)
            }
        },
    )
}

@Composable
private fun LineViewerDialog(
    state: LineViewerState,
    onDismiss: () -> Unit,
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Surface(
            modifier = Modifier
                .fillMaxSize()
                .padding(12.dp),
            shape = RoundedCornerShape(16.dp),
            color = MonoPalette.Card,
            border = BorderStroke(1.dp, MonoPalette.Border),
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = state.sourceFile,
                            style = MaterialTheme.typography.titleSmall,
                            fontFamily = FontFamily.Monospace,
                            color = MonoPalette.White,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = "Строка ${state.targetLine}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MonoPalette.TextMuted,
                        )
                    }
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.Default.Close, contentDescription = "Закрыть", tint = MonoPalette.White)
                    }
                }
                HorizontalDivider(color = MonoPalette.Border)

                when {
                    state.isLoading -> {
                        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                            CircularProgressIndicator(color = MonoPalette.White)
                        }
                    }
                    state.error != null -> {
                        Box(
                            Modifier
                                .fillMaxSize()
                                .padding(24.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = state.error,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MonoPalette.TextSecondary,
                            )
                        }
                    }
                    else -> {
                        val listState = rememberLazyListState()
                        LaunchedEffect(state.lines) {
                            val idx = state.lines.indexOfFirst { it.lineNumber == state.targetLine }
                            if (idx >= 0) {
                                listState.scrollToItem((idx - 4).coerceAtLeast(0))
                            }
                        }
                        LazyColumn(
                            state = listState,
                            modifier = Modifier
                                .fillMaxSize()
                                .background(MonoPalette.Black),
                            contentPadding = PaddingValues(vertical = 8.dp),
                        ) {
                            items(state.lines, key = { it.lineNumber }) { line ->
                                val isTarget = line.lineNumber == state.targetLine
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .background(
                                            if (isTarget) StatusColors.Danger.copy(alpha = 0.22f)
                                            else Color.Transparent,
                                        )
                                        .padding(horizontal = 10.dp, vertical = 3.dp),
                                ) {
                                    Text(
                                        text = line.lineNumber.toString().padStart(6, ' '),
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                        color = if (isTarget) MonoPalette.White else MonoPalette.TextMuted,
                                    )
                                    Spacer(Modifier.width(10.dp))
                                    Text(
                                        text = line.text,
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.5.sp,
                                        color = if (isTarget) MonoPalette.White else Color(0xFFD4D4D8),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun formatSize(bytes: Long): String {
    if (bytes < 1024) return "$bytes Б"
    val kb = bytes / 1024.0
    if (kb < 1024) return "%.1f КБ".format(kb)
    val mb = kb / 1024.0
    return "%.2f МБ".format(mb)
}
