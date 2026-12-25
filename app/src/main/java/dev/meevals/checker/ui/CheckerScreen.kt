package dev.meevals.checker.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.IosShare
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.meevals.checker.core.evidence.DetectorResult
import dev.meevals.checker.core.evidence.EvidenceItem
import dev.meevals.checker.core.evidence.FindingStatus
import dev.meevals.checker.core.report.AnalysisReport
import dev.meevals.checker.core.report.DbRuleEntry
import dev.meevals.checker.core.report.ReportExporter
import dev.meevals.checker.core.report.RulePlatform
import dev.meevals.checker.ui.theme.MonoPalette
import dev.meevals.checker.ui.theme.StatusColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CheckerScreen(
    state: CheckerUiState,
    onSelectTab: (AppTab) -> Unit,
    onSelectScanPlatform: (RulePlatform?) -> Unit,
    onPickFile: () -> Unit,
    onImportRulesTxt: () -> Unit,
    onExportRulesTxt: () -> Unit,
    onExportMiniDbTxt: () -> Unit,
    onSaveRulesTxt: (String) -> Unit,
    onResetRulesTxt: () -> Unit,
    onAddDbRule: (RulePlatform, FindingStatus, String, String, String, Boolean) -> Unit,
    onDeleteDbRule: (String) -> Unit,
    onAddIgnorePattern: (String) -> Unit,
    onCopySummary: () -> Unit,
    onCopyLine: (String) -> Unit,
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

    val nowClock = remember(state.activeTab, state.report?.id) {
        SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date())
    }

    Scaffold(
        containerColor = MonoPalette.Surface,
        snackbarHost = {
            SnackbarHost(
                hostState = snackbarHostState,
                modifier = Modifier.padding(bottom = 82.dp),
            )
        },
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(MonoPalette.Surface)
                .statusBarsPadding()
                .padding(bottom = innerPadding.calculateBottomPadding()),
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                // Clean MD3 Expressive Header (NO user nickname)
                ExpressiveTopHeader(
                    activeTab = state.activeTab,
                    clockText = nowClock,
                    hasReport = state.report != null && !state.isAnalyzing,
                    onExportClick = { showExportSheet = true },
                )

                // Smooth Crossfade between screens
                Crossfade(
                    targetState = state.activeTab,
                    animationSpec = tween(durationMillis = 180),
                    label = "tab_crossfade",
                    modifier = Modifier.weight(1f),
                ) { tab ->
                    when (tab) {
                        AppTab.OVERVIEW -> {
                            when {
                                state.isAnalyzing -> ExpressiveWavyScanOverlay(
                                    stage = state.progressStage,
                                    percent = state.progressPercent,
                                )
                                state.errorMessage != null && state.report == null -> ErrorEmptyState(
                                    message = state.errorMessage,
                                    onPickFile = onPickFile,
                                )
                                state.report == null -> ExpressiveHomeScreen(
                                    activeRulesCount = state.dbRules.size,
                                    savedChecks = state.savedChecks,
                                    selectedPlatform = state.scanPlatformFilter,
                                    onSelectPlatform = onSelectScanPlatform,
                                    onPickFile = onPickFile,
                                    onOpenRules = { onSelectTab(AppTab.RULES) },
                                    onOpenDb = { onSelectTab(AppTab.HISTORY) },
                                    onOpenSavedReport = onOpenSavedReport,
                                )
                                else -> ExpressiveReportTab(
                                    report = state.report,
                                    savedChecks = state.savedChecks,
                                    dismissedKeys = state.dismissedFindingKeys,
                                    isSaved = state.isCurrentReportSaved,
                                    canJumpToSource = state.canJumpToSourceFile,
                                    onCopySummary = onCopySummary,
                                    onCopyText = onCopyLine,
                                    onSaveClick = { showSaveDialog = true },
                                    onOpenExport = { showExportSheet = true },
                                    onDismissFinding = onDismissFinding,
                                    onRestoreDismissed = onRestoreDismissed,
                                    onJumpToLine = onJumpToLine,
                                )
                            }
                        }

                        AppTab.LOGS -> {
                            when {
                                state.report != null -> ExpressiveAppUsageTab(
                                    report = state.report,
                                    canJumpToSource = state.canJumpToSourceFile,
                                    selectedFilter = state.selectedFilter,
                                    expandedIds = state.expandedDetectorIds,
                                    onSelectFilter = onSelectFilter,
                                    onToggleDetector = onToggleDetector,
                                    onJumpToLine = onJumpToLine,
                                    onCopyText = onCopyLine,
                                )
                                state.isAnalyzing -> Box(
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .padding(24.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clip(RoundedCornerShape(24.dp))
                                            .background(MonoPalette.SurfaceContainer)
                                            .padding(20.dp),
                                        verticalArrangement = Arrangement.spacedBy(12.dp),
                                        horizontalAlignment = Alignment.CenterHorizontally,
                                    ) {
                                        Text(
                                            text = "Идёт анализ дампа (${state.progressPercent}%)",
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.SemiBold,
                                            color = MonoPalette.TextPrimary,
                                        )
                                        Text(
                                            text = "Аналитика приложений появится сразу после завершения скана.",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MonoPalette.TextSecondary,
                                        )
                                        Button(
                                            onClick = { onSelectTab(AppTab.OVERVIEW) },
                                            shape = RoundedCornerShape(999.dp),
                                            colors = ButtonDefaults.buttonColors(
                                                containerColor = MonoPalette.SecondaryContainer,
                                                contentColor = MonoPalette.OnSecondaryContainer,
                                            ),
                                        ) {
                                            Text("К прогрессу", style = MaterialTheme.typography.labelMedium)
                                        }
                                    }
                                }
                                else -> LogsEmptyState(
                                    onPickFile = onPickFile,
                                )
                            }
                        }

                        AppTab.RULES -> ExpressiveRulesTab(
                            rawDbText = state.rulesDbText,
                            dbRules = state.dbRules,
                            ignoreCount = state.ignorePatterns.size,
                            onImportTxt = onImportRulesTxt,
                            onExportTxt = onExportRulesTxt,
                            onSaveRawTxt = onSaveRulesTxt,
                            onResetDefault = onResetRulesTxt,
                            onAddRule = onAddDbRule,
                            onDeleteRule = onDeleteDbRule,
                        )

                        AppTab.HISTORY -> ExpressiveMiniDbTab(
                            savedChecks = state.savedChecks,
                            miniDbText = state.miniDbText,
                            onOpen = onOpenSavedReport,
                            onDelete = onDeleteSavedReport,
                            onExportMiniDb = onExportMiniDbTxt,
                        )
                    }
                }
            }

            // Signature Android 16 MD3 Expressive Floating Pill Dock + Detached Squircle FAB
            ExpressiveFloatingDock(
                activeTab = state.activeTab,
                onSelectTab = onSelectTab,
                onFabClick = onPickFile,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .navigationBarsPadding()
                    .padding(horizontal = 16.dp, vertical = 12.dp),
            )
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
        LineViewerBottomSheet(
            state = viewer,
            onCopyLine = onCopyLine,
            onAddIgnore = { pat ->
                onAddIgnorePattern(pat)
                onCloseLineViewer()
            },
            onDismiss = onCloseLineViewer,
        )
    }
}

@Composable
private fun ExpressiveTopHeader(
    activeTab: AppTab,
    clockText: String,
    hasReport: Boolean,
    onExportClick: () -> Unit,
) {
    val subtitle = when (activeTab) {
        AppTab.OVERVIEW -> "Офлайн · iOS и Android"
        AppTab.LOGS -> "Аналитика приложений"
        AppTab.RULES -> "База правил (rules_db.txt)"
        AppTab.HISTORY -> "Мини-БД (checks_db.txt)"
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 18.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = "Анализатор",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
                color = MonoPalette.TextPrimary,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelSmall,
                color = MonoPalette.TextMuted,
            )
        }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (hasReport && (activeTab == AppTab.OVERVIEW || activeTab == AppTab.LOGS)) {
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(CircleShape)
                        .background(MonoPalette.SurfaceContainer)
                        .clickable(onClick = onExportClick),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Default.IosShare,
                        contentDescription = "Экспорт",
                        tint = MonoPalette.TextPrimary,
                        modifier = Modifier.size(17.dp),
                    )
                }
            }
            Box(
                modifier = Modifier
                    .clip(CircleShape)
                    .background(MonoPalette.SurfaceContainer)
                    .padding(horizontal = 12.dp, vertical = 6.dp),
            ) {
                Text(
                    text = clockText,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = MonoPalette.TextSecondary,
                )
            }
        }
    }
}

@Composable
private fun ExpressiveFloatingDock(
    activeTab: AppTab,
    onSelectTab: (AppTab) -> Unit,
    onFabClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        // Floating Pill Nav
        Surface(
            modifier = Modifier
                .weight(1f)
                .height(56.dp),
            shape = RoundedCornerShape(999.dp),
            color = MonoPalette.SurfaceHigh,
            shadowElevation = 10.dp,
        ) {
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceEvenly,
            ) {
                val tabs = listOf(
                    AppTab.OVERVIEW to "Обзор",
                    AppTab.LOGS to "Софт",
                    AppTab.RULES to "База",
                    AppTab.HISTORY to "БД",
                )
                tabs.forEach { (tab, label) ->
                    val selected = activeTab == tab
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(42.dp)
                            .clip(RoundedCornerShape(999.dp))
                            .background(if (selected) MonoPalette.Primary else Color.Transparent)
                            .clickable { onSelectTab(tab) },
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = label,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            color = if (selected) MonoPalette.OnPrimary else MonoPalette.TextSecondary,
                            maxLines = 1,
                        )
                    }
                }
            }
        }

        // Detached Expressive Squircle FAB
        Surface(
            modifier = Modifier
                .size(56.dp)
                .clickable(onClick = onFabClick),
            shape = RoundedCornerShape(20.dp),
            color = MonoPalette.Primary,
            shadowElevation = 10.dp,
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = Icons.Default.Add,
                    contentDescription = "Выбрать файл",
                    tint = MonoPalette.OnPrimary,
                    modifier = Modifier.size(24.dp),
                )
            }
        }
    }
}

private fun groupItemShape(index: Int, total: Int): RoundedCornerShape {
    val big = 22.dp
    val small = 6.dp
    return when {
        total <= 1 -> RoundedCornerShape(big)
        index == 0 -> RoundedCornerShape(topStart = big, topEnd = big, bottomStart = small, bottomEnd = small)
        index == total - 1 -> RoundedCornerShape(topStart = small, topEnd = small, bottomStart = big, bottomEnd = big)
        else -> RoundedCornerShape(small)
    }
}

@Composable
private fun ScallopedBadge(
    isFast: Boolean,
    onClick: () -> Unit,
) {
    val infinite = rememberInfiniteTransition(label = "scallop_spin")
    val angle by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = if (isFast) 3800 else 28000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "scallop_angle",
    )

    Box(
        modifier = Modifier
            .size(92.dp)
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(
            modifier = Modifier
                .fillMaxSize()
                .graphicsLayer { rotationZ = angle },
        ) {
            val cx = size.width / 2f
            val cy = size.height / 2f
            val baseR = size.minDimension * 0.43f
            val amp = size.minDimension * 0.055f
            val petals = 10
            val steps = 120
            val path = Path()
            for (i in 0..steps) {
                val theta = (i.toFloat() / steps) * (2f * PI.toFloat())
                val r = baseR + amp * cos(petals * theta)
                val x = cx + r * cos(theta)
                val y = cy + r * sin(theta)
                if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
            }
            path.close()
            drawPath(path, color = MonoPalette.PrimaryContainer)
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(
                imageVector = Icons.Default.FolderOpen,
                contentDescription = "Скан",
                tint = MonoPalette.OnPrimaryContainer,
                modifier = Modifier.size(22.dp),
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = "СКАН",
                style = MaterialTheme.typography.labelSmall,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                color = MonoPalette.OnPrimaryContainer,
            )
        }
    }
}

@Composable
private fun ExpressiveHomeScreen(
    activeRulesCount: Int,
    savedChecks: List<AnalysisReport>,
    selectedPlatform: RulePlatform?,
    onSelectPlatform: (RulePlatform?) -> Unit,
    onPickFile: () -> Unit,
    onOpenRules: () -> Unit,
    onOpenDb: () -> Unit,
    onOpenSavedReport: (AnalysisReport) -> Unit,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 100.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Scalloped Hero Card
        item(key = "hero") {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(30.dp))
                    .background(MonoPalette.SurfaceContainer)
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .clip(CircleShape)
                                .background(MonoPalette.SurfaceHigh)
                                .padding(horizontal = 10.dp, vertical = 4.dp),
                        ) {
                            Text(
                                text = "Потоковый движок",
                                style = MaterialTheme.typography.labelSmall,
                                color = MonoPalette.TextPrimary,
                            )
                        }
                        Text(
                            text = "Проверка\nдампа",
                            style = MaterialTheme.typography.headlineSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MonoPalette.TextPrimary,
                            lineHeight = 28.sp,
                        )
                        Text(
                            text = "Android .zip/.txt и iOS sysdiagnose (.tar.gz)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MonoPalette.TextSecondary,
                        )
                    }
                    Spacer(Modifier.width(12.dp))
                    ScallopedBadge(isFast = false, onClick = onPickFile)
                }

                // Tonal Segmented Selector (Auto | iOS | Android)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(CircleShape)
                        .background(MonoPalette.SurfaceLow)
                        .padding(4.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    listOf(
                        null to "Авто",
                        RulePlatform.IOS to "iOS",
                        RulePlatform.ANDROID to "Android",
                    ).forEach { (plat, label) ->
                        val active = selectedPlatform == plat
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .height(36.dp)
                                .clip(CircleShape)
                                .background(if (active) MonoPalette.SecondaryContainer else Color.Transparent)
                                .clickable { onSelectPlatform(plat) },
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = if (active) "✓ $label" else label,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                color = if (active) MonoPalette.OnSecondaryContainer else MonoPalette.TextMuted,
                            )
                        }
                    }
                }

                Button(
                    onClick = onPickFile,
                    shape = RoundedCornerShape(18.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MonoPalette.Primary,
                        contentColor = MonoPalette.OnPrimary,
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                ) {
                    Icon(Icons.Default.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Выбрать файл или архив", fontWeight = FontWeight.SemiBold)
                }
            }
        }

        // Quick Resume Card (Last Check)
        val latest = savedChecks.firstOrNull()
        if (latest != null) {
            item(key = "last_check") {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "Последняя проверка",
                        style = MaterialTheme.typography.labelMedium,
                        color = MonoPalette.TextSecondary,
                        modifier = Modifier.padding(horizontal = 4.dp),
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(24.dp))
                            .background(MonoPalette.SurfaceContainer)
                            .clickable { onOpenSavedReport(latest) }
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(8.dp)
                                        .clip(CircleShape)
                                        .background(StatusColors.forStatus(latest.overallStatus)),
                                )
                                Text(
                                    text = "${latest.device.deviceName} · ${ReportExporter.formatOs(latest.device)}",
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MonoPalette.TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "SN: ${ReportExporter.displaySerial(latest.device.serial)} · ${latest.fileName}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = MonoPalette.TextMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Box(
                            modifier = Modifier
                                .clip(CircleShape)
                                .background(MonoPalette.SurfaceHigh)
                                .padding(horizontal = 12.dp, vertical = 6.dp),
                        ) {
                            Text(
                                text = "Открыть",
                                style = MaterialTheme.typography.labelSmall,
                                color = MonoPalette.TextPrimary,
                            )
                        }
                    }
                }
            }
        }

        // Expressive Bento Stat Tiles
        item(key = "stats_row") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(24.dp))
                        .background(MonoPalette.SurfaceContainer)
                        .clickable(onClick = onOpenRules)
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "$activeRulesCount",
                        style = MaterialTheme.typography.headlineSmall,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = MonoPalette.Primary,
                    )
                    Text(
                        text = "Правил в базе",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium,
                        color = MonoPalette.TextPrimary,
                    )
                    Text(
                        text = "rules_db.txt",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MonoPalette.TextMuted,
                    )
                }

                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(24.dp))
                        .background(MonoPalette.SurfaceContainer)
                        .clickable(onClick = onOpenDb)
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "${savedChecks.size}",
                        style = MaterialTheme.typography.headlineSmall,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = MonoPalette.Primary,
                    )
                    Text(
                        text = "Записей в БД",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium,
                        color = MonoPalette.TextPrimary,
                    )
                    Text(
                        text = "checks_db.txt",
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MonoPalette.TextMuted,
                    )
                }
            }
        }
    }
}

@Composable
private fun ExpressiveWavyScanOverlay(stage: String, percent: Int) {
    val animatedProgress by animateFloatAsState(
        targetValue = (percent / 100f).coerceIn(0.03f, 1f),
        animationSpec = spring(stiffness = Spring.StiffnessLow),
        label = "wavy_progress",
    )
    val infinite = rememberInfiniteTransition(label = "wavy_phase")
    val phase by infinite.animateFloat(
        initialValue = 0f,
        targetValue = (2f * PI).toFloat(),
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 900, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "wave_phase",
    )

    val pipeline = listOf(
        10 to "Определение формата и распаковка потока",
        30 to "Паспорт устройства, ядро и загрузчик",
        55 to "Системные логи, процессы и контейнеры",
        80 to "База сигнатур (Android / iOS)",
        95 to "Фильтрация мусора и сборка отчёта",
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(30.dp))
                .background(MonoPalette.SurfaceContainer)
                .padding(22.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = stage.ifBlank { "Анализ файла…" },
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MonoPalette.TextPrimary,
                        maxLines = 2,
                    )
                    Text(
                        text = "Потоковая обработка офлайн",
                        style = MaterialTheme.typography.labelSmall,
                        color = MonoPalette.TextMuted,
                    )
                }
                Spacer(Modifier.width(12.dp))
                Text(
                    text = "$percent%",
                    style = MaterialTheme.typography.headlineMedium,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = MonoPalette.Primary,
                )
            }

            // Android 16 MD3 Expressive Wavy Linear Progress Indicator
            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(22.dp),
            ) {
                val cy = size.height / 2f
                val activeW = size.width * animatedProgress
                // Remaining flat track
                drawLine(
                    color = MonoPalette.SurfaceHighest,
                    start = Offset(activeW, cy),
                    end = Offset(size.width, cy),
                    strokeWidth = 4.dp.toPx(),
                    cap = StrokeCap.Round,
                )
                // Active wavy sine path
                val wavePath = Path()
                val amp = 4.5.dp.toPx()
                val wavelength = 24.dp.toPx()
                val step = 3f
                var x = 0f
                var first = true
                while (x <= activeW) {
                    val y = cy + amp * sin((x / wavelength) * (2f * PI.toFloat()) - phase)
                    if (first) {
                        wavePath.moveTo(x, y)
                        first = false
                    } else {
                        wavePath.lineTo(x, y)
                    }
                    x += step
                }
                drawPath(
                    path = wavePath,
                    color = MonoPalette.Primary,
                    style = Stroke(width = 4.dp.toPx(), cap = StrokeCap.Round),
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                pipeline.forEach { (threshold, label) ->
                    val done = percent >= threshold
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(7.dp)
                                .clip(CircleShape)
                                .background(if (done) MonoPalette.Primary else MonoPalette.SurfaceHighest),
                        )
                        Text(
                            text = label,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (done) MonoPalette.TextPrimary else MonoPalette.TextMuted,
                        )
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

private enum class ReportFilterChip { ALL, DANGER, DELETED }

@Composable
private fun ExpressiveReportTab(
    report: AnalysisReport,
    savedChecks: List<AnalysisReport>,
    dismissedKeys: Set<String>,
    isSaved: Boolean,
    canJumpToSource: Boolean,
    onCopySummary: () -> Unit,
    onCopyText: (String) -> Unit,
    onSaveClick: () -> Unit,
    onOpenExport: () -> Unit,
    onDismissFinding: (String) -> Unit,
    onRestoreDismissed: () -> Unit,
    onJumpToLine: (String, Long) -> Unit,
) {
    var activeFilter by remember(report.id) { mutableStateOf(ReportFilterChip.ALL) }
    var timelineExpanded by remember(report.id) { mutableStateOf(false) }

    val allFindings = remember(report) {
        report.detectors
            .filter { it.status == FindingStatus.DANGER || it.status == FindingStatus.WARNING || it.status == FindingStatus.ERROR }
            .sortedByDescending { it.status.priority }
            .flatMap { d -> d.evidence.map { FlatFinding(d.status, it) } }
    }
    val visibleFindings = remember(allFindings, dismissedKeys) {
        allFindings.filterNot { findingDismissKey(it.item) in dismissedKeys }
    }
    val filteredFindings = remember(visibleFindings, activeFilter) {
        when (activeFilter) {
            ReportFilterChip.ALL -> visibleFindings
            ReportFilterChip.DANGER -> visibleFindings.filter { it.status == FindingStatus.DANGER || it.status == FindingStatus.ERROR }
            ReportFilterChip.DELETED -> visibleFindings.filter { it.item.label.contains("Удалено", ignoreCase = true) }
        }
    }
    val timelineItems = remember(report) {
        report.detectors
            .firstOrNull { it.id == "ios_install_timeline" || it.id == "android_install_timeline" }
            ?.evidence
            .orEmpty()
    }
    val accountsRows = remember(report) {
        ReportExporter.collectAccountsSummary(report)
    }
    val repeatInDb = remember(report, savedChecks) {
        val sn = report.device.serial.trim()
        if (ReportExporter.isUnknownSerial(sn)) {
            null
        } else {
            savedChecks.firstOrNull { prev ->
                prev.id != report.id &&
                    prev.device.serial.equals(sn, ignoreCase = true) &&
                    (prev.overallStatus == FindingStatus.DANGER || prev.overallStatus == FindingStatus.WARNING)
            }
        }
    }
    val hiddenCount = allFindings.size - visibleFindings.size

    val effectiveStatus = remember(visibleFindings, report.overallStatus) {
        visibleFindings.maxByOrNull { it.status.priority }?.status ?: FindingStatus.CLEAN
    }
    val dumpTime = remember(report) { ReportExporter.extractDumpTime(report) }
    val nowTime = remember(report.timestampMs) {
        SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault()).format(Date(report.timestampMs))
    }
    val unknownSerial = remember(report.device.serial) {
        ReportExporter.isUnknownSerial(report.device.serial)
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Repeat device alert from mini-DB
        if (repeatInDb != null) {
            item(key = "repeat_db_alert") {
                val prevDate = remember(repeatInDb.timestampMs) {
                    SimpleDateFormat("dd.MM.yyyy", Locale.getDefault()).format(Date(repeatInDb.timestampMs))
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(20.dp))
                        .background(StatusColors.WarningContainer)
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(StatusColors.WarningAccent),
                    )
                    Text(
                        text = "Серийка уже есть в мини-БД (от $prevDate — ранее были находки)",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium,
                        color = StatusColors.OnWarningContainer,
                    )
                }
            }
        }

        // Expressive Tonal Verdict Hero (Big count + Dump vs Now time)
        item(key = "verdict_hero") {
            val bg = StatusColors.containerFor(effectiveStatus)
            val fg = StatusColors.onContainerFor(effectiveStatus)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(28.dp))
                    .background(bg)
                    .padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = report.device.deviceName,
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = fg,
                        )
                        Text(
                            text = "${ReportExporter.formatOs(report.device)} · ${report.durationMs} мс",
                            style = MaterialTheme.typography.bodySmall,
                            color = fg.copy(alpha = 0.82f),
                        )
                    }
                    Spacer(Modifier.width(10.dp))
                    Column(
                        modifier = Modifier
                            .clip(RoundedCornerShape(18.dp))
                            .background(Color.Black.copy(alpha = 0.24f))
                            .padding(horizontal = 14.dp, vertical = 8.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text(
                            text = "${visibleFindings.size}",
                            style = MaterialTheme.typography.headlineSmall,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            color = fg,
                        )
                        Text(
                            text = if (visibleFindings.isEmpty()) "чисто" else "находок",
                            style = MaterialTheme.typography.labelSmall,
                            fontSize = 10.sp,
                            color = fg.copy(alpha = 0.8f),
                        )
                    }
                }

                // Dump time vs Now time
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(16.dp))
                        .background(Color.Black.copy(alpha = 0.20f))
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column {
                        Text(
                            text = "Дамп снят",
                            style = MaterialTheme.typography.labelSmall,
                            fontSize = 10.sp,
                            color = fg.copy(alpha = 0.7f),
                        )
                        Text(
                            text = dumpTime.ifBlank { "Не указано" },
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = fg,
                        )
                    }
                    Column(horizontalAlignment = Alignment.End) {
                        Text(
                            text = "Проверено",
                            style = MaterialTheme.typography.labelSmall,
                            fontSize = 10.sp,
                            color = fg.copy(alpha = 0.7f),
                        )
                        Text(
                            text = nowTime,
                            style = MaterialTheme.typography.labelMedium,
                            fontFamily = FontFamily.Monospace,
                            color = fg,
                        )
                    }
                }
            }
        }

        // Primary Actions Row (Copy Summary | + В БД | TXT/HTML)
        item(key = "actions_row") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = onCopySummary,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MonoPalette.Primary,
                        contentColor = MonoPalette.OnPrimary,
                    ),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Вердикт", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
                }
                Button(
                    onClick = onSaveClick,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MonoPalette.SecondaryContainer,
                        contentColor = MonoPalette.OnSecondaryContainer,
                    ),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text(if (isSaved) "✓ В БД" else "+ В БД", style = MaterialTheme.typography.labelMedium)
                }
                Button(
                    onClick = onOpenExport,
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MonoPalette.SurfaceHigh,
                        contentColor = MonoPalette.TextPrimary,
                    ),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
                ) {
                    Text("TXT", style = MaterialTheme.typography.labelMedium, fontFamily = FontFamily.Monospace)
                }
            }
        }

        // MD3 Expressive Grouped Device Passport (Deduplicated for iOS, Yellow Unknown serial!)
        item(key = "passport_group") {
            val isIos = ReportExporter.isIosDevice(report.device)
            val rows = buildList {
                add("Устройство" to report.device.deviceName)
                add("Серийный номер" to ReportExporter.displaySerial(report.device.serial))
                add("Модель / Билд" to report.device.buildModel)
                if (!isIos) {
                    add("Прошивка" to report.device.firmware)
                }
                add("Ядро" to report.device.kernel)
                if (report.note.isNotBlank()) add("Заметка" to report.note)
            }
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                rows.forEachIndexed { idx, (k, v) ->
                    val isSerial = k == "Серийный номер"
                    val copyableSerial = isSerial && !unknownSerial
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(groupItemShape(idx, rows.size))
                            .background(MonoPalette.SurfaceContainer)
                            .let { m -> if (copyableSerial) m.clickable { onCopyText(v) } else m }
                            .padding(horizontal = 16.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = k,
                            style = MaterialTheme.typography.bodySmall,
                            color = MonoPalette.TextMuted,
                        )
                        Spacer(Modifier.width(12.dp))
                        if (isSerial && unknownSerial) {
                            Box(
                                modifier = Modifier
                                    .clip(CircleShape)
                                    .background(StatusColors.WarningContainer)
                                    .padding(horizontal = 10.dp, vertical = 2.dp),
                            ) {
                                Text(
                                    text = "Unknown",
                                    style = MaterialTheme.typography.labelMedium,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    color = StatusColors.OnWarningContainer,
                                )
                            }
                        } else {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Text(
                                    text = v,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = if (isSerial || k == "Ядро" || k == "Модель / Билд") FontFamily.Monospace else FontFamily.Default,
                                    color = MonoPalette.TextPrimary,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                if (copyableSerial) {
                                    Icon(
                                        imageVector = Icons.Default.ContentCopy,
                                        contentDescription = "Копировать серийный номер",
                                        tint = MonoPalette.TextMuted,
                                        modifier = Modifier.size(13.dp),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // Clean Install / Uninstall Timeline (iOS & Android)
        if (timelineItems.isNotEmpty()) {
            item(key = "timeline_card") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(24.dp))
                        .background(MonoPalette.SurfaceContainer)
                        .animateContentSize(spring(stiffness = Spring.StiffnessMediumLow))
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { timelineExpanded = !timelineExpanded },
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Установлено / Удалено за период",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MonoPalette.TextPrimary,
                            )
                            Text(
                                text = "Системные пакеты отфильтрованы (${timelineItems.size})",
                                style = MaterialTheme.typography.labelSmall,
                                color = MonoPalette.TextMuted,
                            )
                        }
                        Icon(
                            imageVector = if (timelineExpanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                            contentDescription = null,
                            tint = MonoPalette.TextSecondary,
                        )
                    }

                    val shown = if (timelineExpanded) timelineItems else timelineItems.take(5)
                    shown.forEach { ev ->
                        val isDel = ev.label.startsWith("Удалено")
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = ev.label.removePrefix("Удалено: ").removePrefix("Установлено: "),
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = MonoPalette.TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = "${if (isDel) "DEL" else "ADD"} · ${ev.timestamp.orEmpty().take(16)}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = if (isDel) StatusColors.Danger else MonoPalette.TextMuted,
                            )
                        }
                    }
                }
            }
        }

        // Filter Chips Row
        if (visibleFindings.isNotEmpty() || hiddenCount > 0) {
            item(key = "filter_row") {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    listOf(
                        ReportFilterChip.ALL to "Все (${visibleFindings.size})",
                        ReportFilterChip.DANGER to "Критично",
                        ReportFilterChip.DELETED to "Удалённые",
                    ).forEach { (chip, label) ->
                        val sel = activeFilter == chip
                        Box(
                            modifier = Modifier
                                .clip(CircleShape)
                                .background(if (sel) MonoPalette.PrimaryContainer else MonoPalette.SurfaceContainer)
                                .clickable { activeFilter = chip }
                                .padding(horizontal = 14.dp, vertical = 7.dp),
                        ) {
                            Text(
                                text = label,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = if (sel) FontWeight.SemiBold else FontWeight.Normal,
                                color = if (sel) MonoPalette.OnPrimaryContainer else MonoPalette.TextSecondary,
                            )
                        }
                    }
                    if (hiddenCount > 0) {
                        Box(
                            modifier = Modifier
                                .clip(CircleShape)
                                .background(MonoPalette.SurfaceHigh)
                                .clickable(onClick = onRestoreDismissed)
                                .padding(horizontal = 14.dp, vertical = 7.dp),
                        ) {
                            Text(
                                text = "Вернуть ($hiddenCount)",
                                style = MaterialTheme.typography.labelMedium,
                                color = MonoPalette.Primary,
                            )
                        }
                    }
                }
            }
        }

        // Findings List with Inline Highlighted Log Lines
        if (filteredFindings.isEmpty()) {
            item(key = "empty_findings") {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(24.dp))
                        .background(MonoPalette.SurfaceContainer)
                        .padding(24.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = if (visibleFindings.isEmpty()) "Находок не обнаружено." else "Нет совпадений по фильтру.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MonoPalette.TextSecondary,
                    )
                }
            }
        } else {
            itemsIndexed(
                items = filteredFindings,
                key = { idx, f -> "${idx}_${findingDismissKey(f.item)}" },
                contentType = { _, _ -> "finding" },
            ) { idx, f ->
                ExpressiveFindingCard(
                    index = idx + 1,
                    status = f.status,
                    item = f.item,
                    canJumpToSource = canJumpToSource,
                    onDismiss = { onDismissFinding(findingDismissKey(f.item)) },
                    onJumpToLine = onJumpToLine,
                )
            }
        }

        // Bottom Footer: Accounts, iCloud / Telegram & Factory Reset / First Boot
        if (accountsRows.isNotEmpty()) {
            item(key = "accounts_footer") {
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(
                        text = "Аккаунты, iCloud / Telegram и первый запуск",
                        style = MaterialTheme.typography.labelMedium,
                        color = MonoPalette.TextSecondary,
                        modifier = Modifier.padding(start = 4.dp, top = 6.dp, bottom = 4.dp),
                    )
                    accountsRows.forEachIndexed { idx, (label, value) ->
                        val copyPayload = remember(label, value) {
                            when {
                                label.contains("UDID", ignoreCase = true) -> value.trim()
                                value.contains("altDSID:", ignoreCase = true) -> {
                                    Regex("altDSID:\\s*([A-Za-z0-9-]+)").find(value)?.groupValues?.getOrNull(1) ?: value.trim()
                                }
                                else -> value.trim()
                            }
                        }
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(groupItemShape(idx, accountsRows.size))
                                .background(MonoPalette.SurfaceContainer)
                                .clickable { onCopyText(copyPayload) }
                                .padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text(
                                    text = label,
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MonoPalette.TextPrimary,
                                    modifier = Modifier.weight(1f),
                                )
                                Icon(
                                    imageVector = Icons.Default.ContentCopy,
                                    contentDescription = "Копировать",
                                    tint = MonoPalette.TextMuted,
                                    modifier = Modifier.size(14.dp),
                                )
                            }
                            Text(
                                text = value,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = MonoPalette.TextSecondary,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ExpressiveFindingCard(
    index: Int,
    status: FindingStatus,
    item: EvidenceItem,
    canJumpToSource: Boolean,
    onDismiss: () -> Unit,
    onJumpToLine: (String, Long) -> Unit,
) {
    val accent = StatusColors.forStatus(status)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(24.dp))
            .background(MonoPalette.SurfaceContainer)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Box(
                modifier = Modifier
                    .padding(top = 6.dp)
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(accent),
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "$index. ${item.label}",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MonoPalette.TextPrimary,
                )
                if (!item.timestamp.isNullOrBlank()) {
                    Text(
                        text = item.timestamp!!,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MonoPalette.TextMuted,
                    )
                }
            }
            Box(
                modifier = Modifier
                    .size(28.dp)
                    .clip(CircleShape)
                    .background(MonoPalette.SurfaceHigh)
                    .clickable(onClick = onDismiss),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Default.Close,
                    contentDescription = "Скрыть",
                    tint = MonoPalette.TextMuted,
                    modifier = Modifier.size(15.dp),
                )
            }
        }

        // Inline Highlighted Log Line (3dp left accent bar)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(MonoPalette.SurfaceLow),
        ) {
            Box(
                modifier = Modifier
                    .width(3.dp)
                    .heightIn(min = 38.dp)
                    .background(accent),
            )
            Text(
                text = if (item.lineNumber != null) "${item.lineNumber}  ${item.observed}" else item.observed,
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                fontSize = 11.5.sp,
                color = MonoPalette.TextPrimary,
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 9.dp),
            )
        }

        Text(
            text = item.rationale,
            style = MaterialTheme.typography.bodySmall,
            color = MonoPalette.TextSecondary,
        )

        if (item.sourceFile != null && item.lineNumber != null) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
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
                Box(
                    modifier = Modifier
                        .clip(CircleShape)
                        .background(if (canJumpToSource) MonoPalette.SecondaryContainer else MonoPalette.SurfaceHigh)
                        .clickable(enabled = canJumpToSource) { onJumpToLine(item.sourceFile!!, item.lineNumber!!) }
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                ) {
                    Text(
                        text = "В файле",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Medium,
                        color = if (canJumpToSource) MonoPalette.OnSecondaryContainer else MonoPalette.TextMuted,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ExpressiveAppUsageTab(
    report: AnalysisReport,
    canJumpToSource: Boolean,
    selectedFilter: FindingStatus?,
    expandedIds: Set<String>,
    onSelectFilter: (FindingStatus?) -> Unit,
    onToggleDetector: (String) -> Unit,
    onJumpToLine: (String, Long) -> Unit,
    onCopyText: (String) -> Unit,
) {
    var subTab by remember(report.id) { mutableStateOf(0) } // 0 = Приложения, 1 = Модули
    var search by remember(report.id) { mutableStateOf("") }
    var selectedApp by remember(report.id) { mutableStateOf<EvidenceItem?>(null) }

    val usageDetector = remember(report) {
        report.detectors.firstOrNull { it.id == "app_usage_analytics" }
    }
    val allApps = remember(usageDetector) { usageDetector?.evidence.orEmpty() }
    val filteredApps = remember(allApps, search) {
        val q = search.trim().lowercase()
        if (q.isEmpty()) allApps else allApps.filter { item ->
            item.label.lowercase().contains(q) || item.observed.lowercase().contains(q)
        }
    }

    if (selectedApp != null) {
        val app = selectedApp!!
        val parts = app.label.split("|", limit = 2)
        val displayName = parts.getOrNull(0).orEmpty().ifBlank { app.label }
        val pkgName = parts.getOrNull(1).orEmpty().ifBlank { displayName }
        val detailLines = remember(app) {
            app.rationale.lines().map { it.trim() }.filter { it.isNotEmpty() }
        }
        val metaLines = remember(detailLines) { detailLines.filter { !it.startsWith("•") && !it.endsWith(":") } }
        val sessionHeader = remember(detailLines) { detailLines.firstOrNull { it.endsWith(":") } }
        val sessionLines = remember(detailLines) { detailLines.filter { it.startsWith("•") } }

        ModalBottomSheet(
            onDismissRequest = { selectedApp = null },
            containerColor = MonoPalette.SurfaceContainer,
            contentColor = MonoPalette.TextPrimary,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .padding(horizontal = 20.dp, vertical = 4.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = displayName,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = MonoPalette.TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier
                                .padding(top = 2.dp)
                                .clip(RoundedCornerShape(8.dp))
                                .clickable { onCopyText(pkgName) }
                                .padding(vertical = 2.dp),
                        ) {
                            Text(
                                text = pkgName,
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = MonoPalette.TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Icon(
                                imageVector = Icons.Default.ContentCopy,
                                contentDescription = "Копировать пакет",
                                tint = MonoPalette.TextMuted,
                                modifier = Modifier.size(12.dp),
                            )
                        }
                    }
                    IconButton(onClick = { selectedApp = null }) {
                        Icon(Icons.Default.Close, contentDescription = "Закрыть", tint = MonoPalette.TextSecondary)
                    }
                }

                // Meta summary box
                if (metaLines.isNotEmpty()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(18.dp))
                            .background(MonoPalette.SurfaceLow)
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        metaLines.forEach { line ->
                            val kv = line.split(":", limit = 2)
                            if (kv.size == 2) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = kv[0].trim(),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MonoPalette.TextMuted,
                                    )
                                    Text(
                                        text = kv[1].trim(),
                                        style = MaterialTheme.typography.bodySmall,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Medium,
                                        color = MonoPalette.TextPrimary,
                                    )
                                }
                            } else {
                                Text(
                                    text = line,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MonoPalette.TextSecondary,
                                )
                            }
                        }
                    }
                }

                // Sessions / Daily timeline list
                if (sessionLines.isNotEmpty()) {
                    Text(
                        text = sessionHeader ?: "Сессии и активность",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MonoPalette.TextSecondary,
                    )
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 280.dp)
                            .clip(RoundedCornerShape(18.dp))
                            .background(MonoPalette.SurfaceLow),
                        contentPadding = PaddingValues(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        itemsIndexed(sessionLines, key = { idx, _ -> idx }) { _, sLine ->
                            val clean = sLine.removePrefix("•").trim()
                            Text(
                                text = clean,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 12.sp,
                                color = MonoPalette.TextPrimary,
                            )
                        }
                    }
                } else {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(18.dp))
                            .background(MonoPalette.SurfaceLow)
                            .padding(14.dp),
                    ) {
                        Text(
                            text = "Подробные сессии за последние 24ч отсутствуют в дампе — доступно только суммарное время.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MonoPalette.TextMuted,
                        )
                    }
                }

                Button(
                    onClick = { onCopyText(pkgName) },
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MonoPalette.Primary,
                        contentColor = MonoPalette.OnPrimary,
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 12.dp),
                ) {
                    Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Копировать пакет", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        // Sub-tab segmented switcher: Приложения | Модули
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 4.dp)
                .clip(CircleShape)
                .background(MonoPalette.SurfaceContainer)
                .padding(4.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            val tabs = listOf(
                0 to "Приложения (${allApps.size})",
                1 to "Модули (${report.detectors.size})",
            )
            tabs.forEach { (idx, title) ->
                val active = subTab == idx
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(CircleShape)
                        .background(if (active) MonoPalette.Primary else Color.Transparent)
                        .clickable { subTab = idx }
                        .padding(vertical = 8.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                        color = if (active) MonoPalette.OnPrimary else MonoPalette.TextSecondary,
                    )
                }
            }
        }

        if (subTab == 1) {
            ExpressiveLogsTab(
                report = report,
                canJumpToSource = canJumpToSource,
                selectedFilter = selectedFilter,
                expandedIds = expandedIds,
                onSelectFilter = onSelectFilter,
                onToggleDetector = onToggleDetector,
                onJumpToLine = onJumpToLine,
            )
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 104.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                // Search by package or app name
                item(key = "usage_search") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(46.dp)
                            .clip(CircleShape)
                            .background(MonoPalette.SurfaceHigh)
                            .padding(horizontal = 16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(Icons.Default.Search, contentDescription = null, tint = MonoPalette.TextMuted, modifier = Modifier.size(18.dp))
                        Box(modifier = Modifier.weight(1f)) {
                            if (search.isEmpty()) {
                                Text("Поиск по пакету или названию…", style = MaterialTheme.typography.bodySmall, color = MonoPalette.TextMuted)
                            }
                            BasicTextField(
                                value = search,
                                onValueChange = { search = it },
                                singleLine = true,
                                textStyle = TextStyle(color = MonoPalette.TextPrimary, fontSize = 13.sp, fontFamily = FontFamily.Monospace),
                                cursorBrush = SolidColor(MonoPalette.Primary),
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        if (search.isNotEmpty()) {
                            IconButton(onClick = { search = "" }, modifier = Modifier.size(24.dp)) {
                                Icon(Icons.Default.Close, contentDescription = "Очистить", tint = MonoPalette.TextMuted, modifier = Modifier.size(16.dp))
                            }
                        }
                    }
                }

                // Summary header card
                if (usageDetector != null) {
                    item(key = "usage_summary") {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(18.dp))
                                .background(MonoPalette.SurfaceContainer)
                                .padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = usageDetector.summary,
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MonoPalette.TextPrimary,
                                )
                                Text(
                                    text = "Нажми на приложение для сессий и дат",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MonoPalette.TextMuted,
                                )
                            }
                        }
                    }
                }

                if (filteredApps.isEmpty()) {
                    item(key = "usage_empty") {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(22.dp))
                                .background(MonoPalette.SurfaceContainer)
                                .padding(24.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = if (allApps.isEmpty()) {
                                    "В этом дампе нет секции usagestats / BatteryUISysdiagnose."
                                } else {
                                    "По запросу ничего не найдено."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MonoPalette.TextSecondary,
                            )
                        }
                    }
                } else {
                    itemsIndexed(
                        items = filteredApps,
                        key = { idx, it -> "${it.label}_$idx" },
                        contentType = { _, _ -> "app_usage_row" },
                    ) { idx, item ->
                        val parts = item.label.split("|", limit = 2)
                        val displayName = parts.getOrNull(0).orEmpty().ifBlank { item.label }
                        val pkgName = parts.getOrNull(1).orEmpty().ifBlank { displayName }
                        val primaryDuration = item.observed.substringBefore(" · ").trim()
                        val subInfo = item.observed.substringAfter(" · ", "").trim()

                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(groupItemShape(idx, filteredApps.size))
                                .background(MonoPalette.SurfaceContainer)
                                .clickable { selectedApp = item }
                                .padding(horizontal = 16.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Text(
                                    text = displayName,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MonoPalette.TextPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = pkgName,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MonoPalette.TextMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                if (subInfo.isNotEmpty()) {
                                    Text(
                                        text = subInfo,
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        color = MonoPalette.TextSecondary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                            Spacer(Modifier.width(10.dp))
                            Box(
                                modifier = Modifier
                                    .clip(CircleShape)
                                    .background(MonoPalette.SecondaryContainer)
                                    .padding(horizontal = 10.dp, vertical = 5.dp),
                            ) {
                                Text(
                                    text = primaryDuration,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.SemiBold,
                                    color = MonoPalette.OnSecondaryContainer,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ExpressiveLogsTab(
    report: AnalysisReport,
    canJumpToSource: Boolean,
    selectedFilter: FindingStatus?,
    expandedIds: Set<String>,
    onSelectFilter: (FindingStatus?) -> Unit,
    onToggleDetector: (String) -> Unit,
    onJumpToLine: (String, Long) -> Unit,
) {
    val filtered = remember(report, selectedFilter) {
        if (selectedFilter == null) report.detectors else report.detectors.filter { it.status == selectedFilter }
    }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item(key = "log_filters") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                val statuses = listOf<FindingStatus?>(null, FindingStatus.DANGER, FindingStatus.WARNING, FindingStatus.CLEAN)
                statuses.forEach { st ->
                    val cnt = if (st == null) report.detectors.size else report.detectors.count { it.status == st }
                    if (st == null || cnt > 0) {
                        val sel = selectedFilter == st
                        Box(
                            modifier = Modifier
                                .clip(CircleShape)
                                .background(if (sel) MonoPalette.PrimaryContainer else MonoPalette.SurfaceContainer)
                                .clickable { onSelectFilter(if (sel) null else st) }
                                .padding(horizontal = 14.dp, vertical = 7.dp),
                        ) {
                            Text(
                                text = if (st == null) "Все ($cnt)" else "${StatusColors.labelRu(st)} ($cnt)",
                                style = MaterialTheme.typography.labelMedium,
                                color = if (sel) MonoPalette.OnPrimaryContainer else MonoPalette.TextSecondary,
                            )
                        }
                    }
                }
            }
        }

        items(filtered, key = { it.id }) { det ->
            val expanded = det.id in expandedIds
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(22.dp))
                    .background(MonoPalette.SurfaceContainer)
                    .animateContentSize(spring(stiffness = Spring.StiffnessMediumLow))
                    .clickable { onToggleDetector(det.id) }
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(9.dp)
                            .clip(CircleShape)
                            .background(StatusColors.forStatus(det.status)),
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = det.title,
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MonoPalette.TextPrimary,
                        )
                        Text(
                            text = det.summary,
                            style = MaterialTheme.typography.labelSmall,
                            color = MonoPalette.TextSecondary,
                        )
                    }
                    Icon(
                        imageVector = if (expanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                        contentDescription = null,
                        tint = MonoPalette.TextMuted,
                    )
                }

                if (expanded) {
                    detectorRussianComment(det.id)?.let { comment ->
                        Text(
                            text = comment,
                            style = MaterialTheme.typography.labelSmall,
                            color = MonoPalette.TextMuted,
                        )
                    }
                    det.evidence.take(15).forEach { ev ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .background(MonoPalette.SurfaceLow)
                                .clickable(enabled = canJumpToSource && ev.sourceFile != null && ev.lineNumber != null) {
                                    onJumpToLine(ev.sourceFile!!, ev.lineNumber!!)
                                }
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = ev.label,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MonoPalette.TextPrimary,
                            )
                            Text(
                                text = ev.observed,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                color = MonoPalette.TextSecondary,
                                maxLines = 3,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
            }
        }
    }
}

private enum class RulesSubTab { IOS, ANDROID, TXT }

@Composable
private fun ExpressiveRulesTab(
    rawDbText: String,
    dbRules: List<DbRuleEntry>,
    ignoreCount: Int,
    onImportTxt: () -> Unit,
    onExportTxt: () -> Unit,
    onSaveRawTxt: (String) -> Unit,
    onResetDefault: () -> Unit,
    onAddRule: (RulePlatform, FindingStatus, String, String, String, Boolean) -> Unit,
    onDeleteRule: (String) -> Unit,
) {
    var subTab by remember { mutableStateOf(RulesSubTab.IOS) }
    var searchQuery by remember { mutableStateOf("") }
    var showAddForm by remember { mutableStateOf(false) }

    var newPattern by remember { mutableStateOf("") }
    var newDesc by remember { mutableStateOf("") }
    var newIsDanger by remember { mutableStateOf(true) }
    var newIsRegex by remember { mutableStateOf(false) }

    var editorText by remember(rawDbText) { mutableStateOf(rawDbText) }

    val iosRules = remember(dbRules) { dbRules.filter { it.platform == RulePlatform.IOS } }
    val androidRules = remember(dbRules) { dbRules.filter { it.platform == RulePlatform.ANDROID } }
    val activeList = if (subTab == RulesSubTab.IOS) iosRules else androidRules
    val filtered = remember(activeList, searchQuery) {
        val q = searchQuery.trim().lowercase()
        if (q.isEmpty()) activeList else activeList.filter {
            it.pattern.lowercase().contains(q) || it.description.lowercase().contains(q) || it.category.lowercase().contains(q)
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        // Segmented Switcher
        item(key = "rules_switcher") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(CircleShape)
                    .background(MonoPalette.SurfaceContainer)
                    .padding(4.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                listOf(
                    RulesSubTab.IOS to "iOS (${iosRules.size})",
                    RulesSubTab.ANDROID to "Android (${androidRules.size})",
                    RulesSubTab.TXT to ".TXT",
                ).forEach { (t, lbl) ->
                    val sel = subTab == t
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(36.dp)
                            .clip(CircleShape)
                            .background(if (sel) MonoPalette.SecondaryContainer else Color.Transparent)
                            .clickable { subTab = t },
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = lbl,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = if (sel) FontWeight.SemiBold else FontWeight.Normal,
                            color = if (sel) MonoPalette.OnSecondaryContainer else MonoPalette.TextMuted,
                            maxLines = 1,
                        )
                    }
                }
            }
        }

        if (subTab == RulesSubTab.TXT) {
            item(key = "txt_toolbar") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(24.dp))
                        .background(MonoPalette.SurfaceContainer)
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "rules_db.txt · Исключений: $ignoreCount",
                        style = MaterialTheme.typography.titleSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MonoPalette.TextPrimary,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        Button(
                            onClick = { onSaveRawTxt(editorText) },
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = MonoPalette.Primary, contentColor = MonoPalette.OnPrimary),
                            modifier = Modifier.weight(1f),
                        ) { Text("Сохранить", fontWeight = FontWeight.SemiBold) }
                        Button(
                            onClick = onExportTxt,
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = MonoPalette.SurfaceHigh, contentColor = MonoPalette.TextPrimary),
                        ) { Text("Экспорт") }
                        Button(
                            onClick = onImportTxt,
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = MonoPalette.SurfaceHigh, contentColor = MonoPalette.TextPrimary),
                        ) { Icon(Icons.Default.UploadFile, contentDescription = "Импорт", modifier = Modifier.size(16.dp)) }
                    }
                    TextButton(onClick = onResetDefault) {
                        Text("Сбросить к стандартной базе", color = MonoPalette.TextMuted, style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
            item(key = "txt_editor") {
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
            // Pill Search Bar + "+ Правило"
            item(key = "rules_search") {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .clip(CircleShape)
                        .background(MonoPalette.SurfaceHigh)
                        .padding(start = 16.dp, end = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(Icons.Default.Search, contentDescription = null, tint = MonoPalette.TextMuted, modifier = Modifier.size(18.dp))
                    Box(modifier = Modifier.weight(1f)) {
                        if (searchQuery.isEmpty()) {
                            Text("Поиск (Relaxin, TrollStore, KSU…)", style = MaterialTheme.typography.bodySmall, color = MonoPalette.TextMuted)
                        }
                        BasicTextField(
                            value = searchQuery,
                            onValueChange = { searchQuery = it },
                            singleLine = true,
                            textStyle = TextStyle(color = MonoPalette.TextPrimary, fontSize = 13.sp),
                            cursorBrush = SolidColor(MonoPalette.Primary),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    Box(
                        modifier = Modifier
                            .clip(CircleShape)
                            .background(MonoPalette.Primary)
                            .clickable { showAddForm = !showAddForm }
                            .padding(horizontal = 14.dp, vertical = 8.dp),
                    ) {
                        Text(
                            text = if (showAddForm) "Скрыть" else "+ Правило",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MonoPalette.OnPrimary,
                        )
                    }
                }
            }

            // Animated Add Form
            item(key = "add_form") {
                AnimatedVisibility(
                    visible = showAddForm,
                    enter = expandVertically() + fadeIn(),
                    exit = shrinkVertically() + fadeOut(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(24.dp))
                            .background(MonoPalette.SurfaceHigh)
                            .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        OutlinedTextField(
                            value = newPattern,
                            onValueChange = { newPattern = it },
                            label = { Text("Паттерн (напр. com.aapl.relaxin)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = newDesc,
                            onValueChange = { newDesc = it },
                            label = { Text("Описание") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                Box(
                                    modifier = Modifier
                                        .clip(CircleShape)
                                        .background(if (newIsDanger) StatusColors.DangerContainer else StatusColors.WarningContainer)
                                        .clickable { newIsDanger = !newIsDanger }
                                        .padding(horizontal = 12.dp, vertical = 6.dp),
                                ) {
                                    Text(
                                        text = if (newIsDanger) "Критично" else "Внимание",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (newIsDanger) StatusColors.OnDangerContainer else StatusColors.OnWarningContainer,
                                    )
                                }
                                Text("Regex", style = MaterialTheme.typography.labelSmall, color = MonoPalette.TextSecondary)
                                Switch(checked = newIsRegex, onCheckedChange = { newIsRegex = it })
                            }
                            Button(
                                onClick = {
                                    if (newPattern.isNotBlank()) {
                                        val plat = if (subTab == RulesSubTab.IOS) RulePlatform.IOS else RulePlatform.ANDROID
                                        onAddRule(
                                            plat,
                                            if (newIsDanger) FindingStatus.DANGER else FindingStatus.WARNING,
                                            newPattern.trim(),
                                            newDesc.trim().ifBlank { "Своё правило" },
                                            "Своё",
                                            newIsRegex,
                                        )
                                        newPattern = ""
                                        newDesc = ""
                                        showAddForm = false
                                    }
                                },
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = MonoPalette.Primary, contentColor = MonoPalette.OnPrimary),
                            ) {
                                Text("Добавить", fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
            }

            // Grouped Rules List
            itemsIndexed(
                items = filtered,
                key = { idx, r -> "${idx}_${r.platform}_${r.pattern}" },
                contentType = { _, _ -> "rule" },
            ) { idx, rule ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(groupItemShape(idx, filtered.size))
                        .background(MonoPalette.SurfaceContainer)
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(StatusColors.forStatus(rule.severity)),
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (rule.isRegex) "[regex] ${rule.pattern}" else rule.pattern,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Medium,
                            color = MonoPalette.TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = "${rule.description} · ${rule.category}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MonoPalette.TextSecondary,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Box(
                        modifier = Modifier
                            .size(28.dp)
                            .clip(CircleShape)
                            .background(MonoPalette.SurfaceHigh)
                            .clickable { onDeleteRule(rule.pattern) },
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Default.Close,
                            contentDescription = "Удалить",
                            tint = MonoPalette.TextMuted,
                            modifier = Modifier.size(14.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ExpressiveMiniDbTab(
    savedChecks: List<AnalysisReport>,
    miniDbText: String,
    onOpen: (AnalysisReport) -> Unit,
    onDelete: (String) -> Unit,
    onExportMiniDb: () -> Unit,
) {
    var search by remember { mutableStateOf("") }
    var statusFilter by remember { mutableStateOf<FindingStatus?>(null) }
    var platformFilter by remember { mutableStateOf<RulePlatform?>(null) }
    var showTxt by remember { mutableStateOf(false) }

    val filtered = remember(savedChecks, search, statusFilter, platformFilter) {
        val q = search.trim().lowercase()
        savedChecks.filter { r ->
            val matchStatus = statusFilter == null || r.overallStatus == statusFilter
            val isIos = ReportExporter.isIosDevice(r.device)
            val matchPlatform = when (platformFilter) {
                null -> true
                RulePlatform.IOS -> isIos
                RulePlatform.ANDROID -> !isIos
            }
            val matchQuery = q.isEmpty() ||
                r.device.serial.lowercase().contains(q) ||
                r.device.deviceName.lowercase().contains(q) ||
                r.note.lowercase().contains(q) ||
                r.fileName.lowercase().contains(q) ||
                ReportExporter.toMiniDbLine(r).lowercase().contains(q)
            matchStatus && matchPlatform && matchQuery
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        // Search by Serial / Device / Note + .TXT toggle
        item(key = "db_search") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .clip(CircleShape)
                    .background(MonoPalette.SurfaceHigh)
                    .padding(start = 16.dp, end = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(Icons.Default.Search, contentDescription = null, tint = MonoPalette.TextMuted, modifier = Modifier.size(18.dp))
                Box(modifier = Modifier.weight(1f)) {
                    if (search.isEmpty()) {
                        Text("Поиск по серийке, устройству или заметке…", style = MaterialTheme.typography.bodySmall, color = MonoPalette.TextMuted)
                    }
                    BasicTextField(
                        value = search,
                        onValueChange = { search = it },
                        singleLine = true,
                        textStyle = TextStyle(color = MonoPalette.TextPrimary, fontSize = 13.sp, fontFamily = FontFamily.Monospace),
                        cursorBrush = SolidColor(MonoPalette.Primary),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                Box(
                    modifier = Modifier
                        .clip(CircleShape)
                        .background(MonoPalette.SecondaryContainer)
                        .clickable { showTxt = !showTxt }
                        .padding(horizontal = 12.dp, vertical = 7.dp),
                ) {
                    Text(
                        text = if (showTxt) "Список" else ".TXT",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MonoPalette.OnSecondaryContainer,
                    )
                }
            }
        }

        // Quick Status & Platform Filter Chips
        if (!showTxt) {
            item(key = "db_filters") {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    val statusChips = listOf(
                        null to "Все (${savedChecks.size})",
                        FindingStatus.DANGER to "DANGER",
                        FindingStatus.WARNING to "WARNING",
                        FindingStatus.CLEAN to "CLEAN",
                    )
                    statusChips.forEach { (st, label) ->
                        val active = statusFilter == st
                        Box(
                            modifier = Modifier
                                .clip(CircleShape)
                                .background(if (active) MonoPalette.Primary else MonoPalette.SurfaceContainer)
                                .clickable { statusFilter = st }
                                .padding(horizontal = 12.dp, vertical = 7.dp),
                        ) {
                            Text(
                                text = label,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                color = if (active) MonoPalette.OnPrimary else MonoPalette.TextSecondary,
                            )
                        }
                    }
                    val platChips = listOf(
                        RulePlatform.IOS to "iOS",
                        RulePlatform.ANDROID to "Android",
                    )
                    platChips.forEach { (pl, label) ->
                        val active = platformFilter == pl
                        Box(
                            modifier = Modifier
                                .clip(CircleShape)
                                .background(if (active) MonoPalette.SecondaryContainer else MonoPalette.SurfaceContainer)
                                .clickable { platformFilter = if (active) null else pl }
                                .padding(horizontal = 12.dp, vertical = 7.dp),
                        ) {
                            Text(
                                text = label,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                color = if (active) MonoPalette.OnSecondaryContainer else MonoPalette.TextSecondary,
                            )
                        }
                    }
                }
            }
        }

        if (showTxt) {
            item(key = "db_txt_view") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(24.dp))
                        .background(MonoPalette.SurfaceContainer)
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = "checks_db.txt",
                            style = MaterialTheme.typography.titleSmall,
                            fontFamily = FontFamily.Monospace,
                            color = MonoPalette.TextPrimary,
                        )
                        Button(
                            onClick = onExportMiniDb,
                            shape = RoundedCornerShape(999.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = MonoPalette.Primary, contentColor = MonoPalette.OnPrimary),
                        ) {
                            Text("Экспорт .txt", fontWeight = FontWeight.SemiBold)
                        }
                    }
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .background(MonoPalette.SurfaceLow)
                            .horizontalScroll(rememberScrollState())
                            .padding(12.dp),
                    ) {
                        Text(
                            text = miniDbText.ifBlank { "# Мини-БД проверок пуста" },
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            color = MonoPalette.TextSecondary,
                        )
                    }
                }
            }
        } else if (filtered.isEmpty()) {
            item(key = "db_empty") {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(24.dp))
                        .background(MonoPalette.SurfaceContainer)
                        .padding(28.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = if (savedChecks.isEmpty()) "Мини-БД пуста. Нажми «+ В БД» в отчёте." else "По запросу ничего не найдено.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MonoPalette.TextSecondary,
                    )
                }
            }
        } else {
            itemsIndexed(
                items = filtered,
                key = { _, r -> r.id },
                contentType = { _, _ -> "db_row" },
            ) { idx, rep ->
                val unknownSn = ReportExporter.isUnknownSerial(rep.device.serial)
                val dateFmt = remember(rep.timestampMs) {
                    SimpleDateFormat("dd.MM.yy HH:mm", Locale.getDefault()).format(Date(rep.timestampMs))
                }
                val findingsPreview = remember(rep.id, rep.note) {
                    val parts = ReportExporter.toMiniDbLine(rep).split(" | ")
                    parts.getOrNull(4).orEmpty().ifBlank { "Чисто" }
                }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(groupItemShape(idx, filtered.size))
                        .background(MonoPalette.SurfaceContainer)
                        .clickable { onOpen(rep) }
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .clip(CircleShape)
                                    .background(StatusColors.forStatus(rep.overallStatus)),
                            )
                            Text(
                                text = "${rep.device.deviceName} · ${ReportExporter.formatOs(rep.device)}",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MonoPalette.TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        IconButton(
                            onClick = { onDelete(rep.id) },
                            modifier = Modifier.size(28.dp),
                        ) {
                            Icon(Icons.Default.Delete, contentDescription = "Удалить", tint = MonoPalette.TextMuted, modifier = Modifier.size(16.dp))
                        }
                    }

                    if (rep.note.isNotBlank()) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(10.dp))
                                .background(MonoPalette.SecondaryContainer)
                                .padding(horizontal = 10.dp, vertical = 4.dp),
                        ) {
                            Text(
                                text = rep.note.trim(),
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Medium,
                                color = MonoPalette.OnSecondaryContainer,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        if (unknownSn) {
                            Box(
                                modifier = Modifier
                                    .clip(CircleShape)
                                    .background(StatusColors.WarningContainer)
                                    .padding(horizontal = 8.dp, vertical = 2.dp),
                            ) {
                                Text(
                                    text = "SN: Unknown",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    color = StatusColors.OnWarningContainer,
                                )
                            }
                        } else {
                            Text(
                                text = "SN: ${ReportExporter.displaySerial(rep.device.serial)}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = MonoPalette.TextPrimary,
                            )
                        }
                        Text(
                            text = dateFmt,
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = MonoPalette.TextMuted,
                        )
                    }

                    Text(
                        text = findingsPreview,
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = MonoPalette.TextSecondary,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LineViewerBottomSheet(
    state: LineViewerState,
    onCopyLine: (String) -> Unit,
    onAddIgnore: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val listState = rememberLazyListState()

    val targetLineText = remember(state.lines, state.targetLine) {
        state.lines.firstOrNull { it.lineNumber == state.targetLine }?.text.orEmpty()
    }

    LaunchedEffect(state.lines) {
        val idx = state.lines.indexOfFirst { it.lineNumber == state.targetLine }
        if (idx >= 0) {
            listState.scrollToItem((idx - 4).coerceAtLeast(0))
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MonoPalette.SurfaceContainer,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp)
                .padding(bottom = 26.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = state.sourceFile,
                        style = MaterialTheme.typography.labelLarge,
                        fontFamily = FontFamily.Monospace,
                        color = MonoPalette.TextPrimary,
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
                    Icon(Icons.Default.Close, contentDescription = "Закрыть", tint = MonoPalette.TextSecondary)
                }
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(360.dp)
                    .clip(RoundedCornerShape(18.dp))
                    .background(MonoPalette.SurfaceLow),
            ) {
                when {
                    state.isLoading -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator(color = MonoPalette.Primary)
                    }
                    state.error != null -> Box(Modifier.fillMaxSize().padding(20.dp), contentAlignment = Alignment.Center) {
                        Text(state.error, style = MaterialTheme.typography.bodySmall, color = MonoPalette.TextSecondary)
                    }
                    else -> LazyColumn(
                        state = listState,
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(vertical = 8.dp),
                    ) {
                        items(state.lines, key = { it.lineNumber }) { line ->
                            val isTarget = line.lineNumber == state.targetLine
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(if (isTarget) StatusColors.DangerContainer.copy(alpha = 0.65f) else Color.Transparent)
                                    .padding(horizontal = 10.dp, vertical = 4.dp),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Text(
                                    text = "${line.lineNumber}",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = if (isTarget) StatusColors.OnDangerContainer else MonoPalette.TextMuted,
                                    modifier = Modifier.width(52.dp),
                                )
                                Text(
                                    text = line.text,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.5.sp,
                                    color = if (isTarget) MonoPalette.TextPrimary else MonoPalette.TextSecondary,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }
                    }
                }
            }

            if (targetLineText.isNotBlank()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = { onCopyLine(targetLineText) },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = MonoPalette.Primary, contentColor = MonoPalette.OnPrimary),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Копировать строку", fontWeight = FontWeight.SemiBold)
                    }
                    Button(
                        onClick = { onAddIgnore(targetLineText.trim().take(64)) },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = MonoPalette.SurfaceHigh, contentColor = MonoPalette.TextPrimary),
                    ) {
                        Text("В игнор")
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
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = MonoPalette.SurfaceContainer,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = "Экспорт и сохранение",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                color = MonoPalette.TextPrimary,
            )
            val actions = listOf(
                Triple(if (isSaved) "Обновить запись в мини-БД" else "Занести в мини-БД (checks_db.txt)", "Поиск по серийке", onSaveToHistory),
                Triple("Экспорт .TXT отчёта", "1:1 с HTML, удобно для чата", { onExport(ExportFormat.TXT) }),
                Triple("Экспорт .HTML отчёта", "Тёмный стиль, открывается в браузере", { onExport(ExportFormat.HTML) }),
                Triple("Экспорт .JSON", "Полные структурированные данные", { onExport(ExportFormat.JSON) }),
            )
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                actions.forEachIndexed { idx, (title, sub, act) ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(groupItemShape(idx, actions.size))
                            .background(MonoPalette.SurfaceHigh)
                            .clickable(onClick = act)
                            .padding(horizontal = 16.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, color = MonoPalette.TextPrimary)
                            Text(sub, style = MaterialTheme.typography.labelSmall, color = MonoPalette.TextMuted)
                        }
                        Icon(Icons.Default.IosShare, contentDescription = null, tint = MonoPalette.TextSecondary, modifier = Modifier.size(17.dp))
                    }
                }
            }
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
        containerColor = MonoPalette.SurfaceContainer,
        title = { Text("Занести в мини-БД", color = MonoPalette.TextPrimary) },
        text = {
            OutlinedTextField(
                value = note,
                onValueChange = { note = it },
                label = { Text("Заметка (необязательно)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(note) },
                colors = ButtonDefaults.buttonColors(containerColor = MonoPalette.Primary, contentColor = MonoPalette.OnPrimary),
            ) {
                Text("Сохранить")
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
private fun LogsEmptyState(onPickFile: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text("Логи пока пусты", style = MaterialTheme.typography.titleMedium, color = MonoPalette.TextPrimary)
        Spacer(Modifier.height(6.dp))
        Text("Выберите файл, чтобы увидеть разбор по всем модулям.", style = MaterialTheme.typography.bodySmall, color = MonoPalette.TextMuted)
        Spacer(Modifier.height(16.dp))
        Button(
            onClick = onPickFile,
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(containerColor = MonoPalette.Primary, contentColor = MonoPalette.OnPrimary),
        ) {
            Text("Выбрать файл", fontWeight = FontWeight.SemiBold)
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
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(28.dp))
                .background(MonoPalette.SurfaceContainer)
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Icon(Icons.Default.ErrorOutline, contentDescription = null, tint = StatusColors.Danger, modifier = Modifier.size(40.dp))
            Spacer(Modifier.height(12.dp))
            Text("Не удалось прочитать файл", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, color = MonoPalette.TextPrimary)
            Spacer(Modifier.height(6.dp))
            Text(message, style = MaterialTheme.typography.bodySmall, color = MonoPalette.TextSecondary)
            Spacer(Modifier.height(18.dp))
            Button(
                onClick = onPickFile,
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = MonoPalette.Primary, contentColor = MonoPalette.OnPrimary),
            ) {
                Text("Выбрать другой файл", fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

private fun detectorRussianComment(detectorId: String): String? = when (detectorId) {
    "bootloader" -> "Состояние загрузчика, Verified Boot, VBMeta и подпись прошивки."
    "kernel_integrity" -> "Кастомные/патченые теги ядра (-Wild, SukiSU, KSU, SUSFS, -dirty), нестоковый хост сборки и cmdline."
    "root_managers" -> "Активные сокеты/демоны (/data/adb, ReZygisk, NeoZygisk, NoHello, Mountify, zygiskd64, ksud, SUSFS, TrickyStore) с отсевом фейк-рута."
    "su_binaries" -> "Бинарники su и прямые пути в /data/adb, /system/bin/su, /sbin/su."
    "mounts" -> "Анализ mountinfo и /proc/mounts на подмену системных разделов."
    "system_properties" -> "Системные свойства (ro.debuggable, ro.secure, test-keys, спуф)."
    "injection_overlay" -> "Лоадеры, Frida, GameGuardian, Accessibility и оверлеи поверх экрана."
    "interaction_permissions" -> "Захват экрана, активные оверлеи, локальные порты, удалёнка, автокликеры и виртуалки."
    "ios_root_processes" -> "Пользовательские .app процессы в ps.txt, запущенные от root (uid 0)."
    "ios_developer_mode" -> "Статус Developer Mode и подключения ПК-сайлоадеров в lockdownd.log."
    "ios_install_timeline" -> "Хронология установок и удалений сторонних приложений (com.apple.* отфильтрованы)."
    "custom_rules" -> "Совпадения по базе правил rules_db.txt."
    else -> null
}
