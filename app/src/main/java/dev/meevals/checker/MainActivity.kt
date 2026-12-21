package dev.meevals.checker

import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.core.content.FileProvider
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.meevals.checker.ui.CheckerScreen
import dev.meevals.checker.ui.CheckerViewModel
import dev.meevals.checker.ui.ExportFormat
import dev.meevals.checker.ui.theme.CheckerTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.BLACK),
            navigationBarStyle = SystemBarStyle.dark(Color.BLACK),
        )

        setContent {
            CheckerTheme {
                val vm: CheckerViewModel = viewModel()
                val state by vm.uiState.collectAsState()

                LaunchedEffect(Unit) {
                    vm.ensureLoaded(this@MainActivity)
                }

                // Strictly "*/*" so users can pick any file format (zip, txt, log, json, gz, no extension)
                val openFileLauncher = rememberLauncherForActivityResult(
                    contract = ActivityResultContracts.OpenDocument(),
                ) { uri ->
                    if (uri != null) {
                        vm.analyzeUri(this, uri)
                    }
                }

                val importRulesLauncher = rememberLauncherForActivityResult(
                    contract = ActivityResultContracts.OpenDocument(),
                ) { uri ->
                    if (uri != null) {
                        vm.importRulesFromUri(this, uri)
                    }
                }

                fun shareExport(format: ExportFormat) {
                    val file = vm.exportReportFile(this, format) ?: return
                    val contentUri = FileProvider.getUriForFile(
                        this,
                        "${packageName}.fileprovider",
                        file,
                    )
                    val shareIntent = Intent(Intent.ACTION_SEND).apply {
                        type = format.mimeType
                        putExtra(Intent.EXTRA_STREAM, contentUri)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }
                    startActivity(Intent.createChooser(shareIntent, "Поделиться отчётом"))
                }

                CheckerScreen(
                    state = state,
                    onSelectTab = vm::selectTab,
                    onPickFile = { openFileLauncher.launch(arrayOf("*/*")) },
                    onImportRulesFile = { importRulesLauncher.launch(arrayOf("*/*")) },
                    onSelectFilter = vm::selectFilter,
                    onToggleDetector = vm::toggleDetectorExpanded,
                    onJumpToLine = vm::openLineViewer,
                    onCloseLineViewer = vm::closeLineViewer,
                    onSaveReport = { note -> vm.saveCurrentReport(this, note) },
                    onOpenSavedReport = vm::openSavedReport,
                    onDeleteSavedReport = { id -> vm.deleteSavedReport(this, id) },
                    onAddRule = { name, pat, regex, sev -> vm.addCustomRule(this, name, pat, regex, sev) },
                    onToggleRule = { id -> vm.toggleCustomRule(this, id) },
                    onDeleteRule = { id -> vm.deleteCustomRule(this, id) },
                    onExport = ::shareExport,
                    onClearToast = vm::clearToast,
                )
            }
        }
    }
}
