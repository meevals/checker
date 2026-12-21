package dev.meevals.checker.core.bridge

import dev.meevals.checker.core.evidence.CustomRule
import dev.meevals.checker.core.evidence.DetectorResult
import dev.meevals.checker.core.evidence.DeviceIdentity
import dev.meevals.checker.core.evidence.EvidenceItem
import dev.meevals.checker.core.evidence.FileLine
import dev.meevals.checker.core.evidence.FindingStatus
import dev.meevals.checker.core.report.AnalysisReport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.checker_core.FfiCustomRule
import uniffi.checker_core.FfiFindingStatus
import uniffi.checker_core.ProgressCallback
import uniffi.checker_core.analyzeBugreport
import uniffi.checker_core.readFileLinesAround

/**
 * Clean Kotlin adapter over the UniFFI Rust core (`libchecker_core.so`).
 */
object BugreportAnalyzerBridge {

    suspend fun analyze(
        filePath: String,
        displayFileName: String,
        customRules: List<CustomRule> = emptyList(),
        onProgress: (stage: String, percent: Int) -> Unit,
    ): AnalysisReport = withContext(Dispatchers.IO) {
        val ffiCallback = object : ProgressCallback {
            override fun onProgress(stage: String, percent: UByte) {
                onProgress(stage, percent.toInt())
            }
        }

        val ffiRules = customRules
            .filter { it.enabled && it.pattern.isNotBlank() }
            .map { r ->
                FfiCustomRule(
                    id = r.id,
                    name = r.name,
                    pattern = r.pattern,
                    isRegex = r.isRegex,
                    caseSensitive = r.caseSensitive,
                    severity = r.severity.toFfi(),
                )
            }

        val raw = analyzeBugreport(filePath, ffiRules, ffiCallback)

        AnalysisReport(
            fileName = displayFileName,
            inputFormat = raw.inputFormat,
            fileSizeBytes = raw.fileSizeBytes.toLong(),
            totalLinesScanned = raw.totalLinesScanned.toLong(),
            hasFsSnapshot = raw.hasFsSnapshot,
            overallStatus = raw.overallStatus.toDomain(),
            device = DeviceIdentity(
                deviceName = raw.device.deviceName,
                buildModel = raw.device.buildModel,
                serial = raw.device.serial,
                manufacturer = raw.device.manufacturer,
                brand = raw.device.brand,
                model = raw.device.model,
                androidRelease = raw.device.androidRelease,
                sdkInt = raw.device.sdkInt,
                firmware = raw.device.firmware,
                kernel = raw.device.kernel,
                fingerprint = raw.device.fingerprint,
                vendorProfile = raw.device.vendorProfile,
            ),
            ingestionWarnings = raw.ingestionWarnings,
            detectors = raw.detectors.map { d ->
                DetectorResult(
                    id = d.id,
                    title = d.title,
                    status = d.status.toDomain(),
                    summary = d.summary,
                    evidence = d.evidence.map { e ->
                        EvidenceItem(
                            label = e.label,
                            observed = e.observed,
                            rationale = e.rationale,
                            sourceFile = e.sourceFile,
                            lineNumber = e.lineNumber?.toLong(),
                            timestamp = e.timestamp,
                        )
                    },
                    visibilityLimitations = d.visibilityLimitations,
                )
            },
            durationMs = raw.durationMs.toLong(),
        )
    }

    suspend fun readLinesAround(
        filePath: String,
        entryName: String,
        targetLine: Long,
        radius: Long = 40L,
    ): List<FileLine> = withContext(Dispatchers.IO) {
        readFileLinesAround(
            filePath = filePath,
            entryName = entryName,
            targetLine = targetLine.coerceAtLeast(1L).toULong(),
            radius = radius.coerceAtLeast(1L).toULong(),
        ).map { FileLine(lineNumber = it.lineNumber.toLong(), text = it.text) }
    }

    suspend fun loadBuiltinSignatures(): List<dev.meevals.checker.core.evidence.BuiltinSignature> =
        withContext(Dispatchers.IO) {
            uniffi.checker_core.getBuiltinSignatures().map { s ->
                dev.meevals.checker.core.evidence.BuiltinSignature(
                    category = s.category,
                    pattern = s.pattern,
                    description = s.description,
                    severity = s.severity.toDomain(),
                )
            }
        }

    private fun FfiFindingStatus.toDomain(): FindingStatus = when (this) {
        FfiFindingStatus.CLEAN -> FindingStatus.CLEAN
        FfiFindingStatus.UNSUPPORTED -> FindingStatus.UNSUPPORTED
        FfiFindingStatus.WARNING -> FindingStatus.WARNING
        FfiFindingStatus.DANGER -> FindingStatus.DANGER
        FfiFindingStatus.ERROR -> FindingStatus.ERROR
    }

    private fun FindingStatus.toFfi(): FfiFindingStatus = when (this) {
        FindingStatus.CLEAN -> FfiFindingStatus.CLEAN
        FindingStatus.UNSUPPORTED -> FfiFindingStatus.UNSUPPORTED
        FindingStatus.WARNING -> FfiFindingStatus.WARNING
        FindingStatus.DANGER -> FfiFindingStatus.DANGER
        FindingStatus.ERROR -> FfiFindingStatus.ERROR
    }
}
