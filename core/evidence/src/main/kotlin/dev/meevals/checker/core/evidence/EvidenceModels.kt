package dev.meevals.checker.core.evidence

import kotlinx.serialization.Serializable

@Serializable
enum class FindingStatus(val label: String, val priority: Int) {
    CLEAN("Clean", 0),
    UNSUPPORTED("Unsupported", 1),
    WARNING("Warning", 2),
    DANGER("Danger", 3),
    ERROR("Error", 4),
}

@Serializable
data class EvidenceItem(
    val label: String,
    val observed: String,
    val rationale: String,
    val sourceFile: String? = null,
    val lineNumber: Long? = null,
    val timestamp: String? = null,
)

@Serializable
data class DetectorResult(
    val id: String,
    val title: String,
    val status: FindingStatus,
    val summary: String,
    val evidence: List<EvidenceItem>,
    val visibilityLimitations: String,
)

@Serializable
data class DeviceIdentity(
    val deviceName: String = "Unknown",
    val buildModel: String = "Unknown",
    val serial: String = "Unknown",
    val manufacturer: String,
    val brand: String,
    val model: String,
    val androidRelease: String,
    val sdkInt: String,
    val firmware: String = "Unknown",
    val kernel: String = "Unknown",
    val fingerprint: String,
    val vendorProfile: String,
)

@Serializable
data class CustomRule(
    val id: String,
    val name: String,
    val pattern: String,
    val isRegex: Boolean = false,
    val caseSensitive: Boolean = false,
    val severity: FindingStatus = FindingStatus.DANGER,
    val enabled: Boolean = true,
)

@Serializable
data class FileLine(
    val lineNumber: Long,
    val text: String,
)

@Serializable
data class BuiltinSignature(
    val category: String,
    val pattern: String,
    val description: String,
    val severity: FindingStatus,
)
