package dev.meevals.checker.core.report

import dev.meevals.checker.core.evidence.DetectorResult
import dev.meevals.checker.core.evidence.DeviceIdentity
import dev.meevals.checker.core.evidence.EvidenceItem
import dev.meevals.checker.core.evidence.FindingStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportExporterTest {
    @Test
    fun exportsHtmlPlainTextAndJsonWithPassportAndNeutralBranding() {
        val report = AnalysisReport(
            fileName = "sample.zip",
            inputFormat = "ZIP archive",
            fileSizeBytes = 1048576,
            totalLinesScanned = 12345,
            hasFsSnapshot = true,
            overallStatus = FindingStatus.WARNING,
            device = DeviceIdentity(
                deviceName = "OnePlus Ace 5",
                buildModel = "CPH2581 · UKQ1.231108.001",
                serial = "8f3a91c4e20b",
                manufacturer = "OPPO",
                brand = "OPPO",
                model = "CPH2581",
                androidRelease = "14",
                sdkInt = "34",
                firmware = "ColorOS 14 · V.1.0",
                kernel = "6.1.75-android14-11 (aarch64)",
                fingerprint = "OPPO/CPH2581:14/test",
                vendorProfile = "OPPO / OnePlus / Realme (ColorOS / OxygenOS)",
            ),
            ingestionWarnings = listOf("Sample notice"),
            detectors = listOf(
                DetectorResult(
                    id = "mounts",
                    title = "Mount & Overlay Anomalies",
                    status = FindingStatus.WARNING,
                    summary = "1 suspicious overlay",
                    evidence = listOf(
                        EvidenceItem(
                            label = "tmpfs /system/bin",
                            observed = "tmpfs rw",
                            rationale = "Non-allowlisted overlay",
                            sourceFile = "FS/proc/mounts",
                            lineNumber = 42,
                        ),
                    ),
                    visibilityLimitations = "Per-process umount may hide mounts.",
                ),
            ),
            durationMs = 42,
        )

        val json = ReportExporter.toJson(report)
        assertTrue(json.contains("\"sourceFile\": \"FS/proc/mounts\""))
        assertTrue(json.contains("\"lineNumber\": 42"))
        assertFalse(json.lowercase().contains("tournament"))
        assertFalse(json.lowercase().contains("meevals"))

        val txt = ReportExporter.toPlainText(report)
        assertTrue(txt.contains("Устройство:"))
        assertTrue(txt.contains("Серийка:"))
        assertTrue(txt.contains("Модель / Билд:"))
        assertTrue(txt.contains("Android:"))
        assertTrue(txt.contains("Прошивка:"))
        assertTrue(txt.contains("Ядро:"))
        assertTrue(txt.contains("(FS/proc/mounts:42)"))
        assertFalse(txt.lowercase().contains("не пройдено"))
        assertFalse(txt.lowercase().contains("meevals"))

        val html = ReportExporter.toHtml(report)
        assertTrue(html.contains("<!DOCTYPE html>"))
        assertTrue(html.contains("OnePlus Ace 5"))
        assertTrue(html.contains("8f3a91c4e20b"))
        assertTrue(html.contains("FS/proc/mounts:42"))
        assertFalse(html.lowercase().contains("не пройдено"))
        assertFalse(html.lowercase().contains("meevals"))
    }

    @Test
    fun parsesPlainTextAndJsonCustomRules() {
        val txt = """
            # Comment line
            aimbot_fov
            warn:regex:cheat_\d+
            danger:libsecret.so
        """.trimIndent()

        val parsed = CustomRulesParser.parse(txt)
        assertEquals(3, parsed.size)
        assertEquals("aimbot_fov", parsed[0].pattern)
        assertEquals(FindingStatus.DANGER, parsed[0].severity)
        assertEquals("cheat_\\d+", parsed[1].pattern)
        assertTrue(parsed[1].isRegex)
        assertEquals(FindingStatus.WARNING, parsed[1].severity)

        val roundTrip = CustomRulesParser.parse(CustomRulesParser.toJson(parsed))
        assertEquals(3, roundTrip.size)
        assertEquals("libsecret.so", roundTrip[2].pattern)
    }
}
