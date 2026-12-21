use std::collections::BTreeMap;

use once_cell::sync::Lazy;
use regex::Regex;

const MAX_SNIPPETS_PER_CATEGORY: usize = 32;

#[derive(Debug, Clone)]
pub struct ArtifactMatch {
    pub snippet: String,
    pub file: String,
    pub line: u64,
    pub timestamp: Option<String>,
}

#[derive(Debug, Default)]
pub struct ArtifactHits {
    pub root_libs: BTreeMap<String, Vec<ArtifactMatch>>,
    pub fake_root_probes: BTreeMap<String, Vec<ArtifactMatch>>,
    pub root_packages_in_logs: BTreeMap<String, Vec<ArtifactMatch>>,
    pub su_paths: BTreeMap<String, Vec<ArtifactMatch>>,
    pub active_root_runtime: BTreeMap<String, Vec<ArtifactMatch>>,
    pub cheat_injection: BTreeMap<String, Vec<ArtifactMatch>>,
    pub web_cast_and_ports: BTreeMap<String, Vec<ArtifactMatch>>,
}

impl ArtifactHits {
    fn record(
        map: &mut BTreeMap<String, Vec<ArtifactMatch>>,
        key: &str,
        file: &str,
        line_num: u64,
        line: &str,
    ) {
        let entry = map.entry(key.to_string()).or_default();
        if entry.len() < MAX_SNIPPETS_PER_CATEGORY {
            let snippet = truncate_snippet(line, 180);
            if !entry.iter().any(|m| m.file == file && m.line == line_num) {
                entry.push(ArtifactMatch {
                    snippet,
                    file: file.to_string(),
                    line: line_num,
                    timestamp: extract_timestamp(line),
                });
            }
        }
    }
}

static FULL_DATE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(20\d{2}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?)\b")
        .expect("valid full date regex")
});

static LOGCAT_DATE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?)\b")
        .expect("valid logcat date regex")
});

/// Extracts a human-readable timestamp from a logcat, UsageStats, dumpstate, or ISO line.
pub fn extract_timestamp(line: &str) -> Option<String> {
    if line.len() < 14 {
        return None;
    }
    if line.contains("202") || line.contains("201") {
        if let Some(caps) = FULL_DATE_RE.captures(line) {
            if let Some(m) = caps.get(1) {
                return Some(m.as_str().replace('T', " "));
            }
        }
    }
    let bytes = line.as_bytes();
    let trimmed = line.trim_start();
    if trimmed.len() >= 14
        && trimmed.as_bytes()[0].is_ascii_digit()
        && trimmed.as_bytes()[2] == b'-'
        && bytes.len() >= 14
    {
        if let Some(caps) = LOGCAT_DATE_RE.captures(line) {
            if let Some(m) = caps.get(1) {
                return Some(m.as_str().to_string());
            }
        }
    }
    None
}

pub fn truncate_snippet(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

static ROOT_NATIVE_LIB_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)(?:^|[^a-zA-Z0-9_.-])(libmagisk(?:boot|init|policy)?\.so|libkpatch\.so|libkptools\.so|libksud\.so|libapd\.so|libbusybox\.so|libriru\.so|libzn_loader\.so|libzygisk\.so)(?:$|[^a-zA-Z0-9_.-])",
    )
    .expect("valid root native lib regex")
});

static SU_PATH_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?:^|[\s:'"=,(\[])(/data/adb/[a-zA-Z0-9_./-]+|/system/(?:x?bin)/su|/sbin/su|/vendor/bin/su|/su/bin/su)(?:$|[\s:'"=,\)\]])"#,
    )
    .expect("valid su path regex")
});

static ACTIVE_ROOT_RUNTIME_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)(/data/adb/rezygisk/[a-zA-Z0-9_.-]+|/data/adb/zygisksu/[a-zA-Z0-9_.-]+|/data/adb/ksud\b|/data/adb/modules/[a-zA-Z0-9_./-]+|\.zn_cleanup\.sh|machikado\.arm(?:64)?|unshare_lock_file|ksu_susfs|susfs4ksu|KernelSU:\s*susfs|zygiskd(?:64|32)?\b|zn-daemon(?:64)?|neozygisk|zygisksu|zygisk_assistant|org\.lsposed\.lspd\.Main|brene|copg-vd|trickystore|tricky_addon|teesimulator|playintegrityfix|autopif|integrity_box|yurikey|nohello|mountify|meta_overlayfs|bindhosts|shamiko|rikka\.sui|kpatch\b)",
    )
    .expect("valid active root runtime regex")
});

static CHEAT_INJECT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)(?:^|[^a-zA-Z0-9_.-])(data/data/tv\.pluto\.android/files|frida-server|frida-agent|frida-gadget|gum-js-loop|re\.frida\.server|libfrida-gadget\.so|libgum\.so|catch_\.me_\.if_\.you_\.can|com\.gameguardian|com\.chelpus\.lackypatch|com\.hikitoku\.aquantium|com\.android\.empasisloader|com\.wergity\.elysiumcrack|com\.ildar\.pidoras|com\.impulse\.loader|com\.anarchy\.cc|com\.flux\.new|polarmods\.patcher)(?:$|[^a-zA-Z0-9_.-])",
    )
    .expect("valid cheat/injection regex")
});

static ROOT_PKG_BOUNDARY_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?:^|[^a-zA-Z0-9_.-])(com\.topjohnwu\.magisk|io\.github\.vvb2060\.magisk|io\.github\.huskydg\.magisk|me\.weishu\.kernelsu|io\.github\.a13e300\.mksu|com\.rifsxd\.ksunext|com\.kernelsu\.next|com\.twj\.wksu|me\.bmax\.apatch(?:\.mod)?|com\.sukisu\.ultra(?:\.magica)?|com\.resukisu\.resukisu|io\.github\.a13e300\.ksuwebui|com\.dergoogler\.mmrl|com\.shark\.kty|com\.jhc\.detach|org\.lsposed(?:\.[a-zA-Z0-9_]+)?|io\.github\.lsposed\.disableflagsecure|com\.tsng\.hidemyapplist|org\.frknkrc44\.hma_oss|com\.ghostlock\.app|es\.chiteroman\.bootloaderspoof[a-z]*|ru\.blays\.bootloaderspoofer|top\.canyie\.settingsfirewall|com\.reveny\.vbmetafix\.service|com\.reveny\.lunadetector\.bypass|com\.meowna\.keybox|io\.github\.mhmrdd\.libxposed\.ps\.passit|io\.github\.a13e300\.fusefixer|ml\.pyshivam\.imeimasker|io\.mesalabs\.knoxpatch|rikka\.sui|xzr\.hkf)(?:$|[^a-zA-Z0-9_.-])",
    )
    .expect("valid root pkg regex")
});

static LOCALHOST_WEB_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(https?://(?:127\.0\.0\.1|localhost):\d{2,5}[^\s'\x22}\]]*|(?:127\.0\.0\.1|0\.0\.0\.0|\*):(?:27042|8080|8888|9090|7890)\b)")
        .expect("valid localhost/port regex")
});

/// Silent 4-layer noise filter: skips manifest `<queries>`, OEM allowlist strings, and probe noise from other detectors.
pub fn is_known_false_positive_line(line: &str) -> bool {
    const FP_MARKERS: &[&str] = &[
        "queriesPackages=",
        "sAllowedList:",
        "AlarmManagerService$Injector",
        "OplusCommonInjector",
        "idle_inject",
        "ADB-JDWP Connect",
        "MiuiInjector",
        "InjectorImpl",
        "SystemServerInjector",
        "libmodemsmartengine_jni.modem.so",
        "VirtualAppCameraService",
        "KeyAttestationWarningActivity",
        "getFledgeKAnonKeyAttestationEnabled",
        "com.eltavine.duckdetector",
        "io.github.vvb2060.mahoshojo",
        "com.reveny.nativecheck",
        "icu.nullptr.applistdetector",
        "com.tsng.applistdetector",
        "Wild_Detector",
    ];
    FP_MARKERS.iter().any(|fp| line.contains(fp))
}

pub fn scan_line(file: &str, line_num: u64, line: &str, hits: &mut ArtifactHits) {
    if line.is_empty() || is_known_false_positive_line(line) {
        return;
    }

    // 1. Active root runtime markers (ReZygisk, NeoZygisk, ZygiskNext v1.5.3, NoHello, Mountify, SUSFS, TrickyStore, IntegrityBox, LSPosed)
    if line.contains("/data/adb/")
        || line.contains("rezygisk")
        || line.contains("neozygisk")
        || line.contains("susfs")
        || line.contains("zygiskd")
        || line.contains("zygisksu")
        || line.contains("zygisk_assistant")
        || line.contains("zn-daemon")
        || line.contains(".zn_cleanup.sh")
        || line.contains("machikado.")
        || line.contains("unshare_lock_file")
        || line.contains("lspd.Main")
        || line.contains("trickystore")
        || line.contains("TrickyStore")
        || line.contains("tricky_addon")
        || line.contains("teesimulator")
        || line.contains("playintegrityfix")
        || line.contains("autopif")
        || line.contains("integrity_box")
        || line.contains("yurikey")
        || line.contains("nohello")
        || line.contains("mountify")
        || line.contains("meta_overlayfs")
        || line.contains("bindhosts")
        || line.contains("shamiko")
        || line.contains("rikka.sui")
        || line.contains("kpatch")
    {
        if let Some(caps) = ACTIVE_ROOT_RUNTIME_RE.captures(line) {
            if let Some(m) = caps.get(1) {
                ArtifactHits::record(
                    &mut hits.active_root_runtime,
                    m.as_str(),
                    file,
                    line_num,
                    line,
                );
            }
        }
    }

    // 2. Native root libraries — distinguish unprivileged avc: denied (fake-root APK) vs real usage!
    if line.contains(".so") {
        if let Some(caps) = ROOT_NATIVE_LIB_RE.captures(line) {
            if let Some(m) = caps.get(1) {
                let lib_name = m.as_str().to_ascii_lowercase();
                if line.contains("avc:") && line.contains("denied") && line.contains("untrusted_app") {
                    ArtifactHits::record(&mut hits.fake_root_probes, &lib_name, file, line_num, line);
                } else {
                    ArtifactHits::record(&mut hits.root_libs, &lib_name, file, line_num, line);
                }
            }
        }
    }

    // 3. su binary / /data/adb paths
    if line.contains("/data/adb/") || line.contains("/bin/su") || line.contains("/sbin/su") {
        if let Some(caps) = SU_PATH_RE.captures(line) {
            if let Some(m) = caps.get(1) {
                if !(line.contains("avc:") && line.contains("denied") && line.contains("untrusted_app")) {
                    ArtifactHits::record(&mut hits.su_paths, m.as_str(), file, line_num, line);
                }
            }
        }
    }

    // 4. Known 2026 root manager / hiding / spoofing / temp-root package references
    if line.contains("magisk")
        || line.contains("kernelsu")
        || line.contains("ksunext")
        || line.contains("ksuwebui")
        || line.contains("mmrl")
        || line.contains("shark.kty")
        || line.contains("wksu")
        || line.contains("mksu")
        || line.contains("apatch")
        || line.contains("sukisu")
        || line.contains("resukisu")
        || line.contains("lsposed")
        || line.contains("libxposed")
        || line.contains("hidemyapplist")
        || line.contains("hma_oss")
        || line.contains("ghostlock")
        || line.contains("bootloaderspoof")
        || line.contains("jhc.detach")
        || line.contains("settingsfirewall")
        || line.contains("vbmetafix")
        || line.contains("lunadetector")
        || line.contains("meowna.keybox")
        || line.contains("fusefixer")
        || line.contains("imeimasker")
        || line.contains("knoxpatch")
        || line.contains("rikka.sui")
        || line.contains("xzr.hkf")
    {
        if let Some(caps) = ROOT_PKG_BOUNDARY_RE.captures(line) {
            if let Some(m) = caps.get(1) {
                ArtifactHits::record(
                    &mut hits.root_packages_in_logs,
                    m.as_str(),
                    file,
                    line_num,
                    line,
                );
            }
        }
    }

    // 5. Cheat / loader / instrumentation signatures
    if line.contains("tv.pluto.android")
        || line.contains("frida")
        || line.contains("Frida")
        || line.contains("gum-js-loop")
        || line.contains("libgum")
        || line.contains("gameguardian")
        || line.contains("GameGuardian")
        || line.contains("lackypatch")
        || line.contains("catch_.me_.if_.you_.can")
        || line.contains("aquantium")
        || line.contains("empasisloader")
        || line.contains("elysiumcrack")
        || line.contains("ildar.pidoras")
        || line.contains("impulse.loader")
        || line.contains("anarchy.cc")
        || line.contains("flux.new")
        || line.contains("polarmods.patcher")
    {
        if let Some(caps) = CHEAT_INJECT_RE.captures(line) {
            if let Some(m) = caps.get(1) {
                ArtifactHits::record(
                    &mut hits.cheat_injection,
                    &m.as_str().to_ascii_lowercase(),
                    file,
                    line_num,
                    line,
                );
            }
        }
    }

    // 6. Web cast / localhost browser intents / open local ports / MediaProjection
    if (line.contains("127.0.0.1:") || line.contains("localhost:") || line.contains(":27042"))
        && (line.contains("http://") || line.contains("https://") || line.contains("LISTEN"))
    {
        if let Some(caps) = LOCALHOST_WEB_RE.captures(line) {
            if let Some(m) = caps.get(1) {
                ArtifactHits::record(
                    &mut hits.web_cast_and_ports,
                    m.as_str(),
                    file,
                    line_num,
                    line,
                );
            }
        }
    }
    if line.contains("PROJECT_MEDIA") && line.contains("allow") && !line.contains("ignore") && !line.contains("deny") {
        ArtifactHits::record(&mut hits.web_cast_and_ports, "PROJECT_MEDIA", file, line_num, line);
    }
    if line.contains("TYPE_APPLICATION_OVERLAY") && line.contains("Window{") {
        ArtifactHits::record(&mut hits.web_cast_and_ports, "ACTIVE_OVERLAY_WINDOW", file, line_num, line);
    }

    // 7. Historical uninstalled risk tools in ZenRules / ColorOS Security Center ("get risk apps:")
    if line.contains("removeAutomaticZenRules") || line.contains("get risk apps:") {
        for &(pkg, _) in &[
            ("com.pipidistrtop.hzunlocker", "HzUnlocker"),
            ("io.github.muntashirakon.setedit", "SetEdit OSS"),
            ("com.netvor.settings.database.editor", "SetEdit"),
        ] {
            if line.contains(pkg) {
                ArtifactHits::record(&mut hits.web_cast_and_ports, pkg, file, line_num, line);
            }
        }
    }
}
