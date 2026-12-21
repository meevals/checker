use crate::ingestion::VendorProfile;
use crate::parsers::ParsedBugreport;

use super::{Detector, DetectorResult, EvidenceItem, FindingStatus};

const CUSTOM_KERNEL_TAGS: &[(&str, &str)] = &[
    ("-wild", "WildKernels / Wild_KSU (кастомное GKI-ядро с KernelSU/SUSFS)"),
    ("wild+", "WildKernels / Wild_KSU (кастомное GKI-ядро)"),
    ("sukisu", "SukiSU (ядро с интегрированным SukiSU)"),
    ("resukisu", "ReSukiSU / BakaSU (патченое ядро)"),
    ("bakasu", "BakaSU (патченое ядро)"),
    ("kernelsu", "KernelSU (ядро с интегрированным KernelSU)"),
    ("ksunext", "KernelSU-Next (патченое ядро)"),
    ("rksu", "RKSU (патченое ядро)"),
    ("kowsu", "KOWSU (патченое ядро)"),
    ("finasu", "FinaSU (патченое ядро)"),
    ("kazesu", "KazeSU (патченое ядро)"),
    ("apatch", "APatch (ядро с KernelPatch)"),
    ("susfs", "SUSFS (ядро с патчем скрытия файловой системы)"),
    ("nethunter", "Kali NetHunter (кастомное ядро)"),
    ("n0kernel", "N0Kernel (кастомное ядро)"),
    ("sultan", "Sultan Kernel (кастомное ядро)"),
    ("kirisakura", "Kirisakura Kernel (кастомное ядро)"),
    ("elementalx", "ElementalX Kernel (кастомное ядро)"),
    ("bluspark", "BluSpark Kernel (кастомное ядро)"),
    ("nogravity", "NoGravity Kernel (кастомное ядро)"),
    ("arter97", "Arter97 Kernel (кастомное ядро)"),
    ("evasion", "Evasion Kernel (кастомное ядро)"),
];

const NON_STOCK_BUILD_HOSTS: &[(&str, &str)] = &[
    ("runner@fv-az", "Собрано на GitHub Actions runner (признак кастомного GKI-ядра)"),
    ("github@", "Собрано на GitHub CI (признак кастомного ядра)"),
    ("root@", "Собрано под root@ на кастомной машине"),
    ("ubuntu@", "Собрано под ubuntu@ на кастомной машине"),
    ("kali@", "Собрано под kali@ на кастомной машине"),
    ("archlinux@", "Собрано под archlinux@ на кастомной машине"),
    ("termux@", "Собрано в Termux"),
];

pub struct KernelIntegrityDetector;

impl Detector for KernelIntegrityDetector {
    fn id(&self) -> &'static str {
        "kernel_integrity"
    }

    fn title(&self) -> &'static str {
        "Kernel Integrity & Anomalies"
    }

    fn evaluate(&self, parsed: &ParsedBugreport, _vendor: &VendorProfile) -> DetectorResult {
        let mut status = FindingStatus::Clean;
        let mut evidence = Vec::new();
        let mut escalate = |s: FindingStatus| {
            if s > status {
                status = s;
            }
        };

        let kernel_full = parsed
            .kernel_version_full
            .as_deref()
            .or(parsed.kernel_version.as_deref())
            .unwrap_or("");
        let kernel_lower = kernel_full.to_ascii_lowercase();

        if !kernel_full.is_empty() {
            // 1. Known custom / root-patched kernel tags
            for (tag, desc) in CUSTOM_KERNEL_TAGS {
                if kernel_lower.contains(tag) {
                    escalate(FindingStatus::Danger);
                    evidence.push(
                        EvidenceItem::new(
                            format!("Аномальное / кастомное ядро ({tag})"),
                            kernel_full.to_string(),
                            *desc,
                        )
                        .with_location(parsed.kernel_version_loc.as_ref()),
                    );
                    break;
                }
            }

            // 2. Non-stock build host (e.g. GitHub Actions runner@fv-az...)
            for (host_pat, desc) in NON_STOCK_BUILD_HOSTS {
                if kernel_lower.contains(host_pat) {
                    escalate(FindingStatus::Danger);
                    evidence.push(
                        EvidenceItem::new(
                            format!("Нестоковый сборщик ядра ({host_pat})"),
                            kernel_full.to_string(),
                            *desc,
                        )
                        .with_location(parsed.kernel_version_loc.as_ref()),
                    );
                    break;
                }
            }

            // 3. "-dirty" suffix (modified kernel tree compiled locally)
            if kernel_lower.contains("-dirty") && evidence.is_empty() {
                escalate(FindingStatus::Warning);
                evidence.push(
                    EvidenceItem::new(
                        "Модифицированное дерево ядра (-dirty)",
                        kernel_full.to_string(),
                        "Суффикс -dirty указывает на пересобранное ядро с локальными патчами (часто встречается у KernelSU / SUSFS).",
                    )
                    .with_location(parsed.kernel_version_loc.as_ref()),
                );
            }
        }

        // 4. Suspicious kernel cmdline parameters
        for (key, val) in &parsed.cmdline_params {
            let k_low = key.to_ascii_lowercase();
            let v_low = val.to_ascii_lowercase();
            if (k_low == "androidboot.selinux" && v_low == "permissive")
                || (k_low == "selinux" && v_low == "0")
                || (k_low == "enforcing" && v_low == "0")
            {
                escalate(FindingStatus::Danger);
                evidence.push(EvidenceItem::new(
                    format!("SELinux ослаблен в cmdline ({key}={val})"),
                    format!("{key}={val}"),
                    "Параметр загрузки ядра переводит SELinux в permissive или отключает защиту.",
                ));
            } else if k_low == "androidboot.atm" && v_low == "enabled" {
                escalate(FindingStatus::Warning);
                evidence.push(EvidenceItem::new(
                    "Тестовый режим ядра (androidboot.atm=enabled)",
                    format!("{key}={val}"),
                    "Активен заводской/тестовый режим ATM в параметрах загрузки.",
                ));
            } else if k_low.contains("susfs") || v_low.contains("susfs") || v_low.contains("magisk") {
                escalate(FindingStatus::Danger);
                evidence.push(EvidenceItem::new(
                    format!("Подозрительный параметр cmdline ({key})"),
                    format!("{key}={val}"),
                    "В параметрах загрузки ядра присутствуют маркеры SUSFS или Magisk.",
                ));
            }
        }

        if kernel_full.is_empty() && parsed.cmdline_params.is_empty() {
            return DetectorResult {
                id: self.id().into(),
                title: self.title().into(),
                status: FindingStatus::Unsupported,
                summary: "Нет данных о версии ядра или cmdline".into(),
                evidence: vec![],
                visibility_limitations:
                    "В файле отсутствуют FS/proc/version, FS/proc/cmdline и строка Linux version.".into(),
            };
        }

        let summary = match status {
            FindingStatus::Danger => format!("Обнаружены признаки модификации/подмены ядра ({})", evidence.len()),
            FindingStatus::Warning => format!("Найдены подозрительные маркеры ядра ({})", evidence.len()),
            _ => "Версия ядра и параметры загрузки выглядят штатно".into(),
        };

        DetectorResult {
            id: self.id().into(),
            title: self.title().into(),
            status,
            summary,
            evidence,
            visibility_limitations:
                "Спуф uname/proc/version на уровне ядра (SUSFS) может скрывать тег -dirty, но обычно оставляет следы в dmesg или сборщике."
                    .into(),
        }
    }
}
