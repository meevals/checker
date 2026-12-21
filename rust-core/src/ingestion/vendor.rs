use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Vendor {
    Xiaomi,        // MIUI / HyperOS
    Oplus,         // ColorOS / OPEX / Realme UI / OxygenOS
    Transsion,     // TECNO / Infinix / itel (HiOS / XOS)
    AsusRog,       // ASUS ROG / ZenUI
    VivoIqoo,      // FuntouchOS / OriginOS
    Samsung,       // One UI
    GoogleAosp,    // Pixel / Stock AOSP
    Other(String),
}

impl Vendor {
    pub fn display_name(&self) -> String {
        match self {
            Vendor::Xiaomi => "Xiaomi (MIUI / HyperOS)".into(),
            Vendor::Oplus => "OPPO / OnePlus / Realme (ColorOS / OxygenOS)".into(),
            Vendor::Transsion => "TECNO / Infinix (HiOS / XOS)".into(),
            Vendor::AsusRog => "ASUS (ROG / ZenUI)".into(),
            Vendor::VivoIqoo => "vivo / iQOO (Funtouch / OriginOS)".into(),
            Vendor::Samsung => "Samsung (One UI)".into(),
            Vendor::GoogleAosp => "Google / Stock AOSP".into(),
            Vendor::Other(s) => s.clone(),
        }
    }

    pub fn detect(props: &HashMap<String, String>) -> Self {
        let manufacturer = props
            .get("ro.product.manufacturer")
            .or_else(|| props.get("ro.product.vendor.manufacturer"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let brand = props
            .get("ro.product.brand")
            .or_else(|| props.get("ro.product.vendor.brand"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let fingerprint = props
            .get("ro.build.fingerprint")
            .or_else(|| props.get("ro.system.build.fingerprint"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        let combined = format!("{manufacturer} {brand} {fingerprint}");

        if combined.contains("tecno")
            || combined.contains("infinix")
            || combined.contains("itel")
            || combined.contains("transsion")
        {
            Vendor::Transsion
        } else if combined.contains("xiaomi")
            || combined.contains("redmi")
            || combined.contains("poco")
            || props.contains_key("ro.miui.ui.version.name")
            || props.contains_key("ro.mi.os.version.name")
        {
            Vendor::Xiaomi
        } else if combined.contains("oppo")
            || combined.contains("oneplus")
            || combined.contains("realme")
            || combined.contains("oplus")
            || props.contains_key("ro.build.version.oplusrom")
            || props.contains_key("ro.oxygen.version")
        {
            Vendor::Oplus
        } else if combined.contains("asus")
            || combined.contains("rog")
            || props.contains_key("ro.build.asus.sku")
        {
            Vendor::AsusRog
        } else if combined.contains("vivo")
            || combined.contains("iqoo")
            || props.contains_key("ro.vivo.os.version")
        {
            Vendor::VivoIqoo
        } else if combined.contains("samsung") {
            Vendor::Samsung
        } else if combined.contains("google")
            || combined.contains("aosp")
            || combined.contains("generic")
        {
            Vendor::GoogleAosp
        } else if !manufacturer.is_empty() {
            Vendor::Other(manufacturer)
        } else {
            Vendor::Other("Unknown".into())
        }
    }
}

pub struct VendorProfile {
    pub vendor: Vendor,
}

impl VendorProfile {
    pub fn for_vendor(vendor: Vendor) -> Self {
        Self { vendor }
    }

    pub fn property_aliases(&self, logical_key: &str) -> &'static [&'static str] {
        match (logical_key, &self.vendor) {
            ("verified_boot_state", Vendor::Xiaomi) => &[
                "ro.boot.verifiedbootstate",
                "ro.boot.flash.locked",
                "ro.secureboot.lockstate",
            ],
            ("verified_boot_state", Vendor::Samsung) => &[
                "ro.boot.verifiedbootstate",
                "ro.boot.warranty_bit",
                "ro.boot.flash.locked",
            ],
            ("verified_boot_state", _) => &[
                "ro.boot.verifiedbootstate",
                "androidboot.verifiedbootstate",
            ],
            ("vbmeta_device_state", _) => &[
                "ro.boot.vbmeta.device_state",
                "androidboot.vbmeta.device_state",
                "ro.boot.flash.locked",
            ],
            ("verity_mode", _) => &[
                "ro.boot.veritymode",
                "androidboot.veritymode",
                "ro.boot.veritymode.managed",
            ],
            ("oem_unlock_supported", _) => &[
                "ro.oem_unlock_supported",
                "sys.oem_unlock_allowed",
            ],
            ("os_version_skin", Vendor::Xiaomi) => &[
                "ro.mi.os.version.name",
                "ro.miui.ui.version.name",
                "ro.build.version.incremental",
            ],
            ("os_version_skin", Vendor::Oplus) => &[
                "ro.build.version.oplusrom",
                "ro.rom.different.version",
                "ro.oxygen.version",
                "ro.build.display.id",
            ],
            ("os_version_skin", Vendor::Transsion) => &[
                "ro.tranos.version",
                "ro.os.version",
                "ro.build.display.id",
            ],
            ("os_version_skin", Vendor::VivoIqoo) => &[
                "ro.vivo.os.build.display.id",
                "ro.vivo.os.version",
            ],
            ("os_version_skin", Vendor::AsusRog) => &[
                "ro.build.asus.version",
                "ro.build.asus.sku",
            ],
            ("os_version_skin", Vendor::Samsung) => &[
                "ro.build.version.oneui",
                "ro.build.PDA",
            ],
            ("os_version_skin", _) => &["ro.build.display.id"],
            _ => &[],
        }
    }

    pub fn get_prop<'a>(
        &self,
        props: &'a HashMap<String, String>,
        logical_key: &str,
    ) -> Option<(&'static str, &'a str)> {
        for &alias in self.property_aliases(logical_key) {
            if let Some(val) = props.get(alias) {
                return Some((alias, val.as_str()));
            }
        }
        None
    }

    pub fn is_legitimate_oem_overlay(&self, mount_source: &str, mount_point: &str, options: &str) -> bool {
        let src = mount_source.to_ascii_lowercase();
        let mp = mount_point.to_ascii_lowercase();
        let opt = options.to_ascii_lowercase();

        if mp.starts_with("/apex")
            || mp.starts_with("/data/incremental")
            || mp.starts_with("/linkerconfig")
            || mp.starts_with("/system/apex")
            || mp.starts_with("/vendor/firmware_mnt")
            || mp.starts_with("/vendor/dsp")
            || mp.starts_with("/vendor/bt_firmware")
            || mp.starts_with("/vendor/rfs")
            || src.contains("apex")
        {
            return true;
        }

        match self.vendor {
            Vendor::Oplus => {
                src.contains("oplus_overlay")
                    || src.contains("overlay-overlay")
                    || src.contains("my_product")
                    || src.contains("my_stock")
                    || src.contains("my_heytap")
                    || src.contains("my_bigball")
                    || src.contains("my_carrier")
                    || src.contains("my_region")
                    || src.contains("my_company")
                    || src.contains("my_engineering")
                    || mp.starts_with("/my_")
                    || opt.contains("oplus_overlay")
                    || opt.contains("/mnt/opex/")
                    || opt.contains("/my_product")
                    || opt.contains("/my_stock")
                    || opt.contains("/my_bigball")
                    || opt.contains("/my_heytap")
                    || opt.contains("/my_region")
            }
            Vendor::Xiaomi => {
                src.contains("mi_ext")
                    || src.contains("miui")
                    || src.contains("hyperos")
                    || mp.starts_with("/mi_ext")
                    || mp.starts_with("/product/pangu")
                    || opt.contains("/mi_ext")
                    || opt.contains("/mnt/vendor/mi_ext")
                    || opt.contains("/product/pangu")
                    || opt.contains("miui_overlay")
            }
            Vendor::Transsion => {
                opt.contains("/tr_") || mp.starts_with("/tr_") || src.contains("transsion")
            }
            Vendor::VivoIqoo => {
                src.contains("vgc")
                    || mp.starts_with("/vgc")
                    || opt.contains("/vgc")
                    || opt.contains("vivo_overlay")
            }
            Vendor::AsusRog => {
                src.contains("asus")
                    || mp.starts_with("/asdf")
                    || mp.starts_with("/batinfo")
                    || opt.contains("asus_overlay")
            }
            Vendor::Samsung => {
                mp.starts_with("/prism")
                    || mp.starts_with("/optics")
                    || opt.contains("/prism")
                    || opt.contains("/optics")
            }
            _ => false,
        }
    }

    pub fn is_trusted_oem_package(&self, pkg: &str) -> bool {
        const COMMON_PREFIXES: &[&str] = &[
            "com.android.",
            "android",
            "com.google.",
            "com.microsoft.",
            "com.microsoftsdk.",
            "com.finshell.",
            "com.newcall",
            "com.sohu.inputmethod.",
            "com.baidu.input",
            "com.qualcomm.",
            "com.qti.",
            "com.mediatek.",
            "com.bsp.",
            "com.fingerprints.",
            "com.goodix.",
            "com.quicinc.",
        ];
        if COMMON_PREFIXES.iter().any(|p| pkg == *p || pkg.starts_with(p)) {
            return true;
        }
        match self.vendor {
            Vendor::Xiaomi => {
                pkg.starts_with("com.miui.")
                    || pkg.starts_with("com.xiaomi.")
                    || pkg.starts_with("com.mi.")
                    || pkg.starts_with("com.lbe.")
                    || pkg.starts_with("com.mfashiongallery.")
            }
            Vendor::Oplus => {
                pkg.starts_with("com.oplus.")
                    || pkg.starts_with("com.coloros.")
                    || pkg.starts_with("com.oneplus.")
                    || pkg.starts_with("com.heytap.")
                    || pkg.starts_with("com.oppo.")
                    || pkg.starts_with("com.nearme.")
                    || pkg.starts_with("com.opos.")
                    || pkg.starts_with("com.baidu.input_oppo")
            }
            Vendor::Transsion => {
                pkg.starts_with("com.transsion.")
                    || pkg.starts_with("com.tecno.")
                    || pkg.starts_with("com.infinix.")
                    || pkg.starts_with("com.hilauncher")
            }
            Vendor::AsusRog => pkg.starts_with("com.asus."),
            Vendor::VivoIqoo => {
                pkg.starts_with("com.vivo.")
                    || pkg.starts_with("com.iqoo.")
                    || pkg.starts_with("com.bbk.")
            }
            Vendor::Samsung => {
                pkg.starts_with("com.samsung.") || pkg.starts_with("com.sec.")
            }
            _ => false,
        }
    }
}
