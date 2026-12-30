//! Per-profile hardware & OS identity defingerprinting for Linux KVM guests.
//!
//! Each `GuestProfile` persists a stable, realistic workstation identity
//! (`hostname`, QEMU `-uuid`, `-smbios` Type 1/2/3 vendor/model/serials, and
//! 32-hex `/etc/machine-id`) in host SQLite so every MicroVM presents a
//! consistent, ordinary machine identity instead of hardcoded defaults like
//! `devbox`, and supports one-click identity rotation.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::clock::now_unix_ms;

#[derive(Debug, Clone, Copy)]
struct HardwareTemplate {
    manufacturer: &'static str,
    product_name: &'static str,
    board_product: &'static str,
    model_short: &'static str,
    board_short: &'static str,
}

const HARDWARE_CATALOG: &[HardwareTemplate] = &[
    HardwareTemplate {
        manufacturer: "Dell Inc.",
        product_name: "Latitude 5450",
        board_product: "0W6P2K",
        model_short: "lat5450",
        board_short: "d5450",
    },
    HardwareTemplate {
        manufacturer: "Dell Inc.",
        product_name: "Precision 3590",
        board_product: "0M8C4R",
        model_short: "prec3590",
        board_short: "p3590",
    },
    HardwareTemplate {
        manufacturer: "LENOVO",
        product_name: "ThinkPad T14 Gen 4",
        board_product: "21HD001MUS",
        model_short: "t14g4",
        board_short: "tp21hd",
    },
    HardwareTemplate {
        manufacturer: "LENOVO",
        product_name: "ThinkPad X1 Carbon Gen 12",
        board_product: "21KC000NUS",
        model_short: "x1cg12",
        board_short: "tp21kc",
    },
    HardwareTemplate {
        manufacturer: "HP",
        product_name: "HP EliteBook 840 14 inch G10",
        board_product: "8B41",
        model_short: "eb840",
        board_short: "hp8b41",
    },
    HardwareTemplate {
        manufacturer: "HP",
        product_name: "HP ZBook Firefly 14 G10",
        board_product: "8B42",
        model_short: "zbf14",
        board_short: "hp8b42",
    },
    HardwareTemplate {
        manufacturer: "ASUSTeK COMPUTER INC.",
        product_name: "ASUS ExpertBook B5 B5404CMA",
        board_product: "B5404CMA",
        model_short: "eb5404",
        board_short: "b760m",
    },
    HardwareTemplate {
        manufacturer: "ASUSTeK COMPUTER INC.",
        product_name: "ProArt PX13 HN7306WV",
        board_product: "HN7306WV",
        model_short: "px13",
        board_short: "b860m",
    },
];

const UPPER_ALNUM: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const LOWER_ALNUM: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

/// Persisted hardware & OS identity injected at the KVM hardware and PID 1 boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestIdentity {
    pub hostname: String,
    pub vm_uuid: String,
    pub machine_id: String,
    pub manufacturer: String,
    pub product_name: String,
    pub board_product: String,
    pub system_serial: String,
    pub board_serial: String,
    pub chassis_serial: String,
    pub generated_at_ms: i64,
}

impl GuestIdentity {
    /// Generates a fresh, cryptographically randomized realistic machine identity.
    pub fn generate() -> Self {
        let seed_a = *Uuid::new_v4().as_bytes();
        let seed_b = *Uuid::new_v4().as_bytes();
        let seed_c = *Uuid::new_v4().as_bytes();

        let tpl = HARDWARE_CATALOG[(seed_a[0] as usize) % HARDWARE_CATALOG.len()];
        let slot = seed_a[1] % 4;
        let hostname = match slot {
            0 => format!("DESKTOP-{}", pick_chars(&seed_a[2..9], UPPER_ALNUM)),
            1 => format!("LAPTOP-{}", pick_chars(&seed_a[2..9], UPPER_ALNUM)),
            2 => format!(
                "{}-{}",
                tpl.model_short,
                pick_chars(&seed_a[2..8], LOWER_ALNUM)
            ),
            _ => format!(
                "{}-{}",
                tpl.board_short,
                pick_chars(&seed_a[2..8], UPPER_ALNUM)
            ),
        };

        let vm_uuid = Uuid::new_v4().to_string();
        let machine_id = Uuid::new_v4().simple().to_string();
        let system_serial = pick_chars(&seed_b[0..12], UPPER_ALNUM);
        let board_serial = pick_chars(&seed_c[0..12], UPPER_ALNUM);
        let chassis_serial = pick_chars(&seed_b[4..16], UPPER_ALNUM);

        Self {
            hostname,
            vm_uuid,
            machine_id,
            manufacturer: tpl.manufacturer.to_string(),
            product_name: tpl.product_name.to_string(),
            board_product: tpl.board_product.to_string(),
            system_serial,
            board_serial,
            chassis_serial,
            generated_at_ms: now_unix_ms(),
        }
    }

    /// Validates that every field is strictly safe for QEMU `-uuid`/`-smbios`,
    /// `/proc/cmdline`, `sethostname(2)`, and `/etc/machine-id`.
    pub fn validate(&self) -> Result<(), String> {
        validate_hostname(&self.hostname)?;
        Uuid::parse_str(&self.vm_uuid)
            .map_err(|e| format!("invalid vm_uuid `{}`: {e}", self.vm_uuid))?;
        validate_machine_id(&self.machine_id)?;
        validate_smbios_value("manufacturer", &self.manufacturer)?;
        validate_smbios_value("product_name", &self.product_name)?;
        validate_smbios_value("board_product", &self.board_product)?;
        validate_serial("system_serial", &self.system_serial)?;
        validate_serial("board_serial", &self.board_serial)?;
        validate_serial("chassis_serial", &self.chassis_serial)?;
        Ok(())
    }

    /// Builds validated QEMU command-line arguments for `-uuid` and SMBIOS Type 1/2/3.
    pub fn qemu_args(&self) -> Result<Vec<String>, String> {
        self.validate()?;
        Ok(vec![
            "-uuid".to_string(),
            self.vm_uuid.clone(),
            "-smbios".to_string(),
            format!(
                "type=1,manufacturer={},product={},serial={},uuid={}",
                self.manufacturer, self.product_name, self.system_serial, self.vm_uuid
            ),
            "-smbios".to_string(),
            format!(
                "type=2,manufacturer={},product={},serial={}",
                self.manufacturer, self.board_product, self.board_serial
            ),
            "-smbios".to_string(),
            format!(
                "type=3,manufacturer={},serial={}",
                self.manufacturer, self.chassis_serial
            ),
        ])
    }
}

fn pick_chars(bytes: &[u8], alphabet: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| alphabet[(b as usize) % alphabet.len()] as char)
        .collect()
}

pub fn validate_hostname(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 63 {
        return Err(format!(
            "hostname `{raw}` must be between 1 and 63 ASCII characters"
        ));
    }
    if raw.starts_with('-') || raw.ends_with('-') {
        return Err(format!("hostname `{raw}` cannot start or end with `-`"));
    }
    if !raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(format!(
            "hostname `{raw}` may only contain ASCII letters, digits, and `-`"
        ));
    }
    Ok(())
}

pub fn validate_machine_id(raw: &str) -> Result<(), String> {
    if raw.len() != 32 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!(
            "machine_id `{raw}` must be 32 lowercase hexadecimal characters"
        ));
    }
    Ok(())
}

fn validate_smbios_value(field: &str, raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 64 {
        return Err(format!("{field} must be 1..=64 characters"));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'-' | b'_'))
    {
        return Err(format!(
            "{field} `{raw}` contains disallowed characters for QEMU -smbios"
        ));
    }
    Ok(())
}

fn validate_serial(field: &str, raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 32 {
        return Err(format!("{field} must be 1..=32 characters"));
    }
    if !raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(format!("{field} `{raw}` must be ASCII alphanumeric"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_identity_is_valid_realistic_and_unique() {
        let a = GuestIdentity::generate();
        let b = GuestIdentity::generate();

        a.validate().expect("identity A valid");
        b.validate().expect("identity B valid");
        assert_ne!(a.vm_uuid, b.vm_uuid);
        assert_ne!(a.machine_id, b.machine_id);
        assert_ne!(a.system_serial, b.system_serial);
        assert!(a.hostname.len() <= 15, "hostname={}", a.hostname);
        let lower = a.hostname.to_ascii_lowercase();
        for forbidden in ["vat", "devbox", "qemu", "kvm"] {
            assert!(!lower.contains(forbidden), "hostname={}", a.hostname);
        }

        let args = a.qemu_args().expect("qemu args");
        assert_eq!(args[0], "-uuid");
        assert_eq!(args[1], a.vm_uuid);
        assert_eq!(args[2], "-smbios");
        assert!(args[3].starts_with("type=1,manufacturer="));
        assert!(args[5].starts_with("type=2,manufacturer="));
        assert!(args[7].starts_with("type=3,manufacturer="));
    }

    #[test]
    fn validation_rejects_smbios_and_cmdline_injection() {
        let mut id = GuestIdentity::generate();
        id.hostname = "bad host;rm".to_string();
        assert!(id.validate().is_err());

        let mut id2 = GuestIdentity::generate();
        id2.manufacturer = "Dell,type=99".to_string();
        assert!(id2.qemu_args().is_err());

        let mut id3 = GuestIdentity::generate();
        id3.machine_id = "not-a-valid-32-hex".to_string();
        assert!(id3.validate().is_err());
    }
}
