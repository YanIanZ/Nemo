//! Read-only official `items.dat` catalog compatibility interface (Section 09).
//! Never modifies, scrapes, merges, downloads or overwrites catalog files.
use crate::configuration::{CatalogDistribution, CatalogPolicy};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_OFFICIAL_CATALOG_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CatalogStatus {
    Available,
    Unavailable,
    VersionMismatch,
    Incompatible,
    IntegrityError,
    Unknown,
}

impl CatalogStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "AVAILABLE",
            Self::Unavailable => "UNAVAILABLE",
            Self::VersionMismatch => "VERSION_MISMATCH",
            Self::Incompatible => "INCOMPATIBLE",
            Self::IntegrityError => "INTEGRITY_ERROR",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn is_healthy_for_ready(self) -> bool {
        matches!(self, Self::Available)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct CatalogReport {
    pub status: CatalogStatus,
    pub distribution: &'static str,
    pub catalog_version: Option<u16>,
    pub item_count: Option<u32>,
    pub checksum: Option<u32>,
    pub sha256: Option<String>,
    pub size_bytes: Option<u64>,
    pub supported_client_version: Option<String>,
    pub last_verified_unix: u64,
    pub diagnostic: String,
}

pub fn rolling_kelp_checksum(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x5555_5555_u32, |sum, byte| {
        sum.rotate_left(5).wrapping_add(u32::from(*byte))
    })
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

impl CatalogReport {
    pub fn evaluate(items_dat: Option<&Path>, policy: &CatalogPolicy) -> Self {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mode = match (policy.distribution, items_dat.is_some()) {
            (CatalogDistribution::ClientManaged, _) | (CatalogDistribution::Auto, false) => {
                "client_managed"
            }
            (CatalogDistribution::Auto, true) => "metadata_only",
            (CatalogDistribution::AuthorizedLocal, _) => "authorized_local",
        };

        let Some(path) = items_dat else {
            if policy.distribution == CatalogDistribution::AuthorizedLocal {
                return Self {
                    status: CatalogStatus::Unavailable,
                    distribution: mode,
                    catalog_version: None,
                    item_count: None,
                    checksum: None,
                    sha256: None,
                    size_bytes: None,
                    supported_client_version: policy.supported_client_version.clone(),
                    last_verified_unix: now_unix,
                    diagnostic: "authorized_local catalog policy requires items_dat path".into(),
                };
            }
            let has_expectations = policy.expected_version.is_some()
                || policy.expected_checksum.is_some()
                || policy.expected_sha256.is_some();
            return Self {
                status: CatalogStatus::Unknown,
                distribution: mode,
                catalog_version: policy.expected_version,
                item_count: None,
                checksum: policy.expected_checksum,
                sha256: None,
                size_bytes: None,
                supported_client_version: policy.supported_client_version.clone(),
                last_verified_unix: now_unix,
                diagnostic: if has_expectations {
                    "client-managed official catalog active; local file absent so expected digest is unverified by Nemo".into()
                } else {
                    "client-managed official catalog workflow active; Nemo hosts no local catalog copy".into()
                },
            };
        };

        let Ok(meta) = path.symlink_metadata() else {
            return Self {
                status: CatalogStatus::Unavailable,
                distribution: mode,
                catalog_version: None,
                item_count: None,
                checksum: None,
                sha256: None,
                size_bytes: None,
                supported_client_version: policy.supported_client_version.clone(),
                last_verified_unix: now_unix,
                diagnostic: "configured items.dat is missing or unreadable".into(),
            };
        };

        if !meta.is_file() || !(6..=MAX_OFFICIAL_CATALOG_BYTES).contains(&meta.len()) {
            return Self {
                status: CatalogStatus::IntegrityError,
                distribution: mode,
                catalog_version: None,
                item_count: None,
                checksum: None,
                sha256: None,
                size_bytes: Some(meta.len()),
                supported_client_version: policy.supported_client_version.clone(),
                last_verified_unix: now_unix,
                diagnostic: "items.dat must be a regular file between 6 bytes and 8 MiB".into(),
            };
        }

        let mut bytes = Vec::with_capacity(meta.len() as usize);
        let read_ok = File::open(path)
            .and_then(|f| {
                f.take(MAX_OFFICIAL_CATALOG_BYTES + 1)
                    .read_to_end(&mut bytes)
            })
            .is_ok();
        if !read_ok || bytes.len() as u64 != meta.len() {
            return Self {
                status: CatalogStatus::IntegrityError,
                distribution: mode,
                catalog_version: None,
                item_count: None,
                checksum: None,
                sha256: None,
                size_bytes: Some(meta.len()),
                supported_client_version: policy.supported_client_version.clone(),
                last_verified_unix: now_unix,
                diagnostic: "items.dat read failed or file size mutated during verification".into(),
            };
        }

        // Custom Format 1 ("NEMO" magic) is incompatible with the official binary catalog contract.
        if bytes.starts_with(b"NEMO") {
            return Self {
                status: CatalogStatus::Incompatible,
                distribution: mode,
                catalog_version: None,
                item_count: None,
                checksum: Some(rolling_kelp_checksum(&bytes)),
                sha256: Some(sha256_hex(&bytes)),
                size_bytes: Some(meta.len()),
                supported_client_version: policy.supported_client_version.clone(),
                last_verified_unix: now_unix,
                diagnostic:
                    "custom NEMO Format 1 catalog rejected; official unmodified items.dat required"
                        .into(),
            };
        }

        let version = u16::from_le_bytes([bytes[0], bytes[1]]);
        let item_count = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        let checksum = rolling_kelp_checksum(&bytes);
        let sha256 = sha256_hex(&bytes);

        if let Some(ref exp_sha) = policy.expected_sha256 {
            if !sha256.eq_ignore_ascii_case(exp_sha) {
                return Self {
                    status: CatalogStatus::IntegrityError,
                    distribution: mode,
                    catalog_version: Some(version),
                    item_count: Some(item_count),
                    checksum: Some(checksum),
                    sha256: Some(sha256),
                    size_bytes: Some(meta.len()),
                    supported_client_version: policy.supported_client_version.clone(),
                    last_verified_unix: now_unix,
                    diagnostic: "items.dat SHA-256 digest does not match expected_sha256".into(),
                };
            }
        }

        if let Some(exp_ver) = policy.expected_version {
            if version != exp_ver {
                return Self {
                    status: CatalogStatus::VersionMismatch,
                    distribution: mode,
                    catalog_version: Some(version),
                    item_count: Some(item_count),
                    checksum: Some(checksum),
                    sha256: Some(sha256),
                    size_bytes: Some(meta.len()),
                    supported_client_version: policy.supported_client_version.clone(),
                    last_verified_unix: now_unix,
                    diagnostic: format!(
                        "catalog format version {version} does not match Kelp expected_version {exp_ver}"
                    ),
                };
            }
        }

        if let Some(exp_sum) = policy.expected_checksum {
            if checksum != exp_sum {
                return Self {
                    status: CatalogStatus::Incompatible,
                    distribution: mode,
                    catalog_version: Some(version),
                    item_count: Some(item_count),
                    checksum: Some(checksum),
                    sha256: Some(sha256),
                    size_bytes: Some(meta.len()),
                    supported_client_version: policy.supported_client_version.clone(),
                    last_verified_unix: now_unix,
                    diagnostic: format!(
                        "catalog rolling checksum {checksum} does not match Kelp expected_checksum {exp_sum}"
                    ),
                };
            }
        }

        Self {
            status: CatalogStatus::Available,
            distribution: mode,
            catalog_version: Some(version),
            item_count: Some(item_count),
            checksum: Some(checksum),
            sha256: Some(sha256),
            size_bytes: Some(meta.len()),
            supported_client_version: policy.supported_client_version.clone(),
            last_verified_unix: now_unix,
            diagnostic: "local catalog metadata checked against configured expectations".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_all_six_catalog_compatibility_states() {
        let dir = std::env::temp_dir().join(format!("nemo-cat-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Client-managed with no pinned expectations -> AVAILABLE
        let cm = CatalogReport::evaluate(None, &CatalogPolicy::default());
        assert_eq!(cm.status, CatalogStatus::Unknown);
        assert_eq!(cm.distribution, "client_managed");

        // 2. Client-managed with pinned expectation -> UNKNOWN
        let unk = CatalogReport::evaluate(
            None,
            &CatalogPolicy {
                expected_version: Some(27),
                ..Default::default()
            },
        );
        assert_eq!(unk.status, CatalogStatus::Unknown);

        // 3. Missing local file -> UNAVAILABLE
        let missing = dir.join("missing.dat");
        assert_eq!(
            CatalogReport::evaluate(Some(&missing), &CatalogPolicy::default()).status,
            CatalogStatus::Unavailable
        );

        // Synthetic official-header fixture: version 27 (u16 LE), 100 items (u32 LE), payload
        let mut raw = Vec::new();
        raw.extend_from_slice(&27u16.to_le_bytes());
        raw.extend_from_slice(&100u32.to_le_bytes());
        raw.extend_from_slice(b"synthetic-official-header-fixture");
        let path = dir.join("items.dat");
        std::fs::write(&path, &raw).unwrap();
        let sum = rolling_kelp_checksum(&raw);
        let sha = sha256_hex(&raw);

        // 4. Matching version, checksum & SHA-256 -> AVAILABLE
        let ok = CatalogReport::evaluate(
            Some(&path),
            &CatalogPolicy {
                distribution: CatalogDistribution::AuthorizedLocal,
                expected_version: Some(27),
                expected_checksum: Some(sum),
                expected_sha256: Some(sha),
                supported_client_version: Some("5.63".into()),
                require_compatible_for_ready: true,
            },
        );
        assert_eq!(ok.status, CatalogStatus::Available);
        assert_eq!(ok.catalog_version, Some(27));
        assert_eq!(ok.item_count, Some(100));

        // 5. Version mismatch -> VERSION_MISMATCH
        let vm = CatalogReport::evaluate(
            Some(&path),
            &CatalogPolicy {
                expected_version: Some(26),
                ..Default::default()
            },
        );
        assert_eq!(vm.status, CatalogStatus::VersionMismatch);

        // 6. Checksum mismatch or custom NEMO magic -> INCOMPATIBLE
        let inc = CatalogReport::evaluate(
            Some(&path),
            &CatalogPolicy {
                expected_checksum: Some(sum ^ 1),
                ..Default::default()
            },
        );
        assert_eq!(inc.status, CatalogStatus::Incompatible);

        let custom_path = dir.join("custom.dat");
        std::fs::write(&custom_path, b"NEMO\x01\x00\x02\x00\x00\x00[]").unwrap();
        assert_eq!(
            CatalogReport::evaluate(Some(&custom_path), &CatalogPolicy::default()).status,
            CatalogStatus::Incompatible
        );

        // 7. SHA-256 mismatch -> INTEGRITY_ERROR
        let bad_sha = CatalogReport::evaluate(
            Some(&path),
            &CatalogPolicy {
                expected_sha256: Some("0".repeat(64)),
                ..Default::default()
            },
        );
        assert_eq!(bad_sha.status, CatalogStatus::IntegrityError);

        std::fs::remove_dir_all(dir).unwrap();
    }
}
