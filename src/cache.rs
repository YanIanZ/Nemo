//! Explicit startup manifest. Request paths never reach the filesystem.
use super::{header, reply, Bytes, Full, Response, StatusCode};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    path::PathBuf,
};

const TOTAL: usize = 16 * 1024 * 1024;
pub(crate) const FILE: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct Asset {
    body: Bytes,
    tag: header::HeaderValue,
}

pub struct Cache(BTreeMap<String, Asset>, Option<crate::origin::Origin>);

impl Asset {
    pub(crate) fn new(body: Bytes) -> Self {
        use std::fmt::Write;
        let mut digest = String::with_capacity(64);
        for byte in Sha256::digest(&body) {
            write!(digest, "{byte:02x}").unwrap();
        }
        Self {
            body,
            tag: format!(r#""{digest}""#).parse().unwrap(),
        }
    }
}

fn valid(key: &str) -> bool {
    key.len() <= 256
        && key.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}

fn resolve(key: &str) -> Option<String> {
    if !valid(key) {
        return None;
    }
    let Some(versioned) = key.strip_prefix("gtps-v26-") else {
        return Some(key.into());
    };
    let (hash, resource) = versioned.split_once('/')?;
    if hash.len() > 10
        || hash.is_empty()
        || !hash.bytes().all(|b| b.is_ascii_digit())
        || resource.starts_with("gtps-item-dat/")
    {
        return None;
    }
    Some(match resource {
        "items.dat" | "game/items.dat" => format!("gtps-item-dat/{hash}.dat"),
        _ => resource.into(),
    })
}

impl Cache {
    pub fn load(
        paths: &BTreeMap<String, PathBuf>,
        origin: Option<&crate::config::Origin>,
        items: Option<&std::path::Path>,
    ) -> io::Result<Self> {
        let mut assets = BTreeMap::new();
        let mut remaining = TOTAL;
        for (key, path) in paths {
            if !valid(key) || key.starts_with("gtps-v26-") || !path.symlink_metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid cache entry",
                ));
            }
            let limit = remaining.min(FILE);
            let mut data = Vec::new();
            File::open(path)?
                .take(limit as u64 + 1)
                .read_to_end(&mut data)?;
            if data.len() > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "cache budget exceeded",
                ));
            }
            remaining -= data.len();
            assets.insert(key.clone(), Asset::new(data.into()));
        }
        if let Some(path) = items {
            const MAX_ITEMS: usize = 8 * 1024 * 1024;
            let metadata = path.symlink_metadata()?;
            let limit = remaining.min(MAX_ITEMS);
            if !metadata.is_file() || !(6..=limit as u64).contains(&metadata.len()) {
                return Err(io::Error::other(
                    "invalid items.dat or cache budget exceeded",
                ));
            }
            let mut data = Vec::new();
            File::open(path)?
                .take(limit as u64 + 1)
                .read_to_end(&mut data)?;
            if data.len() as u64 != metadata.len() {
                return Err(io::Error::other("items.dat changed during read"));
            }
            let hash = data.iter().fold(0x5555_5555_u32, |sum, byte| {
                sum.rotate_left(5).wrapping_add(u32::from(*byte))
            });
            let key = format!("gtps-item-dat/{hash}.dat");
            if assets.insert(key, Asset::new(data.into())).is_some() {
                return Err(io::Error::other("duplicate items.dat cache key"));
            }
        }
        if let Some(cfg) = origin {
            let mut seen = std::collections::BTreeSet::new();
            for key in &cfg.keys {
                if !valid(key)
                    || key.starts_with("gtps-v26-")
                    || assets.contains_key(key)
                    || !seen.insert(key)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid or conflicting origin key",
                    ));
                }
            }
        }
        Ok(Self(
            assets,
            origin.map(crate::origin::Origin::new).transpose()?,
        ))
    }

    pub async fn get(&self, key: &str, headers: &hyper::HeaderMap) -> Response<Full<Bytes>> {
        let Some(key) = resolve(key) else {
            return reply(StatusCode::NOT_FOUND, Bytes::new());
        };
        let asset = if let Some(local) = self.0.get(&key) {
            local.clone()
        } else if let Some(origin) = &self.1 {
            match origin.get(&key).await {
                Ok(asset) => asset,
                Err(status) => return reply(status, Bytes::new()),
            }
        } else {
            return reply(StatusCode::NOT_FOUND, Bytes::new());
        };
        let matched = headers
            .get_all(header::IF_NONE_MATCH)
            .iter()
            .filter_map(|h| h.to_str().ok())
            .flat_map(|s| s.split(','))
            .map(str::trim)
            .any(|s| s == "*" || s.strip_prefix("W/").unwrap_or(s) == asset.tag);
        let mut response = if matched {
            reply(StatusCode::NOT_MODIFIED, Bytes::new())
        } else {
            reply(StatusCode::OK, asset.body.clone())
        };
        let out = response.headers_mut();
        out.insert(header::ETAG, asset.tag.clone());
        out.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/octet-stream"),
        );
        out.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            header::HeaderValue::from_static("nosniff"),
        );
        out.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("private, no-cache"),
        );
        response
    }
}

#[test]
fn aliases_and_invalid_paths() {
    assert_eq!(
        resolve("gtps-v26-123/game/items.dat").unwrap(),
        "gtps-item-dat/123.dat"
    );
    assert_eq!(resolve("gtps-v26-0/a/b").unwrap(), "a/b");
    for key in [
        "../x",
        "a//b",
        "%2e/x",
        "gtps-v26-x/file",
        "gtps-v26-1/gtps-item-dat/2.dat",
    ] {
        assert!(resolve(key).is_none());
    }
}

#[test]
fn catalog_limits_and_conflicts() -> io::Result<()> {
    let path = std::env::temp_dir().join(format!("nemo-items-{}", std::process::id()));
    let file = File::create_new(&path)?;
    let empty = BTreeMap::new();
    for size in [5, 8 * 1024 * 1024 + 1] {
        file.set_len(size)?;
        assert!(Cache::load(&empty, None, Some(&path)).is_err());
    }
    file.set_len(6)?;
    let cache = Cache::load(&empty, None, Some(&path))?;
    let key = cache.0.keys().next().unwrap().clone();
    let manifest = BTreeMap::from([(key, path.clone())]);
    assert!(Cache::load(&manifest, None, Some(&path)).is_err());
    file.set_len(8 * 1024 * 1024)?;
    let result = Cache::load(&empty, None, Some(&path));
    std::fs::remove_file(&path)?;
    assert!(result.is_ok());
    Ok(())
}
