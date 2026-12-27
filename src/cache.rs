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
const FILE: usize = 4 * 1024 * 1024;

struct Asset {
    body: Bytes,
    tag: header::HeaderValue,
}

pub struct Cache(BTreeMap<String, Asset>);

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
    pub fn load(paths: &BTreeMap<String, PathBuf>) -> io::Result<Self> {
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
            use std::fmt::Write;
            let mut digest = String::with_capacity(64);
            for byte in Sha256::digest(&data) {
                write!(digest, "{byte:02x}").unwrap();
            }
            let tag = format!(r#""{digest}""#).parse().unwrap();
            assets.insert(
                key.clone(),
                Asset {
                    body: data.into(),
                    tag,
                },
            );
        }
        Ok(Self(assets))
    }

    pub fn get(&self, key: &str, headers: &hyper::HeaderMap) -> Response<Full<Bytes>> {
        let Some(asset) = resolve(key).and_then(|key| self.0.get(&key)) else {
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
