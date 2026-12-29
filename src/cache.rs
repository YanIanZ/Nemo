//! A single immutable Kelp items.dat snapshot for paired game admission.
use super::{header, reply, Bytes, Full, Response, StatusCode};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

const MAX_ITEMS: u64 = 8 * 1024 * 1024;
pub struct Cache(Option<Catalog>);

struct Catalog {
    paths: [String; 3],
    body: Bytes,
    tag: header::HeaderValue,
}

impl Cache {
    pub fn load(path: Option<&Path>) -> io::Result<Self> {
        let Some(path) = path else {
            return Ok(Self(None));
        };
        let metadata = path.symlink_metadata()?;
        if !metadata.is_file() || !(6..=MAX_ITEMS).contains(&metadata.len()) {
            return Err(io::Error::other("invalid items.dat"));
        }
        let mut data = Vec::new();
        File::open(path)?
            .take(MAX_ITEMS + 1)
            .read_to_end(&mut data)?;
        if data.len() as u64 != metadata.len() {
            return Err(io::Error::other("items.dat changed during read"));
        }
        let hash = data.iter().fold(0x5555_5555_u32, |sum, byte| {
            sum.rotate_left(5).wrapping_add(u32::from(*byte))
        });
        let mut digest = String::with_capacity(64);
        for byte in Sha256::digest(&data) {
            use std::fmt::Write;
            write!(digest, "{byte:02x}").unwrap();
        }
        Ok(Self(Some(Catalog {
            paths: [
                format!("gtps-item-dat/{hash}.dat"),
                format!("gtps-v26-{hash}/items.dat"),
                format!("gtps-v26-{hash}/game/items.dat"),
            ],
            tag: format!(r#""{digest}""#).parse().unwrap(),
            body: data.into(),
        })))
    }

    pub fn get(&self, key: &str, headers: &hyper::HeaderMap) -> Response<Full<Bytes>> {
        let Some(asset) = self.0.as_ref().filter(|a| a.paths.iter().any(|p| p == key)) else {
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
fn catalog_limits() -> io::Result<()> {
    let path = std::env::temp_dir().join(format!("nemo-items-{}", std::process::id()));
    let file = File::create_new(&path)?;
    for size in [5, 8 * 1024 * 1024 + 1] {
        file.set_len(size)?;
        assert!(Cache::load(Some(&path)).is_err());
    }
    file.set_len(6)?;
    assert!(Cache::load(Some(&path)).is_ok());
    file.set_len(8 * 1024 * 1024)?;
    let result = Cache::load(Some(&path));
    std::fs::remove_file(&path)?;
    assert!(result.is_ok());
    Ok(())
}
