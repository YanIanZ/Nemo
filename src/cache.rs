//! 4-Layer CDN origin & content delivery store.
//! Request paths never touch the filesystem directly; only allowlisted keys, signed releases and pinned origins are served.
use super::{header, reply, Bytes, Full, Response, StatusCode};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read},
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const TOTAL: usize = 16 * 1024 * 1024;
pub(crate) const FILE: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct Asset {
    body: Bytes,
    tag: header::HeaderValue,
    modified_secs: u64,
    last_modified: header::HeaderValue,
}

pub struct Cache {
    local: BTreeMap<String, Asset>,
    origin: Option<crate::origin::Origin>,
    origin_keys: BTreeSet<String>,
    remaining: usize,
}

fn truncate_to_seconds(time: SystemTime) -> (u64, header::HeaderValue) {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let rounded = UNIX_EPOCH + Duration::from_secs(secs);
    let formatted = httpdate::fmt_http_date(rounded);
    (
        secs,
        header::HeaderValue::from_str(&formatted).expect("RFC 7231 HTTP-date"),
    )
}

impl Asset {
    #[cfg(test)]
    pub(crate) fn new(body: Bytes) -> Self {
        Self::with_modified(body, SystemTime::now())
    }

    pub(crate) fn with_modified(body: Bytes, modified: SystemTime) -> Self {
        use std::fmt::Write;
        let mut digest = String::with_capacity(64);
        for byte in Sha256::digest(&body) {
            write!(digest, "{byte:02x}").unwrap();
        }
        let (modified_secs, last_modified) = truncate_to_seconds(modified);
        Self {
            body,
            tag: format!(r#""{digest}""#).parse().unwrap(),
            modified_secs,
            last_modified,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.body.len()
    }
}

fn content_type_for(key: &str) -> &'static str {
    if key.starts_with("sha256/") || key.starts_with("gtps-item-dat/") {
        return "application/octet-stream";
    }
    match key.rsplit_once('.').map(|(_, ext)| ext) {
        Some("json") => "application/json",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("ogg") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn cache_policy_for(key: &str, status: StatusCode) -> (&'static str, &'static str) {
    if key.starts_with("sha256/") && status != StatusCode::RANGE_NOT_SATISFIABLE {
        (
            "public, max-age=31536000, immutable",
            "public, max-age=31536000, immutable",
        )
    } else if key == "registry/manifest.json" || key == "registry/signature.bin" {
        (
            "public, no-cache, must-revalidate",
            "public, max-age=5, must-revalidate",
        )
    } else {
        ("private, no-cache", "no-store")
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

fn namespace(key: &str, prefix: &str) -> bool {
    key.split('/').next() == Some(prefix)
}

fn configurable(key: &str) -> bool {
    valid(key)
        && !key.starts_with("gtps-v26-")
        && !namespace(key, "sha256")
        && !namespace(key, "registry")
}

// Hash aliases, duplicate bodies and byte ranges share a single backing allocation.
fn insert(
    assets: &mut BTreeMap<String, Asset>,
    key: String,
    bytes: Vec<u8>,
    modified: SystemTime,
) -> io::Result<()> {
    if assets.contains_key(&key) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "duplicate cache key",
        ));
    }
    let asset = Asset::with_modified(bytes.into(), modified);
    let digest = asset.tag.to_str().expect("ASCII SHA-256").trim_matches('"');
    let canonical = assets
        .entry(format!("sha256/{digest}"))
        .or_insert(asset)
        .clone();
    assets.insert(key, canonical);
    Ok(())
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
        || !configurable(resource)
        || namespace(resource, "gtps-item-dat")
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
        local_mode: bool,
    ) -> io::Result<Self> {
        let mut assets = BTreeMap::new();
        let mut remaining = TOTAL;
        for (key, path) in paths {
            let meta = path.symlink_metadata()?;
            if !configurable(key) || !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid cache entry",
                ));
            }
            let modified = meta.modified().unwrap_or_else(|_| SystemTime::now());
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
            insert(&mut assets, key.clone(), data, modified)?;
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
            let modified = metadata.modified().unwrap_or_else(|_| SystemTime::now());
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
            remaining -= data.len();
            insert(&mut assets, key, data, modified)?;
        }
        let mut origin_keys = BTreeSet::new();
        if let Some(cfg) = origin {
            for key in &cfg.keys {
                if !configurable(key)
                    || assets.contains_key(key)
                    || !origin_keys.insert(key.clone())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid or conflicting origin key",
                    ));
                }
            }
        }
        Ok(Self {
            local: assets,
            origin: origin
                .map(|o| crate::origin::Origin::new(o, local_mode))
                .transpose()?,
            origin_keys,
            remaining,
        })
    }

    /// Publish the caller's already verified release atomically at startup or reload.
    pub fn add_release(&mut self, files: Vec<(String, Vec<u8>)>) -> io::Result<()> {
        let mut remaining = self.remaining;
        let mut seen = BTreeSet::new();
        for (key, bytes) in &files {
            if !valid(key)
                || key.starts_with("gtps-v26-")
                || namespace(key, "sha256")
                || self.local.contains_key(key)
                || self.origin_keys.contains(key)
                || !seen.insert(key)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid or conflicting release key",
                ));
            }
            remaining = remaining.checked_sub(bytes.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "cache budget exceeded")
            })?;
        }
        let now = SystemTime::now();
        for (key, bytes) in files {
            insert(&mut self.local, key, bytes, now)?;
        }
        self.remaining = remaining;
        Ok(())
    }

    pub async fn serve(
        &self,
        key: &str,
        headers: &hyper::HeaderMap,
        head_only: bool,
    ) -> Response<Full<Bytes>> {
        let Some(key) = resolve(key) else {
            return reply(StatusCode::NOT_FOUND, Bytes::new());
        };
        let asset = if let Some(local) = self.local.get(&key) {
            local.clone()
        } else if let Some(origin) = &self.origin {
            match origin.get(&key).await {
                Ok(asset) => asset,
                Err(status) => return reply(status, Bytes::new()),
            }
        } else {
            return reply(StatusCode::NOT_FOUND, Bytes::new());
        };

        let has_inm = headers.contains_key(header::IF_NONE_MATCH);
        let etag_matched = headers
            .get_all(header::IF_NONE_MATCH)
            .iter()
            .filter_map(|h| h.to_str().ok())
            .flat_map(|s| s.split(','))
            .map(str::trim)
            .any(|s| s == "*" || s.strip_prefix("W/").unwrap_or(s) == asset.tag);
        let ims_matched = !has_inm
            && headers
                .get(header::IF_MODIFIED_SINCE)
                .and_then(|h| h.to_str().ok())
                .and_then(|s| httpdate::parse_http_date(s).ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .is_some_and(|d| d.as_secs() >= asset.modified_secs);

        let size = asset.body.len();
        let mut response = if etag_matched || ims_matched {
            reply(StatusCode::NOT_MODIFIED, Bytes::new())
        } else {
            let (status, body, content_range) = match requested_range(headers, &asset.tag, size) {
                Selection::Full => (StatusCode::OK, asset.body.clone(), None),
                Selection::Partial(first, last) => (
                    StatusCode::PARTIAL_CONTENT,
                    asset.body.slice(first..=last),
                    Some(format!("bytes {first}-{last}/{size}")),
                ),
                Selection::Invalid => (
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    Bytes::new(),
                    Some(format!("bytes */{size}")),
                ),
            };
            let count = body.len();
            let payload = if head_only { Bytes::new() } else { body };
            let mut response = reply(status, payload);
            let out = response.headers_mut();
            out.insert(header::CONTENT_LENGTH, header::HeaderValue::from(count));
            if let Some(value) = content_range {
                out.insert(header::CONTENT_RANGE, value.parse().expect("numeric range"));
            }
            response
        };

        let (cache_ctl, cdn_ctl) = cache_policy_for(&key, response.status());
        let content_type = content_type_for(&key);
        let out = response.headers_mut();
        out.insert(
            header::ACCEPT_RANGES,
            header::HeaderValue::from_static("bytes"),
        );
        out.insert(header::ETAG, asset.tag.clone());
        out.insert(header::LAST_MODIFIED, asset.last_modified.clone());
        out.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static(content_type),
        );
        out.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            header::HeaderValue::from_static("nosniff"),
        );
        out.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static(cache_ctl),
        );
        out.insert(
            "cdn-cache-control",
            header::HeaderValue::from_static(cdn_ctl),
        );
        response
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Selection {
    Full,
    Partial(usize, usize),
    Invalid,
}

// Values bigger than the entire cache can only mean out-of-bounds starts,
// clipped ends or suffixes spanning the full object. Never wrap a length.
fn decimal(value: &str) -> Option<usize> {
    if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(value.parse().unwrap_or(usize::MAX))
}

fn requested_range(
    headers: &hyper::HeaderMap,
    tag: &header::HeaderValue,
    size: usize,
) -> Selection {
    let mut ranges = headers.get_all(header::RANGE).iter();
    let Some(raw) = ranges.next() else {
        return Selection::Full;
    };
    let mut conditions = headers.get_all(header::IF_RANGE).iter();
    if conditions.next().is_some_and(|value| value != tag) || conditions.next().is_some() {
        return Selection::Full;
    }
    if ranges.next().is_some() {
        return Selection::Invalid;
    }
    let Some((unit, range)) = raw.to_str().ok().and_then(|r| r.trim().split_once('=')) else {
        return Selection::Invalid;
    };
    if !unit.eq_ignore_ascii_case("bytes") {
        return Selection::Full;
    }
    let Some((start, end)) = range.split_once('-') else {
        return Selection::Invalid;
    };
    if size == 0 {
        return Selection::Invalid;
    }
    if start.is_empty() {
        return match decimal(end) {
            Some(n) if n > 0 => Selection::Partial(size.saturating_sub(n), size - 1),
            _ => Selection::Invalid,
        };
    }
    let Some(first) = decimal(start) else {
        return Selection::Invalid;
    };
    let last = if end.is_empty() {
        size - 1
    } else if let Some(n) = decimal(end) {
        n.min(size - 1)
    } else {
        return Selection::Invalid;
    };
    if first > last {
        Selection::Invalid
    } else {
        Selection::Partial(first, last)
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
        assert!(Cache::load(&empty, None, Some(&path), true).is_err());
    }
    file.set_len(6)?;
    let cache = Cache::load(&empty, None, Some(&path), true)?;
    let key = cache.local.keys().next().unwrap().clone();
    let manifest = BTreeMap::from([(key, path.clone())]);
    assert!(Cache::load(&manifest, None, Some(&path), true).is_err());
    file.set_len(8 * 1024 * 1024)?;
    let result = Cache::load(&empty, None, Some(&path), true);
    std::fs::remove_file(&path)?;
    assert!(result.is_ok());
    Ok(())
}

#[test]
fn release_keys_share_bytes_and_reject_conflicts_atomically() -> io::Result<()> {
    let mut cache = Cache::load(&BTreeMap::new(), None, None, true)?;
    let manifest = "registry/manifest.json";
    let data = b"synthetic release";
    cache.add_release(vec![
        (manifest.into(), b"{}".to_vec()),
        ("a".into(), data.to_vec()),
        ("b".into(), data.to_vec()),
    ])?;
    let alias = "sha256/edf0511bd36c2370ff4f686a1118d25328feb509c01fbb6d556c778031e3baef";
    for key in ["a", "b"] {
        assert_eq!(
            cache.local[key].body.as_ptr(),
            cache.local[alias].body.as_ptr()
        );
    }
    let remaining = TOTAL - 2 - data.len() * 2;
    assert_eq!(cache.remaining, remaining);
    cache.origin_keys.insert("upstream".into());
    for invalid in [
        "a",
        manifest,
        "sha256/foo",
        "gtps-v26-1/items.dat",
        "../x",
        "upstream",
        "fresh",
    ] {
        assert!(cache
            .add_release(vec![("fresh".into(), vec![1]), (invalid.into(), vec![2])])
            .is_err());
        assert!(!cache.local.contains_key("fresh"));
        assert_eq!(cache.remaining, remaining);
    }
    assert!(cache
        .add_release(vec![("too-big".into(), vec![0; remaining + 1])])
        .is_err());
    for reserved in [
        "sha256",
        "sha256/madeup",
        "registry/manifest.json",
        "gtps-v26-1/a",
    ] {
        assert!(!configurable(reserved));
        assert!(resolve(&format!("gtps-v26-1/{reserved}")).is_none());
    }
    Ok(())
}

#[tokio::test]
async fn head_last_modified_and_content_types_are_consistent() -> io::Result<()> {
    let mut cache = Cache::load(&BTreeMap::new(), None, None, true)?;
    let _ = Asset::new(Bytes::from_static(b"helper"));
    cache.add_release(vec![
        ("registry/manifest.json".into(), b"{\"ok\":true}".to_vec()),
        ("registry/assets/ui.png".into(), b"12345678".to_vec()),
    ])?;

    let empty = hyper::HeaderMap::new();
    let head_resp = cache.serve("registry/manifest.json", &empty, true).await;
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert_eq!(
        head_resp.headers()[header::CONTENT_TYPE],
        "application/json"
    );
    assert_eq!(head_resp.headers()[header::CONTENT_LENGTH], "11");
    assert_eq!(
        head_resp.headers()[header::CACHE_CONTROL],
        "public, no-cache, must-revalidate"
    );
    use http_body_util::BodyExt;
    assert!(head_resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .is_empty());

    let png_resp = cache.serve("registry/assets/ui.png", &empty, false).await;
    assert_eq!(png_resp.headers()[header::CONTENT_TYPE], "image/png");
    let lm = png_resp.headers()[header::LAST_MODIFIED].clone();

    let mut ims = hyper::HeaderMap::new();
    ims.insert(header::IF_MODIFIED_SINCE, lm);
    let not_mod = cache.serve("registry/assets/ui.png", &ims, false).await;
    assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);
    Ok(())
}

#[test]
fn byte_range_limits() {
    let tag = header::HeaderValue::from_static("\"test\"");
    let mut headers = hyper::HeaderMap::new();
    let mut select = |range: &str, size| {
        headers.insert(header::RANGE, range.parse().unwrap());
        requested_range(&headers, &tag, size)
    };
    for invalid in [
        "bytes=-",
        "bytes=--3",
        "bytes=1-0",
        "bytes=0-1,4-5",
        "bytes=-0",
        "bytes=10-",
        "bytes=999999999999999999999999-",
        "bytes=+2-4",
        "bytes=4- 6",
    ] {
        assert_eq!(select(invalid, 10), Selection::Invalid);
    }
    assert_eq!(select("bytes=0-0", 0), Selection::Invalid);
    assert_eq!(select("bytes=0-0", 1), Selection::Partial(0, 0));
    assert_eq!(
        select("bytes=-999999999999999999999999", 10),
        Selection::Partial(0, 9)
    );
    assert_eq!(
        select("bytes=3-999999999999999999999999", 10),
        Selection::Partial(3, 9)
    );
    assert_eq!(select("items=1-9", 10), Selection::Full);
    headers.append(header::RANGE, header::HeaderValue::from_static("bytes=0-1"));
    assert_eq!(requested_range(&headers, &tag, 10), Selection::Invalid);
}
