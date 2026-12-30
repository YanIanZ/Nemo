//! 4-Layer CDN origin, precompressed sidecar negotiation, large disk-backed asset streaming
//! and bounded cache hit/miss/eviction metrics.
pub mod origin;

use crate::{content::stream::FileRange, routing::reply};
use http_body_util::Full;
use hyper::{body::Bytes, header, Response, StatusCode};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const TOTAL: usize = 16 * 1024 * 1024;
pub(crate) const FILE: usize = 4 * 1024 * 1024;
pub(crate) const MAX_LARGE_ASSET: u64 = 64 * 1024 * 1024;

#[derive(Clone)]
struct EncodedVariant {
    encoding: &'static str,
    body: Bytes,
    tag: header::HeaderValue,
}

#[derive(Clone)]
pub(crate) struct Asset {
    body: Bytes,
    tag: header::HeaderValue,
    modified_secs: u64,
    last_modified: header::HeaderValue,
    brotli: Option<EncodedVariant>,
    gzip: Option<EncodedVariant>,
}

#[derive(Clone)]
struct LargeAsset {
    path: PathBuf,
    size: u64,
    tag: header::HeaderValue,
    modified_secs: u64,
    last_modified: header::HeaderValue,
}

#[derive(Default)]
struct CacheStats {
    hits: AtomicU64,
    misses: AtomicU64,
    not_modified: AtomicU64,
    partials: AtomicU64,
}

pub struct Cache {
    local: BTreeMap<String, Asset>,
    large: BTreeMap<String, LargeAsset>,
    origin: Option<Arc<origin::Origin>>,
    origin_keys: BTreeSet<String>,
    warm_keys: Vec<String>,
    remaining: usize,
    stats: CacheStats,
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

fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(digest, "{byte:02x}").unwrap();
    }
    digest
}

impl Asset {
    #[cfg(test)]
    pub(crate) fn new(body: Bytes) -> Self {
        Self::with_modified(body, SystemTime::now())
    }

    pub(crate) fn with_modified(body: Bytes, modified: SystemTime) -> Self {
        let digest = hex_digest(&body);
        let (modified_secs, last_modified) = truncate_to_seconds(modified);
        Self {
            body,
            tag: format!(r#""{digest}""#).parse().unwrap(),
            modified_secs,
            last_modified,
            brotli: None,
            gzip: None,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.body.len()
    }

    fn has_precompressed(&self) -> bool {
        self.brotli.is_some() || self.gzip.is_some()
    }

    fn select_encoding(&self, headers: &hyper::HeaderMap) -> Option<&EncodedVariant> {
        if !self.has_precompressed() || headers.contains_key(header::RANGE) {
            return None;
        }
        let mut accepts_br = false;
        let mut accepts_gzip = false;
        for val in headers.get_all(header::ACCEPT_ENCODING) {
            let Ok(raw) = val.to_str() else {
                continue;
            };
            for item in raw.split(',') {
                let mut parts = item.trim().split(';');
                let Some(coding) = parts.next().map(str::trim) else {
                    continue;
                };
                let zero_q = parts.any(|param| {
                    param
                        .trim()
                        .strip_prefix("q=")
                        .and_then(|q| q.parse::<f32>().ok())
                        .is_some_and(|q| q <= 0.0)
                });
                if zero_q {
                    continue;
                }
                if coding.eq_ignore_ascii_case("br") {
                    accepts_br = true;
                } else if coding.eq_ignore_ascii_case("gzip") {
                    accepts_gzip = true;
                }
            }
        }
        if accepts_br {
            if let Some(ref br) = self.brotli {
                return Some(br);
            }
        }
        if accepts_gzip {
            if let Some(ref gz) = self.gzip {
                return Some(gz);
            }
        }
        None
    }
}

fn already_compressed_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "png" | "webp" | "ogg" | "mp3" | "gz" | "br" | "zst" | "zip"
            )
        })
}

fn valid_gzip_sidecar(gz: &[u8], raw_len: usize) -> bool {
    if gz.len() < 18 || gz.len() >= raw_len || gz[0] != 0x1f || gz[1] != 0x8b || gz[2] != 0x08 {
        return false;
    }
    let isize_footer = u32::from_le_bytes(gz[gz.len() - 4..].try_into().unwrap());
    isize_footer == (raw_len as u32)
}

fn load_sidecars(asset: &mut Asset, base_path: &Path, remaining: &mut usize) -> io::Result<()> {
    if already_compressed_path(base_path) || asset.len() < 64 {
        return Ok(());
    }
    let raw_digest = asset
        .tag
        .to_str()
        .expect("ASCII ETag")
        .trim_matches('"')
        .to_owned();
    let mut base_os = base_path.as_os_str().to_os_string();
    base_os.push(".br");
    let br_path = PathBuf::from(base_os);
    if let Ok(meta) = br_path.symlink_metadata() {
        if meta.is_file() && meta.len() > 0 && (meta.len() as usize) < asset.len() {
            let cap = (*remaining).min(asset.len() - 1);
            if (meta.len() as usize) <= cap {
                let mut buf = Vec::new();
                File::open(&br_path)?
                    .take(cap as u64 + 1)
                    .read_to_end(&mut buf)?;
                if !buf.is_empty() && buf.len() < asset.len() && buf.len() <= cap {
                    *remaining -= buf.len();
                    asset.brotli = Some(EncodedVariant {
                        encoding: "br",
                        body: buf.into(),
                        tag: format!(r#""{raw_digest}-br""#).parse().unwrap(),
                    });
                }
            }
        }
    }

    let mut gz_os = base_path.as_os_str().to_os_string();
    gz_os.push(".gz");
    let gz_path = PathBuf::from(gz_os);
    if let Ok(meta) = gz_path.symlink_metadata() {
        if meta.is_file() && (meta.len() as usize) < asset.len() {
            let cap = (*remaining).min(asset.len() - 1);
            if (meta.len() as usize) <= cap {
                let mut buf = Vec::new();
                File::open(&gz_path)?
                    .take(cap as u64 + 1)
                    .read_to_end(&mut buf)?;
                if buf.len() <= cap && valid_gzip_sidecar(&buf, asset.len()) {
                    *remaining -= buf.len();
                    asset.gzip = Some(EncodedVariant {
                        encoding: "gzip",
                        body: buf.into(),
                        tag: format!(r#""{raw_digest}-gz""#).parse().unwrap(),
                    });
                }
            }
        }
    }
    Ok(())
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

fn insert_asset(assets: &mut BTreeMap<String, Asset>, key: String, asset: Asset) -> io::Result<()> {
    if assets.contains_key(&key) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "duplicate cache key",
        ));
    }
    let digest = asset.tag.to_str().expect("ASCII SHA-256").trim_matches('"');
    let canonical = assets
        .entry(format!("sha256/{digest}"))
        .or_insert(asset)
        .clone();
    assets.insert(key, canonical);
    Ok(())
}

fn hash_large_file(path: &Path) -> io::Result<(u64, String, SystemTime)> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file() || !(1..=MAX_LARGE_ASSET).contains(&meta.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid large_assets file or size exceeds 64 MiB",
        ));
    }
    let modified = meta.modified().unwrap_or_else(|_| SystemTime::now());
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_LARGE_ASSET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "large asset exceeded 64 MiB during read",
            ));
        }
        hasher.update(&buf[..n]);
    }
    if total != meta.len() {
        return Err(io::Error::other("large asset changed during startup hash"));
    }
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in hasher.finalize() {
        write!(hex, "{byte:02x}").unwrap();
    }
    Ok((total, hex, modified))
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
    #[cfg(test)]
    pub fn load(
        paths: &BTreeMap<String, PathBuf>,
        origin: Option<&crate::configuration::Origin>,
        items: Option<&std::path::Path>,
        local_mode: bool,
    ) -> io::Result<Self> {
        Self::load_with_large(
            paths,
            &BTreeMap::new(),
            origin,
            items.map(|path| (path, None)),
            local_mode,
        )
    }

    pub fn load_with_large(
        paths: &BTreeMap<String, PathBuf>,
        large_paths: &BTreeMap<String, PathBuf>,
        origin: Option<&crate::configuration::Origin>,
        items: Option<(&std::path::Path, Option<&str>)>,
        local_mode: bool,
    ) -> io::Result<Self> {
        let mut assets = BTreeMap::new();
        let mut large = BTreeMap::new();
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
            let mut asset = Asset::with_modified(data.into(), modified);
            load_sidecars(&mut asset, path, &mut remaining)?;
            insert_asset(&mut assets, key.clone(), asset)?;
        }
        if let Some((path, digest)) = items {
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
            if digest.is_some_and(|expected| crate::content::catalog::sha256_hex(&data) != expected)
            {
                return Err(io::Error::other("catalog changed since verification"));
            }
            let hash = crate::content::catalog::rolling_kelp_checksum(&data);
            let key = format!("gtps-item-dat/{hash}.dat");
            remaining -= data.len();
            let asset = Asset::with_modified(data.into(), modified);
            insert_asset(&mut assets, key, asset)?;
        }
        if large_paths.len() > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "large_assets exceeds 64 entries",
            ));
        }
        for (key, path) in large_paths {
            if !configurable(key) || assets.contains_key(key) || large.contains_key(key) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid or conflicting large_assets key",
                ));
            }
            let (size, digest, modified) = hash_large_file(path)?;
            let (modified_secs, last_modified) = truncate_to_seconds(modified);
            let entry = LargeAsset {
                path: path.clone(),
                size,
                tag: format!(r#""{digest}""#).parse().unwrap(),
                modified_secs,
                last_modified,
            };
            large
                .entry(format!("sha256/{digest}"))
                .or_insert_with(|| entry.clone());
            large.insert(key.clone(), entry);
        }
        let mut origin_keys = BTreeSet::new();
        let mut warm_keys = Vec::new();
        if let Some(cfg) = origin {
            for key in &cfg.keys {
                if !configurable(key)
                    || assets.contains_key(key)
                    || large.contains_key(key)
                    || !origin_keys.insert(key.clone())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid or conflicting origin key",
                    ));
                }
            }
            for w in &cfg.warm_keys {
                if !origin_keys.contains(w) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "warm_keys must be a subset of cache_origin.keys",
                    ));
                }
                warm_keys.push(w.clone());
            }
        }
        Ok(Self {
            local: assets,
            large,
            origin: origin
                .map(|o| origin::Origin::new(o, local_mode).map(Arc::new))
                .transpose()?,
            origin_keys,
            warm_keys,
            remaining,
            stats: CacheStats::default(),
        })
    }

    pub async fn warm_origin(&self) {
        if let Some(origin) = &self.origin {
            if !self.warm_keys.is_empty() {
                origin.warm(&self.warm_keys).await;
            }
        }
    }

    pub fn sweep_expired(&self) {
        if let Some(ref origin) = self.origin {
            origin.sweep_expired();
        }
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let hits = self.stats.hits.load(Relaxed);
        let misses = self.stats.misses.load(Relaxed);
        let total = hits + misses;
        let ratio = if total > 0 {
            ((hits as f64 / total as f64) * 10000.0).round() / 10000.0
        } else {
            1.0
        };
        serde_json::json!({
            "hits": hits,
            "misses": misses,
            "hit_ratio": ratio,
            "not_modified_304": self.stats.not_modified.load(Relaxed),
            "range_partials_206": self.stats.partials.load(Relaxed),
            "ram_used_bytes": TOTAL.saturating_sub(self.remaining),
            "ram_budget_bytes": TOTAL,
            "local_entries": self.local.len(),
            "large_disk_entries": self.large.len(),
            "origin_allowlist_entries": self.origin_keys.len(),
            "origin": self.origin.as_ref().map(|o| o.snapshot()),
        })
    }

    #[cfg(any(test, feature = "custom-items"))]
    pub fn add_release(&mut self, files: Vec<(String, Vec<u8>)>) -> io::Result<()> {
        let mut remaining = self.remaining;
        let mut seen = BTreeSet::new();
        for (key, bytes) in &files {
            if !valid(key)
                || key.starts_with("gtps-v26-")
                || namespace(key, "sha256")
                || self.local.contains_key(key)
                || self.large.contains_key(key)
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
            let asset = Asset::with_modified(bytes.into(), now);
            insert_asset(&mut self.local, key, asset)?;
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
            self.stats.misses.fetch_add(1, Relaxed);
            return reply(StatusCode::NOT_FOUND, Bytes::new());
        };
        if let Some(large) = self.large.get(&key) {
            self.stats.hits.fetch_add(1, Relaxed);
            return self.serve_large(&key, large, headers, head_only);
        }
        let asset = if let Some(local) = self.local.get(&key) {
            self.stats.hits.fetch_add(1, Relaxed);
            local.clone()
        } else if let Some(origin) = &self.origin {
            match origin.get(&key).await {
                Ok(asset) => {
                    self.stats.hits.fetch_add(1, Relaxed);
                    asset
                }
                Err(status) => {
                    self.stats.misses.fetch_add(1, Relaxed);
                    return reply(status, Bytes::new());
                }
            }
        } else {
            self.stats.misses.fetch_add(1, Relaxed);
            return reply(StatusCode::NOT_FOUND, Bytes::new());
        };

        let variant = asset.select_encoding(headers);
        let active_tag = variant.map_or(&asset.tag, |v| &v.tag);
        let has_inm = headers.contains_key(header::IF_NONE_MATCH);
        let etag_matched = headers
            .get_all(header::IF_NONE_MATCH)
            .iter()
            .filter_map(|h| h.to_str().ok())
            .flat_map(|s| s.split(','))
            .map(str::trim)
            .any(|s| s == "*" || s.strip_prefix("W/").unwrap_or(s) == active_tag);
        let ims_matched = !has_inm
            && headers
                .get(header::IF_MODIFIED_SINCE)
                .and_then(|h| h.to_str().ok())
                .and_then(|s| httpdate::parse_http_date(s).ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .is_some_and(|d| d.as_secs() >= asset.modified_secs);

        let mut response = if etag_matched || ims_matched {
            self.stats.not_modified.fetch_add(1, Relaxed);
            reply(StatusCode::NOT_MODIFIED, Bytes::new())
        } else if let Some(enc) = variant {
            let count = enc.body.len();
            let payload = if head_only {
                Bytes::new()
            } else {
                enc.body.clone()
            };
            let mut resp = reply(StatusCode::OK, payload);
            let out = resp.headers_mut();
            out.insert(header::CONTENT_LENGTH, header::HeaderValue::from(count));
            out.insert(
                header::CONTENT_ENCODING,
                header::HeaderValue::from_static(enc.encoding),
            );
            resp
        } else {
            let size = asset.body.len();
            let (status, body, content_range) = match requested_range(headers, &asset.tag, size) {
                Selection::Full => (StatusCode::OK, asset.body.clone(), None),
                Selection::Partial(first, last) => {
                    self.stats.partials.fetch_add(1, Relaxed);
                    (
                        StatusCode::PARTIAL_CONTENT,
                        asset.body.slice(first..=last),
                        Some(format!("bytes {first}-{last}/{size}")),
                    )
                }
                Selection::Invalid => (
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    Bytes::new(),
                    Some(format!("bytes */{size}")),
                ),
            };
            let count = body.len();
            let payload = if head_only { Bytes::new() } else { body };
            let mut resp = reply(status, payload);
            let out = resp.headers_mut();
            out.insert(header::CONTENT_LENGTH, header::HeaderValue::from(count));
            if let Some(value) = content_range {
                out.insert(header::CONTENT_RANGE, value.parse().expect("numeric range"));
            }
            resp
        };

        let (cache_ctl, cdn_ctl) = cache_policy_for(&key, response.status());
        let content_type = content_type_for(&key);
        let out = response.headers_mut();
        out.insert(
            header::ACCEPT_RANGES,
            header::HeaderValue::from_static("bytes"),
        );
        out.insert(header::ETAG, active_tag.clone());
        out.insert(header::LAST_MODIFIED, asset.last_modified.clone());
        if asset.has_precompressed() {
            out.insert(
                header::VARY,
                header::HeaderValue::from_static("Accept-Encoding"),
            );
        }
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

    fn serve_large(
        &self,
        key: &str,
        asset: &LargeAsset,
        headers: &hyper::HeaderMap,
        head_only: bool,
    ) -> Response<Full<Bytes>> {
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

        let size = asset.size as usize;
        let mut response = if etag_matched || ims_matched {
            self.stats.not_modified.fetch_add(1, Relaxed);
            reply(StatusCode::NOT_MODIFIED, Bytes::new())
        } else {
            let (status, first, count, content_range) =
                match requested_range(headers, &asset.tag, size) {
                    Selection::Full => (StatusCode::OK, 0u64, asset.size, None),
                    Selection::Partial(first, last) => {
                        self.stats.partials.fetch_add(1, Relaxed);
                        (
                            StatusCode::PARTIAL_CONTENT,
                            first as u64,
                            (last - first + 1) as u64,
                            Some(format!("bytes {first}-{last}/{}", asset.size)),
                        )
                    }
                    Selection::Invalid => (
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        0,
                        0,
                        Some(format!("bytes */{}", asset.size)),
                    ),
                };
            let mut resp = reply(status, Bytes::new());
            if !head_only && status.is_success() {
                resp.extensions_mut().insert(FileRange {
                    path: asset.path.clone(),
                    offset: first,
                    length: count,
                    expected_file_len: asset.size,
                });
            }
            let out = resp.headers_mut();
            out.insert(header::CONTENT_LENGTH, header::HeaderValue::from(count));
            if let Some(value) = content_range {
                out.insert(header::CONTENT_RANGE, value.parse().expect("numeric range"));
            }
            resp
        };

        let (cache_ctl, cdn_ctl) = cache_policy_for(key, response.status());
        let content_type = content_type_for(key);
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
async fn precompressed_sidecars_vary_etags_skip_png_and_preserve_raw_ranges() -> io::Result<()> {
    use http_body_util::BodyExt;
    let dir = std::env::temp_dir().join(format!("nemo-acc-{:016x}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir)?;

    let raw = vec![b'A'; 256];
    let dat_path = dir.join("manifest.json");
    std::fs::write(&dat_path, &raw)?;
    let br_bytes = b"brotli-sidecar-payload".to_vec();
    std::fs::write(dir.join("manifest.json.br"), &br_bytes)?;
    let mut gz_bytes = vec![
        0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0x03, 0x01, 0x02, 0, 0, 0, 0,
    ];
    gz_bytes.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    std::fs::write(dir.join("manifest.json.gz"), &gz_bytes)?;

    let png_path = dir.join("tile.png");
    std::fs::write(&png_path, vec![b'P'; 256])?;
    std::fs::write(dir.join("tile.png.br"), b"ignored")?;

    let bundle_path = dir.join("world.bundle");
    std::fs::write(&bundle_path, vec![0x77u8; 65_536])?;

    let cache = Cache::load_with_large(
        &BTreeMap::from([
            ("data/manifest.json".into(), dat_path),
            ("art/tile.png".into(), png_path),
        ]),
        &BTreeMap::from([("bundles/world.bundle".into(), bundle_path)]),
        None,
        None,
        true,
    )?;

    let no_ae = hyper::HeaderMap::new();
    let raw_resp = cache.serve("data/manifest.json", &no_ae, false).await;
    assert_eq!(raw_resp.status(), StatusCode::OK);
    assert!(!raw_resp.headers().contains_key(header::CONTENT_ENCODING));
    assert_eq!(raw_resp.headers()[header::VARY], "Accept-Encoding");
    let raw_etag = raw_resp.headers()[header::ETAG].clone();
    assert_eq!(
        raw_resp.into_body().collect().await.unwrap().to_bytes(),
        raw
    );

    let mut ae_br = hyper::HeaderMap::new();
    ae_br.insert(header::ACCEPT_ENCODING, "gzip, br".parse().unwrap());
    let br_resp = cache.serve("data/manifest.json", &ae_br, false).await;
    assert_eq!(br_resp.headers()[header::CONTENT_ENCODING], "br");
    let br_etag = br_resp.headers()[header::ETAG].clone();
    assert_ne!(br_etag, raw_etag);
    assert!(br_etag.to_str().unwrap().ends_with("-br\""));
    assert_eq!(
        br_resp.into_body().collect().await.unwrap().to_bytes(),
        br_bytes
    );

    ae_br.insert(header::IF_NONE_MATCH, raw_etag.clone());
    assert_eq!(
        cache
            .serve("data/manifest.json", &ae_br, false)
            .await
            .status(),
        StatusCode::OK
    );
    ae_br.insert(header::IF_NONE_MATCH, br_etag);
    assert_eq!(
        cache
            .serve("data/manifest.json", &ae_br, false)
            .await
            .status(),
        StatusCode::NOT_MODIFIED
    );

    let mut range_ae = hyper::HeaderMap::new();
    range_ae.insert(header::ACCEPT_ENCODING, "br, gzip".parse().unwrap());
    range_ae.insert(header::RANGE, "bytes=0-9".parse().unwrap());
    let partial = cache.serve("data/manifest.json", &range_ae, false).await;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    assert!(!partial.headers().contains_key(header::CONTENT_ENCODING));
    assert_eq!(
        partial
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .len(),
        10
    );

    let mut ae_only = hyper::HeaderMap::new();
    ae_only.insert(header::ACCEPT_ENCODING, "br".parse().unwrap());
    let png_resp = cache.serve("art/tile.png", &ae_only, false).await;
    assert!(!png_resp.headers().contains_key(header::CONTENT_ENCODING));
    assert!(!png_resp.headers().contains_key(header::VARY));

    let large_resp = cache.serve("bundles/world.bundle", &no_ae, false).await;
    assert_eq!(large_resp.status(), StatusCode::OK);
    assert_eq!(large_resp.headers()[header::CONTENT_LENGTH], "65536");
    assert!(large_resp.extensions().get::<FileRange>().is_some());

    std::fs::remove_dir_all(dir)?;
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
