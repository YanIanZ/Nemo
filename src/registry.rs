//! Signed, opt-in Nemo catalog v1. All paths below are relative to trusted operator directories.
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
type Result<T> = io::Result<T>;
const M: usize = 1024 * 1024;
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid registry, transition, signature or digest",
    )
}
fn check(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(bad())
    }
}
fn read(path: &Path, max: usize) -> Result<Vec<u8>> {
    check(path.symlink_metadata()?.is_file())?;
    let mut v = vec![];
    File::open(path)?.take(max as u64 + 1).read_to_end(&mut v)?;
    check(v.len() <= max)?;
    Ok(v)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
fn valid_hash(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn supported_asset_extension(name: &str) -> bool {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "png" | "webp" | "rttex" | "ogg" | "wav" | "json" | "bin" | "txt" | "dat" | "bundle"
    )
}

fn validate_asset_payload(name: &str, data: &[u8]) -> Result<Option<(u32, u32)>> {
    check(!data.is_empty() && data.len() <= 4 * M && supported_asset_extension(name))?;
    if name.ends_with(".png") {
        // Require valid PNG signature + IHDR chunk and bounded dimensions (1..=4096).
        const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
        check(data.len() >= 24 && &data[..8] == PNG_SIG && &data[12..16] == b"IHDR")?;
        let width = u32::from_be_bytes(data[16..20].try_into().unwrap());
        let height = u32::from_be_bytes(data[20..24].try_into().unwrap());
        check((1..=4096).contains(&width) && (1..=4096).contains(&height))?;
        return Ok(Some((width, height)));
    }
    Ok(None)
}

fn label(s: &str) -> bool {
    (1..=80).contains(&s.len())
        && !s.starts_with('.')
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-.".contains(&c))
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Item {
    #[serde(default)]
    pub id: Option<u16>,
    pub key: String,
    pub version: u32,
    #[serde(default)]
    pub builtin: bool,
    pub category: String,
    pub rarity: u16,
    pub tradeable: bool,
    pub stack: u16,
    pub texture: Option<String>,
    pub sprite: Option<[u16; 2]>,
    pub behavior: Option<String>,
    #[serde(default)]
    pub properties: BTreeMap<String, String>,
    #[serde(default)]
    pub dependencies: BTreeSet<String>,
    #[serde(default)]
    pub deprecated: bool,
    pub successor: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    format: u16,
    reserved: Vec<[u16; 2]>,
    items: Vec<Item>,
}
impl Catalog {
    fn resolve(&mut self, old: Option<&Catalog>) -> Result<()> {
        check(
            self.format == 1
                && !self.items.is_empty()
                && self.items.len() <= 32768
                && self.reserved.len() <= 256,
        )?;
        let mut used = BTreeSet::new();
        for &[a, b] in &self.reserved {
            check(a <= b)?;
            for id in a..=b {
                check(used.insert(id))?
            }
        }
        let mut previous = BTreeMap::new();
        if let Some(o) = old {
            for &[a, b] in &o.reserved {
                check((a..=b).all(|id| used.contains(&id)))?
            }
            for i in &o.items {
                previous.insert(&i.key, i);
            }
        }
        self.items.sort_by(|a, b| a.key.cmp(&b.key));
        let mut keys = BTreeSet::new();
        for i in &mut self.items {
            check(
                keys.insert(i.key.clone())
                    && label(&i.key)
                    && comfort_core::SlugId::parse(&i.key).is_ok()
                    && label(&i.category)
                    && i.version > 0
                    && (1..=9999).contains(&i.stack)
                    && i.behavior.as_deref().is_none_or(label)
                    && i.texture.as_deref().is_none_or(label)
                    && (i.sprite.is_none() || i.texture.is_some())
                    && (i.successor.is_none() || i.deprecated)
                    && i.properties.iter().all(|(k, v)| {
                        label(k) && v.len() <= 256 && !v.chars().any(char::is_control)
                    }),
            )?;
            if let Some(p) = previous.remove(&i.key) {
                i.id = i.id.or(p.id);
                check(i.id == p.id && i.builtin == p.builtin && (i == p || i.version > p.version))?;
            }
            if let Some(id) = i.id {
                check(id != 0 && used.insert(id))?
            } else {
                check(!i.builtin)?
            }
        }
        check(previous.is_empty())?;
        let mut free = (1..=u16::MAX).filter(|id| !used.contains(id));
        let mut incoming = BTreeMap::new();
        let mut dependents = BTreeMap::<&str, Vec<&str>>::new();
        for i in &mut self.items {
            if i.id.is_none() {
                i.id = Some(free.next().ok_or_else(bad)?)
            }
            let deps = i.dependencies.iter().chain(i.successor.iter());
            incoming.insert(i.key.as_str(), deps.clone().count());
            for d in deps {
                dependents.entry(d).or_default().push(&i.key);
            }
        }
        let mut ready: Vec<_> = incoming
            .iter()
            .filter_map(|(&k, &n)| (n == 0).then_some(k))
            .collect();
        let mut count = 0;
        while let Some(k) = ready.pop() {
            count += 1;
            for d in dependents.remove(k).unwrap_or_default() {
                let n = incoming.get_mut(d).unwrap();
                *n -= 1;
                if *n == 0 {
                    ready.push(d)
                }
            }
        }
        check(count == self.items.len())?;
        self.items.sort_by_key(|i| i.id);
        self.reserved.sort();
        Ok(())
    }
    fn compile(&self) -> Result<Vec<u8>> {
        let payload = serde_json::to_vec(self)?;
        check(payload.len() <= 8 * M - 10)?;
        let mut b = b"NEMO".to_vec();
        b.extend(self.format.to_le_bytes());
        b.extend((payload.len() as u32).to_le_bytes());
        b.extend(payload);
        Ok(b)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u16,
    items: String,
    assets: BTreeMap<String, String>,
}
pub struct Snapshot {
    catalog: Catalog,
    manifest: Manifest,
    release: String,
}
impl Snapshot {
    pub fn release(&self) -> &str {
        &self.release
    }
    pub fn item(&self, id: u16) -> Option<&Item> {
        let v = &self.catalog.items;
        v.binary_search_by_key(&Some(id), |i| i.id)
            .ok()
            .map(|idx| &v[idx])
    }
    pub fn asset(&self, name: &str) -> Option<&str> {
        self.manifest.assets.get(name).map(String::as_str)
    }
    pub fn check_inventory(&self, old: &Self, slots: &[(u16, u16)]) -> Result<()> {
        for &(id, qty) in slots {
            let a = old.item(id).ok_or_else(bad)?;
            let b = self.item(id).ok_or_else(bad)?;
            check(
                a.key == b.key
                    && a.builtin == b.builtin
                    && qty > 0
                    && qty <= a.stack
                    && qty <= b.stack
                    && !b.deprecated,
            )?
        }
        Ok(())
    }
    pub fn verify(pin: &str, key: &str, json: &[u8], sig: &[u8], dat: &[u8]) -> Result<Self> {
        let manifest = authenticate(pin, key, json, sig)?;
        check(dat.len() <= 8 * M && dat.len() >= 10 && digest(dat) == manifest.items)?;
        let mut catalog: Catalog = serde_json::from_slice(&dat[10..])?;
        catalog.resolve(None)?;
        check(
            catalog.compile()? == dat
                && catalog
                    .items
                    .iter()
                    .filter_map(|i| i.texture.as_ref())
                    .collect::<BTreeSet<_>>()
                    == manifest.assets.keys().collect(),
        )?;
        Ok(Self {
            catalog,
            manifest,
            release: pin.to_owned(),
        })
    }
}
fn authenticate(pin: &str, key: &str, json: &[u8], sig: &[u8]) -> Result<Manifest> {
    check(json.len() <= M && digest(json) == pin && valid_hash(key))?;
    let pk = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&key[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    signature::UnparsedPublicKey::new(&signature::ED25519, pk)
        .verify(json, sig)
        .map_err(|_| bad())?;
    let m: Manifest = serde_json::from_slice(json)?;
    check(
        m.format == 1
            && valid_hash(&m.items)
            && m.assets.len() <= 1024
            && m.assets.iter().all(|(k, v)| label(k) && valid_hash(v)),
    )?;
    Ok(m)
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub root: PathBuf,
    pub public_key: String,
    pub release: String,
}
pub type Files = Vec<(String, Vec<u8>)>;
impl Source {
    pub fn load(&self) -> Result<(Snapshot, Files)> {
        check(valid_hash(&self.release))?;
        let blob = |h: &str, max| read(&self.root.join(h), max);
        let json = blob(&self.release, M)?;
        let sig = blob(&format!("{}.sig", self.release), 64)?;
        let m = authenticate(&self.release, &self.public_key, &json, &sig)?;
        let dat = blob(&m.items, 8 * M)?;
        let snap = Snapshot::verify(&self.release, &self.public_key, &json, &sig, &dat)?;
        let mut remaining = 16 * M - json.len() - sig.len() - dat.len();
        let mut files = vec![
            ("registry/manifest.json".into(), json),
            ("registry/signature.bin".into(), sig),
            ("registry/items.dat".into(), dat),
        ];
        for (name, h) in m.assets {
            let v = blob(&h, remaining.min(4 * M))?;
            validate_asset_payload(&name, &v)?;
            check(digest(&v) == h)?;
            remaining -= v.len();
            files.push((format!("registry/assets/{name}"), v));
        }
        Ok((snap, files))
    }
}
fn create(p: &Path, data: &[u8]) -> Result<()> {
    let mut f = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)?;
    f.write_all(data)?;
    f.sync_all()
}
fn store(root: &Path, name: &str, data: &[u8]) -> Result<()> {
    let dst = root.join(name);
    if dst.try_exists()? {
        return check(read(&dst, data.len())? == data);
    }
    let stage = root.join(format!(".stage-{}", rand::random::<u128>()));
    create(&stage, data)?;
    fs::rename(stage, dst)
}
#[derive(Serialize, Deserialize, Default)]
struct State {
    history: Vec<String>,
    active: String,
}
pub fn keygen(p: &Path) -> Result<String> {
    let bytes =
        Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).map_err(|_| bad())?;
    let pair = Ed25519KeyPair::from_pkcs8(bytes.as_ref()).map_err(|_| bad())?;
    create(p, bytes.as_ref())?;
    Ok(hex(pair.public_key().as_ref()))
}
pub fn publish(root: &Path, secret: &Path, input: &Path) -> Result<String> {
    check(secret.metadata()?.permissions().mode() & 0o077 == 0)?;
    let pair = Ed25519KeyPair::from_pkcs8(&read(secret, 256)?).map_err(|_| bad())?;
    let key = hex(pair.public_key().as_ref());
    update(root, &key, Some((pair, input)), None)
}
use std::os::unix::fs::PermissionsExt;
pub fn rollback(root: &Path, key: &str, id: &str) -> Result<String> {
    update(root, key, None, Some(id))
}
fn update(
    root: &Path,
    key: &str,
    build: Option<(Ed25519KeyPair, &Path)>,
    target: Option<&str>,
) -> Result<String> {
    fs::create_dir_all(root)?;
    let dir = File::open(root)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(root.join(".lock"))?;
    lock.try_lock()?;
    // Clean up any orphaned temporary staging files left by an interrupted prior publication.
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str() {
            if name.starts_with(".stage-") || name.starts_with(".next-") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    let path = root.join("state.json");
    let mut state: State = if path.try_exists()? {
        let s: State = serde_json::from_slice(&read(&path, M)?)?;
        check(s.history.contains(&s.active) && s.history.iter().all(|id| valid_hash(id)))?;
        s
    } else {
        check(build.is_some() && fs::read_dir(root)?.count() == 1)?;
        State::default()
    };
    let source = |id: &str| Source {
        root: root.into(),
        public_key: key.into(),
        release: id.into(),
    };
    let id = if let Some((pair, input)) = build {
        let old = state
            .history
            .last()
            .map(|id| source(id).load().map(|v| v.0))
            .transpose()?;
        let mut c: Catalog = serde_json::from_slice(&read(input, 4 * M)?)?;
        c.resolve(old.as_ref().map(|s| &s.catalog))?;
        let dat = c.compile()?;
        let mut m = Manifest {
            format: 1,
            items: digest(&dat),
            assets: BTreeMap::new(),
        };
        let mut blobs = Vec::new();
        let mut png_dims = BTreeMap::new();
        let mut budget = 15 * M - dat.len() - 64;
        for name in c
            .items
            .iter()
            .filter_map(|i| i.texture.as_ref())
            .collect::<BTreeSet<_>>()
        {
            check(m.assets.len() < 1024)?;
            check(input.with_file_name("assets").symlink_metadata()?.is_dir())?;
            let v = read(
                &input.with_file_name("assets").join(name),
                budget.min(4 * M),
            )?;
            if let Some(dims) = validate_asset_payload(name, &v)? {
                png_dims.insert(name.clone(), dims);
            }
            budget -= v.len();
            let h = digest(&v);
            blobs.push((h.clone(), v));
            m.assets.insert(name.clone(), h);
        }
        // Verify sprite coordinates fit within PNG dimensions when PNG textures are used.
        for item in &c.items {
            if let (Some(tex), Some([sx, sy])) = (&item.texture, item.sprite) {
                if let Some(&(w, h)) = png_dims.get(tex) {
                    check(u32::from(sx) < w && u32::from(sy) < h)?;
                }
            }
        }
        let json = serde_json::to_vec(&m)?;
        check(json.len() <= M)?;
        let id = digest(&json);
        for (h, v) in blobs {
            store(root, &h, &v)?;
        }
        store(root, &m.items, &dat)?;
        store(root, &id, &json)?;
        store(root, &format!("{id}.sig"), pair.sign(&json).as_ref())?;
        if state.history.last() != Some(&id) {
            state.history.push(id.clone())
        }
        id
    } else {
        let id = target.ok_or_else(bad)?.to_owned();
        check(state.history.contains(&id))?;
        id
    };
    source(&id).load()?;
    state.active = id.clone();
    let bytes = serde_json::to_vec(&state)?;
    check(bytes.len() <= M)?;
    let tmp = root.join(format!(".next-{}", rand::random::<u128>()));
    create(&tmp, &bytes)?;
    dir.sync_all()?;
    fs::rename(tmp, path)?;
    dir.sync_all()?;
    Ok(id)
}

impl Source {
    /// Fill a separate replica from a pinned origin. Caller enforces TLS, deadlines and read limits.
    /// Never modifies an active pointer. A failed fetch leaves the previous pin usable.
    pub fn sync(&self, fetch: impl FnMut(&str, usize) -> Result<Vec<u8>>) -> Result<Snapshot> {
        self.sync_with_delta(None, fetch)
    }
    pub fn sync_with_delta(
        &self,
        base: Option<(&Snapshot, usize)>,
        mut fetch: impl FnMut(&str, usize) -> Result<Vec<u8>>,
    ) -> Result<Snapshot> {
        check(valid_hash(&self.release))?;
        let root = &self.root;
        fs::create_dir_all(root)?;
        let json = fetch("/cache/registry/manifest.json", M)?;
        let sig = fetch("/cache/registry/signature.bin", 64)?;
        let m = authenticate(&self.release, &self.public_key, &json, &sig)?;
        if let Some((old, max)) = base {
            let cap = max.min(crate::delta::MAX_DELTA);
            if cap > 0 && !root.join(&m.items).try_exists()? {
                let path = format!("/cache/{}", patch_key(old.catalog_hash(), &m.items));
                if let Ok(patch) = fetch(&path, cap) {
                    let expected = std::array::from_fn(|i| {
                        u8::from_str_radix(&m.items[i * 2..i * 2 + 2], 16).unwrap()
                    });
                    if patch.len() <= cap {
                        if let Ok(dat) =
                            crate::delta::apply_delta(&old.catalog.compile()?, &patch, expected)
                        {
                            store(root, &m.items, &dat)?;
                        }
                    }
                }
            }
        }
        let mut object = |hash: &str, limit: usize| -> Result<Vec<u8>> {
            let p = root.join(hash);
            let v = if p.try_exists()? {
                read(&p, limit)?
            } else {
                fetch(&format!("/cache/sha256/{hash}"), limit)?
            };
            check(!v.is_empty() && v.len() <= limit && digest(&v) == hash)?;
            store(root, hash, &v)?;
            Ok(v)
        };
        let dat = object(&m.items, 8 * M)?;
        let s = Snapshot::verify(&self.release, &self.public_key, &json, &sig, &dat)?;
        let mut budget = 16 * M - json.len() - sig.len() - dat.len();
        for h in m.assets.values() {
            budget -= object(h, budget.min(4 * M))?.len();
        }
        store(root, &format!("{}.sig", self.release), &sig)?;
        store(root, &self.release, &json)?;
        File::open(root)?.sync_all()?;
        Ok(s)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaPolicy {
    pub base_release: String,
    pub max_bytes: usize,
}

impl Source {
    /// Generate a single opt-in patch while building the startup snapshot.
    pub fn delivery(&self, policy: Option<&DeltaPolicy>) -> Result<Files> {
        let (current, mut files) = self.load()?;
        if let Some(p) = policy {
            check((1..=crate::delta::MAX_DELTA).contains(&p.max_bytes))?;
            let base = Self {
                release: p.base_release.clone(),
                ..self.clone()
            }
            .load()?
            .0;
            let old = base.catalog.compile()?;
            let new = current.catalog.compile()?;
            let patch = crate::delta::build_delta(&old, &new)?;
            if patch.len() < new.len()
                && patch.len() <= p.max_bytes
                && files.iter().map(|(_, b)| b.len()).sum::<usize>() + patch.len() <= 16 * M
            {
                files.push((
                    patch_key(&base.manifest.items, &current.manifest.items),
                    patch,
                ));
            }
        }
        Ok(files)
    }
}

fn patch_key(old: &str, new: &str) -> String {
    format!("registry/delta/{old}/{new}.nmd1")
}

impl Snapshot {
    pub fn catalog_hash(&self) -> &str {
        &self.manifest.items
    }
    pub fn items(&self) -> impl Iterator<Item = &Item> {
        self.catalog.items.iter()
    }
}

/// Single Kelp writer, many readers. Stage and verify offline, activate inside
/// the gameplay write barrier. Readers holding a previous Arc remain consistent.
pub struct ActiveRegistry(tokio::sync::watch::Sender<std::sync::Arc<Snapshot>>);
impl ActiveRegistry {
    pub fn new(initial: Snapshot) -> Self {
        Self(tokio::sync::watch::channel(std::sync::Arc::new(initial)).0)
    }
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<std::sync::Arc<Snapshot>> {
        self.0.subscribe()
    }
    pub fn current(&self) -> std::sync::Arc<Snapshot> {
        self.0.borrow().clone()
    }
    /// The caller must include all affected slots and approve Kelp behavior.
    pub fn activate(
        &mut self,
        expected_current: &str,
        candidate: Snapshot,
        slots: &[(u16, u16)],
        approve: impl FnOnce(&Snapshot, &Snapshot) -> Result<()>,
    ) -> Result<()> {
        let current = self.current();
        check(current.release() == expected_current)?;
        candidate.check_inventory(&current, slots)?;
        for item in candidate.items() {
            if let Some(old) = current.item(item.id.ok_or_else(bad)?) {
                check(old.key == item.key && old.builtin == item.builtin)?;
            }
        }
        let keys: BTreeMap<_, _> = current.items().map(|i| (&i.key, i.id)).collect();
        for item in candidate.items() {
            check(keys.get(&item.key).is_none_or(|id| *id == item.id))?;
        }
        approve(&current, &candidate)?;
        self.0.send_replace(std::sync::Arc::new(candidate));
        Ok(())
    }
}
