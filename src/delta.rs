//! Optional, synchronous catalog delivery for clients that negotiate NMD1.
//! The caller supplies an independently authenticated SHA-256 of the target.
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

pub const MAX_CATALOG: usize = 8 * 1024 * 1024;
const CHUNK: usize = 4096;
const HEADER: usize = 40;
pub const MAX_DELTA: usize = HEADER + MAX_CATALOG + MAX_CATALOG.div_ceil(CHUNK);

#[derive(Debug, PartialEq, Eq)]
pub enum Installed {
    Delta,
    Full,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid catalog or delta")
}

fn size(n: usize) -> io::Result<()> {
    if !(6..=MAX_CATALOG).contains(&n) {
        return Err(invalid());
    }
    Ok(())
}

fn verify(data: &[u8], expected: [u8; 32]) -> io::Result<()> {
    size(data.len())?;
    if Sha256::digest(data)[..] != expected {
        return Err(invalid());
    }
    Ok(())
}

/// Encode same-offset copies and literal chunks. Prefer full delivery when
/// this is larger than the target. No trust anchor travels in the patch.
pub fn build_delta(base: &[u8], target: &[u8]) -> io::Result<Vec<u8>> {
    size(base.len())?;
    size(target.len())?;
    let mut patch = Vec::from(*b"NMD1");
    patch.extend_from_slice(&Sha256::digest(base));
    patch.extend_from_slice(&(target.len() as u32).to_le_bytes());
    for (i, chunk) in target.chunks(CHUNK).enumerate() {
        let pos = i * CHUNK;
        if base.get(pos..pos + chunk.len()) == Some(chunk) {
            patch.push(0);
        } else {
            patch.push(1);
            patch.extend_from_slice(chunk);
        }
    }
    Ok(patch)
}

/// Decode untrusted bytes. Returns only a verified, complete target.
pub fn apply_delta(base: &[u8], patch: &[u8], expected: [u8; 32]) -> io::Result<Vec<u8>> {
    size(base.len())?;
    if !(HEADER..=MAX_DELTA).contains(&patch.len())
        || &patch[..4] != b"NMD1"
        || patch[4..36] != Sha256::digest(base)[..]
    {
        return Err(invalid());
    }
    let len = u32::from_le_bytes(patch[36..HEADER].try_into().map_err(|_| invalid())?) as usize;
    size(len)?;
    let mut records = &patch[HEADER..];
    let mut output = Vec::with_capacity(len);
    while output.len() < len {
        let start = output.len();
        let end = (start + CHUNK).min(len);
        let (&kind, rest) = records.split_first().ok_or_else(invalid)?;
        records = rest;
        let data = match kind {
            0 => base.get(start..end).ok_or_else(invalid)?,
            1 => {
                let (chunk, tail) = records.split_at_checked(end - start).ok_or_else(invalid)?;
                records = tail;
                chunk
            }
            _ => return Err(invalid()),
        };
        output.extend_from_slice(data);
    }
    if !records.is_empty() {
        return Err(invalid());
    }
    verify(&output, expected)?;
    Ok(output)
}

fn bounded(reader: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(invalid());
    }
    Ok(data)
}

fn replace(path: &Path, data: &[u8]) -> io::Result<()> {
    let temp = path.with_file_name(format!(".nemo-{:032x}.tmp", rand::random::<u128>()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    let result = (|| {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Install into a trusted, single-writer directory. Reads the current catalog
/// as the base. Calls `full` at most once, only if no delta can be verified.
/// Callers must configure timeouts for network readers.
pub fn install<R: Read>(
    path: &Path,
    expected: [u8; 32],
    patch: Option<&mut dyn Read>,
    full: impl FnOnce() -> io::Result<R>,
) -> io::Result<Installed> {
    if path.file_name().is_none() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let has_base = match path.symlink_metadata() {
        Ok(m) if m.is_file() => true,
        Ok(_) => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    if let Some(reader) = patch.filter(|_| has_base) {
        let candidate = (|| {
            let base = bounded(File::open(path)?, MAX_CATALOG)?;
            let patch = bounded(reader, MAX_DELTA)?;
            apply_delta(&base, &patch, expected)
        })();
        if let Ok(data) = candidate {
            replace(path, &data)?;
            return Ok(Installed::Delta);
        }
    }
    let data = bounded(full()?, MAX_CATALOG)?;
    verify(&data, expected)?;
    replace(path, &data)?;
    Ok(Installed::Full)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    #[test]
    fn mixed_chunks_growth_and_shrink() -> io::Result<()> {
        let base = vec![7; CHUNK * 2 + 1];
        for n in [6, CHUNK, CHUNK + 1, base.len(), 3 * CHUNK + 2] {
            let mut target = vec![7; n];
            if n > CHUNK {
                target[CHUNK] = 42;
            }
            let patch = build_delta(&base, &target)?;
            assert_eq!(patch[HEADER], 0);
            assert_eq!(apply_delta(&base, &patch, pin(&target))?, target);
        }
        Ok(())
    }

    #[test]
    fn rejects_malformed_and_unpinned() -> io::Result<()> {
        let base = b"oldold";
        let target = b"newnew!";
        let expected = pin(target);
        let patch = build_delta(base, target)?;
        for n in 0..patch.len() {
            assert!(apply_delta(base, &patch[..n], expected).is_err());
        }
        for i in [0, 4, HEADER, HEADER + 1] {
            let mut bad = patch.clone();
            bad[i] ^= 0xff;
            assert!(apply_delta(base, &bad, expected).is_err());
        }
        for n in [0u32, 5, MAX_CATALOG as u32 + 1, u32::MAX] {
            let mut bad = patch.clone();
            bad[36..HEADER].copy_from_slice(&n.to_le_bytes());
            assert!(apply_delta(base, &bad, expected).is_err());
        }
        let mut copy = patch[..=HEADER].to_vec();
        copy[HEADER] = 0;
        assert!(apply_delta(base, &copy, expected).is_err());
        assert!(apply_delta(base, &[&patch[..], &[0]].concat(), expected).is_err());
        assert!(apply_delta(base, &patch, pin(base)).is_err());
        assert!(apply_delta(b"stale!", &patch, expected).is_err());
        Ok(())
    }

    #[test]
    fn exact_limits_and_sparse_transfer() -> io::Result<()> {
        let base = vec![0; MAX_CATALOG];
        let mut target = vec![1; MAX_CATALOG];
        let patch = build_delta(&base, &target)?;
        assert_eq!(patch.len(), MAX_DELTA);
        assert_eq!(apply_delta(&base, &patch, pin(&target))?, target);
        target.push(2);
        assert!(build_delta(&base, &target).is_err());
        assert!(build_delta(&target, &base).is_err());
        assert!(build_delta(b"tiny", &base).is_err());

        let base = vec![7; CHUNK * 4];
        let mut target = base.clone();
        target[CHUNK + 2] ^= 1;
        let patch = build_delta(&base, &target)?;
        assert_eq!(patch.len(), HEADER + 4 + CHUNK);
        assert_eq!(apply_delta(&base, &patch, pin(&target))?, target);
        Ok(())
    }

    #[test]
    fn install_fallback_and_preservation() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("nemo-delta-{:032x}", rand::random::<u128>()));
        fs::create_dir(&dir)?;
        let path = dir.join("catalog");
        let base = b"oldold";
        let target = b"newnew";
        let patch = build_delta(base, target)?;
        assert_eq!(
            install(&path, pin(base), None, || Ok(&base[..]))?,
            Installed::Full
        );
        assert_eq!(
            install(
                &path,
                pin(target),
                Some(&mut &patch[..]),
                || -> io::Result<&[u8]> { panic!("unexpected fallback") }
            )?,
            Installed::Delta
        );
        assert_eq!(fs::read(&path)?, target);
        assert!(install(&path, pin(base), Some(&mut &patch[..]), || Ok(&target[..])).is_err());
        assert!(install(&path, pin(base), None, || Ok(io::repeat(0))).is_err());
        assert_eq!(fs::read(&path)?, target);
        assert_eq!(
            install(&path, pin(base), Some(&mut io::repeat(0)), || Ok(&base[..]))?,
            Installed::Full
        );
        assert_eq!(fs::read(&path)?, base);
        let wrong_target = build_delta(base, b"forged")?;
        let mut old = File::open(&path)?;
        assert_eq!(
            install(&path, pin(target), Some(&mut &wrong_target[..]), || Ok(
                &target[..]
            ))?,
            Installed::Full
        );
        assert_eq!(bounded(&mut old, MAX_CATALOG)?, base);
        assert_eq!(fs::read(&path)?, target);
        drop(old);
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
        #[cfg(unix)]
        {
            let link = dir.join("link");
            std::os::unix::fs::symlink(&path, &link)?;
            assert!(install(&link, pin(base), None, || Ok(&base[..])).is_err());
            assert_eq!(fs::read(&path)?, target);
        }
        fs::remove_dir_all(dir)
    }
}
