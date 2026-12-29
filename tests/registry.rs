use nemo::registry::*;
use std::{fs, io};

#[test]
fn opt_in_patch_and_corrupt_fallback() -> io::Result<()> {
    let root = std::env::temp_dir().join(format!("nemo-test-{}", rand::random::<u128>()));
    fs::create_dir(&root)?;
    let secret = root.join("key");
    let key = keygen(&secret)?;
    let spec = root.join("spec.json");
    let mut defs:Vec<_>=(0..100).map(|id|serde_json::json!({"key":format!("plant{id:03}"),"category":"plant","tradeable":true,"version":1,"rarity":0,"stack":100})).collect();
    let build = |items: &[_]| -> io::Result<Source> {
        fs::write(
            &spec,
            serde_json::to_vec(&serde_json::json!({"format":1,"reserved":[],"items":items}))?,
        )?;
        let dir = root.join("origin");
        Ok(Source {
            release: publish(&dir, &secret, &spec)?,
            root: dir,
            public_key: key.clone(),
        })
    };
    let old = build(&defs)?.load()?.0;
    defs[99]["version"] = 2.into();
    let new = build(&defs)?;
    let policy = DeltaPolicy {
        base_release: old.release().into(),
        max_bytes: 8192,
    };
    let files = new.delivery(Some(&policy))?;
    assert_eq!(files.len(), 4);
    assert_eq!(new.delivery(None)?.len(), 3);
    for corrupt in [false, true] {
        let mut full = 0;
        let dest = Source {
            root: root.join(corrupt.to_string()),
            ..new.clone()
        };
        let fresh = dest.sync_with_delta(Some((&old, policy.max_bytes)), |path, _| {
            if path.starts_with("/cache/sha256/") {
                full += 1;
                return Ok(files[2].1.clone());
            }
            let mut v = files
                .iter()
                .find(|(k, _)| path == format!("/cache/{k}"))
                .unwrap()
                .1
                .clone();
            if corrupt && path.contains("/delta/") {
                v[0] ^= 1
            }
            Ok(v)
        })?;
        assert_eq!(full, usize::from(corrupt));
        assert_eq!(fresh.item(100).unwrap().version, 2);
        assert_eq!(dest.load()?.0.release(), new.release);
    }
    let first = old.release().to_owned();
    let mut active = ActiveRegistry::new(old);
    let rx = active.subscribe();
    let frozen = active.current();
    assert!(active
        .activate("stale", new.load()?.0, &[], |_, _| Ok(()))
        .is_err());
    assert!(active
        .activate(&first, new.load()?.0, &[(100, 101)], |_, _| Ok(()))
        .is_err());
    assert!(active
        .activate(&first, new.load()?.0, &[], |_, _| Err(io::Error::other(
            "denied"
        )))
        .is_err());
    assert!(!rx.has_changed().unwrap());
    active.activate(&first, new.load()?.0, &[(100, 10)], |_, _| Ok(()))?;
    assert!(rx.has_changed().unwrap());
    assert_eq!(frozen.item(100).unwrap().version, 1);
    assert_eq!(active.current().item(100).unwrap().version, 2);
    let mut back = new.clone();
    back.release = first;
    active.activate(&new.release, back.load()?.0, &[(100, 10)], |_, _| Ok(()))?;
    assert_eq!(active.current().item(100).unwrap().version, 1);
    fs::remove_dir_all(root)
}
