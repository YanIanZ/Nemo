//! Disposable QA client using curl as a TLS transport.
use nemo::registry::Source;
use std::{io, process::Command};
fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let source = Source {
        root: args[1].clone().into(),
        public_key: args[2].clone(),
        release: args[3].clone(),
    };
    let snap = source.sync(|path, max| {
        let r = Command::new("curl")
            .args([
                "-q",
                "--noproxy",
                "*",
                "--proto",
                "=https",
                "--max-time",
                "5",
                "--max-filesize",
                &max.to_string(),
                "-fsS",
                "--cacert",
                &args[4],
                &format!(
                    "https://localhost:{}{}",
                    args[5].parse::<u16>().unwrap(),
                    path
                ),
            ])
            .output()?;
        if !r.status.success() {
            return Err(io::Error::other("fetch failed"));
        }
        Ok(r.stdout)
    })?;
    assert_eq!(snap.item(100).unwrap().key, "seaweed");
    let cached = source.load()?.0;
    cached.check_inventory(&snap, &[(100, 2)])?;
    assert!(cached.check_inventory(&snap, &[(100, 101)]).is_err());
    assert!(cached.check_inventory(&snap, &[(5, 1)]).is_err());
    Ok(())
}
