use std::{io, path::PathBuf};

use hyper::StatusCode;
use rand::{distributions::Alphanumeric, Rng};
use subtle::ConstantTimeEq;
#[cfg(unix)]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

pub struct Gateway {
    socket: PathBuf,
    form_token: String,
}

impl Gateway {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            form_token: rand::rngs::OsRng
                .sample_iter(Alphanumeric)
                .take(48)
                .map(char::from)
                .collect(),
        }
    }

    pub fn dashboard(&self) -> String {
        format!(
            r#"<!doctype html><meta charset="utf-8"><title>Kelp QA</title>
<form method="post" action="/player/growid/login/validate">
<input type="hidden" name="_token" value="{}">
<label>Kelp account <input name="growId" required minlength="3" maxlength="20"></label>
<label>Password <input name="password" type="password" required minlength="12" maxlength="128"></label>
<button name="type" value="log">Log in</button>
<button name="type" value="reg">Create account</button>
</form>"#,
            self.form_token
        )
    }

    pub async fn login(&self, body: &[u8]) -> Result<String, StatusCode> {
        let mut form = std::collections::BTreeMap::new();
        for (key, value) in form_urlencoded::parse(body) {
            if !matches!(key.as_ref(), "_token" | "growId" | "password" | "type")
                || form.insert(key, value).is_some()
            {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        let token = form.get("_token").ok_or(StatusCode::FORBIDDEN)?;
        if !bool::from(token.as_bytes().ct_eq(self.form_token.as_bytes())) {
            return Err(StatusCode::FORBIDDEN);
        }
        let name = form
            .get("growId")
            .ok_or(StatusCode::BAD_REQUEST)?
            .as_bytes();
        let password = form
            .get("password")
            .ok_or(StatusCode::BAD_REQUEST)?
            .as_bytes();
        if !(3..=20).contains(&name.len())
            || !name.iter().all(u8::is_ascii_alphanumeric)
            || !(12..=128).contains(&password.len())
            || std::str::from_utf8(password).is_err()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        match form.get("type").map(|value| value.as_ref()) {
            Some("reg") => {
                self.control(1, name, password)
                    .await
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
                    .ok_or(StatusCode::UNAUTHORIZED)?;
            }
            Some("log") => {}
            _ => return Err(StatusCode::BAD_REQUEST),
        }
        let ticket = self
            .control(2, name, password)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        Ok(serde_json::json!({
            "status": "success", "message": "Account validated.", "token": ticket,
            "url": "", "accountType": "growtopia", "accountAge": 2,
        })
        .to_string())
    }

    #[cfg(unix)]
    async fn control(&self, op: u8, name: &[u8], password: &[u8]) -> io::Result<Option<String>> {
        let mut stream = UnixStream::connect(&self.socket).await?;
        stream
            .write_all(&[op, name.len() as u8, password.len() as u8])
            .await?;
        stream.write_all(name).await?;
        stream.write_all(password).await?;
        let length = stream.read_u8().await?;
        if length == 0 {
            return Ok(None);
        }
        if op == 1 && length == 1 {
            return Ok(Some(String::new()));
        }
        if op != 2 || length > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Kelp reply",
            ));
        }
        let mut ticket = vec![0; length as usize];
        stream.read_exact(&mut ticket).await?;
        if !ticket.iter().all(|byte| (33..=126).contains(byte)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Kelp ticket",
            ));
        }
        Ok(String::from_utf8(ticket).ok())
    }

    #[cfg(not(unix))]
    async fn control(&self, _: u8, _: &[u8], _: &[u8]) -> io::Result<Option<String>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix control socket unavailable",
        ))
    }
}
