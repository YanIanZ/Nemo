use std::{io, path::PathBuf};

use hyper::StatusCode;
use rand::{distributions::Alphanumeric, Rng};
use subtle::ConstantTimeEq;
#[cfg(unix)]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

pub struct LoginResult {
    pub ticket: String,
    pub refresh: Option<String>,
}

impl LoginResult {
    pub fn body(&self) -> String {
        serde_json::json!({
            "status": "success", "message": "Account validated.", "token": self.ticket,
            "url": "", "accountType": "growtopia", "accountAge": 2,
        })
        .to_string()
    }
}

pub const SESSION_COOKIE: &str = "__Host-nemo_session";

fn cookie_safe(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte))
}

pub fn saved_session(headers: &hyper::HeaderMap) -> Option<&str> {
    let mut tokens = headers
        .get_all(hyper::header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|entry| entry.trim().strip_prefix("__Host-nemo_session="));
    let token = tokens.next().filter(|value| cookie_safe(value))?;
    tokens.next().is_none().then_some(token)
}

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

    pub fn dashboard(&self, saved: bool) -> String {
        let resume = if saved {
            r#"<form class="resume" method="post" action="/player/growid/login/validate">
<input type="hidden" name="_token" value="{{FORM_TOKEN}}">
<button name="type" value="resume">Use saved login</button>
</form>"#
        } else {
            ""
        };
        include_str!("dashboard.html")
            .replace("{{SAVED_FORM}}", resume)
            .replace("{{FORM_TOKEN}}", &self.form_token)
    }

    pub async fn login(&self, body: &[u8], saved: Option<&str>) -> Result<LoginResult, StatusCode> {
        let mut form = std::collections::BTreeMap::new();
        for (key, value) in form_urlencoded::parse(body) {
            if !matches!(
                key.as_ref(),
                "_token" | "growId" | "password" | "type" | "remember"
            ) || form.insert(key, value).is_some()
            {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        let token = form.get("_token").ok_or(StatusCode::FORBIDDEN)?;
        if !bool::from(token.as_bytes().ct_eq(self.form_token.as_bytes())) {
            return Err(StatusCode::FORBIDDEN);
        }
        if form.get("type").is_some_and(|value| value == "resume") {
            return self.resume(saved).await;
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
        let op = if form.get("remember").is_some_and(|value| value == "1") {
            3
        } else {
            2
        };
        self.control(op, name, password)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .ok_or(StatusCode::UNAUTHORIZED)
    }

    pub async fn resume(&self, token: Option<&str>) -> Result<LoginResult, StatusCode> {
        let token = token
            .filter(|value| cookie_safe(value))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        self.control(4, &[], token.as_bytes())
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .ok_or(StatusCode::UNAUTHORIZED)
    }

    #[cfg(unix)]
    async fn control(
        &self,
        op: u8,
        name: &[u8],
        password: &[u8],
    ) -> io::Result<Option<LoginResult>> {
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
            return Ok(Some(LoginResult {
                ticket: String::new(),
                refresh: None,
            }));
        }
        let ticket = Self::read_token(&mut stream, length).await?;
        let refresh = if matches!(op, 3 | 4) {
            let length = stream.read_u8().await?;
            let token = Self::read_token(&mut stream, length).await?;
            if !cookie_safe(&token) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid browser session",
                ));
            }
            Some(token)
        } else {
            None
        };
        Ok(Some(LoginResult { ticket, refresh }))
    }

    #[cfg(unix)]
    async fn read_token(stream: &mut UnixStream, length: u8) -> io::Result<String> {
        if !(1..=128).contains(&length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Kelp reply",
            ));
        }
        let mut token = vec![0; length as usize];
        stream.read_exact(&mut token).await?;
        if !token.iter().all(|byte| (33..=126).contains(byte)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Kelp token",
            ));
        }
        String::from_utf8(token).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    #[cfg(not(unix))]
    async fn control(&self, _: u8, _: &[u8], _: &[u8]) -> io::Result<Option<LoginResult>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix control socket unavailable",
        ))
    }
}
