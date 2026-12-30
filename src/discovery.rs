use super::{header, reply, Bytes, Full, Response, StatusCode};
use serde::Deserialize;
use std::{collections::BTreeMap, fmt::Write, io, net::SocketAddr};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    require_client_ua: bool,
    maintenance: Option<String>,
    beta_servers: BTreeMap<String, SocketAddr>,
}

#[derive(Clone)]
pub struct Discovery {
    body: Bytes,
    require_client_ua: bool,
}

impl Profile {
    pub fn build(&self, game: SocketAddr, authority: &str) -> io::Result<Discovery> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid discovery profile");
        if self.beta_servers.len() > 4 {
            return Err(invalid());
        }
        let mut body = format!(
            "server|{}\nport|{}\ntype|1\nloginurl|{}\nmeta|-\n",
            game.ip(),
            game.port(),
            authority
        );
        if let Some(message) = &self.maintenance {
            if message.is_empty()
                || message.len() > 256
                || message.contains('|')
                || message.chars().any(char::is_control)
            {
                return Err(invalid());
            }
            writeln!(body, "#maint|{message}").unwrap();
        }
        for (name, target) in &self.beta_servers {
            if !(1..=16).contains(&name.len())
                || !name.bytes().all(|b| b.is_ascii_alphanumeric())
                || !target.is_ipv4()
                || !target.ip().is_loopback()
                || target.port() == 0
            {
                return Err(invalid());
            }
            writeln!(
                body,
                "{name}_loginurl|{authority}\n{name}_port|{}\n{name}_server|{}\n{name}_type|1",
                target.port(),
                target.ip()
            )
            .unwrap();
        }
        body.push_str("RTENDMARKERBS1001");
        Ok(Discovery {
            body: body.into(),
            require_client_ua: self.require_client_ua,
        })
    }
}

impl Discovery {
    pub fn response(&self, headers: &hyper::HeaderMap) -> Response<Full<Bytes>> {
        if self.require_client_ua {
            let mut values = headers.get_all(header::USER_AGENT).iter();
            let matched = values
                .next()
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ua| ua.contains("UbiServices") || ua.contains("Growtopia"));
            if !matched || values.next().is_some() {
                return reply(
                    StatusCode::FORBIDDEN,
                    Bytes::from_static(b"Access Forbidden"),
                );
            }
        }
        reply(StatusCode::OK, self.body.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_records_and_user_agent() {
        let mut profile = Profile {
            require_client_ua: true,
            maintenance: Some("QA".into()),
            ..Default::default()
        };
        profile
            .beta_servers
            .insert("beta".into(), "127.0.0.1:2".parse().unwrap());
        let d = profile
            .build("127.0.0.1:1".parse().unwrap(), "localhost")
            .unwrap();
        assert_eq!(d.body, "server|127.0.0.1\nport|1\ntype|1\nloginurl|localhost\nmeta|-\n#maint|QA\nbeta_loginurl|localhost\nbeta_port|2\nbeta_server|127.0.0.1\nbeta_type|1\nRTENDMARKERBS1001");
        let mut h = hyper::HeaderMap::new();
        assert_eq!(d.response(&h).status(), 403);
        for value in ["UbiServices/1", "Growtopia"] {
            h.insert(header::USER_AGENT, value.parse().unwrap());
            assert_eq!(d.response(&h).status(), 200);
        }
        h.append(header::USER_AGENT, "other".parse().unwrap());
        assert_eq!(d.response(&h).status(), 403);
    }

    #[test]
    fn rejects_injection_and_nonlocal_targets() {
        for json in [
            r#"{"maintenance":"ok\nport|22"}"#,
            r#"{"beta_servers":{"test":"192.0.2.1:1"}}"#,
            r#"{"beta_servers":{"bad|key":"127.0.0.1:1"}}"#,
        ] {
            let profile: Profile = serde_json::from_str(json).unwrap();
            assert!(profile
                .build("127.0.0.1:1".parse().unwrap(), "localhost")
                .is_err());
        }
    }
}
