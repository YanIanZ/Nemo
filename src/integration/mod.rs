//! Versioned Kelp Unix Control Socket v1 (`[0xff, 0x01, op, ...]`) client.
//! Supports ops 1 (register), 3 (legacy login), 4 (refresh), 5 (logout), 6 (native resume)
//! and op 7 (explained login refusal: 1 = unknown account, 2 = wrong password, 0 = indeterminate)
//! with automatic 1-time fallback to op 3 when paired with pre-op7 Kelp builds.
use crate::{
    accounts::RefusalKind,
    sessions::cookie_safe,
    tickets::{LoginResult, TicketTracker},
};
use hyper::StatusCode;
use std::{
    fmt, io,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering::Relaxed},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
#[cfg(unix)]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use zeroize::Zeroizing;

pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(11);

const OP7_UNKNOWN: u8 = 0;
const OP7_SUPPORTED: u8 = 1;
const OP7_UNSUPPORTED: u8 = 2;

pub struct KelpClient {
    socket: PathBuf,
    pub worker: Semaphore,
    op7_state: AtomicU8,
    pub tickets: Arc<TicketTracker>,
    calls: AtomicU64,
    latency_us_sum: AtomicU64,
    latency_us_max: AtomicU64,
    timeouts: AtomicU64,
    unavailable: AtomicU64,
}

impl fmt::Debug for KelpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KelpClient { .. }")
    }
}

#[derive(Debug)]
pub enum ControlReply {
    Authenticated(LoginResult),
    Refused(RefusalKind),
}

impl KelpClient {
    pub fn new(socket: PathBuf, tickets: Arc<TicketTracker>, control_limit: usize) -> Self {
        Self {
            socket,
            worker: Semaphore::new(control_limit),
            op7_state: AtomicU8::new(OP7_UNKNOWN),
            tickets,
            calls: AtomicU64::new(0),
            latency_us_sum: AtomicU64::new(0),
            latency_us_max: AtomicU64::new(0),
            timeouts: AtomicU64::new(0),
            unavailable: AtomicU64::new(0),
        }
    }

    #[cfg(unix)]
    fn current_euid() -> u32 {
        extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: POSIX geteuid() takes no arguments, touches no memory, and is always thread-safe and infallible.
        unsafe { geteuid() }
    }

    #[cfg(unix)]
    pub fn socket_ready(&self) -> bool {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let uid = Self::current_euid();
        self.socket
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_socket() && meta.uid() == uid)
    }

    #[cfg(not(unix))]
    pub fn socket_ready(&self) -> bool {
        false
    }

    fn record_ipc_latency(&self, elapsed: Duration) {
        let us = elapsed.as_micros() as u64;
        self.calls.fetch_add(1, Relaxed);
        self.latency_us_sum.fetch_add(us, Relaxed);
        self.latency_us_max.fetch_max(us, Relaxed);
    }

    pub async fn password_login(
        &self,
        register: bool,
        name: &[u8],
        password: &[u8],
    ) -> Result<ControlReply, StatusCode> {
        let _permit = self
            .worker
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if register {
            match self.operation_raw(1, name, password).await? {
                ControlReply::Authenticated(_) => {
                    return self.operation_raw(3, name, password).await;
                }
                ControlReply::Refused(kind) => return Ok(ControlReply::Refused(kind)),
            }
        }
        if self.op7_state.load(Relaxed) != OP7_UNSUPPORTED {
            match self.operation_explained(name, password).await {
                Ok(reply) => {
                    self.op7_state.store(OP7_SUPPORTED, Relaxed);
                    return Ok(reply);
                }
                Err(ExplainedError::UnsupportedLegacy)
                    if self.op7_state.load(Relaxed) == OP7_UNKNOWN =>
                {
                    self.op7_state.store(OP7_UNSUPPORTED, Relaxed);
                }
                Err(ExplainedError::Status(status)) => return Err(status),
                Err(ExplainedError::UnsupportedLegacy) => {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
            }
        }
        self.operation_raw(3, name, password).await
    }

    pub async fn operation(
        &self,
        op: u8,
        name: &[u8],
        secret: &[u8],
    ) -> Result<LoginResult, StatusCode> {
        let _permit = self
            .worker
            .try_acquire()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        match self.operation_raw(op, name, secret).await? {
            ControlReply::Authenticated(res) => Ok(res),
            ControlReply::Refused(_) => Err(StatusCode::UNAUTHORIZED),
        }
    }

    async fn operation_raw(
        &self,
        op: u8,
        name: &[u8],
        secret: &[u8],
    ) -> Result<ControlReply, StatusCode> {
        let started = Instant::now();
        let outcome = tokio::time::timeout(CONTROL_TIMEOUT, self.control(op, name, secret)).await;
        self.record_ipc_latency(started.elapsed());
        match outcome {
            Err(_) => {
                self.timeouts.fetch_add(1, Relaxed);
                Err(StatusCode::GATEWAY_TIMEOUT)
            }
            Ok(Err(err)) => {
                if err.kind() == io::ErrorKind::InvalidData {
                    self.tickets.record_invalid_frame();
                }
                self.unavailable.fetch_add(1, Relaxed);
                Err(StatusCode::SERVICE_UNAVAILABLE)
            }
            Ok(Ok(Some(res))) => {
                if !res.ticket.is_empty() {
                    self.tickets.record_issued();
                }
                Ok(ControlReply::Authenticated(res))
            }
            Ok(Ok(None)) => Ok(ControlReply::Refused(RefusalKind::Legacy)),
        }
    }

    async fn operation_explained(
        &self,
        name: &[u8],
        password: &[u8],
    ) -> Result<ControlReply, ExplainedError> {
        let started = Instant::now();
        let outcome = tokio::time::timeout(CONTROL_TIMEOUT, self.control_op7(name, password)).await;
        self.record_ipc_latency(started.elapsed());
        match outcome {
            Err(_) => {
                self.timeouts.fetch_add(1, Relaxed);
                Err(ExplainedError::Status(StatusCode::GATEWAY_TIMEOUT))
            }
            Ok(Err(Op7IoError::UnsupportedProbe))
                if self.op7_state.load(Relaxed) == OP7_UNKNOWN =>
            {
                Err(ExplainedError::UnsupportedLegacy)
            }
            Ok(Err(Op7IoError::UnsupportedProbe)) => {
                self.unavailable.fetch_add(1, Relaxed);
                Err(ExplainedError::Status(StatusCode::SERVICE_UNAVAILABLE))
            }
            Ok(Err(Op7IoError::Io(err))) => {
                if err.kind() == io::ErrorKind::InvalidData {
                    self.tickets.record_invalid_frame();
                }
                self.unavailable.fetch_add(1, Relaxed);
                Err(ExplainedError::Status(StatusCode::SERVICE_UNAVAILABLE))
            }
            Ok(Ok(ControlReply::Authenticated(res))) => {
                self.tickets.record_issued();
                Ok(ControlReply::Authenticated(res))
            }
            Ok(Ok(refused)) => Ok(refused),
        }
    }

    #[cfg(unix)]
    async fn open_verified(&self, name: &[u8], secret: &[u8]) -> io::Result<UnixStream> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let deny = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "untrusted control endpoint",
            )
        };
        let uid = Self::current_euid();
        let endpoint = self.socket.symlink_metadata()?;
        if !endpoint.file_type().is_socket()
            || endpoint.uid() != uid
            || name.len() > 20
            || secret.len() > 128
        {
            return Err(deny());
        }
        let stream = UnixStream::connect(&self.socket).await?;
        if stream.peer_cred()?.uid() != uid {
            return Err(deny());
        }
        Ok(stream)
    }

    #[cfg(unix)]
    pub async fn control(
        &self,
        op: u8,
        name: &[u8],
        password: &[u8],
    ) -> io::Result<Option<LoginResult>> {
        let mut stream = self.open_verified(name, password).await?;
        stream
            .write_all(&[0xff, 1, op, name.len() as u8, password.len() as u8])
            .await?;
        stream.write_all(name).await?;
        stream.write_all(password).await?;
        let length = stream.read_u8().await?;
        if length == 0 {
            return Ok(None);
        }
        if matches!(op, 1 | 5) {
            if length != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid control acknowledgement",
                ));
            }
            return Ok(Some(LoginResult {
                ticket: Zeroizing::new(String::new()),
                refresh: None,
            }));
        }
        let ticket = Self::read_token(&mut stream, length).await?;
        if ticket.as_bytes() == password {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid game ticket",
            ));
        }
        let refresh = if matches!(op, 3 | 4 | 7) {
            let length = stream.read_u8().await?;
            let token = Self::read_token(&mut stream, length).await?;
            if !cookie_safe(&token) || token == ticket || token.as_bytes() == password {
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
    async fn control_op7(&self, name: &[u8], password: &[u8]) -> Result<ControlReply, Op7IoError> {
        let map_probe_io = |e: io::Error| match e.kind() {
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset => Op7IoError::UnsupportedProbe,
            _ => Op7IoError::Io(e),
        };
        let mut stream = self
            .open_verified(name, password)
            .await
            .map_err(Op7IoError::Io)?;
        stream
            .write_all(&[0xff, 1, 7, name.len() as u8, password.len() as u8])
            .await
            .map_err(Op7IoError::Io)?;
        stream.write_all(name).await.map_err(Op7IoError::Io)?;
        stream.write_all(password).await.map_err(Op7IoError::Io)?;
        let length = stream.read_u8().await.map_err(Op7IoError::Io)?;
        if length == 0 {
            // Modern op 7 always follows refusal [0] with a 1-byte reason (0, 1, or 2).
            // Pre-op7 Kelp rejects unknown op 7 in `receive()` with a single `[0]` + socket close!
            let reason = match stream.read_u8().await {
                Ok(1) => RefusalKind::UnknownAccount,
                Ok(2) => RefusalKind::WrongPassword,
                Ok(0) => RefusalKind::Indeterminate,
                Ok(_) => {
                    return Err(Op7IoError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unknown op 7 refusal reason",
                    )));
                }
                Err(e) => return Err(map_probe_io(e)),
            };
            return Ok(ControlReply::Refused(reason));
        }
        let ticket = Self::read_token(&mut stream, length)
            .await
            .map_err(Op7IoError::Io)?;
        if ticket.as_bytes() == password {
            return Err(Op7IoError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid game ticket",
            )));
        }
        let rlen = stream.read_u8().await.map_err(Op7IoError::Io)?;
        let token = Self::read_token(&mut stream, rlen)
            .await
            .map_err(Op7IoError::Io)?;
        if !cookie_safe(&token) || token == ticket || token.as_bytes() == password {
            return Err(Op7IoError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid browser session",
            )));
        }
        Ok(ControlReply::Authenticated(LoginResult {
            ticket,
            refresh: Some(token),
        }))
    }

    #[cfg(unix)]
    async fn read_token(stream: &mut UnixStream, length: u8) -> io::Result<Zeroizing<String>> {
        if !(1..=128).contains(&length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Kelp reply",
            ));
        }
        let mut token = Zeroizing::new(vec![0; length as usize]);
        stream.read_exact(&mut token).await?;
        if !token.iter().all(|byte| (33..=126).contains(byte)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Kelp token",
            ));
        }
        let parsed = std::str::from_utf8(&token)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(Zeroizing::new(parsed.to_owned()))
    }

    #[cfg(not(unix))]
    pub async fn control(&self, _: u8, _: &[u8], _: &[u8]) -> io::Result<Option<LoginResult>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix control socket unavailable",
        ))
    }

    #[cfg(not(unix))]
    async fn control_op7(&self, _: &[u8], _: &[u8]) -> Result<ControlReply, Op7IoError> {
        Err(Op7IoError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix control socket unavailable",
        )))
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let calls = self.calls.load(Relaxed);
        let sum = self.latency_us_sum.load(Relaxed);
        let mean_us = sum.checked_div(calls).unwrap_or(0);
        let op7_mode = match self.op7_state.load(Relaxed) {
            OP7_SUPPORTED => "supported",
            OP7_UNSUPPORTED => "fallback_op3",
            _ => "unprobed",
        };
        serde_json::json!({
            "socket_ready": self.socket_ready(),
            "op7_mode": op7_mode,
            "calls": calls,
            "mean_latency_us": mean_us,
            "max_latency_us": self.latency_us_max.load(Relaxed),
            "timeouts": self.timeouts.load(Relaxed),
            "unavailable_errors": self.unavailable.load(Relaxed),
        })
    }
}

enum ExplainedError {
    UnsupportedLegacy,
    Status(StatusCode),
}

enum Op7IoError {
    UnsupportedProbe,
    Io(io::Error),
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn malformed_control_responses_fail_closed() {
        let root = std::env::temp_dir().join(format!("nemo-ipc-{}", rand::random::<u64>()));
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let socket = root.join("qa");
        let listener = UnixListener::bind(&socket).unwrap();
        let client = KelpClient::new(socket.clone(), Arc::new(TicketTracker::default()), 1);
        for (op, reply) in [
            (1, &b"\x02ok"[..]),
            (5, b"\x02ok"),
            (6, b"\x03old"),
            (3, b"\x01a\x01a"),
            (3, b"\x01a\x01;"),
            (3, b"\x01a\x03x"),
            (4, b"\x03old\x03new"),
            (4, b"\x03new\x03old"),
        ] {
            let peer = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0; 8];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..5], &[0xff, 1, op, 0, 3]);
                stream.write_all(reply).await.unwrap();
            };
            let (result, ()) = tokio::join!(client.control(op, b"", b"old"), peer);
            assert!(result.is_err());
        }
        std::fs::remove_file(socket).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[tokio::test]
    async fn op7_explained_reasons_and_automatic_op3_fallback_work() {
        let root = std::env::temp_dir().join(format!("nemo-op7-{}", rand::random::<u64>()));
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let socket = root.join("op7.sock");
        let listener = UnixListener::bind(&socket).unwrap();

        // 1. Modern op 7 Kelp returning [0, 1] unknown, [0, 2] wrong password, [0, 0] busy:
        let client = KelpClient::new(socket.clone(), Arc::new(TicketTracker::default()), 1);
        for (code, expected) in [
            (1u8, RefusalKind::UnknownAccount),
            (2u8, RefusalKind::WrongPassword),
            (0u8, RefusalKind::Indeterminate),
        ] {
            let listener_ref = &listener;
            let peer = async move {
                let (mut s, _) = listener_ref.accept().await.unwrap();
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).await.unwrap();
                assert!(n >= 5 && buf[2] == 7);
                s.write_all(&[0, code]).await.unwrap();
            };
            let (res, ()) = tokio::join!(
                client.password_login(false, b"Player1", b"passphrase1234"),
                peer
            );
            assert!(matches!(res.unwrap(), ControlReply::Refused(k) if k == expected));
        }

        // A lost first response can follow a successful login. Never send credentials twice.
        let fresh = KelpClient::new(socket.clone(), Arc::new(TicketTracker::default()), 1);
        let disconnect = async {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut request = [0; 5 + 7 + 14];
            s.read_exact(&mut request).await.unwrap();
            assert_eq!(request[2], 7);
        };
        let (result, ()) = tokio::join!(
            fresh.password_login(false, b"Player1", b"passphrase1234"),
            disconnect
        );
        assert!(matches!(result, Err(StatusCode::SERVICE_UNAVAILABLE)));

        // 2. Legacy pre-op7 Kelp writing single [0] and closing on op 7 -> transparently falls back to op 3!
        let legacy_client = KelpClient::new(socket.clone(), Arc::new(TicketTracker::default()), 1);
        let legacy_server = async {
            // First connection is op 7 -> legacy server reads header, writes single [0] and closes:
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 5];
            s1.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[2], 7);
            let _ = s1.write_all(&[0]).await;
            drop(s1);
            // Second connection is automatic op 3 retry -> returns valid ticket + refresh:
            let (mut s2, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = s2.read(&mut buf).await.unwrap();
            assert!(n >= 5 && buf[2] == 3);
            s2.write_all(b"\x10ticket_token_123\x14browser_session_1234")
                .await
                .unwrap();
        };
        let (res, ()) = tokio::join!(
            legacy_client.password_login(false, b"Player1", b"passphrase1234"),
            legacy_server
        );
        assert!(matches!(res.unwrap(), ControlReply::Authenticated(_)));
        assert_eq!(legacy_client.snapshot()["op7_mode"], "fallback_op3");

        std::fs::remove_file(socket).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
