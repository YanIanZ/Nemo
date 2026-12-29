//! A download retains both per-connection and process-wide slots until Hyper releases the last queued slice.
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Body as HttpBody, Bytes, Frame, SizeHint},
    Response,
};
use std::{
    convert::Infallible,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const CHUNK: usize = 16 * 1024;

#[derive(Clone, Copy)]
pub struct Busy;

#[derive(Clone)]
pub struct GlobalPool {
    process: Arc<Semaphore>,
    per_connection: usize,
}

impl Default for GlobalPool {
    fn default() -> Self {
        Self::new(16, 2)
    }
}

impl GlobalPool {
    pub fn new(max_process: usize, per_connection: usize) -> Self {
        Self {
            process: Arc::new(Semaphore::new(max_process.max(1))),
            per_connection: per_connection.max(1),
        }
    }

    pub fn connection(&self) -> Pool {
        Pool {
            connection: Arc::new(Semaphore::new(self.per_connection)),
            process: self.process.clone(),
        }
    }

    #[cfg(test)]
    pub fn available_permits(&self) -> usize {
        self.process.available_permits()
    }
}

pub struct Pool {
    connection: Arc<Semaphore>,
    process: Arc<Semaphore>,
}

impl Pool {
    pub fn reserve(&self) -> Option<Lease> {
        Some(Lease {
            _connection: self.connection.clone().try_acquire_owned().ok()?,
            _process: self.process.clone().try_acquire_owned().ok()?,
        })
    }
}

pub struct Lease {
    _connection: OwnedSemaphorePermit,
    _process: OwnedSemaphorePermit,
}

struct Snapshot {
    _lease: Lease,
    bytes: Bytes,
}

impl AsRef<[u8]> for Snapshot {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

pub enum Body {
    Plain(Full<Bytes>),
    Download(Bytes),
}

impl Body {
    pub async fn wrap(
        response: Response<Full<Bytes>>,
        lease: Option<Lease>,
    ) -> Result<Response<Self>, Infallible> {
        let Some(lease) = lease.filter(|_| response.status().is_success()) else {
            return Ok(response.map(Self::Plain));
        };
        let (parts, full) = response.into_parts();
        // Full contains at most one already resident buffer. No task, channel,
        // or per-chunk worker can get ahead of the transport's poll demand.
        let bytes = full.collect().await?.to_bytes();
        let held = Bytes::from_owner(Snapshot {
            _lease: lease,
            bytes,
        });
        Ok(Response::from_parts(parts, Self::Download(held)))
    }
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.get_mut() {
            Self::Plain(full) => Pin::new(full).poll_frame(cx),
            Self::Download(bytes) if bytes.is_empty() => Poll::Ready(None),
            Self::Download(bytes) => {
                let chunk = bytes.split_to(CHUNK.min(bytes.len()));
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Plain(full) => full.is_end_stream(),
            Self::Download(bytes) => bytes.is_empty(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Plain(full) => full.size_hint(),
            Self::Download(bytes) => SizeHint::with_exact(bytes.len() as u64),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn queued_slices_retain_slots_until_drop() {
        let global = GlobalPool::default();
        let pool = global.connection();
        let lease = pool.reserve().unwrap();
        let _other = pool.reserve().unwrap();
        assert!(pool.reserve().is_none());
        assert_eq!(global.available_permits(), 14);
        let data = Bytes::from(vec![5; CHUNK + 1]);
        let mut body = Body::wrap(Response::new(Full::new(data.clone())), Some(lease))
            .await
            .unwrap()
            .into_body();
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first.as_ptr(), data.as_ptr());
        assert_eq!(first.len(), CHUNK);
        assert_eq!(body.size_hint().exact(), Some(1));
        let last = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(last.len(), 1);
        assert!(body.is_end_stream());
        drop(body);
        drop(first);
        assert!(pool.reserve().is_none());
        drop(last);
        assert!(pool.reserve().is_some());
    }

    #[tokio::test]
    async fn cancelled_body_returns_capacity() {
        let global = GlobalPool::default();
        let pool = global.connection();
        let _other = pool.reserve().unwrap();
        let response = Body::wrap(
            Response::new(Full::new(Bytes::from_static(b"data"))),
            pool.reserve(),
        )
        .await
        .unwrap();
        assert!(pool.reserve().is_none());
        drop(response);
        assert!(pool.reserve().is_some());
    }
}
