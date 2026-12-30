//! Bounded streaming response bodies for both in-memory shared slices and disk-backed large bundles.
//! A download retains both per-connection and process-wide slots until Hyper releases the last frame.
use http_body_util::{BodyExt, Full};
use hyper::{
    body::{Body as HttpBody, Bytes, Frame, SizeHint},
    Response,
};
use std::{
    convert::Infallible,
    io,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt},
    sync::{OwnedSemaphorePermit, Semaphore},
};

pub const CHUNK: usize = 16 * 1024;

#[derive(Clone, Copy)]
pub struct Busy;

#[derive(Clone)]
pub struct FileRange {
    pub path: PathBuf,
    pub offset: u64,
    pub length: u64,
    pub expected_file_len: u64,
}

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

pub struct DiskStream {
    _lease: Lease,
    file: File,
    remaining: u64,
}

impl DiskStream {
    pub async fn open(spec: &FileRange, lease: Lease) -> io::Result<Self> {
        let mut file = File::open(&spec.path).await?;
        let meta = file.metadata().await?;
        if !meta.is_file() || meta.len() != spec.expected_file_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "large asset changed on disk",
            ));
        }
        if spec.offset > 0 {
            file.seek(io::SeekFrom::Start(spec.offset)).await?;
        }
        Ok(Self {
            _lease: lease,
            file,
            remaining: spec.length,
        })
    }
}

pub enum Body {
    Plain(Full<Bytes>),
    Download(Bytes),
    Disk(Pin<Box<DiskReader>>),
}

type ReadFuture = Pin<Box<dyn std::future::Future<Output = io::Result<(File, Bytes)>> + Send>>;

pub struct DiskReader {
    _lease: Lease,
    remaining: u64,
    pending: Option<ReadFuture>,
    file: Option<File>,
}

impl DiskReader {
    fn new(stream: DiskStream) -> Self {
        Self {
            _lease: stream._lease,
            remaining: stream.remaining,
            pending: None,
            file: Some(stream.file),
        }
    }
}

async fn read_next_chunk(mut file: File, max_bytes: usize) -> io::Result<(File, Bytes)> {
    let mut buf = vec![0u8; max_bytes];
    let n = file.read(&mut buf).await?;
    buf.truncate(n);
    Ok((file, Bytes::from(buf)))
}

impl Body {
    pub async fn wrap(
        mut response: Response<Full<Bytes>>,
        lease: Option<Lease>,
    ) -> Result<Response<Self>, Infallible> {
        let file_range = response.extensions_mut().remove::<FileRange>();
        let Some(lease) = lease.filter(|_| response.status().is_success()) else {
            return Ok(response.map(Self::Plain));
        };
        if let Some(spec) = file_range {
            match DiskStream::open(&spec, lease).await {
                Ok(stream) => {
                    let (parts, _) = response.into_parts();
                    return Ok(Response::from_parts(
                        parts,
                        Self::Disk(Box::pin(DiskReader::new(stream))),
                    ));
                }
                Err(_) => {
                    let mut unavailable = Response::new(Self::Plain(Full::new(Bytes::new())));
                    *unavailable.status_mut() = hyper::StatusCode::SERVICE_UNAVAILABLE;
                    return Ok(unavailable);
                }
            }
        }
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
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.get_mut() {
            Self::Plain(full) => Pin::new(full).poll_frame(cx).map_err(|e| match e {}),
            Self::Download(bytes) if bytes.is_empty() => Poll::Ready(None),
            Self::Download(bytes) => {
                let chunk = bytes.split_to(CHUNK.min(bytes.len()));
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
            Self::Disk(reader) => {
                if reader.remaining == 0 {
                    return Poll::Ready(None);
                }
                if reader.pending.is_none() {
                    let Some(file) = reader.file.take() else {
                        return Poll::Ready(Some(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated large asset",
                        ))));
                    };
                    let step = (reader.remaining as usize).min(CHUNK);
                    reader.pending = Some(Box::pin(read_next_chunk(file, step)));
                }
                let fut = reader.pending.as_mut().expect("initialized read future");
                match fut.as_mut().poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok((file, chunk))) => {
                        reader.pending = None;
                        if chunk.is_empty() {
                            return Poll::Ready(Some(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF while streaming asset",
                            ))));
                        }
                        reader.remaining = reader.remaining.saturating_sub(chunk.len() as u64);
                        reader.file = Some(file);
                        Poll::Ready(Some(Ok(Frame::data(chunk))))
                    }
                    Poll::Ready(Err(err)) => {
                        reader.pending = None;
                        Poll::Ready(Some(Err(err)))
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Plain(full) => full.is_end_stream(),
            Self::Download(bytes) => bytes.is_empty(),
            Self::Disk(reader) => reader.remaining == 0,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Plain(full) => full.size_hint(),
            Self::Download(bytes) => SizeHint::with_exact(bytes.len() as u64),
            Self::Disk(reader) => SizeHint::with_exact(reader.remaining),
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
    async fn disk_stream_reads_bounded_chunks_and_releases_lease() {
        let dir = std::env::temp_dir().join(format!("nemo-disk-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bundle.bin");
        let payload = vec![0x42u8; CHUNK * 2 + 17];
        std::fs::write(&path, &payload).unwrap();

        let global = GlobalPool::new(2, 1);
        let pool = global.connection();
        let mut resp = Response::new(Full::new(Bytes::new()));
        resp.extensions_mut().insert(FileRange {
            path: path.clone(),
            offset: 10,
            length: (CHUNK + 7) as u64,
            expected_file_len: payload.len() as u64,
        });
        let mut body = Body::wrap(resp, pool.reserve()).await.unwrap().into_body();
        assert!(pool.reserve().is_none());
        let c1 = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(c1.len(), CHUNK);
        let c2 = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(c2.len(), 7);
        assert!(body.frame().await.is_none());
        drop(body);
        assert!(pool.reserve().is_some());
        std::fs::remove_dir_all(dir).unwrap();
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
