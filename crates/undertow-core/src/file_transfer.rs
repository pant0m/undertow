use std::io;
use std::sync::Arc;

use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};

use crate::utils::{compute_slice_count, FILE_SLICE_SIZE};

const DISK_IO_BUF_SIZE: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileProgress {
    Started { total_bytes: u64 },
    Bytes { delta: u64, done: u64, total: u64 },
    Completed { total_bytes: u64 },
    Failed,
}

pub type ProgressCallback = Arc<dyn Fn(FileProgress) + Send + Sync + 'static>;

pub struct SourceFile {
    pub file: BufReader<File>,
    pub file_size: u64,
    pub slice_count: u64,
}

pub async fn open_source(path: &str) -> io::Result<SourceFile> {
    let file = File::open(path).await?;
    let meta = file.metadata().await?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{path} is not a regular file"),
        ));
    }
    let file_size = meta.len();
    Ok(SourceFile {
        file: BufReader::with_capacity(DISK_IO_BUF_SIZE, file),
        file_size,
        slice_count: compute_slice_count(file_size),
    })
}

pub async fn create_destination(path: &str) -> io::Result<File> {
    if path.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty destination path",
        ));
    }
    File::create(path).await
}

/// Reads the next full slice (`FILE_SLICE_SIZE`) or final partial slice until EOF.
pub async fn read_chunk<R: AsyncReadExt + Unpin>(file: &mut R) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; FILE_SLICE_SIZE as usize];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

/// Exact-size buffered writer for receiving exactly `slice_count` slices.
pub struct SliceWriter {
    file: BufWriter<File>,
    pub slices_total: u64,
    pub slices_written: u64,
    pub bytes_written: u64,
    pub file_size: u64,
}

impl SliceWriter {
    pub fn new(file: File, slices_total: u64, file_size: u64) -> Self {
        Self {
            file: BufWriter::with_capacity(DISK_IO_BUF_SIZE, file),
            slices_total,
            slices_written: 0,
            bytes_written: 0,
            file_size,
        }
    }

    pub fn is_complete(&self) -> bool {
        self.slices_written >= self.slices_total
    }

    pub async fn write_slice(&mut self, data: &[u8]) -> io::Result<bool> {
        self.file.write_all(data).await?;
        self.slices_written += 1;
        self.bytes_written += data.len() as u64;
        Ok(self.slices_written >= self.slices_total)
    }

    pub async fn finish(mut self) -> io::Result<u64> {
        self.file.flush().await?;
        let inner = self.file.into_inner();
        inner.sync_data().await.ok();
        Ok(self.bytes_written)
    }
}

pub fn report(cb: &Option<ProgressCallback>, ev: FileProgress) {
    if let Some(cb) = cb {
        cb(ev);
    }
}
