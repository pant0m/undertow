use std::ffi::OsString;
use std::io::{self, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader, BufWriter};
use undertow_protocol::Sha256Hasher;

use crate::utils::{compute_slice_count, FILE_SLICE_SIZE};

const DISK_IO_BUF_SIZE: usize = 256 * 1024;
const HASH_CHUNK_SIZE: usize = 64 * 1024;
pub const STAGING_PART_SUFFIX: &str = ".undertow.part";

static STAGING_SUFFIX_OVERRIDE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Validates a staging filename suffix (must start with '.', contain only safe characters,
/// and never contain path separators or parent-directory segments).
pub fn validate_staging_suffix(suffix: &str) -> Result<(), String> {
    let s = suffix.trim();
    if !s.starts_with('.') || s.len() < 2 || s.len() > 64 {
        return Err("staging suffix must start with '.' and be 2..=64 characters".into());
    }
    if s.contains("..") {
        return Err("staging suffix must not contain '..'".into());
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(
            "staging suffix may only contain '.', '_', '-', and ASCII alphanumerics".into(),
        );
    }
    Ok(())
}

/// Process-level staging suffix override (call once at process startup from config).
/// Local-only on the receiving side; never sent on the wire.
pub fn set_staging_suffix_override(suffix: &str) -> Result<(), String> {
    validate_staging_suffix(suffix)?;
    if STAGING_SUFFIX_OVERRIDE.get().is_some() {
        // Idempotent when setting identical value; ignore if already configured by process.
        return Ok(());
    }
    let _ = STAGING_SUFFIX_OVERRIDE.set(suffix.trim().to_string());
    Ok(())
}

fn active_staging_suffix() -> String {
    if let Some(s) = STAGING_SUFFIX_OVERRIDE.get() {
        return s.clone();
    }
    if let Ok(env_s) = std::env::var("UNDERTOW_STAGING_SUFFIX") {
        if validate_staging_suffix(&env_s).is_ok() {
            return env_s.trim().to_string();
        }
    }
    STAGING_PART_SUFFIX.to_string()
}

pub fn staging_part_path_with(dest: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = dest.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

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

pub fn staging_part_path(dest: &Path) -> PathBuf {
    staging_part_path_with(dest, &active_staging_suffix())
}

async fn set_owner_only_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn ensure_not_symlink(path: &Path) -> io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink path {}", path.display()),
            ));
        }
    }
    Ok(())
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

/// Inspects an existing `<dest>.undertow.part` staging file left by an interrupted transfer.
/// If valid (`>= FILE_SLICE_SIZE` and `< expected_total` when known), aligns to a clean slice
/// boundary and computes the streaming SHA-256 digest of `[0..aligned_offset]` in `O(1)` memory.
pub async fn inspect_partial_for_resume(
    final_path: &Path,
    expected_total: Option<u64>,
) -> Option<(u64, [u8; 32])> {
    if final_path.as_os_str().is_empty() {
        return None;
    }
    let part_path = staging_part_path(final_path);
    let meta = std::fs::symlink_metadata(&part_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let existing_len = meta.len();
    if let Some(total) = expected_total {
        if existing_len == 0 || existing_len >= total {
            return None;
        }
    }
    let aligned = (existing_len / FILE_SLICE_SIZE) * FILE_SLICE_SIZE;
    if aligned == 0 {
        return None;
    }

    let mut file = File::open(&part_path).await.ok()?;
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; HASH_CHUNK_SIZE];
    let mut rem = aligned;
    while rem > 0 {
        let to_read = (rem as usize).min(buf.len());
        let n = file.read(&mut buf[..to_read]).await.ok()?;
        if n == 0 {
            return None;
        }
        hasher.update(&buf[..n]);
        rem -= n as u64;
    }
    Some((aligned, hasher.finish()))
}

/// Streams and hashes the first `offset` bytes of `reader`, leaving `reader` positioned at `offset`.
pub async fn hash_and_advance_prefix(
    reader: &mut BufReader<File>,
    offset: u64,
) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256Hasher::new();
    let mut buf = vec![0u8; HASH_CHUNK_SIZE];
    let mut rem = offset;
    while rem > 0 {
        let to_read = (rem as usize).min(buf.len());
        reader.read_exact(&mut buf[..to_read]).await?;
        hasher.update(&buf[..to_read]);
        rem -= to_read as u64;
    }
    Ok(hasher.finish())
}

/// Rewinds `reader` back to byte `0` (used when prefix SHA-256 differs and transfer falls back to fresh).
pub async fn rewind_source(reader: &mut BufReader<File>) -> io::Result<()> {
    reader.seek(SeekFrom::Start(0)).await?;
    Ok(())
}

/// Opens `<final_path>.undertow.part` either truncated from byte `0` (`resume_offset == 0`) or
/// truncated & seeked to `resume_offset` (`resume_offset > 0`) for atomic commit upon completion.
pub async fn open_staging_destination(
    final_path: &Path,
    resume_offset: u64,
) -> io::Result<(File, PathBuf)> {
    if final_path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty destination path",
        ));
    }
    ensure_not_symlink(final_path)?;
    let part_path = staging_part_path(final_path);
    ensure_not_symlink(&part_path)?;

    if resume_offset > 0 {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&part_path)
            .await?;
        set_owner_only_permissions(&part_path).await;
        file.set_len(resume_offset).await?;
        file.seek(SeekFrom::Start(resume_offset)).await?;
        Ok((file, part_path))
    } else {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&part_path)
            .await?;
        set_owner_only_permissions(&part_path).await;
        Ok((file, part_path))
    }
}

pub async fn create_destination(path: &str) -> io::Result<File> {
    if path.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty destination path",
        ));
    }
    ensure_not_symlink(Path::new(path))?;
    File::create(path).await
}

/// Atomically creates or truncates a `0`-byte destination file via staging rename.
pub async fn commit_empty_destination(final_path: &Path) -> io::Result<()> {
    let (mut file, part_path) = open_staging_destination(final_path, 0).await?;
    file.flush().await?;
    let _ = file.sync_data().await;
    drop(file);
    tokio::fs::rename(&part_path, final_path).await
}

/// Reads the next full slice (`FILE_SLICE_SIZE`) or final partial slice directly into uninitialized
/// `BytesMut` spare capacity (avoiding zero-fill overhead) and freezes into zero-copy `Bytes`.
pub async fn read_chunk<R: AsyncReadExt + Unpin>(file: &mut R) -> io::Result<Bytes> {
    let cap = FILE_SLICE_SIZE as usize;
    let mut buf = BytesMut::with_capacity(cap);
    while buf.len() < cap {
        let n = file.read_buf(&mut buf).await?;
        if n == 0 {
            break;
        }
    }
    Ok(buf.freeze())
}

/// Exact-size buffered staging writer supporting breakpoint resume and atomic rename on commit.
pub struct SliceWriter {
    file: BufWriter<File>,
    part_path: Option<PathBuf>,
    final_path: Option<PathBuf>,
    pub slices_total: u64,
    pub slices_written: u64,
    pub bytes_written: u64,
    pub file_size: u64,
}

impl SliceWriter {
    pub fn new(file: File, slices_total: u64, file_size: u64) -> Self {
        Self {
            file: BufWriter::with_capacity(DISK_IO_BUF_SIZE, file),
            part_path: None,
            final_path: None,
            slices_total,
            slices_written: 0,
            bytes_written: 0,
            file_size,
        }
    }

    pub fn new_staged(
        file: File,
        part_path: PathBuf,
        final_path: PathBuf,
        remaining_slices: u64,
        file_size: u64,
        resumed_bytes: u64,
    ) -> Self {
        Self {
            file: BufWriter::with_capacity(DISK_IO_BUF_SIZE, file),
            part_path: Some(part_path),
            final_path: Some(final_path),
            slices_total: remaining_slices,
            slices_written: 0,
            bytes_written: resumed_bytes,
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

    /// Flushes any buffered in-memory slices to `<dest>.undertow.part` before exiting an
    /// interrupted transfer so maximum progress is preserved on disk for the next resume.
    pub async fn flush_partial(&mut self) {
        let _ = self.file.flush().await;
    }

    /// Flushes, fsyncs, closes the handle (required on Windows before rename), and atomically
    /// renames `<dest>.undertow.part` to `<dest>` when staged.
    pub async fn finish(mut self) -> io::Result<u64> {
        self.file.flush().await?;
        let inner = self.file.into_inner();
        inner.sync_data().await.ok();
        drop(inner);
        if let (Some(part), Some(final_dest)) = (self.part_path.take(), self.final_path.take()) {
            tokio::fs::rename(&part, &final_dest).await?;
        }
        Ok(self.bytes_written)
    }
}

pub fn report(cb: &Option<ProgressCallback>, ev: FileProgress) {
    if let Some(cb) = cb {
        cb(ev);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn staging_destination_created_with_owner_only_permissions() {
        let dir = std::env::temp_dir().join(format!("ut3-stg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("target.bin");
        let (file, part) = open_staging_destination(&dest, 0).await.unwrap();
        drop(file);
        assert_eq!(part, staging_part_path_with(&dest, STAGING_PART_SUFFIX));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&part).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "staging file must be 0600, got {:o}", mode);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
