//! Owner-only (`0600`) size-rotating log writer and dynamic log-level reload handle.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tracing_subscriber::filter::EnvFilter;
use tracing_subscriber::reload;

pub type LogLevelReload = reload::Handle<EnvFilter, tracing_subscriber::Registry>;

struct RotatingInner {
    path: PathBuf,
    file: File,
    size: u64,
    max_bytes: u64,
    keep: usize,
}

pub struct RotatingLog {
    inner: Arc<Mutex<RotatingInner>>,
}

impl Clone for RotatingLog {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

pub struct RotatingLogWriter {
    inner: Arc<Mutex<RotatingInner>>,
}

impl Write for RotatingLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.rotate_if_needed(buf.len() as u64)?;
        let n = g.file.write(buf)?;
        g.size = g.size.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.file.flush()
    }
}

impl RotatingInner {
    fn open_append(path: &Path) -> io::Result<(File, u64)> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if !parent.exists() {
                std::fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok((file, size))
    }

    fn rotate_if_needed(&mut self, incoming: u64) -> io::Result<()> {
        if self.max_bytes == 0 || self.size == 0 || self.size + incoming <= self.max_bytes {
            return Ok(());
        }
        if self.keep == 0 {
            self.file.set_len(0)?;
            // Rewind by reopening with truncate so file offset resets cleanly.
            let (f, size) = Self::open_truncate(&self.path)?;
            self.file = f;
            self.size = size;
            return Ok(());
        }

        for i in (1..self.keep).rev() {
            let from = rotated_name(&self.path, i);
            let to = rotated_name(&self.path, i + 1);
            if from.exists() {
                let _ = std::fs::rename(&from, &to);
            }
        }
        if self.path.exists() {
            let first = rotated_name(&self.path, 1);
            std::fs::rename(&self.path, &first)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&first, std::fs::Permissions::from_mode(0o600));
            }
        }
        let (f, size) = Self::open_truncate(&self.path)?;
        self.file = f;
        self.size = size;
        Ok(())
    }

    fn open_truncate(path: &Path) -> io::Result<(File, u64)> {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok((file, 0))
    }
}

fn rotated_name(base: &Path, idx: usize) -> PathBuf {
    let mut name = base.as_os_str().to_os_string();
    name.push(format!(".{idx}"));
    PathBuf::from(name)
}

impl RotatingLog {
    pub fn new(path: &Path, max_mb: u64, keep: usize) -> io::Result<Self> {
        let (file, size) = RotatingInner::open_append(path)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(RotatingInner {
                path: path.to_path_buf(),
                file,
                size,
                max_bytes: max_mb.max(1) * 1024 * 1024,
                keep,
            })),
        })
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RotatingLog {
    type Writer = RotatingLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        RotatingLogWriter {
            inner: Arc::clone(&self.inner),
        }
    }
}

/// Sets up a reloadable EnvFilter writer to `log_path`, returning the reload handle.
pub fn init_file_subscriber(
    log_path: &Path,
    level: &str,
    max_mb: u64,
    keep: usize,
) -> io::Result<LogLevelReload> {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    let writer = RotatingLog::new(log_path, max_mb, keep)?;
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    let (layer, handle) = reload::Layer::new(filter);
    tracing_subscriber::registry()
        .with(layer)
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(writer),
        )
        .init();
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotating_log_rotates_and_keeps_owner_only_permissions() {
        let dir = std::env::temp_dir().join(format!("ut3-rotlog-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let log_path = dir.join("svc.log");
        let rl = RotatingLog::new(&log_path, 1, 2).unwrap();
        // Force small max_bytes by writing directly into inner.
        {
            let mut g = rl.inner.lock().unwrap();
            g.max_bytes = 1024;
        }
        use tracing_subscriber::fmt::MakeWriter as _;
        let mut w = rl.make_writer();
        for _ in 0..50 {
            w.write_all(&[b'x'; 200]).unwrap();
        }
        w.flush().unwrap();
        assert!(log_path.exists());
        assert!(rotated_name(&log_path, 1).exists());
        assert!(!rotated_name(&log_path, 3).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
