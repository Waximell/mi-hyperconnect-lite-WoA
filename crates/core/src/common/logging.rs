//! Standalone structured tracing initialization writing buffered rotating logs to `logs/daemon.log`.
use std::{
    fs::File,
    io::{self, BufWriter, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
const FLUSH_INTERVAL: Duration = Duration::from_millis(800);
const ROTATE_RETRY_BACKOFF: Duration = Duration::from_secs(30);

struct RotatingState {
    path: PathBuf,
    backup: PathBuf,
    writer: Option<BufWriter<File>>,
    written: u64,
    last_flush: Instant,
    next_rotate_retry: Option<Instant>,
    next_reopen_retry: Option<Instant>,
}

impl RotatingState {
    fn open(path: PathBuf, backup: PathBuf) -> io::Result<Self> {
        super::tighten_existing_private_file(&backup);
        let written = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if written > MAX_LOG_BYTES {
            super::tighten_existing_private_file(&path);
            let _ = std::fs::remove_file(&backup);
            let _ = std::fs::rename(&path, &backup);
        }
        let file = super::open_private_append_file(&path)?;
        let actual_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            backup,
            writer: Some(BufWriter::with_capacity(8 * 1024, file)),
            written: actual_len,
            last_flush: Instant::now()
                .checked_sub(FLUSH_INTERVAL)
                .unwrap_or_else(Instant::now),
            next_rotate_retry: None,
            next_reopen_retry: None,
        })
    }

    fn ensure_writer(&mut self) {
        if self.writer.is_some() {
            return;
        }
        if let Some(retry_at) = self.next_reopen_retry
            && Instant::now() < retry_at
        {
            return;
        }
        match super::open_private_append_file(&self.path) {
            Ok(file) => {
                self.written = file.metadata().map(|m| m.len()).unwrap_or(self.written);
                self.writer = Some(BufWriter::with_capacity(8 * 1024, file));
                self.next_reopen_retry = None;
            }
            Err(_) => {
                self.next_reopen_retry = Some(Instant::now() + ROTATE_RETRY_BACKOFF);
            }
        }
    }

    fn rotate_if_needed(&mut self) -> bool {
        if self.written <= MAX_LOG_BYTES {
            return false;
        }
        if let Some(retry_at) = self.next_rotate_retry
            && Instant::now() < retry_at
        {
            return false;
        }
        // Flush and explicitly drop the open file handle before renaming (required on Windows!).
        if let Some(mut w) = self.writer.take() {
            let _ = w.flush();
        }
        let _ = std::fs::remove_file(&self.backup);
        let renamed = std::fs::rename(&self.path, &self.backup).is_ok();
        self.next_rotate_retry = if renamed {
            None
        } else {
            Some(Instant::now() + ROTATE_RETRY_BACKOFF)
        };
        match super::open_private_append_file(&self.path) {
            Ok(file) => {
                let actual_len = if renamed {
                    0
                } else {
                    file.metadata().map(|m| m.len()).unwrap_or(self.written)
                };
                self.writer = Some(BufWriter::with_capacity(8 * 1024, file));
                self.written = actual_len;
                self.next_reopen_retry = None;
            }
            Err(_) => {
                // Retry reopening later instead of permanently dropping logs on transient locks.
                self.next_reopen_retry = Some(Instant::now() + ROTATE_RETRY_BACKOFF);
                self.next_rotate_retry = Some(Instant::now() + ROTATE_RETRY_BACKOFF);
            }
        }
        true
    }
}

#[derive(Clone)]
struct FileMakeWriter(Arc<Mutex<RotatingState>>);

struct FileGuard<'a>(&'a Mutex<RotatingState>);

impl Write for FileGuard<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut st = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if st.writer.is_none() {
            st.ensure_writer();
        }
        let should_flush = buf.windows(5).any(|w| w == b"ERROR" || w == b"WARN ");
        let buf_len = if let Some(w) = st.writer.as_mut() {
            if w.write_all(buf).is_ok() {
                Some(w.buffer().len())
            } else {
                // Drop the invalidated handle so subsequent writes retry reopening after backoff.
                st.writer = None;
                st.next_reopen_retry = Some(Instant::now() + ROTATE_RETRY_BACKOFF);
                None
            }
        } else {
            None
        };
        if let Some(bl) = buf_len {
            st.written = st.written.saturating_add(buf.len() as u64);
            if st.written > MAX_LOG_BYTES && st.rotate_if_needed() {
                st.last_flush = Instant::now();
            } else if st.last_flush.elapsed() >= FLUSH_INTERVAL || bl >= 4096 || should_flush {
                if let Some(w) = st.writer.as_mut() {
                    let _ = w.flush();
                }
                st.last_flush = Instant::now();
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut st = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = st.writer.as_mut() {
            let _ = w.flush();
        }
        st.last_flush = Instant::now();
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for FileMakeWriter {
    type Writer = FileGuard<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        FileGuard(&self.0)
    }
}

pub fn init_logging(level: &str) {
    init_logging_for("daemon", level);
}

/// Initializes structured rotating logs scoped by process role
/// (`daemon`, `ui`, `ui-send`, `ui-update`, `cli`) so concurrent processes
/// never contend on the same rotating file handle on Windows (M-22).
pub fn init_logging_for(role: &str, level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));
    let safe_role = match role {
        "daemon" | "ui" | "ui-send" | "ui-update" | "cli" => role,
        _ => "app",
    };
    let log_dir = crate::paths::try_logs_dir().ok();
    let dir_ok = log_dir
        .as_deref()
        .is_some_and(|dir| super::ensure_private_dir_sync(dir).is_ok());

    if dir_ok && let Some(log_dir) = log_dir {
        let log_path = log_dir.join(format!("{safe_role}.log"));
        let backup_path = log_dir.join(format!("{safe_role}.log.1"));
        if let Ok(state) = RotatingState::open(log_path, backup_path) {
            let writer = FileMakeWriter(Arc::new(Mutex::new(state)));
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(true)
                .with_ansi(false)
                .with_writer(writer)
                .try_init();
            return;
        }
    }
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();
}
