// SPDX-License-Identifier: CC0-1.0

//! fork: where this registry keeps the bytes of a layer — in files, not in the heap (#68).
//!
//! A layer runs to gigabytes, and a registry that holds its layers in the process heap
//! holds every one of them in memory: on a long-running host the emulator's memory grows
//! with what was pushed until the host runs short. So a layer's bytes are written to a file
//! under the blob directory, and the registry keeps a handle on the file
//! ([`StoredBlob`]); an in-flight upload appends its parts to a file of its own
//! ([`UploadSpool`]). The byte budget ([`super::max_registry_caller_bytes`]) counts the
//! lengths of those files, so it is a budget on disk.
//!
//! The directory is [`BLOB_DIR_ENV`], or a directory of this process under the system
//! temporary directory when that is unset. The registry owns one subdirectory of it,
//! [`OWNED_SUBDIR`], and a lock file beside it, [`LOCK_FILE`], and nothing else there.
//! Like every other record of this emulator, a blob lives as long as the process: the
//! first use of the store takes the lock, deletes what an earlier process left in that
//! subdirectory, so nothing a new registry cannot name counts against its budget, and
//! checks it can write there. The lock is held until the process ends, so a second
//! emulator pointed at the same directory refuses to start rather than deleting the
//! first one's blobs. The service lays the store out when the router is built
//! ([`prepare`]), so an emulator that cannot write its blobs refuses to start instead of
//! failing its first push. With the variable unset, the directories that emulators which
//! ended without cleaning up left under the system temporary directory are deleted too.
//!
//! A blob is written to a file of the `uploads` directory, synced, and renamed into the
//! `blobs` directory only after its digest was checked, so a crash part of the way through
//! never leaves a half-written file that names itself a blob. A file is removed when the
//! last handle on it is dropped: when a delete frees the blob, when the upload closes, or
//! when the repository goes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use bytes::Bytes;

/// The environment variable that names the directory the registry writes layer bytes
/// under.
pub const BLOB_DIR_ENV: &str = "EMULATOR_ECR_BLOB_DIR";

/// The subdirectory of the blob directory the registry owns: it is deleted and made again
/// when the store is first used, and nothing outside it is touched.
pub const OWNED_SUBDIR: &str = "ecr-blobs";

/// The lock file beside [`OWNED_SUBDIR`] that the process using the directory holds.
pub const LOCK_FILE: &str = "ecr-blobs.lock";

/// The prefix of the directory a process uses under the system temporary directory when
/// [`BLOB_DIR_ENV`] is unset; the process id follows it.
const DEFAULT_DIRECTORY_PREFIX: &str = "aws-emulator-ecr-";

/// How many bytes one read of a stored blob takes, when a download is served as it is
/// read and when a blob is hashed or scanned.
const READ_CHUNK_BYTES: usize = 1024 * 1024;

/// The directories of the store, the counter that names its files, and the lock that
/// keeps another process out of them.
#[derive(Debug)]
struct Layout {
    root: PathBuf,
    blobs: PathBuf,
    uploads: PathBuf,
    next_file: AtomicU64,
    /// Held, never read: the lock is released when the file closes, at process end.
    _lock: File,
}

impl Layout {
    /// A file name no other file of this process has had.
    fn fresh_name(&self) -> String {
        self.next_file.fetch_add(1, Ordering::Relaxed).to_string()
    }
}

static LAYOUT: OnceLock<Result<Layout, String>> = OnceLock::new();

/// The blob directory this process uses: [`BLOB_DIR_ENV`], or a directory named for this
/// process under the system temporary directory.
fn configured_directory() -> Option<PathBuf> {
    match std::env::var_os(BLOB_DIR_ENV) {
        Some(value) if !value.is_empty() => Some(PathBuf::from(value)),
        _ => None,
    }
}

/// Take the lock of `directory` without waiting: `Ok(None)` when another process holds it.
fn try_lock(directory: &Path) -> io::Result<Option<File>> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join(LOCK_FILE))?;
    match lock.try_lock() {
        Ok(()) => Ok(Some(lock)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(error)) => Err(error),
    }
}

/// Delete the directories under the system temporary directory that an emulator which
/// ended without cleaning up left there: one named [`DEFAULT_DIRECTORY_PREFIX`] and a
/// process id other than this one, whose lock no process holds. A directory whose lock
/// is held belongs to a running emulator and stays.
fn delete_abandoned_default_directories(temp: &Path) {
    let Ok(entries) = fs::read_dir(temp) else {
        return;
    };
    let own = format!("{DEFAULT_DIRECTORY_PREFIX}{}", std::process::id());
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(pid) = name.strip_prefix(DEFAULT_DIRECTORY_PREFIX) else {
            continue;
        };
        if name == own || pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let directory = entry.path();
        if !directory.join(LOCK_FILE).is_file() {
            continue;
        }
        // A process with that id is running, possibly between creating its directory and
        // taking its lock: the directory is its own, whatever the lock says.
        if Path::new("/proc").join(pid).exists() {
            continue;
        }
        // Held while the subdirectory is deleted, so a process that starts meanwhile with
        // this id waits for nothing it could lose.
        let Ok(Some(_lock)) = try_lock(&directory) else {
            continue;
        };
        match fs::remove_dir_all(directory.join(OWNED_SUBDIR)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(
                    directory = %directory.display(),
                    %error,
                    "the ECR blobs an ended emulator left could not be deleted"
                );
                continue;
            }
        }
        let _ = fs::remove_file(directory.join(LOCK_FILE));
        let _ = fs::remove_dir(&directory);
    }
}

/// Delete what an earlier process left in the owned subdirectory, make it again, and check
/// a file can be written there.
fn lay_out() -> Result<Layout, String> {
    let directory = match configured_directory() {
        Some(directory) => directory,
        None => {
            let temp = std::env::temp_dir();
            // Only where `/proc` tells a running process from an ended one.
            if Path::new("/proc/self").exists() {
                delete_abandoned_default_directories(&temp);
            }
            temp.join(format!("{DEFAULT_DIRECTORY_PREFIX}{}", std::process::id()))
        }
    };
    let refusal = |what: &str, path: &Path, error: io::Error| {
        format!(
            "{BLOB_DIR_ENV}: the ECR blob directory {} cannot be used: {what} {}: {error}. \
             Set {BLOB_DIR_ENV} to a directory this process can write.",
            directory.display(),
            path.display()
        )
    };
    fs::create_dir_all(&directory).map_err(|error| refusal("could not create", &directory, error))?;
    let lock = match try_lock(&directory) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            return Err(format!(
                "{BLOB_DIR_ENV}: the ECR blob directory {} is in use by another emulator, which \
                 holds {}. Give each emulator a directory of its own.",
                directory.display(),
                directory.join(LOCK_FILE).display()
            ))
        }
        Err(error) => return Err(refusal("could not lock", &directory.join(LOCK_FILE), error)),
    };
    let root = directory.join(OWNED_SUBDIR);
    match fs::remove_dir_all(&root) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(refusal("could not delete what an earlier process left in", &root, error)),
    }
    let blobs = root.join("blobs");
    let uploads = root.join("uploads");
    for path in [&blobs, &uploads] {
        fs::create_dir_all(path).map_err(|error| refusal("could not create", path, error))?;
    }
    let probe = uploads.join("write-check");
    fs::write(&probe, b"ok").map_err(|error| refusal("could not write", &probe, error))?;
    fs::remove_file(&probe).map_err(|error| refusal("could not remove", &probe, error))?;
    Ok(Layout {
        root,
        blobs,
        uploads,
        next_file: AtomicU64::new(1),
        _lock: lock,
    })
}

/// Lay out the store on first use and answer the subdirectory it owns, or why it cannot be
/// used. Every later call answers the same.
pub fn prepare() -> Result<&'static Path, String> {
    match LAYOUT.get_or_init(lay_out) {
        Ok(layout) => Ok(layout.root.as_path()),
        Err(refusal) => Err(refusal.clone()),
    }
}

/// The laid out store. The service prepares it when the router is built and refuses to
/// start without it, so a failure here is one that [`prepare`] already reported.
fn layout() -> &'static Layout {
    match LAYOUT.get_or_init(lay_out) {
        Ok(layout) => layout,
        Err(refusal) => panic!("{refusal}"),
    }
}

/// One file of the store. Removed when the last handle on it is dropped.
#[derive(Debug, PartialEq, Eq)]
struct OwnedFile {
    path: PathBuf,
    len: usize,
}

impl Drop for OwnedFile {
    fn drop(&mut self) {
        remove_or_warn(&self.path, "a freed ECR blob file");
    }
}

/// The bytes of one registered layer, in a file of the store. Clones share the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlob(Arc<OwnedFile>);

impl StoredBlob {
    /// How many bytes the blob holds: the length of its file.
    pub fn len(&self) -> usize {
        self.0.len
    }

    /// Whether the blob holds no byte.
    pub fn is_empty(&self) -> bool {
        self.0.len == 0
    }

    /// The file the blob's bytes are in.
    pub fn path(&self) -> &Path {
        &self.0.path
    }

    /// A reader over the blob's bytes.
    pub fn reader(&self) -> io::Result<BufReader<File>> {
        Ok(BufReader::with_capacity(READ_CHUNK_BYTES, File::open(&self.0.path)?))
    }

    /// Every byte of the blob, in memory. For a caller that needs them whole and for tests;
    /// a download streams them instead ([`BlobBody`]).
    pub fn read_all(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(self.0.len);
        self.reader()?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

/// Write `content` as a blob: to a fresh file of the `uploads` directory, synced, then
/// renamed into the `blobs` directory.
pub fn store_bytes(content: &[u8]) -> io::Result<StoredBlob> {
    let mut spool = UploadSpool::default();
    spool.append(content)?;
    spool.into_blob()
}

/// The bytes an in-flight upload has received, in a file of the `uploads` directory. The
/// file is made when the first byte arrives and removed when the spool is dropped, unless
/// it became a blob.
#[derive(Debug, Default)]
pub struct UploadSpool {
    file: Option<(File, PathBuf)>,
    len: usize,
    /// Set when a write failed and the file could not be cut back to [`Self::len`]: the
    /// file may hold bytes the upload never accepted, so every later use is refused.
    broken: bool,
}

impl UploadSpool {
    /// How many bytes the upload has received.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the upload has received no byte.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Append `bytes` after the ones received so far. A failed write leaves the spool as it
    /// was before it.
    pub fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.usable()?;
        if bytes.is_empty() {
            return Ok(());
        }
        if self.file.is_none() {
            let path = layout().uploads.join(layout().fresh_name());
            let file = OpenOptions::new().read(true).write(true).create_new(true).open(&path)?;
            self.file = Some((file, path));
        }
        let Some((file, _)) = self.file.as_mut() else {
            return Err(io::Error::other("the upload file was just made"));
        };
        let written = file.write_all(bytes);
        if let Err(error) = written {
            if self.rewind_to(self.len).is_err() {
                self.break_file();
            }
            return Err(error);
        }
        self.len += bytes.len();
        Ok(())
    }

    /// Drop every byte past the first `len`.
    pub fn truncate(&mut self, len: usize) -> io::Result<()> {
        self.usable()?;
        if len >= self.len {
            return Ok(());
        }
        if let Err(error) = self.rewind_to(len) {
            self.break_file();
            return Err(error);
        }
        self.len = len;
        Ok(())
    }

    /// Give up on the file after a failed write could not be undone: it may hold bytes the
    /// upload never accepted, which the budget does not count, so it is removed now and
    /// every later use of the spool is refused.
    fn break_file(&mut self) {
        self.broken = true;
        // The file goes now, so nothing of it is held any more: the budget stops counting
        // it at once.
        self.len = 0;
        if let Some((file, path)) = self.file.take() {
            drop(file);
            remove_or_warn(&path, "the file of an ECR upload whose write could not be undone");
        }
    }

    /// Whether a failed write could not be undone, so the upload can only be closed.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// An error once a failed write left the file holding bytes the upload did not accept.
    fn usable(&self) -> io::Result<()> {
        if self.broken {
            return Err(io::Error::other(
                "a failed write left this upload's file in a state it could not be restored from",
            ));
        }
        Ok(())
    }

    fn rewind_to(&mut self, len: usize) -> io::Result<()> {
        if let Some((file, _)) = self.file.as_mut() {
            let len = u64::try_from(len).map_err(io::Error::other)?;
            file.set_len(len)?;
            file.seek(SeekFrom::Start(len))?;
        }
        Ok(())
    }

    /// A reader over the bytes received so far.
    fn reader(&self) -> io::Result<Box<dyn Read>> {
        self.usable()?;
        match &self.file {
            Some((_, path)) => {
                let file = File::open(path)?;
                let len = u64::try_from(self.len).map_err(io::Error::other)?;
                Ok(Box::new(BufReader::with_capacity(READ_CHUNK_BYTES, file).take(len)))
            }
            None => Ok(Box::new(io::empty())),
        }
    }

    /// The content digest (`sha256:<hex>`) of the bytes received so far, read from the file.
    pub fn digest(&self) -> io::Result<String> {
        digest_of(self.reader()?)
    }

    /// Every byte received so far, in memory. For tests and small checks.
    pub fn read_all(&self) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(self.len);
        self.reader()?.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Close the upload into a blob: sync its file, then rename it into the `blobs`
    /// directory, so a crash before the rename leaves no file that names itself a blob.
    /// The caller checks the digest first.
    pub fn into_blob(mut self) -> io::Result<StoredBlob> {
        self.usable()?;
        let len = self.len;
        let Some((file, path)) = self.file.take() else {
            // No byte arrived: an empty blob still gets a file of its own, so every stored
            // blob has one. The handle owns the path before anything can fail, so a failed
            // sync removes the file with it.
            let path = layout().blobs.join(layout().fresh_name());
            let file = File::create(&path)?;
            let blob = StoredBlob(Arc::new(OwnedFile { path, len: 0 }));
            file.sync_all()?;
            return Ok(blob);
        };
        if let Err(error) = file.sync_all() {
            // Still the upload's file: the spool is consumed, and its drop removes it.
            self.file = Some((file, path));
            return Err(error);
        }
        drop(file);
        let blob_path = layout().blobs.join(layout().fresh_name());
        if let Err(error) = fs::rename(&path, &blob_path) {
            // The spool is consumed, so the upload's file goes now, or what is left is said.
            remove_or_warn(&path, "the upload file of a failed ECR blob promotion");
            return Err(error);
        }
        Ok(StoredBlob(Arc::new(OwnedFile { path: blob_path, len })))
    }
}

impl Drop for UploadSpool {
    fn drop(&mut self) {
        if let Some((file, path)) = self.file.take() {
            drop(file);
            remove_or_warn(&path, "a closed ECR upload file");
        }
    }
}

/// Remove `path`, and log what is left taking disk space when that fails.
fn remove_or_warn(path: &Path, what: &str) {
    if let Err(error) = fs::remove_file(path) {
        if error.kind() != io::ErrorKind::NotFound {
            tracing::warn!(
                path = %path.display(),
                %error,
                "{what} could not be removed and still takes disk space until the next start"
            );
        }
    }
}

/// The content digest (`sha256:<hex>`) of what `reader` yields, read a chunk at a time.
pub fn digest_of(mut reader: impl Read) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; READ_CHUNK_BYTES];
    loop {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        hasher.update(&chunk[..read]);
    }
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// A download of a stored blob, read from its file a chunk at a time as the client takes
/// it, so serving a layer holds one chunk of it in memory rather than all of it.
///
/// The download holds the blob's file until it ends. A delete that frees the blob
/// meanwhile releases its bytes from the budget at once, so for as long as such a
/// download runs the disk holds more than the budget counts, by at most the blobs being
/// served.
pub struct BlobBody {
    file: tokio::fs::File,
    remaining: u64,
    /// Holds the file while it is served: a delete during the download frees the blob
    /// record, and the file goes when the download ends.
    _blob: StoredBlob,
}

impl BlobBody {
    /// A body that serves every byte of `blob`.
    pub fn new(blob: &StoredBlob) -> io::Result<Self> {
        let file = File::open(blob.path())?;
        Ok(Self {
            file: tokio::fs::File::from_std(file),
            remaining: u64::try_from(blob.len()).map_err(io::Error::other)?,
            _blob: blob.clone(),
        })
    }
}

impl http_body::Body for BlobBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, io::Error>>> {
        use tokio::io::AsyncRead;

        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let want = usize::try_from(this.remaining.min(READ_CHUNK_BYTES as u64)).unwrap_or(READ_CHUNK_BYTES);
        let mut chunk = vec![0u8; want];
        let mut read = tokio::io::ReadBuf::new(&mut chunk);
        match Pin::new(&mut this.file).poll_read(cx, &mut read) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
            Poll::Ready(Ok(())) => {
                let filled = read.filled().len();
                if filled == 0 {
                    return Poll::Ready(Some(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the blob file ended before its recorded length",
                    ))));
                }
                chunk.truncate(filled);
                this.remaining -= filled as u64;
                Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from(chunk)))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.remaining)
    }
}
