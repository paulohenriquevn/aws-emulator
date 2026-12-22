// SPDX-License-Identifier: CC0-1.0

//! Where the registry keeps the bytes of a layer.
//!
//! RULE: a layer's bytes live in files under the blob directory
//! (`EMULATOR_ECR_BLOB_DIR`), not in the process heap, so the memory of a registry that
//! holds gigabytes of layers stays flat and its byte budget (`EMULATOR_ECR_MAX_STORED_BYTES`)
//! is a budget on disk. The files live as long as the process: a new process deletes what
//! an earlier one left in the directory before it serves, and counts only what it writes
//! itself (#68).
//!
//! The budget and the directory are read once per process, so each case runs in a child
//! copy of this test binary started with the environment it needs.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;
use service_com_amazonaws_ecr_amazonec2containerregistry_v20150921 as ecr;

use crate::wire::{emulator_with_engine, given_layer, ok};

use ecr::state::{self, MAX_REGISTRY_CALLER_BYTES_ENV};

/// The environment variable that names the blob directory.
const BLOB_DIR_ENV: &str = "EMULATOR_ECR_BLOB_DIR";

/// The subdirectory of the blob directory the registry owns and deletes on start.
const OWNED_SUBDIR: &str = "ecr-blobs";

const MIB: usize = 1024 * 1024;

/// The size of each layer the memory case pushes.
const LAYER_BYTES: usize = 16 * MIB;

/// How many layers the memory case pushes: 256 MiB in all.
const LAYERS: usize = 16;

/// How much the resident memory may grow while the memory case pushes its layers. Each
/// request still carries its part in memory while it is served, so the bound is the size
/// of a few requests, far below the 256 MiB the layers add up to.
const RESIDENT_HEADROOM: usize = 64 * MIB;

/// The child tests' paths inside this binary, as libtest names them.
const MEMORY_CHILD: &str = "registry_blob_storage::child_pushes_layers_and_reads_its_resident_memory";
const RESTART_CHILD: &str = "registry_blob_storage::child_starts_over_what_an_earlier_process_left";

/// A directory of its own for one case, under the system temporary directory.
fn case_directory(case: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is past the epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("ecr-blob-storage-{case}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("the case directory");
    dir
}

/// Runs `child` in a copy of this test binary with `envs` and asserts it passed.
fn run_child(child: &str, envs: &[(&str, String)]) {
    let binary = std::env::current_exe().expect("the test binary's own path");
    let mut command = Command::new(binary);
    command.args([child, "--exact", "--ignored", "--nocapture"]);
    for (name, value) in envs {
        command.env(name, value);
    }
    let output = command.output().expect("the child test binary must start");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "the child {child} must pass exactly one test, got {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
}

/// This process's resident memory, from `/proc/self/status`.
fn resident_bytes() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("/proc/self/status is readable");
    let kib = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse::<usize>().ok())
        .expect("/proc/self/status states VmRSS in kB");
    kib * 1024
}

/// The bytes of every file under `dir`, recursively.
fn bytes_on_disk(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .map(|entry| entry.expect("a readable directory entry"))
        .map(|entry| {
            let kind = entry.file_type().expect("a readable file type");
            if kind.is_dir() {
                bytes_on_disk(&entry.path())
            } else {
                usize::try_from(entry.metadata().expect("readable metadata").len()).expect("a file size fits")
            }
        })
        .sum()
}

/// The registry's own count of the bytes it holds.
fn bytes_held(engine: &std::sync::Arc<engine::InMemoryEngine>) -> usize {
    state::service_state(&**engine)
        .expect("the ecr store is reachable")
        .lock()
        .caller_bytes_held()
}

/// Starts the memory case in a child whose budget holds every layer it pushes.
#[test]
fn pushed_layers_leave_the_process_memory_flat() {
    let dir = case_directory("memory");
    run_child(
        MEMORY_CHILD,
        &[
            (MAX_REGISTRY_CALLER_BYTES_ENV, (1024 * MIB).to_string()),
            (BLOB_DIR_ENV, dir.display().to_string()),
            // A freed allocation goes back to the system at once, so what the resident
            // memory shows is what the process still holds and not what the allocator
            // keeps for later.
            ("MALLOC_MMAP_THRESHOLD_", "131072".to_string()),
            ("MALLOC_TRIM_THRESHOLD_", "0".to_string()),
        ],
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Run only by [`pushed_layers_leave_the_process_memory_flat`].
#[tokio::test]
#[ignore = "runs in a child process that pushed_layers_leave_the_process_memory_flat starts"]
async fn child_pushes_layers_and_reads_its_resident_memory() {
    let Some(dir) = std::env::var_os(BLOB_DIR_ENV) else {
        eprintln!("skipped: {BLOB_DIR_ENV} is unset, so this is not the child run");
        return;
    };
    let case = "layers on disk";
    let (router, engine) = emulator_with_engine();
    ok(&router, case, "CreateRepository", &json!({"repositoryName": "on-disk"})).await;
    // One small layer first, so what the first push sets up is in place before the count.
    given_layer(&router, case, "on-disk", b"warm-up").await;
    let warm_up = bytes_held(&engine);

    let before = resident_bytes();
    for index in 0..LAYERS {
        let content = vec![u8::try_from(index + 1).expect("a small index"); LAYER_BYTES];
        given_layer(&router, case, "on-disk", &content).await;
    }
    let after = resident_bytes();
    let grew = after.saturating_sub(before);
    println!(
        "resident memory grew by {} MiB while {} MiB of layers were pushed",
        grew / MIB,
        LAYERS * LAYER_BYTES / MIB
    );

    assert!(
        grew < RESIDENT_HEADROOM,
        "the resident memory grew by {grew} bytes for {} bytes of layers: the registry holds \
         the layers in memory",
        LAYERS * LAYER_BYTES
    );
    let pushed = LAYERS * LAYER_BYTES;
    assert_eq!(bytes_held(&engine) - warm_up, pushed, "the budget counts every pushed byte");
    let on_disk = bytes_on_disk(&Path::new(&dir).join(OWNED_SUBDIR));
    assert_eq!(on_disk, bytes_held(&engine), "the bytes the budget counts are the bytes on disk");
}

/// What a previous process left in the blob directory is deleted before the registry
/// serves, and does not count against the budget; what the new process writes counts by
/// the size of its file.
#[test]
fn a_new_process_starts_over_what_an_earlier_one_left() {
    let dir = case_directory("restart");
    let owned = dir.join(OWNED_SUBDIR);
    let stale_blob = owned.join("blobs").join("1");
    let stale_upload = owned.join("uploads").join("2");
    for (stale, bytes) in [(&stale_blob, 3 * MIB), (&stale_upload, MIB)] {
        std::fs::create_dir_all(stale.parent().expect("a parent")).expect("the stale file's directory");
        std::fs::write(stale, vec![9u8; bytes]).expect("the stale file");
    }
    let unrelated = dir.join("not-the-registrys.txt");
    std::fs::write(&unrelated, b"kept").expect("a file the registry does not own");

    run_child(
        RESTART_CHILD,
        &[
            (MAX_REGISTRY_CALLER_BYTES_ENV, (64 * MIB).to_string()),
            (BLOB_DIR_ENV, dir.display().to_string()),
        ],
    );

    assert!(!stale_blob.exists(), "the stale blob must be gone after the restart");
    assert!(!stale_upload.exists(), "the stale upload must be gone after the restart");
    assert!(unrelated.exists(), "a file outside the registry's own subdirectory must stay");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Run only by [`a_new_process_starts_over_what_an_earlier_one_left`].
#[tokio::test]
#[ignore = "runs in a child process that a_new_process_starts_over_what_an_earlier_one_left starts"]
async fn child_starts_over_what_an_earlier_process_left() {
    let Some(dir) = std::env::var_os(BLOB_DIR_ENV) else {
        eprintln!("skipped: {BLOB_DIR_ENV} is unset, so this is not the child run");
        return;
    };
    let owned = Path::new(&dir).join(OWNED_SUBDIR);
    let case = "restart";
    let (router, engine) = emulator_with_engine();

    assert!(!owned.join("blobs").join("1").exists(), "the blob an earlier process left must be gone");
    assert!(!owned.join("uploads").join("2").exists(), "the upload an earlier process left must be gone");
    assert_eq!(bytes_held(&engine), 0, "nothing an earlier process left counts against the budget");

    ok(&router, case, "CreateRepository", &json!({"repositoryName": "restarted"})).await;
    let content = vec![5u8; 3 * MIB];
    given_layer(&router, case, "restarted", &content).await;
    assert_eq!(bytes_held(&engine), content.len(), "the new layer counts against the budget");
    assert_eq!(
        bytes_on_disk(&owned),
        bytes_held(&engine),
        "the new layer counts by the size of its file"
    );
}

const LOCKED_CHILD: &str = "registry_blob_storage::child_refuses_a_directory_another_emulator_holds";

/// A second emulator pointed at a blob directory a running one holds refuses to start,
/// rather than deleting the running one's blobs, and the running one's files stay.
#[test]
fn a_directory_another_emulator_holds_is_refused() {
    let dir = case_directory("locked");
    let held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("ecr-blobs.lock"))
        .expect("the lock file");
    held.try_lock().expect("this test holds the lock, as a running emulator would");
    let live_blob = dir.join(OWNED_SUBDIR).join("blobs").join("1");
    std::fs::create_dir_all(live_blob.parent().expect("a parent")).expect("the live blob's directory");
    std::fs::write(&live_blob, b"a running emulator's blob").expect("the live blob");

    run_child(LOCKED_CHILD, &[(BLOB_DIR_ENV, dir.display().to_string())]);

    assert!(live_blob.exists(), "the running emulator's blob must stay");
    drop(held);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Run only by [`a_directory_another_emulator_holds_is_refused`].
#[test]
#[ignore = "runs in a child process that a_directory_another_emulator_holds_is_refused starts"]
#[should_panic(expected = "is in use by another emulator")]
fn child_refuses_a_directory_another_emulator_holds() {
    if std::env::var_os(BLOB_DIR_ENV).is_none() {
        panic!("is in use by another emulator: skipped, {BLOB_DIR_ENV} is unset so this is not the child run");
    }
    let _ = emulator_with_engine();
}
