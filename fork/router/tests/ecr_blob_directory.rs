// SPDX-License-Identifier: CC0-1.0

//! The emulator refuses to start when the ECR blob directory (`EMULATOR_ECR_BLOB_DIR`)
//! cannot be written, and says which directory and which variable, instead of serving a
//! registry whose first push would fail (#68).

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long the binary gets to refuse. It refuses while it builds its router, before it
/// listens, so this is generous.
const REFUSAL_DEADLINE: Duration = Duration::from_secs(60);

#[test]
fn the_emulator_refuses_to_start_with_an_unwritable_blob_directory() {
    let scratch = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("ecr-blob-dir-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).expect("a scratch directory");
    // A regular file where the directory should be: no directory can be made under it,
    // whoever the test runs as.
    let not_a_directory = scratch.join("a-file");
    std::fs::write(&not_a_directory, b"not a directory").expect("the blocking file");
    let blob_dir = not_a_directory.join("blobs");

    let port = std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|probe| probe.local_addr())
        .expect("a free loopback port")
        .port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_aws-emulator-fork"))
        .args(["-b", "127.0.0.1", "-p", &port.to_string(), "-t", "off"])
        .env("HOME", &scratch)
        .env("EMULATOR_TELEMETRY", "off")
        .env("EMULATOR_ECR_BLOB_DIR", &blob_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the emulator binary starts");

    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("the child's status") {
            break Some(status);
        }
        if started.elapsed() > REFUSAL_DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let _ = std::fs::remove_dir_all(&scratch);

    let status = status.unwrap_or_else(|| {
        panic!("the emulator was still running after {REFUSAL_DEADLINE:?} with an unwritable blob directory\nstderr:\n{stderr}")
    });
    assert!(!status.success(), "the emulator must exit non-zero, got {status}\nstderr:\n{stderr}");
    assert!(
        stderr.contains("EMULATOR_ECR_BLOB_DIR") && stderr.contains(&blob_dir.display().to_string()),
        "the refusal must name the variable and the directory\nstderr:\n{stderr}"
    );
}
