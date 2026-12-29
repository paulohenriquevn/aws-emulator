// SPDX-License-Identifier: CC0-1.0

//! fork: a session on a DB instance endpoint outlives any silence the client keeps.
//!
//! An RDS for PostgreSQL or MySQL instance ends an idle session only when its parameter
//! group says so (`idle_session_timeout`, `idle_in_transaction_session_timeout`,
//! `wait_timeout`), and the defaults leave a silent session open. A client that holds one
//! connection while it waits relies on that: a `LISTEN` that waits for a `NOTIFY`, or a
//! reader that queries before and after a long step. The core's resource listeners drop a
//! connection after five minutes of silence, which is right for a socket a slow client
//! must not hold, and wrong for a database session.
//!
//! The clock is paused, so the silence below takes no wall time: tokio advances it to the
//! next timer whenever every task waits.

use std::time::Duration;

use crate::db_instance_engine_endpoint::{
    available_instance, postgres_login, Transport, DATABASE, MASTER_PASSWORD, MASTER_USER,
};
use crate::db_instances::emulator;

/// Longer than the five minutes after which the core drops a silent native connection.
const SILENCE: Duration = Duration::from_secs(301);

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_postgres_session_answers_after_a_silence_longer_than_the_listener_idle_cut() {
    let router = emulator();
    let (address, port) = available_instance(&router, "emu-pg-silent", "postgres", &[]).await;
    let mut session = postgres_login(
        &address,
        port,
        Transport::Tls,
        MASTER_USER,
        MASTER_PASSWORD,
        Some(DATABASE),
    )
    .await
    .unwrap_or_else(|refusal| panic!("the master user must be admitted, got {refusal:?}"));
    let before = session
        .query("SELECT 1")
        .await
        .unwrap_or_else(|refusal| panic!("SELECT 1 must run, got {refusal:?}"));
    assert_eq!(before.only(), Some("1"), "the first answer");

    tokio::time::sleep(SILENCE).await;

    let after = session.query("SELECT 2").await.unwrap_or_else(|refusal| {
        panic!("a session silent for {SILENCE:?} must still answer, as on RDS, got {refusal:?}")
    });
    assert_eq!(after.only(), Some("2"), "the answer after the silence");
}
