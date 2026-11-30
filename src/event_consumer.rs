// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! Sentin8:Bus consumer - seeds a new environment's governance vocabulary.
//!
//! A new tenant environment has no FitSM processes and no risk classes, so
//! nothing can be owned, bound or gated until the vocabulary is copied in.
//! `agent.seed_platform_vocabulary(env_id)` (migration 1) is idempotent, but
//! its back-fill loop can only reach environments that already have rows -
//! it iterates `SELECT DISTINCT env_id FROM agent.processes`, which a brand
//! new environment is absent from. Nothing called the helper per tenant, so
//! every environment created after the migration ran stayed empty, and the
//! governance scenarios failed on "process SPM is seeded".
//!
//! This consumer closes the gap event-driven: Sys writes a durable,
//! payload-complete `sentin8:sys:env:created` to the `sys` stream family in
//! the same transaction that inserts the environment row, so the event cannot
//! be lost or precede the row. The consumer subscribes to that family, calls
//! the seeding helper for the new env, and acks after the commit.
//!
//! Delivery is at-least-once; the helper is idempotent (`ON CONFLICT DO
//! UPDATE`); ack follows commit - so a crash between them causes a harmless
//! redelivery. The consumer group retains undelivered messages, so an
//! environment created while this service is down is seeded on reconnect.
//!
//! Uses the platform SSE consumer pattern (bus-client `sse_consume` +
//! `POST /v1/ack`) - the hotel8/trade8/email8 shape.

use std::time::Duration;

use futures_util::StreamExt;
use sqlx::PgPool;

/// Stream family Sys publishes lifecycle events to.
const STREAM_FAMILY: &str = "sys";

/// Consumer group - declared in `registration.rs` so the trigger and the
/// loop cannot drift apart.
pub const ENV_INIT_CONSUMER_GROUP: &str = "serv8-agent-env-init";

/// The event this consumer acts on.
const EVENT_ENV_CREATED: &str = "sentin8:sys:env:created";

/// Reconnect delay when the Bus SSE connection drops or errors.
const RECONNECT_DELAY: Duration = Duration::from_secs(2);

/// Spawn the consumer background task. Called once from `build_state`.
///
/// The Bus client is built INSIDE the task, not on the request path: the
/// workload certificate may not be mintable while the fleet is still booting,
/// and `build_state` must not block the service's own startup on it.
pub fn spawn(pool: PgPool, bus_url: String, auth_issuer: String) {
    tokio::spawn(async move {
        run(pool, bus_url, auth_issuer).await;
    });
}

/// Run the consumer loop: build the cert-presenting Bus client, connect to
/// the `sys` family over SSE, seed on `env:created`, reconnect on drop.
async fn run(pool: PgPool, bus_url: String, auth_issuer: String) {
    // Cert-presenting Bus client (CERTFREE-4V): the `agent` workload
    // CERTIFICATE is the identity - no DCR, no token; the mint retries while
    // the fleet boots (the OMS boot pattern - never fail the service on it).
    let bus = loop {
        match sentin8::bus::client::BusClient::for_workload(
            &bus_url,
            &auth_issuer,
            "agent",
        )
        .await
        {
            Ok(c) => break c,
            Err(e) => {
                tracing::debug!(error = %e, "agent env-init: bus client certificate not ready yet");
                tokio::time::sleep(RECONNECT_DELAY).await;
            }
        }
    };

    tracing::info!(
        family = STREAM_FAMILY,
        group = ENV_INIT_CONSUMER_GROUP,
        "agent: env-init bus consumer started"
    );

    loop {
        match bus.sse_consume(STREAM_FAMILY, ENV_INIT_CONSUMER_GROUP).await {
            Ok(resp) => {
                tracing::info!("agent: env-init bus SSE connected to stream family '{STREAM_FAMILY}'");
                sse_loop(&pool, &bus, resp).await;
                tracing::info!("agent: env-init bus SSE disconnected - reconnecting");
            }
            Err(e) => {
                tracing::warn!(error = %e, "agent: env-init bus SSE consume failed - reconnecting");
            }
        }
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

/// Process messages from one Bus SSE connection until it drops.
async fn sse_loop(
    pool: &PgPool,
    bus: &sentin8::bus::client::BusClient,
    resp: reqwest::Response,
) {
    let mut stream = resp.bytes_stream();
    let mut buffer = String::new();

    while let Some(chunk_result) = stream.next().await {
        let chunk = match chunk_result {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "agent: env-init bus SSE stream error");
                return;
            }
        };

        buffer.push_str(&String::from_utf8_lossy(&chunk));

        // SSE events are separated by blank lines; data rides `data:` lines.
        while let Some(blank_pos) = buffer.find("\n\n") {
            let event_str = buffer[..blank_pos].to_string();
            buffer = buffer[blank_pos + 2..].to_string();

            let data_line = event_str
                .lines()
                .filter_map(|l| l.strip_prefix("data:").map(str::trim_start))
                .collect::<Vec<_>>()
                .join("");
            if data_line.is_empty() {
                continue;
            }

            let msg: sentin8::bus::contracts::Message = match serde_json::from_str(&data_line) {
                Ok(m) => m,
                Err(e) => {
                    // Malformed envelope: ack and skip. The bus does not
                    // redeliver to the group for a message it never owned.
                    tracing::warn!(error = %e, "agent: env-init failed to parse SSE message");
                    continue;
                }
            };

            if msg.event_type != EVENT_ENV_CREATED {
                // Other sys lifecycle events are not this consumer's concern;
                // ack so the group cursor advances past them.
                if let Err(e) = bus.ack(STREAM_FAMILY, ENV_INIT_CONSUMER_GROUP, &msg.message_id).await {
                    tracing::warn!(error = %e, message_id = %msg.message_id, "agent: env-init ack failed (skipped event)");
                }
                continue;
            }

            match seed_env(pool, &msg).await {
                Ok(seeded) if seeded => {
                    tracing::info!(
                        env_id = %msg.payload.get("env_id").and_then(|v| v.as_str()).unwrap_or("?"),
                        "agent: env-init seeded governance vocabulary for a new environment"
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    // Do NOT ack: an unseeded environment stays broken until
                    // redelivery succeeds. The consumer group retains it.
                    tracing::error!(error = %e, message_id = %msg.message_id, "agent: env-init seed failed - NOT acking (will redeliver)");
                    continue;
                }
            }

            if let Err(e) = bus.ack(STREAM_FAMILY, ENV_INIT_CONSUMER_GROUP, &msg.message_id).await {
                tracing::warn!(error = %e, message_id = %msg.message_id, "agent: env-init ack failed");
            }
        }
    }
}

/// Seed the new environment's vocabulary from the event payload.
///
/// The outbox row is stamped with the SYSTEM env id (the platform's own
/// tenant), so the ENVELOPE's `msg.env_id` names the platform - the new
/// tenant's id rides in `payload["env_id"]`. Reading the payload is the
/// contract; falling back to the envelope would seed the SYSTEM env with
/// itself, which is a no-op that silently skips the real tenant.
async fn seed_env(pool: &PgPool, msg: &sentin8::bus::contracts::Message) -> anyhow::Result<bool> {
    let env_id = msg
        .payload
        .get("env_id")
        .and_then(|v| v.as_str())
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .ok_or_else(|| anyhow::anyhow!("env:created payload carries no usable env_id"))?;

    // A transaction is REQUIRED: the seeding helper's inserts are tenant
    // writes, and the RLS context is transaction-local.
    let mut conn = pool.begin().await?;
    sqlx::query("SELECT agent.seed_platform_vocabulary($1)")
        .bind(env_id)
        .execute(&mut *conn)
        .await?;
    conn.commit().await?;
    Ok(true)
}
