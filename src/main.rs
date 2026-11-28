// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! Sentin8 Serv8:Agent - process ownership, agent bindings, the autonomy
//! ladder and the gate ledger.
//!
//! Boot runs on the platform `sentin8-shell` crate: the registration flag, the
//! PQ provider, config, the capped pool, the state binding, the OpenAPI merge,
//! the middleware stack and the PQ-TLS listener are shell-owned, as are the
//! outbox relay and the audit-journal pusher. This binary supplies only the
//! registration data, the state and the routes.
//!
//! See `DESIGN.md`.

use serv8_agent_server::{openapi, registration, server};
use utoipa::OpenApi;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    sentin8::shell::serve(
        sentin8::shell::Sentin8Shell::new("serv8:agent", "SERV8_AGENT")
            .with_registration(registration::print)
            .with_state(server::build_state)
            .with_own_health()
            .with_router(|router, _state| server::routes(router))
            .with_openapi(openapi::AgentOpenApi::openapi()),
    )
    .await
}
