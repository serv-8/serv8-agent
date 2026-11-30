// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! The admin UI: the field-level view of this service's own records.
//!
//! Sentin8:Dash fetches `GET /v1/admin/ui/{page}` and inflates the definition
//! into native widgets; the table it draws loads its rows from
//! `GET /v1/admin/{resource}`, which this module also serves. See `DESIGN.md`
//! section 4.
//!
//! # Two surfaces, two jobs
//!
//! The apps are the **role-level** surface: Desk composes cross-record work for
//! a service-desk agent. These pages are the **field-level** surface: every row
//! of one resource, with the columns that identify it. Neither is a second
//! source of truth - both read through the same tables and the same environment
//! scope, and neither writes around the service that owns the record.
//!
//! # Why the row route exists
//!
//! The renderer's row loader reads `{ "data": [...] }` (or a resource-keyed
//! envelope) and falls back to `[data]` for anything else. This service's public
//! list route answers a bare `Json<Vec<...>>`, which the loader renders as ONE
//! row of empty cells - an empty environment that looks real. So
//! `/v1/admin/{resource}` answers the envelope, and the page declares that path.
//! `Resource::validate` refuses the other one at declaration, which is why the
//! two can no longer drift apart.
//!
//! # Every page renders something
//!
//! A resource with no rows renders the empty state the page declares, naming
//! what would be there. An admin screen that goes blank - or errors - because a
//! tenant has not configured something is a screen that looks broken, and the
//! empty state is the most-read state in any console, because it is the one
//! every environment starts in.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde_json::Value;

use serv8::admin_ui::{Action, AdminUiPage, AdminUiResponse, Resource, Rows};

use crate::handlers::{err_db, AppState};

/// The pages this service offers, in sidebar order.
///
/// The route names match the declaration in `registration.rs`; a route here that
/// the declaration does not name is unreachable, because Dash builds its sidebar
/// from the declaration and nothing else.
pub const PAGES: &[(&str, &str)] = &[
    ("processes", "Processes"),
    ("owners", "Process owners"),
    ("bindings", "Agent bindings"),
    ("gates", "Gate decisions"),
];

/// The resource one page renders.
///
/// The columns an operator needs to identify a row, the path the renderer loads
/// rows from, and the sentence shown when there are none.
fn resource_for(route: &str) -> Resource {
    match route {
        "processes" => {
            Resource::new("processes", "Processes", "/v1/admin/processes")
                .column("code", "Code", 140.0)
                .column("name", "Name", 260.0)
                .empty(
                    "No processes",
                    "The governance vocabulary has not been seeded in this \
                    environment. Fourteen FitSM processes are seeded when the \
                    environment is created, so an empty register means seeding \
                    did not run.",
                )
        }
        "owners" => {
            Resource::new("owners", "Process owners", "/v1/admin/owners")
                .column_format("process_id", "Process", "uuid", 200.0)
                .column_format("owner_sub", "Owner", "uuid", 240.0)
                .column_format("backup_sub", "Backup", "uuid", 240.0)
                .empty(
                    "No process owners",
                    "No accountability has been assigned in this environment. \
                    FitSM requires every process to name one accountable \
                    human, so a process without an owner is a governance gap \
                    rather than a quiet default.",
                )
        }
        "bindings" => {
            Resource::new("bindings", "Agent bindings", "/v1/admin/bindings")
                .column_format("process_id", "Process", "uuid", 200.0)
                .column("agent_name", "Agent", 200.0)
                .column("autonomy", "Autonomy", 120.0)
                .column("state", "State", 120.0)
                .empty(
                    "No agent bindings",
                    "No agent has been bound to a process in this environment. \
                    A binding is what gives an agent standing to act, and it \
                    starts in shadow until a human promotes it.",
                )
        }
        "gates" => {
            Resource::new("gates", "Gate decisions", "/v1/admin/gates")
                .column("agent_name", "Agent", 180.0)
                .column("action", "Action", 200.0)
                .column("result", "Result", 110.0)
                .column("risk_class", "Risk", 110.0)
                .empty(
                    "No gate decisions",
                    "No agent action has been evaluated in this environment. \
                    Every automated write passes the gate, so an empty ledger \
                    means nothing has been automated yet.",
                )
        }
        // The route is checked against PAGES before this is called.
        _ => resource_for(PAGES[0].0),
    }
}

/// Render one page definition.
///
/// An unknown route is a 404 rather than a blank page, because Dash builds its
/// sidebar from the same list, so a route outside it is a bug and not a user
/// gesture.
#[utoipa::path(get, path = "/v1/admin/ui/{page}", tag = "admin",
    params(("page" = String, Path, description = "Page route")),
    responses(
        (status = 200, description = "The page definition"),
        (status = 404, description = "No such page"),
    ),
    security(("serv8:agent:admin" = [])))]
pub async fn render_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(page): Path<String>,
) -> Result<Json<AdminUiResponse>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let _env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:admin"),
    )
    .await?;

    let Some((_, label)) = PAGES.iter().find(|(route, _)| *route == page) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("no admin page named '{page}'"),
        ));
    };

    let definition = AdminUiPage::new(label)
        .resource(resource_for(&page))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?
        // The policy plane is shared across the platform, so every admin page
        // links to the same editor rather than reimplementing it.
        .action(Action::link("Policy", "policy-sets"));

    Ok(Json(AdminUiResponse::Page { page: definition }))
}

/// The table each admin resource reads.
///
/// Kept beside the declaration so a route and its storage cannot drift apart; a
/// resource with no table is a 404 rather than an empty list, because an empty
/// list claims the environment has no rows.
const RESOURCE_TABLES: &[(&str, &str)] = &[
    ("processes", "agent.processes"),
    ("owners", "agent.process_owners"),
    ("bindings", "agent.agent_bindings"),
    ("gates", "agent.gate_decisions"),
];

/// Serve one admin resource as rows for the page's data table.
///
/// Answers `{ "data": [ ... ] }` - the envelope the renderer's row loader reads -
/// projected to exactly the columns the page declares, so the table never has to
/// guess at a field name.
#[utoipa::path(get, path = "/v1/admin/{resource}", tag = "admin",
    params(("resource" = String, Path, description = "Resource key")),
    responses(
        (status = 200, description = "The rows, wrapped in a data envelope"),
        (status = 404, description = "No such resource"),
    ),
    security(("serv8:agent:admin" = [])))]
pub async fn render_rows(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(resource): Path<String>,
) -> Result<Json<Rows>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:admin"),
    )
    .await?;

    if !RESOURCE_TABLES.iter().any(|(key, _)| *key == resource) {
        return Err((
            StatusCode::NOT_FOUND,
            format!("no admin resource named '{resource}'"),
        ));
    }

    // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and the read
    // sees nothing.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    crate::store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    // Taken as JSON so a column the renderer formats keeps its own type - a
    // timestamp stays a timestamp - instead of being stringified here and
    // re-parsed on screen.
    let rows: Vec<Value> = match resource.as_str() {
        "processes" => {
            let rows: Vec<Value> = sqlx::query_scalar(
                "SELECT to_jsonb(t) FROM (
                     SELECT id, code, name
                       FROM agent.processes
                      WHERE env_id = $1
                      ORDER BY code
                      LIMIT 200
                 ) t",
            )
            .bind(env_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(err_db)?;
            rows
        }
        "owners" => {
            let rows: Vec<Value> = sqlx::query_scalar(
                "SELECT to_jsonb(t) FROM (
                     SELECT id, process_id, owner_sub, backup_sub
                       FROM agent.process_owners
                      WHERE env_id = $1
                      ORDER BY created_at DESC
                      LIMIT 200
                 ) t",
            )
            .bind(env_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(err_db)?;
            rows
        }
        "bindings" => {
            let rows: Vec<Value> = sqlx::query_scalar(
                "SELECT to_jsonb(t) FROM (
                     SELECT id, process_id, agent_name, autonomy, state
                       FROM agent.agent_bindings
                      WHERE env_id = $1
                      ORDER BY created_at DESC
                      LIMIT 200
                 ) t",
            )
            .bind(env_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(err_db)?;
            rows
        }
        "gates" => {
            let rows: Vec<Value> = sqlx::query_scalar(
                "SELECT to_jsonb(t) FROM (
                     SELECT id, agent_name, action, result, risk_class
                       FROM agent.gate_decisions
                      WHERE env_id = $1
                      ORDER BY decided_at DESC
                      LIMIT 200
                 ) t",
            )
            .bind(env_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(err_db)?;
            rows
        }
        other => {
            return Err((
                StatusCode::NOT_FOUND,
                format!("no admin resource named '{other}'"),
            ))
        }
    };
    conn.commit().await.map_err(err_db)?;

    Ok(Json(Rows::new(rows)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_declared_page_renders_a_definition() {
        for (route, label) in PAGES {
            let page = AdminUiPage::new(label)
                .resource(resource_for(route))
                .expect("every declared page validates");
            assert_eq!(page.title, *label);
            assert!(
                !page.widgets.is_empty(),
                "route {route} must render something"
            );
        }
    }

    #[test]
    fn every_page_declares_a_resource_the_loader_can_read() {
        // The check that keeps a page from pointing a table at a bare-array
        // route, which the renderer turns into one row of empty cells.
        for (route, _) in PAGES {
            assert_eq!(
                resource_for(route).validate(),
                Ok(()),
                "route {route} declares a resource the renderer cannot load"
            );
        }
    }

    #[test]
    fn every_page_has_a_table() {
        // A page whose resource has no table would answer 404 on open, which
        // reads as a broken page rather than an empty one.
        for (route, _) in PAGES {
            assert!(
                RESOURCE_TABLES.iter().any(|(key, _)| key == route),
                "route {route} has no row source"
            );
        }
        for (route, _) in RESOURCE_TABLES {
            assert!(
                PAGES.iter().any(|(p, _)| p == route),
                "resource {route} has no page"
            );
        }
    }

    #[test]
    fn the_resource_endpoint_matches_the_served_route() {
        // Every page promises `/v1/admin/{route}`; `render_rows` must answer it.
        for (route, _) in PAGES {
            assert_eq!(
                resource_for(route).data_endpoint,
                format!("/v1/admin/{route}")
            );
        }
    }

    #[test]
    fn every_table_identifies_its_row() {
        // A row an operator cannot name is a row they cannot act on.
        for (route, id_key) in [
            ("processes", "name"),
            ("owners", "process_id"),
            ("bindings", "process_id"),
            ("gates", "agent_name"),
        ] {
            let r = resource_for(route);
            assert!(
                r.columns.iter().any(|c| c.key == id_key),
                "route {route} has no {id_key} column"
            );
        }
    }

    #[test]
    fn the_empty_state_explains_what_would_be_here() {
        for (route, _) in PAGES {
            let r = resource_for(route);
            assert!(
                r.empty_body.len() > 20,
                "route {route} empty state does not explain itself"
            );
        }
    }

    #[test]
    fn the_declared_routes_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for (route, _) in PAGES {
            assert!(seen.insert(*route), "route {route} is declared twice");
        }
    }
}
