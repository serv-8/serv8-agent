// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! HTTP surface for Serv8:Agent (`DESIGN.md` section 4).
//!
//! Three audiences, one gate each: user and machine callers on `/v1/...` gated
//! by Shield; the two machine-only hot paths on `/v1/bindings/resolve` and
//! `/v1/gate/evaluate`; and the admin read surface.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use serv8::agent::contracts::{events, BindingResolution, DenyReason, GateRequest, ParkReason};

use crate::config::AgentConfig;
use crate::domain::{self, Decision, GateInputs};
use crate::store;

/// Shared handler state.
#[derive(Clone)]
pub struct AppState {
    /// Governance configuration.
    pub config: Arc<AgentConfig>,
    /// The capped pool, owned by the shell.
    pub pool: PgPool,
    /// The ShellConfig, needed for token verification.
    pub shell_config: Arc<sentin8::shell::ShellConfig>,
    /// Workload registry for the certificate-first path.
    pub workload_registry: sentin8::auth::workload_registry::WorkloadMap,
    /// The Shield policy engine.
    pub policy: Arc<sentin8::shield::PolicyEngine>,
    /// The shared policy admin surface.
    pub admin: sentin8::shield::admin::SharedAdminState,
    /// The process-local binding cache, refreshed on the binding-changed event.
    pub binding_cache: Arc<crate::server::BindingCache>,
    /// The identity plane's issuer URL, used to confirm an owner is a person.
    ///
    /// Empty means identity is not configured, which is the conformance posture:
    /// the machine-prefix refusal still applies, and nothing else is enforced.
    pub identity_url: String,
    /// A small HTTP client for the identity lookup.
    ///
    /// Its own client rather than a shared one: the lookup runs on an
    /// administrator's write path, which is low volume, and a shared client
    /// tuned for the hot paths would give it the wrong timeout.
    pub http: reqwest::Client,
}

impl sentin8::shield::admin::HasPolicyAdmin for AppState {
    fn policy_admin(&self) -> &sentin8::shield::admin::SharedAdminState {
        &self.admin
    }
}

/// Standard database error mapping - never leaks SQL internals TO THE CALLER.
///
/// The cause is logged, not discarded: a swallowed error turned every storage
/// failure into an opaque 500 and made a whole class of defects invisible in
/// the service log. The response body stays generic; the operator keeps the
/// reason.
pub(crate) fn err_db<E: std::fmt::Display>(e: E) -> (StatusCode, String) {
    tracing::error!(error = %e, "database error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "database error".to_string(),
    )
}

/// Liveness probe.
#[utoipa::path(get, path = "/v1/health", tag = "health",
    responses((status = 200, description = "Service is alive")))]
pub async fn health() -> Json<serde_json::Value> {
    // Report the build identity so captain's VERSION column is
    // populated and an operator can verify WHICH binary runs
    // (sentin8-build-info README §2). `id()` is version+git-hash;
    // `build_hash()` is the raw hash captain collapses against.
    Json(serde_json::json!({
        "status": "ok",
        "service": "serv8:agent",
        "version": sentin8::build_info::id(),
        "build": sentin8::build_info::build_hash(),
    }))
}

// ---------------------------------------------------------------------------
// Processes and owners
// ---------------------------------------------------------------------------

/// A process as the API exposes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProcessView {
    /// The process.
    pub id: Uuid,
    /// The FitSM code.
    pub code: String,
    /// The display name.
    pub name: String,
    /// The parent process, when this is a child.
    pub parent_id: Option<Uuid>,
    /// The accountable human.
    pub owner_sub: Option<String>,
    /// The backup owner.
    pub backup_sub: Option<String>,
}

/// List every process with its owner.
///
/// A process with no owner is returned as such rather than being hidden: the
/// governance surface must show an ownerless process, because that is the
/// condition the system refuses to bind an agent against.
#[utoipa::path(get, path = "/v1/processes", tag = "processes",
    responses((status = 200, description = "Processes with owners")),
    security(("serv8:agent:process:read" = [])))]
pub async fn list_processes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ProcessView>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:process:read"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let rows = store::list_processes(&mut conn, env_id)
        .await
        .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.into_iter()
            .map(|p| ProcessView {
                id: p.id,
                code: p.code,
                name: p.name,
                parent_id: p.parent_id,
                owner_sub: p.owner_sub,
                backup_sub: p.backup_sub,
            })
            .collect(),
    ))
}

/// The body for assigning a process owner.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SetOwnerRequest {
    /// The human who is accountable.
    pub owner_sub: String,
    /// The human who covers an absence.
    pub backup_sub: Option<String>,
}

/// Assign a process owner.
///
/// An owner must be a person. A subject that authenticates only as a machine
/// workload is refused, because an agent is never a process owner
/// (`DESIGN.md` section 8 invariant 2).
#[utoipa::path(put, path = "/v1/processes/{id}/owner", tag = "processes",
    request_body = SetOwnerRequest,
    params(("id" = Uuid, Path, description = "Process id")),
    responses(
        (status = 204, description = "Owner recorded"),
        (status = 400, description = "The subject is not a person"),
        (status = 404, description = "No such process"),
    ),
    security(("serv8:agent:owner:write" = [])))]
pub async fn set_owner(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(process_id): Path<Uuid>,
    Json(req): Json<SetOwnerRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:owner:write"),
    )
    .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;

    // The owner is resolved against the identity plane before any write, so a
    // refusal leaves the previous owner in place rather than half-replacing it.
    crate::owner::validate_owners(
        &state,
        &headers,
        &[Some(req.owner_sub.as_str()), req.backup_sub.as_deref()],
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    // Confirm the process exists in this environment before writing, so a
    // mistyped id is a 404 rather than an owner row nobody can see.
    let exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM agent.processes WHERE env_id = $1 AND id = $2")
            .bind(env_id)
            .bind(process_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(err_db)?;
    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "no such process".to_string()));
    }

    store::set_owner(
        &mut conn,
        env_id,
        process_id,
        &req.owner_sub,
        req.backup_sub.as_deref(),
    )
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(StatusCode::NO_CONTENT)
}

/// The body for registering a process.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateProcessRequest {
    /// The FitSM code, unique per environment.
    pub code: String,
    /// The display name.
    pub name: String,
    /// What the process covers.
    pub description: Option<String>,
    /// The parent process, for a tenant-defined sub-process.
    pub parent_id: Option<Uuid>,
}

/// Register a process.
///
/// The fourteen FitSM codes ship as seeds; this endpoint exists for a tenant's
/// own sub-processes. A child process inherits its parent's owner when it declares
/// none, so grouping work under one accountable person needs no repeated
/// assignment.
#[utoipa::path(post, path = "/v1/processes", tag = "processes",
    request_body = CreateProcessRequest,
    responses(
        (status = 201, description = "Registered"),
        (status = 409, description = "The code is already in use"),
        (status = 422, description = "The parent process does not exist"),
    ),
    security(("serv8:agent:process:write" = [])))]
pub async fn create_process(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateProcessRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:process:write"),
    )
    .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;

    if req.code.trim().is_empty() || req.name.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "a process requires a code and a name".to_string(),
        ));
    }

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    // A parent that does not exist in this environment would make the owner
    // chain walk a dangling reference, so it is refused before the write.
    if let Some(parent) = req.parent_id {
        let exists: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM agent.processes WHERE env_id = $1 AND id = $2")
                .bind(env_id)
                .bind(parent)
                .fetch_optional(&mut *conn)
                .await
                .map_err(err_db)?;
        if exists.is_none() {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                "the parent process does not exist in this environment".to_string(),
            ));
        }
    }

    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO agent.processes (env_id, code, name, description, parent_id)
           VALUES ($1, $2, $3, $4, $5) RETURNING id"#,
    )
    .bind(env_id)
    .bind(req.code.trim())
    .bind(req.name.trim())
    .bind(&req.description)
    .bind(req.parent_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.is_unique_violation() => (
            StatusCode::CONFLICT,
            format!("process code '{}' is already in use", req.code),
        ),
        other => err_db(other),
    })?;

    conn.commit().await.map_err(err_db)?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

/// Read the owner register, including processes with no owner.
///
/// An ownerless process is returned as such rather than hidden: it is the
/// condition the system refuses to bind an agent against, so the governance
/// surface must show it.
#[utoipa::path(get, path = "/v1/owners", tag = "processes",
    responses((status = 200, description = "Process owners, with gaps visible")),
    security(("serv8:agent:owner:read" = [])))]
pub async fn list_owners(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:owner:read"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let rows = store::list_processes(&mut conn, env_id)
        .await
        .map_err(err_db)?;

    let total = rows.len();
    let owned = rows.iter().filter(|p| p.owner_sub.is_some()).count();
    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "processes": rows.into_iter().map(|p| serde_json::json!({
            "id": p.id,
            "code": p.code,
            "name": p.name,
            "owner_sub": p.owner_sub,
            "backup_sub": p.backup_sub,
            "covered": p.owner_sub.is_some(),
        })).collect::<Vec<_>>(),
        "total": total,
        "owned": owned,
        "unowned": total.saturating_sub(owned),
    })))
}

// ---------------------------------------------------------------------------
// Bindings
// ---------------------------------------------------------------------------

/// A binding as the API exposes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct BindingView {
    /// The binding.
    pub id: Uuid,
    /// The process code it belongs to.
    pub process_code: String,
    /// The agent.
    pub agent_name: String,
    /// The autonomy level.
    pub autonomy: String,
    /// Whether it is in force.
    pub state: String,
    /// Confidence threshold in basis points.
    pub confidence_threshold_bp: Option<i16>,
    /// Spend threshold.
    pub spend_threshold: Option<String>,
    /// The gated risk classes.
    pub gated_risk_classes: serde_json::Value,
}

/// The body for creating a binding.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateBindingRequest {
    /// The FitSM process code the agent executes.
    pub process_code: String,
    /// The agent's name on the platform plane.
    pub agent_name: String,
    /// Confidence threshold in basis points.
    pub confidence_threshold_bp: Option<i16>,
    /// Spend threshold.
    pub spend_threshold: Option<String>,
    /// The risk classes that always park.
    #[serde(default)]
    pub gated_risk_classes: Vec<String>,
}

/// List bindings.
///
/// # Errors
///
/// Propagates a database failure and the authorization verdict.
#[utoipa::path(get, path = "/v1/bindings", tag = "bindings",
    responses((status = 200, description = "Bindings")),
    security(("serv8:agent:binding:read" = [])))]
pub async fn list_bindings(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<BindingView>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:binding:read"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let rows = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            String,
            String,
            Option<i16>,
            Option<String>,
            serde_json::Value,
        ),
    >(
        r#"SELECT b.id, p.code, b.agent_name, b.autonomy, b.state,
                  b.confidence_threshold_bp, b.spend_threshold::text, b.gated_risk_classes
           FROM agent.agent_bindings b
           JOIN agent.processes p ON p.id = b.process_id AND p.env_id = b.env_id
           WHERE b.env_id = $1
           ORDER BY p.code, b.agent_name"#,
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(id, process_code, agent_name, autonomy, state, bp, spend, gated)| BindingView {
                    id,
                    process_code,
                    agent_name,
                    autonomy,
                    state,
                    confidence_threshold_bp: bp,
                    spend_threshold: spend,
                    gated_risk_classes: gated,
                },
            )
            .collect(),
    ))
}

/// Create a binding.
///
/// The binding is always created at `shadow`. Promotion is a separate,
/// evidenced, owner-decided action; there is no create-time autonomy and no
/// default above shadow (`DESIGN.md` section 8 invariant 10).
#[utoipa::path(post, path = "/v1/bindings", tag = "bindings",
    request_body = CreateBindingRequest,
    responses(
        (status = 201, description = "Binding created at shadow"),
        (status = 422, description = "The process has no owner"),
    ),
    security(("serv8:agent:binding:write" = [])))]
pub async fn create_binding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateBindingRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:binding:write"),
    )
    .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let Some(process_id) = store::find_process_by_code(&mut conn, env_id, &req.process_code)
        .await
        .map_err(err_db)?
    else {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!(
                "process '{}' is not registered in this environment",
                req.process_code
            ),
        ));
    };

    // A binding on an ownerless process is the defect the trigger also refuses;
    // checking here turns it into a clear 422 instead of a constraint error.
    if store::resolve_owner(&mut conn, env_id, process_id)
        .await
        .map_err(err_db)?
        .is_none()
    {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "the process has no owner; an agent cannot be bound to an ownerless process".into(),
        ));
    }

    let gated = serde_json::to_value(&req.gated_risk_classes).unwrap_or(serde_json::json!([]));
    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO agent.agent_bindings
             (env_id, process_id, agent_name, autonomy, state,
              confidence_threshold_bp, spend_threshold, gated_risk_classes)
           VALUES ($1, $2, $3, 'shadow', 'enabled', $4, $5, $6)
           RETURNING id"#,
    )
    .bind(env_id)
    .bind(process_id)
    .bind(&req.agent_name)
    .bind(req.confidence_threshold_bp)
    .bind(&req.spend_threshold)
    .bind(&gated)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    state.binding_cache.invalidate(env_id, &req.agent_name);

    // Commit before returning: the write above is the whole point of the
    // request, and an uncommitted transaction is rolled back when the
    // connection returns to the pool.
    conn.commit().await.map_err(err_db)?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "id": id, "autonomy": "shadow" })),
    ))
}

/// The body for an autonomy decision.
#[derive(Debug, Deserialize, ToSchema)]
pub struct TransitionRequest {
    /// The evidence reference a promotion must carry.
    pub evidence_ref: Option<String>,
}

/// Promote a binding one step.
#[utoipa::path(post, path = "/v1/bindings/{id}/promote", tag = "bindings",
    request_body = TransitionRequest,
    params(("id" = Uuid, Path, description = "Binding id")),
    responses(
        (status = 200, description = "Promoted"),
        (status = 422, description = "Illegal transition or missing evidence"),
    ),
    security(("serv8:agent:binding:promote" = [])))]
pub async fn promote_binding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(binding_id): Path<Uuid>,
    Json(req): Json<TransitionRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    transition(state, headers, binding_id, true, req.evidence_ref).await
}

/// Demote a binding any number of steps.
#[utoipa::path(post, path = "/v1/bindings/{id}/demote", tag = "bindings",
    request_body = TransitionRequest,
    params(("id" = Uuid, Path, description = "Binding id")),
    responses((status = 200, description = "Demoted")),
    security(("serv8:agent:binding:demote" = [])))]
pub async fn demote_binding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(binding_id): Path<Uuid>,
    Json(req): Json<TransitionRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    transition(state, headers, binding_id, false, req.evidence_ref).await
}

/// Suspend a binding. Every write from the agent is refused until reinstated.
#[utoipa::path(post, path = "/v1/bindings/{id}/suspend", tag = "bindings",
    request_body = TransitionRequest,
    params(("id" = Uuid, Path, description = "Binding id")),
    responses((status = 200, description = "Suspended")),
    security(("serv8:agent:binding:suspend" = [])))]
pub async fn suspend_binding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(binding_id): Path<Uuid>,
    Json(req): Json<TransitionRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:binding:suspend"),
    )
    .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let (agent_name, current): (String, String) = sqlx::query_as(
        r#"UPDATE agent.agent_bindings
           SET state = 'suspended', updated_at = now()
           WHERE env_id = $1 AND id = $2
           RETURNING agent_name,
                     (SELECT autonomy FROM agent.agent_bindings WHERE id = $2)"#,
    )
    .bind(env_id)
    .bind(binding_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| match e {
        sqlx::Error::RowNotFound => (StatusCode::NOT_FOUND, "no such binding".to_string()),
        other => err_db(other),
    })?;

    record_history(
        &mut conn,
        env_id,
        binding_id,
        &current,
        "suspended",
        &a.claims.sub,
        req.evidence_ref.as_deref().unwrap_or("suspension"),
    )
    .await
    .map_err(err_db)?;

    state.binding_cache.invalidate(env_id, &agent_name);

    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({ "state": "suspended" })))
}

async fn transition(
    state: AppState,
    headers: HeaderMap,
    binding_id: Uuid,
    up: bool,
    evidence_ref: Option<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let scope = if up {
        "serv8:agent:binding:promote"
    } else {
        "serv8:agent:binding:demote"
    };
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new(scope),
    )
    .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    // Read the binding and confirm the caller owns its process. Ownership is
    // the authority here: a promotion by anyone else is a 403 even with the
    // scope, because the owner is the accountable person (BR-GOV-01).
    let row = sqlx::query_as::<_, (String, String, Uuid)>(
        r#"SELECT b.agent_name, b.autonomy, b.process_id
           FROM agent.agent_bindings b
           WHERE b.env_id = $1 AND b.id = $2"#,
    )
    .bind(env_id)
    .bind(binding_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?;

    let Some((agent_name, current, process_id)) = row else {
        return Err((StatusCode::NOT_FOUND, "no such binding".to_string()));
    };

    let owner = store::resolve_owner(&mut conn, env_id, process_id)
        .await
        .map_err(err_db)?;
    if owner.as_deref() != Some(a.claims.sub.as_str()) && !a.is_platform_admin() {
        return Err((
            StatusCode::FORBIDDEN,
            "only the process owner may change an agent's autonomy".to_string(),
        ));
    }

    let current_level = parse_level(&current);
    let target = if up {
        current_level.next_up().ok_or_else(|| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "already at the top of the ladder".to_string(),
            )
        })?
    } else {
        // Demotion drops to the level below; `shadow` is the floor and a
        // demotion from it means "suspend", which has its own endpoint.
        match current_level {
            serv8::agent::contracts::AutonomyLevel::ExecuteAuto => {
                serv8::agent::contracts::AutonomyLevel::ExecuteGated
            }
            serv8::agent::contracts::AutonomyLevel::ExecuteGated => {
                serv8::agent::contracts::AutonomyLevel::Advise
            }
            _ => {
                return Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "already at the bottom of the ladder; suspend instead".to_string(),
                ))
            }
        }
    };

    domain::autonomy_transition_is_legal(current_level, target, evidence_ref.as_deref())
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.code().to_string()))?;

    let target_raw = level_to_str(target);
    sqlx::query(
        r#"UPDATE agent.agent_bindings
           SET autonomy = $3, updated_at = now()
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(binding_id)
    .bind(target_raw)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?;

    record_history(
        &mut conn,
        env_id,
        binding_id,
        &current,
        target_raw,
        &a.claims.sub,
        evidence_ref.as_deref().unwrap_or("demotion"),
    )
    .await
    .map_err(err_db)?;

    // Publish the change so every domain service's cache refreshes, and
    // invalidate locally at once.
    let payload = serde_json::json!({
        "agent_name": agent_name,
        "from": current,
        "to": target_raw,
        "decided_by": a.claims.sub,
        "evidence_ref": evidence_ref,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *conn,
        env_id,
        "serv8-agent",
        events::AUTONOMY_CHANGED,
        &payload,
    )
    .await
    .map_err(err_db)?;

    state.binding_cache.invalidate(env_id, &agent_name);

    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "agent_name": agent_name,
        "autonomy": target_raw,
    })))
}

#[allow(clippy::too_many_arguments)]
async fn record_history(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    binding_id: Uuid,
    from_level: &str,
    to_level: &str,
    decided_by: &str,
    evidence_ref: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"INSERT INTO agent.autonomy_history
             (env_id, binding_id, from_level, to_level, decided_by, evidence_ref)
           VALUES ($1, $2, $3, $4, $5, $6)"#,
    )
    .bind(env_id)
    .bind(binding_id)
    .bind(from_level)
    .bind(to_level)
    .bind(decided_by)
    .bind(evidence_ref)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

fn parse_level(raw: &str) -> serv8::agent::contracts::AutonomyLevel {
    use serv8::agent::contracts::AutonomyLevel;
    match raw {
        "advise" => AutonomyLevel::Advise,
        "execute_gated" => AutonomyLevel::ExecuteGated,
        "execute_auto" => AutonomyLevel::ExecuteAuto,
        _ => AutonomyLevel::Shadow,
    }
}

fn level_to_str(level: serv8::agent::contracts::AutonomyLevel) -> &'static str {
    use serv8::agent::contracts::AutonomyLevel;
    match level {
        AutonomyLevel::Shadow => "shadow",
        AutonomyLevel::Advise => "advise",
        AutonomyLevel::ExecuteGated => "execute_gated",
        AutonomyLevel::ExecuteAuto => "execute_auto",
    }
}

// ---------------------------------------------------------------------------
// Binding resolution - the hot read
// ---------------------------------------------------------------------------

/// Resolve an agent's binding for this environment.
///
/// The domain services call this before a gated write and cache the answer.
/// A missing binding is a `404` here and a denial at the caller; it is never a
/// default.
#[utoipa::path(get, path = "/v1/bindings/resolve", tag = "bindings",
    params(("agent" = String, Query, description = "Agent name")),
    responses(
        (status = 200, description = "The binding"),
        (status = 404, description = "No binding for this agent"),
    ),
    security(("serv8:agent:internal:resolve" = [])))]
pub async fn resolve_binding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ResolveQuery>,
) -> Result<Json<BindingResolution>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:internal:resolve"),
    )
    .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;

    if let Some(hit) =
        state
            .binding_cache
            .get(env_id, &q.agent, state.config.binding_cache_ttl_secs)
    {
        return Ok(Json(hit));
    }

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let Some(row) = store::find_binding(&mut conn, env_id, &q.agent)
        .await
        .map_err(err_db)?
    else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("agent '{}' has no binding in this environment", q.agent),
        ));
    };

    // An ownerless process cannot serve a binding: the trigger prevents this
    // state, and the check here keeps the contract honest if a row outlived its
    // owner.
    let Some(owner) = store::resolve_owner(&mut conn, env_id, row.process_id)
        .await
        .map_err(err_db)?
    else {
        return Err((
            StatusCode::CONFLICT,
            "the agent's process has no owner".to_string(),
        ));
    };

    let resolution = row.to_resolution(owner);
    state.binding_cache.insert(
        env_id,
        &q.agent,
        resolution.clone(),
        state.config.binding_cache_ttl_secs,
    );

    conn.commit().await.map_err(err_db)?;
    Ok(Json(resolution))
}

/// The query for a binding resolution.
#[derive(Debug, Deserialize)]
pub struct ResolveQuery {
    /// The agent name.
    pub agent: String,
}

// ---------------------------------------------------------------------------
// Gate evaluation - the enforcement call
// ---------------------------------------------------------------------------

/// The gate evaluation request as the API accepts it.
///
/// This mirrors `serv8::agent::contracts::GateRequest` on the wire. The
/// separate type exists so the OpenAPI document is generated from a local
/// schema without making the shared contracts crate depend on the documentation
/// library.
#[derive(Debug, Deserialize, ToSchema)]
pub struct GateRequestBody {
    /// The agent asking.
    pub agent_name: String,
    /// The domain action, for the ledger.
    pub action: String,
    /// The risk class the owning service assigned to the action.
    pub risk_class: String,
    /// The run's recorded confidence in basis points. Absent parks.
    pub confidence_bp: Option<u16>,
    /// The spend this action commits, when it commits any.
    pub spend_amount: Option<String>,
    /// The record the action targets.
    pub record_ref: String,
    /// Idempotency key, derived from the run and tool call.
    pub idempotency_key: String,
    /// The correlation id of the request that produced this evaluation.
    ///
    /// Carried so an agent-originated change can be joined back to the platform
    /// run and the tool call that asked for it.
    pub correlation_id: Option<String>,
}

/// The gate verdict as the API returns it.
#[derive(Debug, Serialize, ToSchema)]
pub struct GateVerdictBody {
    /// `allow`, `park` or `deny`.
    pub result: String,
    /// Which bound tripped, for a park.
    pub reason: Option<String>,
    /// The decision record a parked approval will apply to.
    pub gate_decision_id: Option<Uuid>,
}

/// Evaluate a gate and record the verdict.
///
/// Every call produces exactly one ledger row, whether it allowed, parked or
/// denied. A park carries the decision id the approval will apply to.
#[utoipa::path(post, path = "/v1/gate/evaluate", tag = "gate",
    request_body = GateRequestBody,
    responses(
        (status = 200, description = "The verdict", body = GateVerdictBody),
        (status = 409, description = "No binding or no owner: the write is refused"),
    ),
    security(("serv8:agent:internal:gate" = [])))]
pub async fn evaluate_gate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<GateRequestBody>,
) -> Result<Json<GateVerdictBody>, (StatusCode, String)> {
    let req = GateRequest {
        agent_name: body.agent_name,
        action: body.action,
        risk_class: parse_risk_class(&body.risk_class),
        confidence_bp: body.confidence_bp,
        spend_amount: body.spend_amount,
        record_ref: body.record_ref,
        idempotency_key: body.idempotency_key,
    };
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:internal:gate"),
    )
    .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let risk_class = serde_json::to_value(&req.risk_class)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_string());

    // No binding, or a binding whose process has no owner, denies and is
    // recorded as such. Both are fail-closed outcomes, never an allow.
    let binding = store::find_binding(&mut conn, env_id, &req.agent_name)
        .await
        .map_err(err_db)?;
    let Some(binding) = binding else {
        let id = store::insert_gate_decision(
            &mut conn,
            env_id,
            &store::GateDecisionRecord {
                binding_id: None,
                agent_name: &req.agent_name,
                action: &req.action,
                risk_class: &risk_class,
                confidence_bp: req.confidence_bp.map(i32::from),
                spend_amount: req.spend_amount.as_deref(),
                result: "deny",
                reason: Some("no_binding"),
                record_ref: &req.record_ref,
                idempotency_key: &req.idempotency_key,
                correlation_id: body.correlation_id.as_deref(),
                due_at: None,
            },
        )
        .await
        .map_err(err_db)?;
        // The decision row is the record of why the gate refused; without the
        // commit the connection returns to the pool and the row is discarded.
        conn.commit().await.map_err(err_db)?;
        return Ok(Json(GateVerdictBody {
            result: "deny".to_string(),
            reason: Some("no_binding".to_string()),
            gate_decision_id: Some(id),
        }));
    };

    let owner = store::resolve_owner(&mut conn, env_id, binding.process_id)
        .await
        .map_err(err_db)?;
    let Some(owner) = owner else {
        let id = store::insert_gate_decision(
            &mut conn,
            env_id,
            &store::GateDecisionRecord {
                binding_id: Some(binding.id),
                agent_name: &req.agent_name,
                action: &req.action,
                risk_class: &risk_class,
                confidence_bp: req.confidence_bp.map(i32::from),
                spend_amount: req.spend_amount.as_deref(),
                result: "deny",
                reason: Some("no_owner"),
                record_ref: &req.record_ref,
                idempotency_key: &req.idempotency_key,
                correlation_id: body.correlation_id.as_deref(),
                due_at: None,
            },
        )
        .await
        .map_err(err_db)?;
        // The decision row is the record of why the gate refused; without the
        // commit the connection returns to the pool and the row is discarded.
        conn.commit().await.map_err(err_db)?;
        return Ok(Json(GateVerdictBody {
            result: "deny".to_string(),
            reason: Some("no_owner".to_string()),
            gate_decision_id: Some(id),
        }));
    };

    let resolution = binding.to_resolution(owner);
    let inputs = GateInputs {
        risk_class: req.risk_class.clone(),
        confidence_bp: req.confidence_bp,
        spend_minor: req
            .spend_amount
            .as_deref()
            .and_then(|s| s.trim().parse::<f64>().ok())
            .map(|v| (v * 100.0).round() as i64),
    };
    let decision = domain::evaluate(&resolution, &inputs);

    let (result, reason) = match &decision {
        Decision::Allow => ("allow", None),
        Decision::Park(p) => ("park", Some(park_reason_str(*p))),
        Decision::Deny(d) => ("deny", Some(deny_reason_str(*d))),
    };
    let due_at = match decision {
        Decision::Park(_) => Some(
            chrono::Utc::now() + chrono::Duration::minutes(state.config.decision_deadline_minutes),
        ),
        _ => None,
    };

    let id = store::insert_gate_decision(
        &mut conn,
        env_id,
        &store::GateDecisionRecord {
            binding_id: Some(binding.id),
            agent_name: &req.agent_name,
            action: &req.action,
            risk_class: &risk_class,
            confidence_bp: req.confidence_bp.map(i32::from),
            spend_amount: req.spend_amount.as_deref(),
            result,
            reason,
            record_ref: &req.record_ref,
            idempotency_key: &req.idempotency_key,
            correlation_id: body.correlation_id.as_deref(),
            due_at,
        },
    )
    .await
    .map_err(err_db)?;

    if matches!(decision, Decision::Park(_)) {
        let payload = serde_json::json!({
            "gate_decision_id": id,
            "agent_name": req.agent_name,
            "record_ref": req.record_ref,
            "risk_class": risk_class,
            "reason": reason,
            "due_at": due_at,
        });
        sentin8::bus::outbox::insert_outbox_row(
            &mut *conn,
            env_id,
            "serv8-agent",
            events::GATE_TRIPPED,
            &payload,
        )
        .await
        .map_err(err_db)?;
    }

    let (park_id, park_reason) = match &decision {
        Decision::Park(p) => (Some(id), Some(park_reason_str(*p).to_string())),
        _ => (None, None),
    };
    conn.commit().await.map_err(err_db)?;
    Ok(Json(GateVerdictBody {
        result: result.to_string(),
        reason: park_reason.or_else(|| reason.map(str::to_string)),
        gate_decision_id: park_id,
    }))
}

fn parse_risk_class(raw: &str) -> serv8::agent::contracts::RiskClass {
    use serv8::agent::contracts::RiskClass;
    match raw {
        "read" => RiskClass::Read,
        "write" => RiskClass::Write,
        "financial" => RiskClass::Financial,
        "production" => RiskClass::Production,
        "identity" => RiskClass::Identity,
        "security" => RiskClass::Security,
        other => RiskClass::Other(other.to_string()),
    }
}

fn park_reason_str(p: ParkReason) -> &'static str {
    match p {
        ParkReason::Confidence => "confidence",
        ParkReason::Spend => "spend",
        ParkReason::RiskClass => "risk_class",
    }
}

fn deny_reason_str(d: DenyReason) -> &'static str {
    match d {
        DenyReason::NoBinding => "no_binding",
        DenyReason::NoOwner => "no_owner",
        DenyReason::Suspended => "suspended",
        DenyReason::AutonomyTooLow => "autonomy_too_low",
    }
}

// ---------------------------------------------------------------------------
// Gate ledger
// ---------------------------------------------------------------------------

/// The ledger query.
#[derive(Debug, Deserialize)]
pub struct LedgerQuery {
    /// Filter to one agent.
    pub agent: Option<String>,
    /// Page size, capped.
    pub limit: Option<i64>,
}

/// Read the gate ledger.
#[utoipa::path(get, path = "/v1/gate/decisions", tag = "gate",
    params(
        ("agent" = Option<String>, Query, description = "Filter to one agent"),
        ("limit" = Option<i64>, Query, description = "Page size, capped at 500"),
    ),
    responses((status = 200, description = "Gate decisions, newest first")),
    security(("serv8:agent:gate:read" = [])))]
pub async fn list_gate_decisions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LedgerQuery>,
) -> Result<Json<Vec<serde_json::Value>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:gate:read"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let rows = store::list_gate_decisions(
        &mut conn,
        env_id,
        q.agent.as_deref(),
        q.limit.unwrap_or(100),
    )
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.id,
                    "agent_name": r.agent_name,
                    "action": r.action,
                    "risk_class": r.risk_class,
                    "confidence_bp": r.confidence_bp,
                    "spend_amount": r.spend_amount,
                    "result": r.result,
                    "reason": r.reason,
                    "record_ref": r.record_ref,
                    "candidate_group": r.candidate_group,
                    "claimed_by": r.claimed_by,
                    "decided_by": r.decided_by,
                    "due_at": r.due_at,
                    "at": r.at,
                })
            })
            .collect(),
    ))
}

// ---------------------------------------------------------------------------
// The gate hand-off lifecycle
// ---------------------------------------------------------------------------
//
// A parked decision is not addressed to one person. It is offered to the
// owner's group, claimed by one person with a timeout, optionally delegated with
// an expiry, suspended with a reason, then decided once. The transitions are
// conditional updates so two people cannot both claim or both decide.
//
// See `DESIGN.md` section 2 ("Candidate, claim, decide").

/// The body for claiming a parked gate.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ClaimRequest {
    /// The group the decision was offered to. The claimer must be a member.
    pub candidate_group: Option<String>,
}

/// Claim a parked gate for this caller.
///
/// The claim carries a timeout, so an abandoned claim returns the gate to the
/// queue rather than stranding a decision.
#[utoipa::path(post, path = "/v1/gate/decisions/{id}/claim", tag = "gate",
    request_body = ClaimRequest,
    params(("id" = Uuid, Path, description = "Gate decision id")),
    responses(
        (status = 200, description = "Claimed"),
        (status = 409, description = "Already claimed, decided, or not parked"),
    ),
    security(("serv8:agent:gate:decide" = [])))]
pub async fn claim_gate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gate_id): Path<Uuid>,
    Json(req): Json<ClaimRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = gate_auth(&state, &headers, "serv8:agent:gate:decide").await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let claim_timeout = state.config.claim_timeout_minutes;
    let affected = sqlx::query(
        r#"UPDATE agent.gate_decisions
           SET claimed_by = $3, claimed_at = now(),
               candidate_group = COALESCE(candidate_group, $4)
           WHERE env_id = $1 AND id = $2
             AND result = 'park' AND decided_at IS NULL
             AND (claimed_by IS NULL
                  OR claimed_at < now() - make_interval(mins => $5))"#,
    )
    .bind(env_id)
    .bind(gate_id)
    .bind(&a.claims.sub)
    .bind(&req.candidate_group)
    .bind(i32::try_from(claim_timeout).unwrap_or(30))
    .execute(&mut *conn)
    .await
    .map_err(err_db)?
    .rows_affected();

    if affected == 0 {
        return Err((
            StatusCode::CONFLICT,
            "the gate is already claimed by someone else, already decided, or is not parked"
                .to_string(),
        ));
    }

    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "claimed_by": a.claims.sub,
        "claim_timeout_minutes": claim_timeout,
    })))
}

/// The body for delegating a claimed gate.
#[derive(Debug, Deserialize, ToSchema)]
pub struct DelegateRequest {
    /// The person to hand the decision to.
    pub delegated_to: String,
    /// How long the delegation stands, in minutes.
    pub expires_in_minutes: Option<i64>,
}

/// Delegate a claimed gate to another eligible person.
///
/// Delegation is bounded: it expires and returns the gate to the queue, so a
/// delegatee who also becomes unavailable does not strand it.
#[utoipa::path(post, path = "/v1/gate/decisions/{id}/delegate", tag = "gate",
    request_body = DelegateRequest,
    params(("id" = Uuid, Path, description = "Gate decision id")),
    responses(
        (status = 200, description = "Delegated"),
        (status = 403, description = "Only the claimer may delegate"),
        (status = 409, description = "Not claimed or already decided"),
    ),
    security(("serv8:agent:gate:decide" = [])))]
pub async fn delegate_gate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gate_id): Path<Uuid>,
    Json(req): Json<DelegateRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = gate_auth(&state, &headers, "serv8:agent:gate:decide").await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;

    if req.delegated_to.trim_start().starts_with("m2m-") || req.delegated_to.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "a gate is delegated to a named human".to_string(),
        ));
    }

    let minutes = req
        .expires_in_minutes
        .unwrap_or(state.config.delegation_max_minutes)
        .clamp(1, state.config.delegation_max_minutes);

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    // Only the claimer may hand the decision on: a delegate chain that anyone can
    // extend is a way to move a decision away from the person who took it.
    let affected = sqlx::query(
        r#"UPDATE agent.gate_decisions
           SET delegated_to = $4,
               delegation_expires_at = now() + make_interval(mins => $5)
           WHERE env_id = $1 AND id = $2 AND claimed_by = $3
             AND decided_at IS NULL"#,
    )
    .bind(env_id)
    .bind(gate_id)
    .bind(&a.claims.sub)
    .bind(&req.delegated_to)
    .bind(i32::try_from(minutes).unwrap_or(480))
    .execute(&mut *conn)
    .await
    .map_err(err_db)?
    .rows_affected();

    if affected == 0 {
        return Err((
            StatusCode::CONFLICT,
            "the gate is not claimed by you, or is already decided".to_string(),
        ));
    }

    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "delegated_to": req.delegated_to,
        "expires_in_minutes": minutes,
    })))
}

/// The body for suspending a gate.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SuspendGateRequest {
    /// Why it is paused.
    pub reason: String,
}

/// Suspend a parked gate.
///
/// A suspended gate does not count toward the approval turnaround KPI, because
/// nobody can act on it. The reason is mandatory so a paused decision is
/// explicable later.
#[utoipa::path(post, path = "/v1/gate/decisions/{id}/suspend", tag = "gate",
    request_body = SuspendGateRequest,
    params(("id" = Uuid, Path, description = "Gate decision id")),
    responses(
        (status = 200, description = "Suspended"),
        (status = 422, description = "No reason given"),
        (status = 409, description = "Already decided"),
    ),
    security(("serv8:agent:gate:decide" = [])))]
pub async fn suspend_gate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gate_id): Path<Uuid>,
    Json(req): Json<SuspendGateRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = gate_auth(&state, &headers, "serv8:agent:gate:decide").await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;

    if req.reason.trim().is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "a suspended gate requires a reason".to_string(),
        ));
    }

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let affected = sqlx::query(
        r#"UPDATE agent.gate_decisions
           SET suspended_at = now(), suspended_reason = $3
           WHERE env_id = $1 AND id = $2 AND decided_at IS NULL AND result = 'park'"#,
    )
    .bind(env_id)
    .bind(gate_id)
    .bind(&req.reason)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?
    .rows_affected();

    if affected == 0 {
        return Err((
            StatusCode::CONFLICT,
            "the gate is decided or is not parked".to_string(),
        ));
    }

    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({ "suspended": true })))
}

/// The body for deciding a gate.
#[derive(Debug, Deserialize, ToSchema)]
pub struct DecideRequest {
    /// Whether the action is approved.
    pub approved: bool,
    /// A note for the trail.
    pub note: Option<String>,
}

/// Decide a parked gate.
///
/// Only one person can move a gate to decided: the conditional update refuses a
/// second decision rather than overwriting the first. A delegatee may decide
/// while their delegation stands.
#[utoipa::path(post, path = "/v1/gate/decisions/{id}/decide", tag = "gate",
    request_body = DecideRequest,
    params(("id" = Uuid, Path, description = "Gate decision id")),
    responses(
        (status = 200, description = "Decided"),
        (status = 403, description = "Not the claimer or an unexpired delegatee"),
        (status = 409, description = "Already decided"),
    ),
    security(("serv8:agent:gate:decide" = [])))]
pub async fn decide_gate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gate_id): Path<Uuid>,
    Json(req): Json<DecideRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a = gate_auth(&state, &headers, "serv8:agent:gate:decide").await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    // The decider must be the claimer, or a delegatee whose delegation has not
    // expired. The guard is the WHERE clause, so the check and the write are one
    // atomic act.
    let affected = sqlx::query(
        r#"UPDATE agent.gate_decisions
           SET decided_by = $3, decided_at = now(),
               result = CASE WHEN $4 THEN 'allow' ELSE 'deny' END,
               reason = COALESCE($5, reason),
               suspended_at = NULL, suspended_reason = NULL
           WHERE env_id = $1 AND id = $2 AND decided_at IS NULL
             AND (
                  claimed_by = $3
                  OR (delegated_to = $3
                      AND delegation_expires_at IS NOT NULL
                      AND delegation_expires_at > now())
             )"#,
    )
    .bind(env_id)
    .bind(gate_id)
    .bind(&a.claims.sub)
    .bind(req.approved)
    .bind(&req.note)
    .execute(&mut *conn)
    .await
    .map_err(err_db)?
    .rows_affected();

    if affected == 0 {
        return Err((
            StatusCode::CONFLICT,
            "the gate is already decided, or you are neither its claimer nor an unexpired delegatee"
                .to_string(),
        ));
    }

    let payload = serde_json::json!({
        "gate_decision_id": gate_id,
        "decided_by": a.claims.sub,
        "approved": req.approved,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *conn,
        env_id,
        "serv8-agent",
        events::GATE_TRIPPED,
        &payload,
    )
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok(Json(serde_json::json!({
        "decided_by": a.claims.sub,
        "result": if req.approved { "allow" } else { "deny" },
    })))
}

/// Authenticate and authorize a gate-lifecycle action.
async fn gate_auth(
    state: &AppState,
    headers: &HeaderMap,
    scope: &str,
) -> Result<sentin8::auth::client::AuthContext, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, headers)
            .await?;
    crate::policy::require(
        &state.policy,
        &a,
        headers,
        sentin8::shield::EvalTarget::new(scope),
    )
    .await?;
    Ok(a)
}

#[cfg(test)]
mod lifecycle_tests {
    /// The delegation bound is clamped on both sides, so a caller can neither
    /// hand a gate on indefinitely nor make the delegation expire instantly.
    #[test]
    fn a_delegation_is_bounded_on_both_sides() {
        let max = crate::config::AgentConfig {
            binding_cache_ttl_secs: 30,
            claim_timeout_minutes: 30,
            decision_deadline_minutes: 240,
            delegation_max_minutes: 480,
        }
        .delegation_max_minutes;

        for requested in [0i64, -5, 1, 60, 10_000] {
            let actual = requested.clamp(1, max);
            assert!(actual >= 1, "a delegation always has a positive lifetime");
            assert!(actual <= max, "a delegation never outlives its bound");
        }
    }

    /// A claim timeout of zero or below would expire every claim the instant it
    /// was taken, which is the failure the configuration guard exists to prevent.
    #[test]
    fn a_non_positive_claim_timeout_would_strand_every_claim() {
        // The guard is the parse helper's positive filter; this states what it
        // protects against rather than asserting a constant.
        let parsed: Option<i64> = "-5".parse().ok().filter(|v: &i64| *v > 0);
        assert_eq!(parsed, None);
        let parsed: Option<i64> = "30".parse().ok().filter(|v: &i64| *v > 0);
        assert_eq!(parsed, Some(30));
    }
}
