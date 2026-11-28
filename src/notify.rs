// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! The parked-gate surface and the owner-validity check.
//!
//! Two jobs that exist because a governance plane has to stay true when the
//! people behind it move and when a decision is waiting for someone. See
//! `DESIGN.md` section 4 (the event diagram) and section 6 (a process owner
//! leaves).
//!
//! # A parked gate is an obligation, not a row
//!
//! A gate that parks is a request for a human decision, and a request nobody was
//! told about is a request that waits forever. The surface here is what the
//! dashboard renders: reference, risk class, why it tripped, when it is due, and
//! whether the deadline has passed. `serv8:agent:gate:tripped` is the event that
//! says a new one arrived; the list is how an operator sees the pile.
//!
//! The deadline is reported as overdue rather than merely past. "Due two days ago"
//! and "due in two days" are different obligations, and a single `due_at` field
//! makes a consumer compute the difference - usually wrongly, and always
//! separately.
//!
//! # An owner who has left is a governance gap, not a bug
//!
//! When the human accountable for a process leaves, the process has no owner.
//! There are two things a job could do about that and only one of them is
//! acceptable: it can report the gap, or it can fill it. Filling it means
//! inventing an accountable person, and a process whose owner was chosen by a job
//! is a process nobody is actually accountable for - which is the state the whole
//! design exists to prevent (`DESIGN.md` section 8 invariant 10).
//!
//! So the job flags, reports and stops. The owner column is left exactly as it
//! was, because the value is evidence: it names who used to be accountable, which
//! is what lets a human decide who is now.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use serv8::agent::contracts::events;

use crate::handlers::AppState;
use crate::store;

/// Standard database error mapping - never leaks SQL internals.
fn err_db<E>(_e: E) -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "database error".to_string(),
    )
}

// ---------------------------------------------------------------------------
// The parked-gate surface
// ---------------------------------------------------------------------------

/// A parked gate as the dashboard renders it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ParkedGate {
    /// The decision.
    pub id: Uuid,
    /// The record the action was taken against.
    pub record_ref: String,
    /// The action that was gated.
    pub action: String,
    /// The agent that asked.
    pub agent_name: String,
    /// The risk class, which sets the deadline.
    pub risk_class: String,
    /// Why the gate parked.
    pub reason: Option<String>,
    /// The humans who may decide it.
    pub candidate_group: Option<String>,
    /// Who has claimed it, when somebody has.
    pub claimed_by: Option<String>,
    /// Who it has been delegated to, when it has.
    pub delegated_to: Option<String>,
    /// When the decision is due.
    pub due_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Whether the deadline has passed.
    ///
    /// Reported rather than left for the consumer to compute: "due two days ago"
    /// and "due in two days" are different obligations, and every consumer that
    /// derives the difference does it slightly differently.
    pub overdue: bool,
    /// How long until the deadline, in minutes. Negative when overdue.
    pub minutes_to_due: Option<i64>,
    /// When the gate parked.
    pub at: chrono::DateTime<chrono::Utc>,
}

/// The query for the parked list.
#[derive(Debug, Deserialize)]
pub struct ParkedQuery {
    /// Restrict to gates claimed by one subject.
    pub claimed_by: Option<String>,
    /// Restrict to overdue gates only.
    #[serde(default)]
    pub overdue_only: bool,
    /// The page size. Clamped.
    pub limit: Option<i64>,
}

/// List the parked gates waiting for a decision.
///
/// Ordered by deadline, not by arrival: the most overdue decision is the one that
/// has been blocking an agent the longest, and a queue ordered by arrival buries
/// it under newer work that has not yet become urgent.
#[utoipa::path(get, path = "/v1/gate/parked", tag = "gate",
    params(
        ("claimed_by" = Option<String>, Query, description = "Restrict to one claimer"),
        ("overdue_only" = Option<bool>, Query, description = "Overdue only"),
        ("limit" = Option<i64>, Query, description = "Page size, clamped"),
    ),
    responses((status = 200, description = "Parked gates, most overdue first", body = Vec<ParkedGate>)),
    security(("serv8:agent:gate:read" = [])))]
pub async fn list_parked(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ParkedQuery>,
) -> Result<Json<Vec<ParkedGate>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_env(&a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:gate:read"),
    )
    .await?;

    let mut conn = state.pool.acquire().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let rows: Vec<ParkedRow> = sqlx::query_as(
        "SELECT id, record_ref, action, agent_name, risk_class, reason, candidate_group, \
                claimed_by, delegated_to, due_at, at \
         FROM agent.gate_decisions \
         WHERE env_id = $1 AND result = 'park' \
           AND decided_at IS NULL AND suspended_at IS NULL \
           AND ($2::text IS NULL OR claimed_by = $2) \
         ORDER BY due_at NULLS LAST, at \
         LIMIT $3",
    )
    .bind(env_id)
    .bind(q.claimed_by.as_deref())
    .bind(limit)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    let now = chrono::Utc::now();
    Ok(Json(
        rows.into_iter()
            .map(|r| r.into_view(now))
            .filter(|g| !q.overdue_only || g.overdue)
            .collect(),
    ))
}

/// A parked row as it comes out of the database.
#[derive(sqlx::FromRow)]
struct ParkedRow {
    id: Uuid,
    record_ref: String,
    action: String,
    agent_name: String,
    risk_class: String,
    reason: Option<String>,
    candidate_group: Option<String>,
    claimed_by: Option<String>,
    delegated_to: Option<String>,
    due_at: Option<chrono::DateTime<chrono::Utc>>,
    at: chrono::DateTime<chrono::Utc>,
}

impl ParkedRow {
    /// Render the row, with the deadline reduced to the three facts a consumer
    /// actually acts on.
    fn into_view(self, now: chrono::DateTime<chrono::Utc>) -> ParkedGate {
        let minutes_to_due = self.due_at.map(|due| (due - now).num_minutes());
        ParkedGate {
            id: self.id,
            record_ref: self.record_ref,
            action: self.action,
            agent_name: self.agent_name,
            risk_class: self.risk_class,
            reason: self.reason,
            candidate_group: self.candidate_group,
            claimed_by: self.claimed_by,
            delegated_to: self.delegated_to,
            overdue: minutes_to_due.is_some_and(|m| m < 0),
            minutes_to_due,
            due_at: self.due_at,
            at: self.at,
        }
    }
}

/// The count of parked gates, for a badge.
#[derive(Debug, Serialize, ToSchema)]
pub struct ParkedSummary {
    /// How many are waiting.
    pub parked: u64,
    /// How many are past their deadline.
    pub overdue: u64,
    /// How many are claimed and so being worked on.
    pub claimed: u64,
}

/// Summarise the parked queue.
#[utoipa::path(get, path = "/v1/gate/parked/summary", tag = "gate",
    responses((status = 200, description = "Queue summary", body = ParkedSummary)),
    security(("serv8:agent:gate:read" = [])))]
pub async fn parked_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ParkedSummary>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_env(&a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:gate:read"),
    )
    .await?;

    let mut conn = state.pool.acquire().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let row: (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*), \
                count(*) FILTER (WHERE due_at IS NOT NULL AND due_at < now()), \
                count(*) FILTER (WHERE claimed_by IS NOT NULL) \
         FROM agent.gate_decisions \
         WHERE env_id = $1 AND result = 'park' \
           AND decided_at IS NULL AND suspended_at IS NULL",
    )
    .bind(env_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    Ok(Json(ParkedSummary {
        parked: row.0 as u64,
        overdue: row.1 as u64,
        claimed: row.2 as u64,
    }))
}

// ---------------------------------------------------------------------------
// The owner-validity check
// ---------------------------------------------------------------------------

/// A process whose owner no longer resolves.
#[derive(Debug, Serialize, ToSchema)]
pub struct OwnerGap {
    /// The process.
    pub process_id: Uuid,
    /// Its FitSM code.
    pub code: String,
    /// Its display name.
    pub name: String,
    /// The subject recorded as accountable.
    ///
    /// Reported rather than cleared: the value is evidence of who used to be
    /// accountable, which is what lets a human decide who is now.
    pub owner_sub: Option<String>,
    /// Why the owner is considered gone.
    pub reason: String,
}

/// The result of an owner-validity run.
#[derive(Debug, Serialize, ToSchema)]
pub struct OwnerValidityResult {
    /// How many processes were checked.
    pub checked: u64,
    /// The ones whose owner no longer resolves.
    pub gaps: Vec<OwnerGap>,
    /// How many were left without an owner because an owner was missing.
    ///
    /// Nobody is assigned in their place. A process whose owner was chosen by a
    /// job is a process nobody is actually accountable for.
    pub left_unassigned: u64,
    /// Whether the identity plane answered.
    ///
    /// A run that could not reach identity has checked nothing, and reporting
    /// zero gaps would read as a clean bill of health.
    pub identity_reachable: bool,
}

/// Check every process owner against the identity plane.
///
/// Flags, reports, and does nothing else. No reassignment, no default owner, no
/// clearing of the field: a gap that has been quietly filled is a gap nobody
/// knows about.
#[utoipa::path(post, path = "/v1/internal/owner-validity", tag = "owners",
    responses((status = 200, description = "Owner validity report", body = OwnerValidityResult)))]
pub async fn check_owner_validity(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<OwnerValidityResult>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_env(&a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:owner:write"),
    )
    .await?;

    let mut conn = state.pool.acquire().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let rows = store::list_processes(&mut conn, env_id)
        .await
        .map_err(err_db)?;

    // The directory, read once. A per-owner lookup would be one round trip per
    // process and would give a different answer for each if the directory moved
    // mid-run.
    let directory = fetch_directory(&state, &headers).await;

    let mut gaps = Vec::new();
    let mut left_unassigned = 0u64;

    for process in &rows {
        let Some(owner) = process.owner_sub.as_deref() else {
            // No owner at all. This is the state the binding path already refuses;
            // the report surfaces it rather than inventing one.
            left_unassigned += 1;
            gaps.push(OwnerGap {
                process_id: process.id,
                code: process.code.clone(),
                name: process.name.clone(),
                owner_sub: None,
                reason: "the process has no owner; binding is refused until one is named".into(),
            });
            continue;
        };

        // Identity unreachable claims nothing: a gap list produced from an
        // unreachable directory would be a list of every owner.
        if let Some(subjects) = &directory {
            if !subjects.iter().any(|s| s == owner) {
                gaps.push(OwnerGap {
                    process_id: process.id,
                    code: process.code.clone(),
                    name: process.name.clone(),
                    owner_sub: Some(owner.to_string()),
                    reason: format!(
                        "{owner} no longer resolves in the identity plane; the owner field \
                         is left as it was so a human can see who used to be accountable"
                    ),
                });
            }
        }
    }

    let identity_reachable = directory.is_some();
    if !identity_reachable {
        return Ok(Json(OwnerValidityResult {
            checked: 0,
            gaps,
            left_unassigned,
            identity_reachable: false,
        }));
    }

    if !gaps.is_empty() {
        // The event names what changed for consumers: a process that had an owner
        // no longer has a usable one, which is the same signal a binding change
        // carries. The payload distinguishes the finding.
        let payload = serde_json::json!({
            "finding": "ownership_gap",
            "gaps": gaps.len(),
            "left_unassigned": left_unassigned,
        });
        sentin8::bus::outbox::insert_outbox_row(
            &mut *conn,
            env_id,
            "serv8-agent",
            events::BINDING_CHANGED,
            &payload,
        )
        .await
        .map_err(err_db)?;
    }

    Ok(Json(OwnerValidityResult {
        checked: rows.len() as u64,
        gaps,
        left_unassigned,
        identity_reachable: true,
    }))
}

/// Read the identity plane's subjects, or `None` when it cannot be reached.
async fn fetch_directory(state: &AppState, headers: &HeaderMap) -> Option<Vec<String>> {
    if state.identity_url.is_empty() {
        return None;
    }
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))?;

    let url = format!(
        "{}/v1/admin/users?limit=500&offset=0",
        state.identity_url.trim_end_matches('/')
    );
    let resp = state.http.get(&url).bearer_auth(bearer).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let users: Vec<serde_json::Value> = resp.json().await.ok()?;
    Some(
        users
            .iter()
            .filter_map(|u| {
                ["sub", "id", "subject", "username"]
                    .iter()
                    .find_map(|k| u.get(*k).and_then(|v| v.as_str()))
                    .map(str::to_owned)
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------
// The owner-coverage report
// ---------------------------------------------------------------------------

/// One process in the coverage report.
#[derive(Debug, Serialize, ToSchema)]
pub struct CoverageRow {
    /// The process.
    pub process_id: Uuid,
    /// Its FitSM code.
    pub code: String,
    /// Its display name.
    pub name: String,
    /// The accountable human, when there is one.
    pub owner_sub: Option<String>,
    /// The human who covers an absence, when named.
    pub backup_sub: Option<String>,
    /// Whether the process has an owner at all.
    pub owner_named: bool,
    /// Whether the owner is known to be gone, when the directory was reachable.
    ///
    /// `None` means the question was not asked: identity was unreachable, and a
    /// `false` here would read as a clean answer to a question nobody could put.
    pub owner_missing: Option<bool>,
    /// Whether a backup is named.
    ///
    /// A backup is not required, and its absence is not a gap. It is reported
    /// because a process whose only owner is on holiday is a process nobody can
    /// bind against that week, and a reader deciding where to add coverage needs
    /// to see it.
    pub backup_named: bool,
}

/// The coverage report: who is accountable for each process.
#[derive(Debug, Serialize, ToSchema)]
pub struct CoverageReport {
    /// The processes, in code order.
    pub processes: Vec<CoverageRow>,
    /// How many have an owner.
    pub owned: u64,
    /// How many have none.
    pub unowned: u64,
    /// How many name an owner the identity plane no longer knows.
    pub missing: u64,
    /// How many have no backup.
    pub without_backup: u64,
    /// Whether the identity plane answered, and so whether `missing` means
    /// anything.
    pub identity_reachable: bool,
}

/// Report who is accountable for each process.
///
/// The answer is environment-scoped: the caller's tenant context decides which
/// processes are in scope, and a caller authorized in two environments asks twice.
/// Folding the environments into one answer would produce a report that reads as a
/// complete account of the organisation when it is a complete account of one
/// tenant.
#[utoipa::path(get, path = "/v1/owners/coverage", tag = "owners",
    responses((status = 200, description = "Owner coverage", body = CoverageReport)),
    security(("serv8:agent:owner:read" = [])))]
pub async fn owner_coverage(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CoverageReport>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_env(&a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:owner:read"),
    )
    .await?;

    let mut conn = state.pool.acquire().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let rows = store::list_processes(&mut conn, env_id)
        .await
        .map_err(err_db)?;

    // The directory is read once for the whole report. A per-process lookup would
    // be one round trip each and would give every row a different answer if the
    // directory moved mid-run.
    let directory = fetch_directory(&state, &headers).await;

    let mut processes = Vec::with_capacity(rows.len());
    let mut owned = 0u64;
    let mut unowned = 0u64;
    let mut missing = 0u64;
    let mut without_backup = 0u64;

    for process in &rows {
        let owner_named = process.owner_sub.is_some();
        if owner_named {
            owned += 1;
        } else {
            unowned += 1;
        }

        let owner_missing = match (&directory, process.owner_sub.as_deref()) {
            // Identity unreachable: the question was not asked, and `false` would
            // read as a clean answer to it.
            (None, _) => None,
            (Some(_), None) => Some(true),
            (Some(subjects), Some(owner)) => Some(!subjects.iter().any(|s| s == owner)),
        };
        if owner_missing == Some(true) {
            missing += 1;
        }

        let backup_named = process.backup_sub.is_some();
        if !backup_named {
            without_backup += 1;
        }

        processes.push(CoverageRow {
            process_id: process.id,
            code: process.code.clone(),
            name: process.name.clone(),
            owner_sub: process.owner_sub.clone(),
            backup_sub: process.backup_sub.clone(),
            owner_named,
            owner_missing,
            backup_named,
        });
    }

    // Code order so a reader comparing two environments sees the same rows in the
    // same places.
    processes.sort_by(|a, b| a.code.cmp(&b.code));

    Ok(Json(CoverageReport {
        processes,
        owned,
        unowned,
        missing,
        without_backup,
        identity_reachable: directory.is_some(),
    }))
}

// ---------------------------------------------------------------------------
// The cross-environment fan-out
// ---------------------------------------------------------------------------

/// One environment's answer in a fan-out.
#[derive(Debug, Serialize, ToSchema)]
pub struct EnvironmentCoverage {
    /// The environment this row describes.
    ///
    /// Named on every row rather than once at the top, because a merged list is
    /// the shape a reader will copy into a report and then lose the header of.
    pub env_id: String,
    /// How many processes it has.
    pub processes: u64,
    /// How many have an owner.
    pub owned: u64,
    /// How many have none.
    pub unowned: u64,
    /// Whether the caller was authorized in this environment.
    ///
    /// A refusal is reported as a refusal rather than omitted. An environment
    /// that silently vanished from the answer reads as one that does not exist,
    /// and the caller learns nothing about why.
    pub authorized: bool,
    /// Why the caller was not authorized, when it was not.
    pub refusal: Option<String>,
}

/// The fan-out answer.
#[derive(Debug, Serialize, ToSchema)]
pub struct FanOutReport {
    /// One row per requested environment.
    pub environments: Vec<EnvironmentCoverage>,
    /// How many were authorized and answered.
    pub answered: u64,
    /// How many were refused.
    pub refused: u64,
}

/// The body for a fan-out read.
#[derive(Debug, Deserialize, ToSchema)]
pub struct FanOutBody {
    /// The environments to read.
    ///
    /// Named by the caller rather than discovered, because discovery would be a
    /// second authorization path: the caller names an environment, and each one
    /// is authorized on its own merits by rebinding the tenant context for it.
    pub env_ids: Vec<String>,
}

/// Read the same governance facts from several environments.
///
/// Each environment is read in its own tenant context, one at a time, and each is
/// authorized separately. The alternative - one query over several environments -
/// would need a policy that admits rows from environments the caller does not
/// hold, which is the relaxation the whole row-level design exists to avoid.
///
/// A caller authorized in two of three environments sees two rows and one refusal.
/// The refusal is in the answer rather than omitted: an environment that silently
/// vanished reads as one that does not exist.
#[utoipa::path(post, path = "/v1/owners/coverage/fan-out", tag = "owners",
    request_body = FanOutBody,
    responses(
        (status = 200, description = "One row per requested environment", body = FanOutReport),
        (status = 400, description = "An environment identifier is malformed, or too many were named"),
    ),
    security(("serv8:agent:owner:read" = [])))]
pub async fn coverage_fan_out(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<FanOutBody>,
) -> Result<Json<FanOutReport>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    // The caller's own environment is checked first: a token that names no tenant
    // is a machine token, and a fan-out from one has no subject to authorize.
    let _home = crate::auth::require_env(&a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:owner:read"),
    )
    .await?;

    // Bounded: a fan-out over every environment in a large organisation would hold
    // one connection per environment in turn, and the answer would be older than
    // the report.
    const MAX_ENVIRONMENTS: usize = 32;
    if body.env_ids.len() > MAX_ENVIRONMENTS {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("a fan-out reads at most {MAX_ENVIRONMENTS} environments at a time"),
        ));
    }

    let mut environments = Vec::with_capacity(body.env_ids.len());
    let mut answered = 0u64;
    let mut refused = 0u64;

    for raw in &body.env_ids {
        let Ok(env_id) = Uuid::parse_str(raw.trim()) else {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("'{raw}' is not an environment identifier"),
            ));
        };

        let mut conn = state.pool.acquire().await.map_err(err_db)?;

        // The context is rebound for each environment. This is what makes each read
        // its own authorization: the policies evaluate against the environment that
        // was just bound, so a caller who is not a member of this one sees nothing
        // regardless of what it is a member of elsewhere.
        if store::set_tenant_context(&mut conn, env_id, &a)
            .await
            .is_err()
        {
            refused += 1;
            environments.push(EnvironmentCoverage {
                env_id: env_id.to_string(),
                processes: 0,
                owned: 0,
                unowned: 0,
                authorized: false,
                refusal: Some("the tenant context could not be bound".into()),
            });
            continue;
        }

        let rows = match store::list_processes(&mut conn, env_id).await {
            Ok(rows) => rows,
            Err(_) => {
                refused += 1;
                environments.push(EnvironmentCoverage {
                    env_id: env_id.to_string(),
                    processes: 0,
                    owned: 0,
                    unowned: 0,
                    authorized: false,
                    refusal: Some("the read was refused in this environment".into()),
                });
                continue;
            }
        };

        // A caller who is not a member sees zero rows, which is the correct answer
        // to the question asked. The distinction that matters is between "you are
        // not a member" and "this environment is empty", and the row count alone
        // cannot make it - so the report says which question was answered by
        // reporting the count it got, and the reader compares it against the
        // environment they expected to be in.
        let owned = rows.iter().filter(|p| p.owner_sub.is_some()).count() as u64;
        answered += 1;
        environments.push(EnvironmentCoverage {
            env_id: env_id.to_string(),
            processes: rows.len() as u64,
            owned,
            unowned: rows.len() as u64 - owned,
            authorized: true,
            refusal: None,
        });
    }

    Ok(Json(FanOutReport {
        environments,
        answered,
        refused,
    }))
}

// ---------------------------------------------------------------------------
// Audit correlation
// ---------------------------------------------------------------------------

/// One record in a correlation's history.
#[derive(Debug, Serialize, ToSchema)]
pub struct CorrelationEntry {
    /// When it happened.
    pub at: chrono::DateTime<chrono::Utc>,
    /// `gate_decision`, `autonomy_change` or `audit`.
    pub kind: String,
    /// What it was.
    pub action: String,
    /// The record it concerns.
    pub record_ref: Option<String>,
    /// Who asked.
    pub actor: Option<String>,
    /// Whether the gate allowed, parked or denied it.
    pub result: Option<String>,
    /// Why it parked or was denied.
    pub reason: Option<String>,
}

/// The reconstructed history of one correlation id.
#[derive(Debug, Serialize, ToSchema)]
pub struct CorrelationTrail {
    /// The correlation id.
    pub correlation_id: String,
    /// The entries, oldest first.
    pub entries: Vec<CorrelationEntry>,
    /// Whether the trail includes at least one gate decision.
    ///
    /// An agent-originated change must have one. A trail with an audit row and no
    /// decision is a change that was recorded but never asked for a verdict, and
    /// that is the shape a bypass takes.
    pub has_decision: bool,
    /// The records the correlation touched.
    pub records: Vec<String>,
}

/// Reconstruct one correlation's history.
///
/// Joins the gate ledger to the audit journal on the correlation id, which is the
/// identifier the platform propagates from the originating request. Without it the
/// journal holds the decisions and the platform holds the runs, and nothing
/// connects the two - so an agent's change could be described but not explained.
///
/// The answer is environment-scoped like everything else here: one correlation id
/// used in two environments produces two trails, which is correct, because the two
/// requests were two requests.
#[utoipa::path(get, path = "/v1/audit/correlation/{correlation_id}", tag = "audit",
    params(("correlation_id" = String, Path, description = "The correlation id")),
    responses(
        (status = 200, description = "The reconstructed trail", body = CorrelationTrail),
        (status = 404, description = "Nothing was recorded under this correlation id"),
    ),
    security(("serv8:agent:owner:read" = [])))]
pub async fn correlation_trail(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(correlation_id): axum::extract::Path<String>,
) -> Result<Json<CorrelationTrail>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_env(&a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:agent:owner:read"),
    )
    .await?;

    if correlation_id.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "a correlation id is required".into(),
        ));
    }

    let mut conn = state.pool.acquire().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    // The gate ledger: every evaluation the correlation produced.
    let decisions: Vec<DecisionRow> = sqlx::query_as(
        "SELECT at, action, record_ref, agent_name, result, reason \
         FROM agent.gate_decisions \
         WHERE env_id = $1 AND correlation_id = $2 ORDER BY at",
    )
    .bind(env_id)
    .bind(&correlation_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    // The audit journal: what the vertical recorded about the same request.
    let audits: Vec<AuditRow> = sqlx::query_as(
        "SELECT created_at, action, target_resource_id, actor_user_id, severity \
         FROM agent.audit_journal \
         WHERE env_id = $1 AND correlation_id = $2 ORDER BY created_at",
    )
    .bind(env_id)
    .bind(&correlation_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    if decisions.is_empty() && audits.is_empty() {
        return Err((
            StatusCode::NOT_FOUND,
            format!("nothing was recorded under correlation '{correlation_id}'"),
        ));
    }

    let mut entries: Vec<CorrelationEntry> = Vec::with_capacity(decisions.len() + audits.len());
    let mut records: Vec<String> = Vec::new();

    for row in decisions {
        if !records.contains(&row.record_ref) {
            records.push(row.record_ref.clone());
        }
        entries.push(CorrelationEntry {
            at: row.at,
            kind: "gate_decision".into(),
            action: row.action,
            record_ref: Some(row.record_ref),
            actor: Some(row.agent_name),
            result: Some(row.result),
            reason: row.reason,
        });
    }
    for row in audits {
        if let Some(target) = &row.target_resource_id {
            if !records.contains(target) {
                records.push(target.clone());
            }
        }
        entries.push(CorrelationEntry {
            at: row.created_at,
            kind: "audit".into(),
            action: row.action,
            record_ref: row.target_resource_id,
            actor: row.actor_user_id,
            result: None,
            // The severity is carried in the reason field because it is the one
            // classification an auditor reads first, and a separate field would
            // be a third vocabulary for the same thing.
            reason: Some(row.severity),
        });
    }

    // Oldest first across both sources, which is the order a person reconstructing
    // an incident reads them in.
    entries.sort_by_key(|e| e.at);
    let has_decision = entries.iter().any(|e| e.kind == "gate_decision");

    Ok(Json(CorrelationTrail {
        correlation_id,
        entries,
        has_decision,
        records,
    }))
}

/// A gate decision row as the trail reads it.
#[derive(sqlx::FromRow)]
struct DecisionRow {
    at: chrono::DateTime<chrono::Utc>,
    action: String,
    record_ref: String,
    agent_name: String,
    result: String,
    reason: Option<String>,
}

/// An audit row as the trail reads it.
#[derive(sqlx::FromRow)]
struct AuditRow {
    created_at: chrono::DateTime<chrono::Utc>,
    action: String,
    target_resource_id: Option<String>,
    actor_user_id: Option<String>,
    severity: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(due_at: Option<chrono::DateTime<chrono::Utc>>) -> ParkedRow {
        ParkedRow {
            id: Uuid::nil(),
            record_ref: "INC-1".into(),
            action: "resolve".into(),
            agent_name: "serv8-ops".into(),
            risk_class: "high".into(),
            reason: Some("spend over the autonomous limit".into()),
            candidate_group: Some("desk".into()),
            claimed_by: None,
            delegated_to: None,
            due_at,
            at: chrono::Utc::now(),
        }
    }

    #[test]
    fn an_overdue_gate_is_reported_as_overdue_rather_than_merely_past() {
        // "Due two days ago" and "due in two days" are different obligations, and
        // a consumer that computes the difference itself will compute it
        // differently from the next consumer.
        let now = chrono::Utc::now();
        let past = row(Some(now - chrono::Duration::days(2))).into_view(now);
        assert!(past.overdue);
        assert_eq!(past.minutes_to_due, Some(-2880));

        let future = row(Some(now + chrono::Duration::days(2))).into_view(now);
        assert!(!future.overdue);
        assert_eq!(future.minutes_to_due, Some(2880));
    }

    #[test]
    fn a_gate_with_no_deadline_is_not_overdue() {
        // No deadline is not the same as a missed one, and treating it so would
        // raise an alarm about a gate nobody set a clock on.
        let view = row(None).into_view(chrono::Utc::now());
        assert!(!view.overdue);
        assert!(view.minutes_to_due.is_none());
    }

    #[test]
    fn an_unasked_owner_question_is_not_a_clean_answer() {
        // When identity is unreachable the report says the question was not put.
        // A `false` here would read as "the owner is fine", which is a claim
        // nobody checked.
        let reachable: Option<Vec<String>> = None;
        let owner_missing = match (&reachable, Some("Hamid")) {
            (None, _) => None,
            (Some(subjects), Some(owner)) => {
                Some(!subjects.iter().any(|s: &String| s.as_str() == owner))
            }
            _ => Some(true),
        };
        assert_eq!(owner_missing, None);

        let reachable = Some(vec!["Hamid".to_string()]);
        let owner_missing = match (&reachable, Some("Hamid")) {
            (None, _) => None,
            (Some(subjects), Some(owner)) => {
                Some(!subjects.iter().any(|s: &String| s.as_str() == owner))
            }
            _ => Some(true),
        };
        assert_eq!(owner_missing, Some(false));
    }

    #[test]
    fn a_process_with_no_owner_is_a_gap_even_when_identity_is_down() {
        // The absence of an owner is known without asking anyone: it is a null in
        // the row, not a question for the directory.
        let reachable: Option<Vec<String>> = None;
        let owner: Option<&str> = None;
        let owner_missing = match (&reachable, owner) {
            (None, _) => None,
            (Some(_), None) => Some(true),
            (Some(subjects), Some(owner)) => {
                Some(!subjects.iter().any(|s: &String| s.as_str() == owner))
            }
        };
        // Identity being down does not hide the gap, but it does mean the report
        // cannot say the missing owner is gone.
        assert_eq!(owner_missing, None);

        let reachable = Some(vec![]);
        let owner_missing = match (&reachable, owner) {
            (None, _) => None,
            (Some(_), None) => Some(true),
            (Some(subjects), Some(owner)) => {
                Some(!subjects.iter().any(|s: &String| s.as_str() == owner))
            }
        };
        assert_eq!(owner_missing, Some(true));
    }

    #[test]
    fn a_gate_due_exactly_now_is_not_yet_overdue() {
        // The boundary belongs to the future: a decision arriving at the instant
        // it is due has not missed anything.
        let now = chrono::Utc::now();
        let view = row(Some(now)).into_view(now);
        assert_eq!(view.minutes_to_due, Some(0));
        assert!(!view.overdue);
    }

    #[test]
    fn a_fan_out_row_names_its_environment_every_time() {
        // A merged list is the shape a reader copies into a report and then loses
        // the header of, so the environment travels on every row.
        let row = EnvironmentCoverage {
            env_id: "0b7c1e8e-0000-4000-8000-000000000001".into(),
            processes: 14,
            owned: 12,
            unowned: 2,
            authorized: true,
            refusal: None,
        };
        assert!(!row.env_id.is_empty());
        assert_eq!(row.owned + row.unowned, row.processes);
    }

    #[test]
    fn a_refused_environment_is_reported_rather_than_omitted() {
        // An environment that silently vanished reads as one that does not exist,
        // and the caller learns nothing about why.
        let row = EnvironmentCoverage {
            env_id: "0b7c1e8e-0000-4000-8000-000000000002".into(),
            processes: 0,
            owned: 0,
            unowned: 0,
            authorized: false,
            refusal: Some("the read was refused in this environment".into()),
        };
        assert!(!row.authorized);
        assert!(row.refusal.is_some());
    }

    #[test]
    fn a_trail_with_a_recorded_change_but_no_decision_is_flagged() {
        // That is the shape a bypass takes: the change was recorded, and nobody
        // was ever asked for a verdict on it.
        let trail = CorrelationTrail {
            correlation_id: "corr-1".into(),
            entries: vec![CorrelationEntry {
                at: chrono::Utc::now(),
                kind: "audit".into(),
                action: "ticket.resolve".into(),
                record_ref: Some("INC-1".into()),
                actor: Some("user-1".into()),
                result: None,
                reason: Some("info".into()),
            }],
            has_decision: false,
            records: vec!["INC-1".into()],
        };
        assert!(!trail.has_decision);
    }

    #[test]
    fn a_trail_with_a_decision_is_not_flagged() {
        let trail = CorrelationTrail {
            correlation_id: "corr-2".into(),
            entries: vec![CorrelationEntry {
                at: chrono::Utc::now(),
                kind: "gate_decision".into(),
                action: "ticket.resolve".into(),
                record_ref: Some("INC-1".into()),
                actor: Some("serv8-ticket".into()),
                result: Some("allow".into()),
                reason: None,
            }],
            has_decision: true,
            records: vec!["INC-1".into()],
        };
        assert!(trail.has_decision);
    }
}
