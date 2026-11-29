// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! Storage for Serv8:Agent.
//!
//! Every function here takes the caller's connection so the tenant context and
//! the query share one connection, and every tenant query carries an explicit
//! `env_id` predicate alongside row-level security (the clause is primary, RLS
//! is the backstop - `DESIGN.md` section 5).
//!
//! See `DESIGN.md` section 3 for the table shapes.

use sqlx::PgConnection;
use uuid::Uuid;

use serv8::agent::contracts::{AutonomyLevel, BindingResolution, BindingState, RiskClass};

/// Set the row-level-security tenant context and the caller identity.
///
/// MUST run on the same connection as the following query: the helper is
/// transaction-local, so a context set on a different pooled connection is
/// simply absent and row-level security rejects every row.
///
/// # Errors
///
/// Propagates a database failure. A caller that continues after this fails is
/// guaranteed to see an empty result set, so the error must not be swallowed.
pub async fn set_tenant_context(
    conn: &mut PgConnection,
    env_id: Uuid,
    auth: &sentin8::auth::client::AuthContext,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT sentin8_set_tenant_context($1, $2, $3, $4, $5, false, $6, $7, 'agent')")
        .bind(env_id)
        .bind(&auth.claims.sub)
        .bind(&auth.claims.token_tp)
        .bind(&auth.claims.scope)
        .bind(auth.is_platform_admin())
        .bind(auth.claims.is_env_admin())
        .bind(auth.claims.sentin8_auth_user_uuid())
        .execute(conn)
        .await
        .map(|_| ())
}

/// A process row.
#[derive(Debug, Clone)]
pub struct ProcessRow {
    /// The process.
    pub id: Uuid,
    /// The FitSM code.
    pub code: String,
    /// The display name.
    pub name: String,
    /// The parent process, for a tenant-defined child process.
    pub parent_id: Option<Uuid>,
    /// The owner's subject, when an owner is recorded on this process.
    pub owner_sub: Option<String>,
    /// The backup owner's subject.
    pub backup_sub: Option<String>,
}

/// Read the processes with their owners.
///
/// # Errors
///
/// Propagates a database failure.
pub async fn list_processes(
    conn: &mut PgConnection,
    env_id: Uuid,
) -> Result<Vec<ProcessRow>, sqlx::Error> {
    let rows = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            Option<Uuid>,
            Option<String>,
            Option<String>,
        ),
    >(
        r#"SELECT p.id, p.code, p.name, p.parent_id, po.owner_sub, po.backup_sub
           FROM agent.processes p
           LEFT JOIN agent.process_owners po
             ON po.process_id = p.id AND po.env_id = p.env_id
           WHERE p.env_id = $1
           ORDER BY p.code"#,
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(id, code, name, parent_id, owner_sub, backup_sub)| ProcessRow {
                id,
                code,
                name,
                parent_id,
                owner_sub,
                backup_sub,
            },
        )
        .collect())
}

/// Resolve a process's code to its row.
///
/// # Errors
///
/// Propagates a database failure. `Ok(None)` means the code is not registered
/// in this environment.
pub async fn find_process_by_code(
    conn: &mut PgConnection,
    env_id: Uuid,
    code: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar::<_, Uuid>("SELECT id FROM agent.processes WHERE env_id = $1 AND code = $2")
        .bind(env_id)
        .bind(code)
        .fetch_optional(&mut *conn)
        .await
}

/// The effective owner of a process, walking the parent chain.
///
/// A child process that declares no owner inherits its parent's, so a tenant can
/// group services under one accountable person without repeating the assignment
/// on every row (`DESIGN.md` section 2).
///
/// # Errors
///
/// Propagates a database failure.
pub async fn resolve_owner(
    conn: &mut PgConnection,
    env_id: Uuid,
    process_id: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    let row = sqlx::query_scalar::<_, String>(
        r#"WITH RECURSIVE chain AS (
               SELECT id, parent_id, 0 AS depth
               FROM agent.processes
               WHERE env_id = $1 AND id = $2
               UNION ALL
               SELECT p.id, p.parent_id, c.depth + 1
               FROM agent.processes p
               JOIN chain c ON p.id = c.parent_id
               WHERE p.env_id = $1 AND c.depth < 16
           )
           SELECT po.owner_sub
           FROM chain c
           JOIN agent.process_owners po
             ON po.process_id = c.id AND po.env_id = $1
           ORDER BY c.depth
           LIMIT 1"#,
    )
    .bind(env_id)
    .bind(process_id)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row)
}

/// Set a process's owner.
///
/// # Errors
///
/// Propagates a database failure, including the uniqueness constraint that keeps
/// one owner per process.
pub async fn set_owner(
    conn: &mut PgConnection,
    env_id: Uuid,
    process_id: Uuid,
    owner_sub: &str,
    backup_sub: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"INSERT INTO agent.process_owners (env_id, process_id, owner_sub, backup_sub)
           VALUES ($1, $2, $3, $4)
           ON CONFLICT (env_id, process_id) DO UPDATE
             SET owner_sub = EXCLUDED.owner_sub,
                 backup_sub = EXCLUDED.backup_sub,
                 since = now(),
                 updated_at = now()"#,
    )
    .bind(env_id)
    .bind(process_id)
    .bind(owner_sub)
    .bind(backup_sub)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// A binding row.
#[derive(Debug, Clone)]
pub struct BindingRow {
    /// The binding.
    pub id: Uuid,
    /// The process it belongs to.
    pub process_id: Uuid,
    /// The process code, for the wire contract.
    pub process_code: String,
    /// The agent's name.
    pub agent_name: String,
    /// The current autonomy level.
    pub autonomy: AutonomyLevel,
    /// Whether it is in force.
    pub state: BindingState,
    /// Confidence threshold in basis points.
    pub confidence_threshold_bp: Option<i32>,
    /// Spend threshold as stored.
    pub spend_threshold: Option<String>,
    /// The gated risk classes, as stored JSON.
    pub gated_risk_classes: serde_json::Value,
}

impl BindingRow {
    /// Convert to the wire contract the domain services cache.
    pub fn to_resolution(&self, owner_sub: String) -> BindingResolution {
        let gated: Vec<RiskClass> =
            serde_json::from_value(self.gated_risk_classes.clone()).unwrap_or_default();
        BindingResolution {
            process_code: self.process_code.clone(),
            owner_sub,
            autonomy: self.autonomy,
            state: self.state,
            gated_risk_classes: gated,
            confidence_threshold_bp: self
                .confidence_threshold_bp
                .and_then(|bp| u16::try_from(bp).ok()),
            spend_threshold: self.spend_threshold.clone(),
        }
    }
}

/// Read a binding by agent name.
///
/// # Errors
///
/// Propagates a database failure. `Ok(None)` means the agent has no binding in
/// this environment, which every caller must treat as a denial.
pub async fn find_binding(
    conn: &mut PgConnection,
    env_id: Uuid,
    agent_name: &str,
) -> Result<Option<BindingRow>, sqlx::Error> {
    let row = sqlx::query_as::<
        _,
        (
            Uuid,
            Uuid,
            String,
            String,
            String,
            String,
            Option<i32>,
            Option<String>,
            serde_json::Value,
        ),
    >(
        r#"SELECT b.id, b.process_id, p.code, b.agent_name, b.autonomy, b.state,
                  b.confidence_threshold_bp,
                  b.spend_threshold::text,
                  b.gated_risk_classes
           FROM agent.agent_bindings b
           JOIN agent.processes p ON p.id = b.process_id AND p.env_id = b.env_id
           WHERE b.env_id = $1 AND b.agent_name = $2"#,
    )
    .bind(env_id)
    .bind(agent_name)
    .fetch_optional(&mut *conn)
    .await?;

    Ok(row.map(
        |(
            id,
            process_id,
            process_code,
            agent_name,
            autonomy,
            state,
            confidence_threshold_bp,
            spend_threshold,
            gated_risk_classes,
        )| BindingRow {
            id,
            process_id,
            process_code,
            agent_name,
            autonomy: parse_autonomy(&autonomy),
            state: parse_state(&state),
            confidence_threshold_bp,
            spend_threshold,
            gated_risk_classes,
        },
    ))
}

fn parse_autonomy(raw: &str) -> AutonomyLevel {
    match raw {
        "advise" => AutonomyLevel::Advise,
        "execute_gated" => AutonomyLevel::ExecuteGated,
        "execute_auto" => AutonomyLevel::ExecuteAuto,
        _ => AutonomyLevel::Shadow,
    }
}

fn parse_state(raw: &str) -> BindingState {
    match raw {
        "suspended" => BindingState::Suspended,
        _ => BindingState::Enabled,
    }
}

/// A gate decision row, for the ledger read surface.
#[derive(Debug, Clone)]
pub struct GateDecisionRow {
    /// The decision.
    pub id: Uuid,
    /// The agent.
    pub agent_name: String,
    /// The action evaluated.
    pub action: String,
    /// The risk class.
    pub risk_class: String,
    /// The confidence the run carried.
    pub confidence_bp: Option<i32>,
    /// The spend the action committed.
    pub spend_amount: Option<String>,
    /// The verdict.
    pub result: String,
    /// Why it parked or denied.
    pub reason: Option<String>,
    /// The record the action targets.
    pub record_ref: String,
    /// The group offered the decision.
    pub candidate_group: Option<String>,
    /// The person who claimed it.
    pub claimed_by: Option<String>,
    /// The person who decided it.
    pub decided_by: Option<String>,
    /// The decision deadline.
    pub due_at: Option<chrono::DateTime<chrono::Utc>>,
    /// When the evaluation happened.
    pub at: chrono::DateTime<chrono::Utc>,
}

/// The facts recorded for one gate evaluation.
///
/// A record rather than a long argument list: every field is read by an auditor,
/// so the set belongs together and a call site that forgets one is a compile
/// error rather than a silently null column.
#[derive(Debug, Clone)]
pub struct GateDecisionRecord<'a> {
    /// The binding evaluated, when one existed.
    pub binding_id: Option<Uuid>,
    /// The agent asking.
    pub agent_name: &'a str,
    /// The action evaluated.
    pub action: &'a str,
    /// The risk class of the action.
    pub risk_class: &'a str,
    /// The confidence the run carried.
    pub confidence_bp: Option<i32>,
    /// The spend the action commits.
    pub spend_amount: Option<&'a str>,
    /// `allow`, `park` or `deny`.
    pub result: &'a str,
    /// Which bound tripped or why it was refused.
    pub reason: Option<&'a str>,
    /// The record the action targets.
    pub record_ref: &'a str,
    /// The correlation id of the request that produced this evaluation.
    ///
    /// What lets an agent-originated change be joined back to the platform run
    /// and the tool call that asked for it.
    pub correlation_id: Option<&'a str>,
    /// The dedupe key, derived from the run and tool call.
    pub idempotency_key: &'a str,
    /// The decision deadline, for a park.
    pub due_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Insert a gate decision and return its identifier.
///
/// The `idempotency_key` makes a retried evaluation a no-op rather than a second
/// ledger row: the relay and the caller both retry, and a double-recorded
/// decision would misstate how many times an agent asked.
///
/// # Errors
///
/// Propagates a database failure.
pub async fn insert_gate_decision(
    conn: &mut PgConnection,
    env_id: Uuid,
    rec: &GateDecisionRecord<'_>,
) -> Result<Uuid, sqlx::Error> {
    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO agent.gate_decisions
             (env_id, binding_id, agent_name, action, risk_class, confidence_bp,
              spend_amount, result, reason, record_ref, due_at, idempotency_key,
              correlation_id)
           -- `spend_amount` is NUMERIC(18,4) but the caller carries the amount
           -- as a decimal STRING. Binding the string straight in made
           -- PostgreSQL reject the INSERT ("column spend_amount is of type
           -- numeric but expression is of type text"), which reached the caller
           -- as a bare 500 and made the governance plane look unreachable - the
           -- ticket service then answered 503 to every gated resolve. The
           -- explicit cast makes the wire representation the caller's and the
           -- storage type the schema's. An unparseable value is a loud error,
           -- never a silent NULL: a recorded spend that quietly disappeared
           -- would make the ledger lie.
           VALUES ($1, $2, $3, $4, $5, $6, $7::numeric, $8, $9, $10, $11,
                   $12, $13)
           ON CONFLICT (env_id, idempotency_key) DO UPDATE
             SET agent_name = agent.gate_decisions.agent_name
           RETURNING id"#,
    )
    .bind(env_id)
    .bind(rec.binding_id)
    .bind(rec.agent_name)
    .bind(rec.action)
    .bind(rec.risk_class)
    .bind(rec.confidence_bp)
    .bind(rec.spend_amount)
    .bind(rec.result)
    .bind(rec.reason)
    .bind(rec.record_ref)
    .bind(rec.due_at)
    .bind(rec.idempotency_key)
    .bind(rec.correlation_id)
    .fetch_one(&mut *conn)
    .await?;
    Ok(id)
}

/// Read the ledger for an environment, newest first.
///
/// # Errors
///
/// Propagates a database failure.
pub async fn list_gate_decisions(
    conn: &mut PgConnection,
    env_id: Uuid,
    agent_name: Option<&str>,
    limit: i64,
) -> Result<Vec<GateDecisionRow>, sqlx::Error> {
    let limit = limit.clamp(1, 500);
    let rows = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            String,
            String,
            Option<i32>,
            Option<String>,
            String,
            Option<String>,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<chrono::DateTime<chrono::Utc>>,
            chrono::DateTime<chrono::Utc>,
        ),
    >(
        r#"SELECT id, agent_name, action, risk_class, confidence_bp,
                  spend_amount::text, result, reason, record_ref, candidate_group,
                  claimed_by, decided_by, due_at, at
           FROM agent.gate_decisions
           WHERE env_id = $1
             AND ($2::text IS NULL OR agent_name = $2)
           ORDER BY at DESC
           LIMIT $3"#,
    )
    .bind(env_id)
    .bind(agent_name)
    .bind(limit)
    .fetch_all(&mut *conn)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(
                id,
                agent_name,
                action,
                risk_class,
                confidence_bp,
                spend_amount,
                result,
                reason,
                record_ref,
                candidate_group,
                claimed_by,
                decided_by,
                due_at,
                at,
            )| GateDecisionRow {
                id,
                agent_name,
                action,
                risk_class,
                confidence_bp,
                spend_amount,
                result,
                reason,
                record_ref,
                candidate_group,
                claimed_by,
                decided_by,
                due_at,
                at,
            },
        )
        .collect())
}
