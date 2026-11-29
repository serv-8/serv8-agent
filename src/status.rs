// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! Operational visibility: the lags a stale relay shows up as.
//!
//! A relay that has stopped, a consumer that is stuck, and a pusher that is
//! wedged all look identical from outside: the service answers requests, and the
//! data quietly stops moving. The gap only becomes visible when somebody notices
//! that a record they expected is missing, which is hours later and far from the
//! cause. See `DESIGN.md` section 6 and section 7.
//!
//! # Three lags, because three things can stall independently
//!
//! The outbox lag is how long the oldest unrelayed event has waited. The journal
//! lag is the same question for the audit pusher, which is a separate loop and can
//! stall on its own. The consumer lag is the age of the newest external signal this
//! service has processed, which is how a stuck consumer shows itself.
//!
//! They are reported separately rather than as one health flag, because the repair
//! is different for each: a relay is restarted, a pusher is restarted, and a
//! consumer is inspected. A single flag would tell an operator that something is
//! wrong without telling them which loop to look at.
//!
//! # The lag is an age, not a count
//!
//! A count answers "how many" and a lag answers "how long". A thousand queued
//! events relayed in a second is a burst; one event queued for an hour is an
//! outage. Reporting the age is what makes the difference visible without an
//! operator having to divide by a rate they do not know.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Serialize;
use utoipa::ToSchema;

use crate::handlers::AppState;
use crate::store;

/// Standard database error mapping - never leaks SQL internals.
fn err_db<E>(_e: E) -> (StatusCode, String) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "database error".to_string(),
    )
}

/// The operational lag report.
#[derive(Debug, Serialize, ToSchema)]
pub struct OperationalStatus {
    /// The service that answered.
    pub service: String,
    /// The oldest unrelayed event, in seconds.
    ///
    /// `None` means nothing is waiting, which is the healthy answer and is
    /// different from zero - zero would mean the oldest event has just arrived.
    pub outbox_lag_seconds: Option<i64>,
    /// How many events are waiting.
    pub outbox_pending: u64,
    /// How many have exhausted their retry budget.
    pub outbox_exhausted: u64,
    /// The oldest unpushed audit row, in seconds.
    pub journal_lag_seconds: Option<i64>,
    /// How many audit rows are waiting.
    pub journal_pending: u64,
    /// How long since the service last took in an external signal, in seconds.
    ///
    /// `None` for a service that takes no external signal stream. That is the
    /// honest answer: a zero would claim a check nobody performs.
    pub consumer_lag_seconds: Option<i64>,
    /// The depth of the dead-letter queue, when this service declares one.
    ///
    /// A depth rather than a flag: a queue with one stuck message is a puzzle and
    /// a queue with ten thousand is an outage, and the two want different
    /// attention.
    pub dlq_depth: u64,
    /// Whether any of the three lags has crossed its warning threshold.
    pub degraded: bool,
}

/// The lag beyond which the report calls itself degraded, in seconds.
///
/// Five minutes is long enough that a burst does not raise a warning and short
/// enough that an operator hears about a stall inside the working day. The value
/// is a judgement and it is stated here rather than scattered through the report,
/// so a different environment can tune it once.
pub const WARNING_THRESHOLD_SECONDS: i64 = 300;

/// Whether the reported lags count as degraded.
///
/// Extracted rather than inlined so the suite exercises the shipped predicate.
/// A test that recomputes the rule is a test of the test, and it passes while
/// the handler drifts.
pub fn lags_are_degraded(outbox_lag: Option<i64>, journal_lag: Option<i64>) -> bool {
    [outbox_lag, journal_lag]
        .into_iter()
        .flatten()
        .any(|v| v > WARNING_THRESHOLD_SECONDS)
}

impl OperationalStatus {
    /// Whether this report's own lags count as degraded.
    ///
    /// The reader-facing form of [`lags_are_degraded`], so a consumer holding a
    /// report can ask the question without knowing the threshold.
    pub fn reports_degraded(&self) -> bool {
        lags_are_degraded(self.outbox_lag_seconds, self.journal_lag_seconds)
    }
}

/// Report the operational lags.
///
/// Read-only and cheap: three aggregate queries over indexed predicates. It is
/// safe to poll on a short interval, which is what makes it useful as a health
/// signal rather than something an operator remembers to look at.
#[utoipa::path(get, path = "/v1/internal/status", tag = "status",
    responses((status = 200, description = "Operational lag report", body = OperationalStatus)))]
pub async fn operational_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<OperationalStatus>, (StatusCode, String)> {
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

            // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    // The outbox: the oldest unrelayed event, how many are waiting, and how many
    // have exhausted the relay's retry budget. One query, because the three
    // answers come from the same scan.
    let (outbox_lag, outbox_pending, outbox_exhausted): (Option<f64>, i64, i64) = sqlx::query_as(
        "SELECT EXTRACT(EPOCH FROM (now() - MIN(created_at))), \
                    count(*), \
                    count(*) FILTER (WHERE relay_attempts >= 5) \
             FROM agent.outbox WHERE env_id = $1 AND relayed = false",
    )
    .bind(env_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    // The journal pusher is a separate loop with its own watermark, so it stalls
    // independently of the relay.
    let (journal_lag, journal_pending): (Option<f64>, i64) = sqlx::query_as(
        "SELECT EXTRACT(EPOCH FROM (now() - MIN(created_at))), count(*) \
         FROM agent.audit_journal WHERE env_id = $1 AND pushed = false",
    )
    .bind(env_id)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    // Consumer lag is not reported here: this service takes no external signal
    // stream of its own, so it has no consumer loop that could stall. Reporting a
    // zero would claim a check nobody performed, and reporting a null from a
    // table that does not exist would be a query error dressed as health.
    let consumer_lag: Option<f64> = None;

    let outbox_lag = outbox_lag.map(|v| v.round() as i64);
    let journal_lag = journal_lag.map(|v| v.round() as i64);
    let consumer_lag = consumer_lag.map(|v| v.round() as i64);

    // A lag past the threshold is the signal. A pending count is not: a burst of
    // a thousand events relayed in a second is healthy, and treating it as a
    // fault would make every busy moment look like an incident.
    let degraded = lags_are_degraded(outbox_lag, journal_lag);

    conn.commit().await.map_err(err_db)?;
    Ok(Json(OperationalStatus {
        service: "serv8:agent".to_string(),
        outbox_lag_seconds: outbox_lag,
        outbox_pending: outbox_pending as u64,
        outbox_exhausted: outbox_exhausted as u64,
        journal_lag_seconds: journal_lag,
        journal_pending: journal_pending as u64,
        consumer_lag_seconds: consumer_lag,
        // This service declares no dead-letter table: the relay's retry budget
        // and the exhausted count above are how a permanently failing event
        // shows itself, and a second store for the same thing would be a second
        // thing to inspect.
        dlq_depth: 0,
        degraded,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A report with the given lags and nothing else of interest.
    ///
    /// The `degraded` field is set from the predicate under test rather than
    /// from a literal, so the fixture cannot disagree with the code: a report
    /// whose field contradicted its own lags would be a bug the fixture hid.
    fn report(outbox_lag: Option<i64>, journal_lag: Option<i64>) -> OperationalStatus {
        OperationalStatus {
            service: "test".into(),
            outbox_lag_seconds: outbox_lag,
            outbox_pending: 0,
            outbox_exhausted: 0,
            journal_lag_seconds: journal_lag,
            journal_pending: 0,
            consumer_lag_seconds: None,
            dlq_depth: 0,
            degraded: lags_are_degraded(outbox_lag, journal_lag),
        }
    }

    #[test]
    fn a_pending_burst_is_not_a_fault() {
        // A thousand queued events relayed in a second is a burst; one event
        // queued for an hour is an outage. Only the age decides.
        let mut r = report(Some(2), Some(1));
        r.outbox_pending = 1_000;
        r.journal_pending = 500;
        assert!(!r.reports_degraded());
        assert!(!r.degraded);
    }

    #[test]
    fn an_old_single_event_is_a_fault() {
        // The same count, hours later, is the relay having stopped.
        let mut r = report(Some(WARNING_THRESHOLD_SECONDS + 1), None);
        r.outbox_pending = 1;
        assert!(r.reports_degraded());
        assert!(r.degraded);
    }

    #[test]
    fn an_empty_queue_is_healthy_and_reports_no_lag() {
        // Nothing waiting is different from zero: zero would mean the oldest
        // event has just arrived.
        let r = report(None, None);
        assert!(!r.reports_degraded());
        assert!(r.outbox_lag_seconds.is_none());
    }

    #[test]
    fn a_stalled_journal_pusher_is_visible_on_its_own() {
        // The pusher is a separate loop, so it stalls independently of the
        // relay. Reporting the two separately is what tells an operator which
        // loop to restart.
        let mut r = report(None, Some(WARNING_THRESHOLD_SECONDS + 60));
        r.journal_pending = 1;
        assert!(r.reports_degraded());
        assert!(r.outbox_lag_seconds.is_none());
    }

    #[test]
    fn the_threshold_boundary_belongs_to_the_healthy_side() {
        // A lag exactly at the threshold has not passed it. This is the one
        // boundary a reader will argue about, so it is stated once.
        assert!(!lags_are_degraded(Some(WARNING_THRESHOLD_SECONDS), None));
        assert!(lags_are_degraded(Some(WARNING_THRESHOLD_SECONDS + 1), None));
    }

    #[test]
    fn the_journal_alone_can_degrade_the_report() {
        // Either lag is sufficient; neither rescues the other.
        assert!(lags_are_degraded(None, Some(WARNING_THRESHOLD_SECONDS + 1)));
        assert!(!lags_are_degraded(
            None,
            Some(WARNING_THRESHOLD_SECONDS - 1)
        ));
    }

    #[test]
    fn a_consumer_lag_does_not_degrade_the_report() {
        // Consumer lag is reported because it is informative, but the service
        // cannot distinguish "no signals yet" from "the consumer is stuck" on
        // it alone. Degrading on it would flag every quiet environment.
        let mut r = report(None, None);
        r.consumer_lag_seconds = Some(WARNING_THRESHOLD_SECONDS * 100);
        assert!(!r.reports_degraded());
    }
}
