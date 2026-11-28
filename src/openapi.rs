// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI document for Serv8:Agent.

use utoipa::OpenApi;

/// The assembled OpenAPI document.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Serv8:Agent",
        description = "Governance for the serv8 vertical: the fourteen process \
                       owners, the agent bindings and their autonomy ladder, \
                       and the gate ledger every domain service consults.",
        license(name = "Apache-2.0")
    ),
    paths(
        crate::handlers::health,
        crate::status::operational_status,
        crate::admin::render_page,
        crate::handlers::list_processes,
        crate::handlers::create_process,
        crate::handlers::list_owners,
        crate::handlers::set_owner,
        crate::handlers::list_bindings,
        crate::handlers::create_binding,
        crate::handlers::promote_binding,
        crate::handlers::demote_binding,
        crate::handlers::suspend_binding,
        crate::handlers::resolve_binding,
        crate::handlers::evaluate_gate,
        crate::handlers::list_gate_decisions,
        crate::validate::validate_binding,
        crate::notify::correlation_trail,
        crate::notify::owner_coverage,
        crate::notify::coverage_fan_out,
        crate::notify::list_parked,
        crate::notify::parked_summary,
        crate::notify::check_owner_validity,
        crate::handlers::claim_gate,
        crate::handlers::delegate_gate,
        crate::handlers::suspend_gate,
        crate::handlers::decide_gate
    ),
    components(schemas(
        crate::status::OperationalStatus,
        crate::validate::BindingCompositionBody,
        crate::validate::BindingProjection,
        crate::validate::BindingProblem,
        crate::validate::BindingSummary,
        crate::notify::CorrelationTrail,
        crate::notify::CorrelationEntry,
        crate::notify::FanOutBody,
        crate::notify::FanOutReport,
        crate::notify::EnvironmentCoverage,
        crate::notify::CoverageRow,
        crate::notify::CoverageReport,
        crate::notify::ParkedGate,
        crate::notify::ParkedSummary,
        crate::notify::OwnerGap,
        crate::notify::OwnerValidityResult,
        crate::handlers::ProcessView,
        crate::handlers::BindingView,
        crate::handlers::SetOwnerRequest,
        crate::handlers::CreateBindingRequest,
        crate::handlers::TransitionRequest,
        crate::handlers::CreateProcessRequest,
        crate::handlers::ClaimRequest,
        crate::handlers::DelegateRequest,
        crate::handlers::SuspendGateRequest,
        crate::handlers::DecideRequest,
        crate::handlers::GateRequestBody,
        crate::handlers::GateVerdictBody,
    )),
    tags(
        (name = "health", description = "Liveness"),
        (name = "status", description = "Operational lags"),
        (name = "processes", description = "Process ownership"),
        (name = "bindings", description = "Agent bindings and the autonomy ladder"),
        (name = "gate", description = "Gate evaluation and the decision ledger"),
    )
)]
pub struct AgentOpenApi;

/// Serialize the OpenAPI document for the registration dump.
///
/// Returns `Value::Null` rather than panicking: this runs inside the CLI's
/// `--print-registration` path, where a panic would surface as an opaque process
/// crash instead of a diagnosable error.
pub fn dump() -> serde_json::Value {
    use utoipa::OpenApi as _;
    serde_json::to_value(AgentOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
}
