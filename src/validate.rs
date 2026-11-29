// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! Form-time validation for binding composition.
//!
//! The same refusals the binding write path performs, exposed as a projection so
//! an operator composing a binding sees what will be refused before submitting it.
//! See `DESIGN.md` section 4 (the form-time plane) and section 8.
//!
//! # Three refusals, all of them about authority
//!
//! An agent cannot be bound to a process with no owner, because a delegation with
//! nobody at the far end is not a delegation. A confidence threshold outside the
//! scale cannot be met or missed, and a threshold of zero would let every run
//! through while looking like a control. A risk class outside the environment's
//! declared set is a class the gate will never match, so a binding that gates it
//! gates nothing.
//!
//! Each is refused at composition time as well as at submission, and the projection
//! is a preview rather than a permission: a caller that skips it has skipped the
//! check, not the rule.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::handlers::{err_db, AppState};
use crate::store;

/// One problem a binding composition has.
#[derive(Debug, Serialize, ToSchema)]
pub struct BindingProblem {
    /// The field at fault.
    pub field: String,
    /// What is wrong.
    pub problem: String,
}

/// The body for a binding composition check.
#[derive(Debug, Deserialize, ToSchema)]
pub struct BindingCompositionBody {
    /// The process the agent would be bound to.
    pub process_id: uuid::Uuid,
    /// The confidence threshold in basis points. `None` means no threshold, which
    /// is legal but parks every run with no recorded confidence.
    pub confidence_threshold_bp: Option<i32>,
    /// The spend threshold, as a decimal string.
    pub spend_threshold: Option<String>,
    /// The risk classes the binding would gate.
    #[serde(default)]
    pub gated_risk_classes: Vec<String>,
    /// The autonomy level the binding would start at.
    pub autonomy: String,
}

/// The projection an operator reads.
#[derive(Debug, Serialize, ToSchema)]
pub struct BindingProjection {
    /// The problems found. Empty when the composition would be accepted.
    pub problems: Vec<BindingProblem>,
    /// Whether the composition may be submitted.
    pub acceptable: bool,
    /// What the binding would do, once valid.
    pub summary: Option<BindingSummary>,
}

/// What a valid binding would do.
#[derive(Debug, Serialize, ToSchema)]
pub struct BindingSummary {
    /// Whether the level permits writing at all.
    pub may_write: bool,
    /// Whether every write still needs a per-action approval.
    pub requires_gate: bool,
    /// The process owner's subject, which the composition was checked against.
    pub owner_sub: String,
}

/// The declared autonomy levels, in ladder order.
pub const AUTONOMY_LEVELS: &[&str] = &["shadow", "advise", "execute_gated", "execute_auto"];

/// The declared risk classes. A class outside this set is one the gate can never
/// see, so gating it would be a control that controls nothing.
pub const RISK_CLASSES: &[&str] = &[
    "read",
    "write",
    "financial",
    "production",
    "identity",
    "security",
];

/// Check a binding composition before it is submitted.
#[utoipa::path(post, path = "/v1/validate/binding", tag = "validation",
    request_body = BindingCompositionBody,
    responses((status = 200, description = "The projection", body = BindingProjection)),
    security(("serv8:agent:binding:read" = [])))]
pub async fn validate_binding(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<BindingCompositionBody>,
) -> Result<Json<BindingProjection>, (StatusCode, String)> {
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

    // The process and its owner, because an ownerless process is the first
    // refusal and the only one that needs the database.
    let owner = store::resolve_owner(&mut conn, env_id, body.process_id)
        .await
        .map_err(err_db)?;

    let mut problems = composition_problems(&body);
    if owner.is_none() {
        problems.insert(
            0,
            BindingProblem {
                field: "process_id".into(),
                problem: "the process has no owner; a delegation needs somebody at the far end"
                    .into(),
            },
        );
    }

    let summary = if problems.is_empty() {
        let level = if body.autonomy == "execute_gated" {
            Some((true, true))
        } else if body.autonomy == "execute_auto" {
            Some((true, false))
        } else {
            Some((false, false))
        };
        level.map(|(may_write, requires_gate)| BindingSummary {
            may_write,
            requires_gate,
            owner_sub: owner.clone().unwrap_or_default(),
        })
    } else {
        None
    };

    conn.commit().await.map_err(err_db)?;
    Ok(Json(BindingProjection {
        acceptable: problems.is_empty(),
        problems,
        summary,
    }))
}

/// The checks that need no database.
///
/// Separate from the handler so the submission path can run exactly the same
/// functions: a projection that used its own copy of the rules would eventually
/// disagree with the write path, and the disagreement would be discovered by an
/// operator whose valid composition was refused.
pub fn composition_problems(body: &BindingCompositionBody) -> Vec<BindingProblem> {
    let mut problems = Vec::new();

    if !AUTONOMY_LEVELS.contains(&body.autonomy.as_str()) {
        problems.push(BindingProblem {
            field: "autonomy".into(),
            problem: format!(
                "the ladder is {}; '{}' is not a rung",
                AUTONOMY_LEVELS.join(", "),
                body.autonomy
            ),
        });
    }

    if let Some(bp) = body.confidence_threshold_bp {
        if !(0..=10_000).contains(&bp) {
            problems.push(BindingProblem {
                field: "confidence_threshold_bp".into(),
                problem: format!("a confidence is 0 to 10000 basis points, not {bp}"),
            });
        } else if bp == 0 {
            // Zero lets every run through while looking like a control, which is
            // worse than having no threshold at all: the second is visible.
            problems.push(BindingProblem {
                field: "confidence_threshold_bp".into(),
                problem: "a threshold of zero admits every run while looking like a control;                           remove it instead"
                    .into(),
            });
        }
    }

    if let Some(raw) = body.spend_threshold.as_deref() {
        match raw.trim().parse::<f64>() {
            Ok(value) if value < 0.0 => problems.push(BindingProblem {
                field: "spend_threshold".into(),
                problem: "a spend threshold cannot be negative".into(),
            }),
            Ok(_) => {}
            Err(_) => problems.push(BindingProblem {
                field: "spend_threshold".into(),
                problem: "expected a decimal amount".into(),
            }),
        }
    }

    for class in &body.gated_risk_classes {
        if !RISK_CLASSES.contains(&class.as_str()) {
            problems.push(BindingProblem {
                field: "gated_risk_classes".into(),
                problem: format!(
                    "'{class}' is not a declared risk class, so gating it gates nothing; \
                     the classes are {}",
                    RISK_CLASSES.join(", ")
                ),
            });
        }
    }

    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> BindingCompositionBody {
        BindingCompositionBody {
            process_id: uuid::Uuid::nil(),
            confidence_threshold_bp: Some(8_000),
            spend_threshold: Some("1000.00".into()),
            gated_risk_classes: vec!["production".into()],
            autonomy: "execute_gated".into(),
        }
    }

    #[test]
    fn a_well_formed_composition_has_no_problems() {
        assert!(composition_problems(&body()).is_empty());
    }

    #[test]
    fn an_unknown_autonomy_level_is_refused() {
        // A rung that is not on the ladder cannot be climbed to or from, and the
        // promotion path would refuse every step involving it.
        let mut broken = body();
        broken.autonomy = "automatic".into();
        let problems = composition_problems(&broken);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].problem.contains("automatic"));
    }

    #[test]
    fn a_confidence_outside_the_scale_is_refused() {
        for bp in [-1, 10_001] {
            let mut broken = body();
            broken.confidence_threshold_bp = Some(bp);
            assert_eq!(composition_problems(&broken).len(), 1, "bp {bp}");
        }
    }

    #[test]
    fn a_confidence_of_zero_is_refused_as_a_control_that_controls_nothing() {
        // Zero admits every run while looking like a threshold, which is worse
        // than having none: an absent threshold is visible.
        let mut broken = body();
        broken.confidence_threshold_bp = Some(0);
        let problems = composition_problems(&broken);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].problem.contains("remove it instead"));
    }

    #[test]
    fn the_boundaries_of_the_confidence_scale_are_accepted() {
        // One basis point is the tightest threshold that still admits something,
        // and ten thousand is certainty.
        for bp in [1, 10_000] {
            let mut edge = body();
            edge.confidence_threshold_bp = Some(bp);
            assert!(
                composition_problems(&edge).is_empty(),
                "bp {bp} must be accepted"
            );
        }
    }

    #[test]
    fn a_risk_class_the_gate_cannot_see_is_refused() {
        // Gating an undeclared class is a control that controls nothing, and the
        // operator would believe they had covered it.
        let mut broken = body();
        broken.gated_risk_classes = vec!["catastrophic".into()];
        let problems = composition_problems(&broken);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].problem.contains("catastrophic"));
    }

    #[test]
    fn a_negative_spend_threshold_is_refused() {
        let mut broken = body();
        broken.spend_threshold = Some("-1.00".into());
        assert_eq!(composition_problems(&broken).len(), 1);
    }

    #[test]
    fn a_malformed_spend_threshold_is_refused() {
        let mut broken = body();
        broken.spend_threshold = Some("about a thousand".into());
        assert_eq!(composition_problems(&broken).len(), 1);
    }

    #[test]
    fn no_threshold_and_no_gated_class_is_a_valid_composition() {
        // A binding with nothing declared is legitimate: it parks every run with
        // no recorded confidence, which is the documented restrictive default.
        let plain = BindingCompositionBody {
            process_id: uuid::Uuid::nil(),
            confidence_threshold_bp: None,
            spend_threshold: None,
            gated_risk_classes: vec![],
            autonomy: "shadow".into(),
        };
        assert!(composition_problems(&plain).is_empty());
    }
}
