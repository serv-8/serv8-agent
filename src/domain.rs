// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! The gate decision order, as pure functions.
//!
//! This module is the vertical's most security-sensitive logic, so it lives
//! apart from the storage layer and is proved by unit tests rather than by an
//! integration run. The order is fixed and total: every input combination
//! produces exactly one verdict, and the only inputs that produce `allow` are
//! the ones that passed every bound.
//!
//! See `DESIGN.md` section 2 ("Gate evaluation") and section 8 invariant 9:
//! a missing binding, a missing owner, or a missing confidence resolves to deny
//! or park, never to allow.

use serv8::agent::contracts::{
    AutonomyLevel, BindingResolution, BindingState, DenyReason, GateVerdict, ParkReason, RiskClass,
};

/// The facts an evaluation needs beyond the binding itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateInputs {
    /// The risk class the owning service assigned to the action.
    pub risk_class: RiskClass,
    /// The run's recorded confidence in basis points. `None` parks.
    pub confidence_bp: Option<u16>,
    /// The spend the action commits, in minor units of the environment's
    /// currency. `None` where the action commits nothing.
    pub spend_minor: Option<i64>,
}

/// The outcome of the pure evaluation, before it is recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The action may proceed.
    Allow,
    /// The action must wait for a recorded human decision.
    Park(ParkReason),
    /// The action is refused.
    Deny(DenyReason),
}

impl Decision {
    /// Convert to the wire verdict. A park needs the ledger row it produced,
    /// so this takes the decision id.
    pub fn to_verdict(&self, gate_decision_id: uuid::Uuid) -> GateVerdict {
        match self {
            Self::Allow => GateVerdict::Allow,
            Self::Park(reason) => GateVerdict::park(*reason, gate_decision_id),
            Self::Deny(reason) => GateVerdict::Deny { reason: *reason },
        }
    }
}

/// Evaluate a gate.
///
/// The order is load-bearing and must not be rearranged:
///
/// 1. A suspended binding denies. A suspended agent does not negotiate.
/// 2. An autonomy level below `execute_gated` denies: shadow and advise hold
///    read scopes only, so a write reaching this point is a capability defect.
/// 3. A missing confidence score parks. Omission never earns access.
/// 4. A confidence score below the binding's threshold parks.
/// 5. A committed spend above the binding's threshold parks.
/// 6. A risk class in the binding's gated set parks.
/// 7. Otherwise the action is allowed.
///
/// # Panics
///
/// Never in practice. The spend threshold is parsed with a saturating
/// conversion, so a malformed stored value is treated as the most restrictive
/// interpretation rather than as an allow.
pub fn evaluate(binding: &BindingResolution, inputs: &GateInputs) -> Decision {
    if binding.state == BindingState::Suspended {
        return Decision::Deny(DenyReason::Suspended);
    }
    if !binding.autonomy.may_write() {
        return Decision::Deny(DenyReason::AutonomyTooLow);
    }

    // Confidence. Absence parks; presence is compared against the threshold.
    // A binding with no threshold still parks on absence, because the platform
    // is expected to supply a score and its absence means the run could not
    // justify itself.
    let confidence = match inputs.confidence_bp {
        Some(bp) => bp,
        None => return Decision::Park(ParkReason::Confidence),
    };
    if let Some(threshold) = binding.confidence_threshold_bp {
        if confidence < threshold {
            return Decision::Park(ParkReason::Confidence);
        }
    }

    // Spend. Compared strictly: spending exactly the threshold is permitted,
    // because the threshold is declared as "the most this may commit".
    if let (Some(spend), Some(threshold)) = (inputs.spend_minor, spend_threshold_minor(binding)) {
        if spend > threshold {
            return Decision::Park(ParkReason::Spend);
        }
    }

    // Risk class. A class in the gated set always parks regardless of every
    // other value, because the risk itself is the reason for the human.
    if binding
        .gated_risk_classes
        .iter()
        .any(|c| c == &inputs.risk_class)
    {
        return Decision::Park(ParkReason::RiskClass);
    }

    Decision::Allow
}

/// Parse the binding's stored spend threshold into minor units.
///
/// A stored value that does not parse is treated as `Some(0)`, which parks
/// every non-zero spend rather than permitting it. That is the fail-closed
/// reading of a corrupt threshold.
fn spend_threshold_minor(binding: &BindingResolution) -> Option<i64> {
    let raw = binding.spend_threshold.as_deref()?;
    match raw.trim().parse::<f64>() {
        Ok(v) if v.is_finite() && v >= 0.0 => Some((v * 100.0).round() as i64),
        Ok(_) => Some(0),
        // A threshold that cannot be read is the most restrictive threshold.
        Err(_) => Some(0),
    }
}

/// Whether an autonomy move is a legal single step.
///
/// Promotion moves exactly one level up and requires evidence. Demotion may
/// move any number of levels down and requires nothing.
pub fn autonomy_transition_is_legal(
    from: AutonomyLevel,
    to: AutonomyLevel,
    evidence_ref: Option<&str>,
) -> Result<(), TransitionError> {
    if to == from {
        return Err(TransitionError::NoChange);
    }
    if to > from {
        if from.next_up() != Some(to) {
            return Err(TransitionError::SkippedLevel);
        }
        if evidence_ref.map(|e| e.trim().is_empty()).unwrap_or(true) {
            return Err(TransitionError::EvidenceRequired);
        }
        return Ok(());
    }
    Ok(())
}

/// Why an autonomy move was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionError {
    /// The requested level equals the current one.
    NoChange,
    /// Promotion tried to move more than one level.
    SkippedLevel,
    /// Promotion carried no evidence.
    EvidenceRequired,
}

impl TransitionError {
    /// The stable wire code for this refusal.
    pub fn code(self) -> &'static str {
        match self {
            Self::NoChange => "no_change",
            Self::SkippedLevel => "skipped_level",
            Self::EvidenceRequired => "evidence_required",
        }
    }
}

/// The fourteen process codes the enrollment path requires to be present before
/// any binding may be enabled.
pub const REQUIRED_PROCESS_CODES: [&str; 14] = [
    "SPM", "SLM", "SRM", "SACM", "CAPM", "CRM", "SUPP", "ISRM", "PM", "CONFM", "CHM", "REL", "ISM",
    "CSI",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(autonomy: AutonomyLevel, gated: Vec<RiskClass>) -> BindingResolution {
        BindingResolution {
            process_code: "ISRM".into(),
            owner_sub: "user-1".into(),
            autonomy,
            state: BindingState::Enabled,
            gated_risk_classes: gated,
            confidence_threshold_bp: Some(8_000),
            spend_threshold: Some("1000.00".into()),
        }
    }

    fn inputs(risk: RiskClass) -> GateInputs {
        GateInputs {
            risk_class: risk,
            confidence_bp: Some(9_000),
            spend_minor: None,
        }
    }

    #[test]
    fn shadow_and_advise_are_denied_a_write() {
        for level in [AutonomyLevel::Shadow, AutonomyLevel::Advise] {
            assert_eq!(
                evaluate(&binding(level, vec![]), &inputs(RiskClass::Read)),
                Decision::Deny(DenyReason::AutonomyTooLow)
            );
        }
    }

    #[test]
    fn suspended_denies_before_any_other_check() {
        let mut b = binding(AutonomyLevel::ExecuteAuto, vec![RiskClass::Write]);
        b.state = BindingState::Suspended;
        assert_eq!(
            evaluate(&b, &inputs(RiskClass::Write)),
            Decision::Deny(DenyReason::Suspended)
        );
    }

    #[test]
    fn missing_confidence_parks() {
        let mut i = inputs(RiskClass::Write);
        i.confidence_bp = None;
        assert_eq!(
            evaluate(&binding(AutonomyLevel::ExecuteAuto, vec![]), &i),
            Decision::Park(ParkReason::Confidence)
        );
    }

    #[test]
    fn confidence_below_the_threshold_parks() {
        let mut i = inputs(RiskClass::Write);
        i.confidence_bp = Some(7_999);
        assert_eq!(
            evaluate(&binding(AutonomyLevel::ExecuteAuto, vec![]), &i),
            Decision::Park(ParkReason::Confidence)
        );
    }

    #[test]
    fn confidence_at_the_threshold_is_permitted() {
        let mut i = inputs(RiskClass::Write);
        i.confidence_bp = Some(8_000);
        assert_eq!(
            evaluate(&binding(AutonomyLevel::ExecuteAuto, vec![]), &i),
            Decision::Allow
        );
    }

    #[test]
    fn spend_above_the_threshold_parks_and_at_the_threshold_is_permitted() {
        let b = binding(AutonomyLevel::ExecuteAuto, vec![]);
        let mut i = inputs(RiskClass::Write);
        i.spend_minor = Some(100_001);
        assert_eq!(evaluate(&b, &i), Decision::Park(ParkReason::Spend));
        i.spend_minor = Some(100_000);
        assert_eq!(evaluate(&b, &i), Decision::Allow);
    }

    #[test]
    fn a_corrupt_spend_threshold_parks_any_spend() {
        let mut b = binding(AutonomyLevel::ExecuteAuto, vec![]);
        b.spend_threshold = Some("not a number".into());
        let mut i = inputs(RiskClass::Write);
        i.spend_minor = Some(1);
        assert_eq!(evaluate(&b, &i), Decision::Park(ParkReason::Spend));
    }

    #[test]
    fn a_gated_risk_class_parks_even_with_high_confidence() {
        let b = binding(AutonomyLevel::ExecuteAuto, vec![RiskClass::Production]);
        assert_eq!(
            evaluate(&b, &inputs(RiskClass::Production)),
            Decision::Park(ParkReason::RiskClass)
        );
    }

    #[test]
    fn gated_action_writes_are_permitted_within_every_bound() {
        assert_eq!(
            evaluate(
                &binding(AutonomyLevel::ExecuteGated, vec![RiskClass::Identity]),
                &inputs(RiskClass::Write)
            ),
            Decision::Allow
        );
    }

    #[test]
    fn promotion_is_one_step_and_needs_evidence() {
        assert_eq!(
            autonomy_transition_is_legal(
                AutonomyLevel::Shadow,
                AutonomyLevel::ExecuteGated,
                Some("ticket-1")
            ),
            Err(TransitionError::SkippedLevel)
        );
        assert_eq!(
            autonomy_transition_is_legal(AutonomyLevel::Shadow, AutonomyLevel::Advise, None),
            Err(TransitionError::EvidenceRequired)
        );
        assert_eq!(
            autonomy_transition_is_legal(
                AutonomyLevel::Shadow,
                AutonomyLevel::Advise,
                Some("evidence-1")
            ),
            Ok(())
        );
    }

    #[test]
    fn demotion_is_unrestricted_and_needs_no_evidence() {
        assert_eq!(
            autonomy_transition_is_legal(AutonomyLevel::ExecuteAuto, AutonomyLevel::Shadow, None),
            Ok(())
        );
    }

    #[test]
    fn same_level_is_not_a_transition() {
        assert_eq!(
            autonomy_transition_is_legal(AutonomyLevel::Advise, AutonomyLevel::Advise, Some("x")),
            Err(TransitionError::NoChange)
        );
    }

    #[test]
    fn every_deny_and_park_blocks_the_write() {
        for decision in [
            Decision::Park(ParkReason::Confidence),
            Decision::Deny(DenyReason::NoOwner),
        ] {
            assert!(decision.to_verdict(uuid::Uuid::nil()).blocks_write());
        }
    }
}
