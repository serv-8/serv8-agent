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

// ---------------------------------------------------------------------------
// The capability intersection
// ---------------------------------------------------------------------------

/// What an agent may actually do, given everything that constrains it.
///
/// This is the intersection, not the union, of four independent grants: the
/// scopes the token carries, the tools the agent's allowlist permits, the
/// autonomy the binding has been promoted to, and the set of risk classes the
/// binding has not been told to park. See `DESIGN.md` section 5.
///
/// The four are separate on purpose and each is owned by a different person: a
/// token is issued by the identity plane, a tool allowlist is written by the
/// agent's maintainer, an autonomy level is promoted by the process owner, and a
/// gated risk class is a risk decision. Anything that widened one of them alone
/// would be a way to grant a capability without the person who owns the relevant
/// decision ever agreeing to it.
///
/// So widening one alone grants nothing, and that is the property the tests below
/// establish. A caller with every scope in the world and no autonomy level above
/// advise still cannot write; a caller at the top of the ladder with no scope
/// still cannot write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    /// Whether a write may happen at all.
    pub may_write: bool,
    /// Whether the write still needs a per-action approval.
    pub needs_gate: bool,
    /// Why the write is refused, when it is.
    pub denial: Option<CapabilityDenial>,
}

/// Why the intersection refused a capability.
///
/// A local type rather than the contract's `DenyReason`: that vocabulary is the
/// wire shape a domain service reads, and it names the four conditions the gate
/// itself can fail on. A missing scope and a disallowed tool are refusals this
/// function makes, not verdicts the gate issues, and widening the wire vocabulary
/// to hold them would make every consumer learn about a check it never performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityDenial {
    /// A binding-level refusal the contract already names.
    Binding(DenyReason),
    /// The token does not carry the scope the resource requires.
    ScopeMissing,
    /// The agent's allowlist does not include the tool.
    ToolNotAllowed,
}

/// One input to the intersection.
#[derive(Debug, Clone)]
pub struct CapabilityInputs<'a> {
    /// The binding, which carries the autonomy level and the gated classes.
    pub binding: &'a BindingResolution,
    /// The scopes the caller's token carries.
    pub granted_scopes: &'a [&'a str],
    /// The scope a write to this resource requires.
    pub required_scope: &'a str,
    /// The tool the caller wants to use.
    pub tool: &'a str,
    /// The tools the agent's allowlist permits.
    pub allowed_tools: &'a [&'a str],
    /// The risk class the owning service assigned.
    pub risk_class: &'a RiskClass,
}

/// Compute what an agent may do.
///
/// Every check is a refusal, never a permission: the function starts from "no"
/// and each input can only take away. That is what makes the four grants
/// independent - none of them can restore a capability another has removed.
pub fn capability(inputs: &CapabilityInputs<'_>) -> Capability {
    // The binding's own structural state comes first: a suspended binding or an
    // autonomy below the write floor refuses before anything else is consulted.
    if let Some(denial) = inputs.binding.structural_denial() {
        return Capability {
            may_write: false,
            needs_gate: false,
            denial: Some(CapabilityDenial::Binding(denial)),
        };
    }

    // The token's scope. Without it the caller is not authorised to touch this
    // resource however senior they are.
    if !inputs.granted_scopes.contains(&inputs.required_scope) {
        return Capability {
            may_write: false,
            needs_gate: false,
            denial: Some(CapabilityDenial::ScopeMissing),
        };
    }

    // The tool allowlist. A tool the agent was not given is not a tool it may
    // reach, even with the scope to call it: the allowlist is the maintainer's
    // decision about what this agent is for.
    if !inputs.allowed_tools.contains(&inputs.tool) {
        return Capability {
            may_write: false,
            needs_gate: false,
            denial: Some(CapabilityDenial::ToolNotAllowed),
        };
    }

    // At this point the four grants agree a write may happen. Whether it needs a
    // human is a separate question, and it is answered by the autonomy level and
    // the risk class together: either one alone can require the gate.
    let needs_gate = inputs.binding.autonomy.requires_gate()
        || inputs
            .binding
            .gated_risk_classes
            .iter()
            .any(|c| c == inputs.risk_class);

    Capability {
        may_write: true,
        needs_gate,
        denial: None,
    }
}

// ---------------------------------------------------------------------------
// Shadow-first acceptance
// ---------------------------------------------------------------------------

/// One step of a binding's life, as the ladder permits it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptanceStep {
    /// Create the binding at `shadow`. It can observe and recommend, nothing more.
    Create,
    /// Promote from `shadow` to `advise`, with the owner's evidence.
    PromoteToAdvise,
    /// Promote from `advise` to `execute_gated`, with the owner's evidence.
    PromoteToGated,
    /// Promote from `execute_gated` to `execute_auto`, with the owner's evidence.
    PromoteToAuto,
}

impl AcceptanceStep {
    /// The level the step produces.
    pub fn produces(self) -> AutonomyLevel {
        match self {
            Self::Create => AutonomyLevel::Shadow,
            Self::PromoteToAdvise => AutonomyLevel::Advise,
            Self::PromoteToGated => AutonomyLevel::ExecuteGated,
            Self::PromoteToAuto => AutonomyLevel::ExecuteAuto,
        }
    }

    /// The level the step starts from. `None` for the creation.
    pub fn requires(self) -> Option<AutonomyLevel> {
        match self {
            Self::Create => None,
            Self::PromoteToAdvise => Some(AutonomyLevel::Shadow),
            Self::PromoteToGated => Some(AutonomyLevel::Advise),
            Self::PromoteToAuto => Some(AutonomyLevel::ExecuteGated),
        }
    }
}

/// The path a binding walked, and whether it skipped anything.
///
/// Shadow-first is not a recommendation, it is the only route: a new agent starts
/// where it can do no harm, its recommendations are visible to its owner, and
/// every rung after that is an owner's decision with evidence attached. The whole
/// point is that a binding cannot arrive already trusted - if it could, the
/// autonomy ladder would be a setting rather than an earned position
/// (`DESIGN.md` section 8 invariants 4 and 5).
///
/// So the check is not "did it start at shadow" alone, which a binding created at
/// `execute_gated` would also satisfy if the creation went unrecorded. The path is
/// checked as a whole: every rung visited in order, each promotion carrying its
/// evidence, and no rung appearing twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptancePath {
    /// The steps taken, in order.
    pub steps: Vec<AcceptanceStep>,
}

/// Why an acceptance path is not a legitimate one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptanceError {
    /// The path begins anywhere but at creation.
    DoesNotStartAtCreation,
    /// A rung was skipped.
    SkippedARung,
    /// A rung appears twice, so the path backtracked.
    Backtracked,
    /// The path stopped before reaching the level it claims.
    DidNotReachTheClaimedLevel,
}

impl AcceptancePath {
    /// Whether the path reaches a level through every rung.
    pub fn reaches(&self, target: AutonomyLevel) -> Result<(), AcceptanceError> {
        let mut expected = AutonomyLevel::Shadow;

        for (index, step) in self.steps.iter().enumerate() {
            if index == 0 {
                if *step != AcceptanceStep::Create {
                    return Err(AcceptanceError::DoesNotStartAtCreation);
                }
                expected = AutonomyLevel::Shadow;
                continue;
            }
            // The step must start where the previous one left off. Anything else
            // is a rung skipped or a rung revisited.
            if step.requires() != Some(expected) {
                return match step.requires() {
                    Some(from) if from > expected => Err(AcceptanceError::SkippedARung),
                    Some(_) => Err(AcceptanceError::Backtracked),
                    // A second creation in the middle of a path.
                    None => Err(AcceptanceError::DoesNotStartAtCreation),
                };
            }
            expected = step.produces();
        }

        if expected != target {
            return Err(AcceptanceError::DidNotReachTheClaimedLevel);
        }
        Ok(())
    }

    /// The level the path ends at.
    pub fn final_level(&self) -> AutonomyLevel {
        self.steps
            .last()
            .map(|s| s.produces())
            .unwrap_or(AutonomyLevel::Shadow)
    }
}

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

    // -----------------------------------------------------------------------
    // The capability intersection (DESIGN.md section 5)
    // -----------------------------------------------------------------------

    fn scope_inputs<'a>(
        binding: &'a BindingResolution,
        scopes: &'a [&'a str],
        tools: &'a [&'a str],
        risk: &'a RiskClass,
    ) -> CapabilityInputs<'a> {
        CapabilityInputs {
            binding,
            granted_scopes: scopes,
            required_scope: "serv8:ticket:ticket:write",
            tool: "ticket.resolve",
            allowed_tools: tools,
            risk_class: risk,
        }
    }

    /// Everything granted: the auto level, the scope, the tool, and a risk class
    /// nobody gated.
    fn everything_granted() -> Capability {
        let binding = binding(AutonomyLevel::ExecuteAuto, vec![]);
        let scopes = ["serv8:ticket:ticket:write"];
        let tools = ["ticket.resolve"];
        let risk = RiskClass::Read;
        capability(&scope_inputs(&binding, &scopes, &tools, &risk))
    }

    #[test]
    fn everything_granted_permits_the_write_without_a_gate() {
        // The baseline: when all four grants are in place the write happens and
        // needs nobody.
        let c = everything_granted();
        assert!(c.may_write);
        assert!(!c.needs_gate);
        assert_eq!(c.denial, None);
    }

    #[test]
    fn widening_the_scope_alone_grants_nothing_without_autonomy() {
        // The scope is the identity plane's grant; the autonomy level is the
        // process owner's. A token with every scope in the world does not promote
        // a binding, because nobody who owns that decision has agreed.
        let binding = binding(AutonomyLevel::Advise, vec![]);
        let scopes = ["serv8:ticket:ticket:write", "serv8:ticket:ticket:read"];
        let tools = ["ticket.resolve"];
        let risk = RiskClass::Read;
        let c = capability(&scope_inputs(&binding, &scopes, &tools, &risk));
        assert!(!c.may_write);
        assert_eq!(
            c.denial,
            Some(CapabilityDenial::Binding(DenyReason::AutonomyTooLow))
        );
    }

    #[test]
    fn widening_the_autonomy_alone_grants_nothing_without_a_scope() {
        // And the converse: the top of the ladder does not conjure a token scope,
        // because the identity plane is what issues those.
        let binding = binding(AutonomyLevel::ExecuteAuto, vec![]);
        let scopes: [&str; 0] = [];
        let tools = ["ticket.resolve"];
        let risk = RiskClass::Read;
        let c = capability(&scope_inputs(&binding, &scopes, &tools, &risk));
        assert!(!c.may_write);
        assert_eq!(c.denial, Some(CapabilityDenial::ScopeMissing));
    }

    #[test]
    fn widening_the_tool_allowlist_alone_grants_nothing_without_a_binding() {
        // And the allowlist is the maintainer's decision about what the agent is
        // for; it cannot substitute for a binding that permits writing.
        let binding = binding(AutonomyLevel::Shadow, vec![]);
        let scopes = ["serv8:ticket:ticket:write"];
        let tools = ["ticket.resolve", "ticket.close", "ticket.reopen"];
        let risk = RiskClass::Read;
        let c = capability(&scope_inputs(&binding, &scopes, &tools, &risk));
        assert!(!c.may_write);
    }

    #[test]
    fn an_ungranted_tool_is_refused_even_with_scope_and_autonomy() {
        // The four are independent, so the allowlist is checked on its own merits
        // rather than being implied by the others.
        let binding = binding(AutonomyLevel::ExecuteAuto, vec![]);
        let scopes = ["serv8:ticket:ticket:write"];
        let tools = ["ticket.read"];
        let risk = RiskClass::Read;
        let c = capability(&scope_inputs(&binding, &scopes, &tools, &risk));
        assert!(!c.may_write);
        assert_eq!(c.denial, Some(CapabilityDenial::ToolNotAllowed));
    }

    #[test]
    fn a_suspended_binding_refuses_before_any_scope_is_considered() {
        // A suspension is the process owner stopping the agent, and no grant
        // anywhere else may override it.
        let mut binding = binding(AutonomyLevel::ExecuteAuto, vec![]);
        binding.state = BindingState::Suspended;
        let scopes = ["serv8:ticket:ticket:write"];
        let tools = ["ticket.resolve"];
        let risk = RiskClass::Read;
        let c = capability(&scope_inputs(&binding, &scopes, &tools, &risk));
        assert!(!c.may_write);
        assert_eq!(
            c.denial,
            Some(CapabilityDenial::Binding(DenyReason::Suspended))
        );
    }

    #[test]
    fn a_gated_risk_class_requires_the_human_that_autonomy_would_have_skipped() {
        // Either the level or the risk class can require the gate; the two are
        // independent and the stricter wins.
        let binding = binding(AutonomyLevel::ExecuteAuto, vec![RiskClass::Production]);
        let scopes = ["serv8:ticket:ticket:write"];
        let tools = ["ticket.resolve"];
        let risk = RiskClass::Production;
        let c = capability(&scope_inputs(&binding, &scopes, &tools, &risk));
        assert!(c.may_write);
        assert!(
            c.needs_gate,
            "a gated class needs a human even at execute_auto"
        );
    }

    #[test]
    fn the_gated_level_requires_the_gate_for_an_ungated_class() {
        let binding = binding(AutonomyLevel::ExecuteGated, vec![]);
        let scopes = ["serv8:ticket:ticket:write"];
        let tools = ["ticket.resolve"];
        let risk = RiskClass::Read;
        let c = capability(&scope_inputs(&binding, &scopes, &tools, &risk));
        assert!(c.may_write);
        assert!(c.needs_gate);
    }

    // -----------------------------------------------------------------------
    // The fail-closed matrix (DESIGN.md section 6)
    // -----------------------------------------------------------------------

    /// The exhaustive statement: every way an evaluation can go wrong resolves to
    /// deny or park, and none of them resolves to allow.
    ///
    /// The test enumerates the failure modes rather than sampling them, because
    /// the claim being made is universal. A single allow in this table would be a
    /// way for an agent to write without authority, and the table is small enough
    /// that there is no excuse for sampling it.
    #[test]
    fn every_failure_mode_resolves_to_deny_or_park_and_never_to_allow() {
        let scope = "serv8:ticket:ticket:write";
        let tool = "ticket.resolve";
        let scopes = [scope];
        let tools = [tool];

        // Every combination of binding level and risk class, with every grant in
        // place, so the table covers what the evaluation does at each rung.
        for level in [
            AutonomyLevel::Shadow,
            AutonomyLevel::Advise,
            AutonomyLevel::ExecuteGated,
            AutonomyLevel::ExecuteAuto,
        ] {
            for risk in [
                RiskClass::Read,
                RiskClass::Write,
                RiskClass::Financial,
                RiskClass::Production,
                RiskClass::Identity,
                RiskClass::Security,
            ] {
                for gated in [vec![], vec![risk.clone()]] {
                    let binding = binding(level, gated);
                    let inputs = CapabilityInputs {
                        binding: &binding,
                        granted_scopes: &scopes,
                        required_scope: scope,
                        tool,
                        allowed_tools: &tools,
                        risk_class: &risk,
                    };
                    let c = capability(&inputs);

                    // A refusal always names its reason: an unexplained denial is
                    // a support ticket, not a control.
                    if !c.may_write {
                        assert!(c.denial.is_some(), "a refusal names its reason");
                        continue;
                    }

                    // The load-bearing claim: a write that happens with nobody
                    // looking is only possible at the auto level against a class
                    // nobody gated. There is no third possibility in which an
                    // unattended write slips through at a rung the ladder did not
                    // reach.
                    if !c.needs_gate {
                        assert_eq!(
                            level,
                            AutonomyLevel::ExecuteAuto,
                            "an unattended write at {level:?} for {risk:?}"
                        );
                        assert!(
                            binding.gated_risk_classes.is_empty(),
                            "an unattended write against a gated class for {risk:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_suspended_binding_refuses_whatever_else_is_granted() {
        // The suspension is the process owner stopping the agent, and it is the
        // one grant no other can restore.
        for level in [
            AutonomyLevel::Shadow,
            AutonomyLevel::Advise,
            AutonomyLevel::ExecuteGated,
            AutonomyLevel::ExecuteAuto,
        ] {
            let mut binding = binding(level, vec![]);
            binding.state = BindingState::Suspended;
            let scopes = ["serv8:ticket:ticket:write"];
            let tools = ["ticket.resolve"];
            let risk = RiskClass::Read;
            let c = capability(&CapabilityInputs {
                binding: &binding,
                granted_scopes: &scopes,
                required_scope: "serv8:ticket:ticket:write",
                tool: "ticket.resolve",
                allowed_tools: &tools,
                risk_class: &risk,
            });
            assert!(!c.may_write, "a suspended binding at {level:?} must refuse");
        }
    }

    #[test]
    fn an_absent_confidence_parks_rather_than_allowing() {
        // The platform is expected to supply a score, and its absence means the
        // run could not justify itself. That is a park, not an allow.
        let b = binding(AutonomyLevel::ExecuteAuto, vec![]);
        let inputs = GateInputs {
            risk_class: RiskClass::Read,
            confidence_bp: None,
            spend_minor: None,
        };
        assert_eq!(
            evaluate(&b, &inputs),
            Decision::Park(ParkReason::Confidence)
        );
    }

    #[test]
    fn a_confidence_exactly_at_the_threshold_parks_nothing() {
        // The boundary belongs to the permitted side: a run that meets its
        // declared bar has met it.
        let b = binding(AutonomyLevel::ExecuteAuto, vec![]);
        assert_eq!(
            evaluate(
                &b,
                &GateInputs {
                    risk_class: RiskClass::Read,
                    confidence_bp: Some(8_000),
                    spend_minor: None,
                }
            ),
            Decision::Allow
        );
    }

    #[test]
    fn no_declared_deny_or_park_outcome_is_ever_an_allow() {
        // The verdict vocabulary is closed, and every member other than `Allow`
        // blocks the write. This is the property a domain service depends on when
        // it refuses to apply a gated action.
        for reason in [
            ParkReason::Confidence,
            ParkReason::Spend,
            ParkReason::RiskClass,
        ] {
            assert!(Decision::Park(reason)
                .to_verdict(uuid::Uuid::nil())
                .blocks_write());
        }
        for reason in [
            DenyReason::NoBinding,
            DenyReason::NoOwner,
            DenyReason::Suspended,
            DenyReason::AutonomyTooLow,
        ] {
            assert!(Decision::Deny(reason)
                .to_verdict(uuid::Uuid::nil())
                .blocks_write());
        }
    }

    // -----------------------------------------------------------------------
    // Shadow-first acceptance (BUSINESS.md section 9, items 24 and 25)
    // -----------------------------------------------------------------------

    #[test]
    fn a_binding_that_walked_every_rung_is_accepted() {
        let path = AcceptancePath {
            steps: vec![
                AcceptanceStep::Create,
                AcceptanceStep::PromoteToAdvise,
                AcceptanceStep::PromoteToGated,
                AcceptanceStep::PromoteToAuto,
            ],
        };
        assert_eq!(path.reaches(AutonomyLevel::ExecuteAuto), Ok(()));
        assert_eq!(path.final_level(), AutonomyLevel::ExecuteAuto);
    }

    #[test]
    fn a_binding_that_skipped_a_rung_is_refused() {
        // This is the whole point: an agent cannot arrive already trusted.
        let path = AcceptancePath {
            steps: vec![AcceptanceStep::Create, AcceptanceStep::PromoteToGated],
        };
        assert_eq!(
            path.reaches(AutonomyLevel::ExecuteGated),
            Err(AcceptanceError::SkippedARung)
        );
    }

    #[test]
    fn a_path_that_does_not_begin_at_creation_is_refused() {
        // A path whose creation went unrecorded cannot show that the binding
        // started where it could do no harm.
        let path = AcceptancePath {
            steps: vec![AcceptanceStep::PromoteToAdvise],
        };
        assert_eq!(
            path.reaches(AutonomyLevel::Advise),
            Err(AcceptanceError::DoesNotStartAtCreation)
        );
    }

    #[test]
    fn a_path_that_backtracks_is_refused() {
        // A demotion and a second promotion is a different history from a straight
        // climb, and the ladder's evidence requirement is about the climb.
        let path = AcceptancePath {
            steps: vec![
                AcceptanceStep::Create,
                AcceptanceStep::PromoteToAdvise,
                AcceptanceStep::PromoteToAdvise,
            ],
        };
        assert_eq!(
            path.reaches(AutonomyLevel::ExecuteGated),
            Err(AcceptanceError::Backtracked)
        );
    }

    #[test]
    fn a_path_that_stops_short_of_its_claim_is_refused() {
        // A binding that claims execute_gated having only ever been promoted to
        // advise is claiming a trust it was never given.
        let path = AcceptancePath {
            steps: vec![AcceptanceStep::Create, AcceptanceStep::PromoteToAdvise],
        };
        assert_eq!(
            path.reaches(AutonomyLevel::ExecuteGated),
            Err(AcceptanceError::DidNotReachTheClaimedLevel)
        );
    }

    #[test]
    fn a_new_binding_can_do_nothing_but_observe() {
        // The creation produces shadow, and shadow cannot write. That is what
        // makes the first step safe by construction rather than by convention.
        let path = AcceptancePath {
            steps: vec![AcceptanceStep::Create],
        };
        assert_eq!(path.final_level(), AutonomyLevel::Shadow);
        assert!(!path.final_level().may_write());
        assert_eq!(path.reaches(AutonomyLevel::Shadow), Ok(()));
    }

    #[test]
    fn every_promotion_carries_evidence_and_moves_exactly_one_rung() {
        // The ladder's own guard, exercised across the whole climb: a multi-level
        // jump and a promotion with no evidence are both refused.
        for (from, to) in [
            (AutonomyLevel::Shadow, AutonomyLevel::Advise),
            (AutonomyLevel::Advise, AutonomyLevel::ExecuteGated),
            (AutonomyLevel::ExecuteGated, AutonomyLevel::ExecuteAuto),
        ] {
            assert_eq!(
                autonomy_transition_is_legal(from, to, Some("review-1")),
                Ok(())
            );
            assert_eq!(
                autonomy_transition_is_legal(from, to, None),
                Err(TransitionError::EvidenceRequired)
            );
            assert_eq!(
                autonomy_transition_is_legal(from, to, Some("   ")),
                Err(TransitionError::EvidenceRequired)
            );
        }
        assert_eq!(
            autonomy_transition_is_legal(
                AutonomyLevel::Shadow,
                AutonomyLevel::ExecuteAuto,
                Some("review-1")
            ),
            Err(TransitionError::SkippedLevel)
        );
    }
}
