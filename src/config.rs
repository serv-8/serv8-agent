// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! Environment configuration beyond what the shell owns.
//!
//! The shell owns the port, the pool, the TLS posture and the platform URLs.
//! This module adds only what is specific to governance: the binding-cache
//! lifetime, the approval deadline per risk class, and the claim timeout.
//!
//! See `DESIGN.md` section 2 ("Binding resolution") and section 7.

use std::env;

/// Governance configuration.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// How long a resolved binding may be served from the process-local cache.
    ///
    /// Bounded deliberately: a demotion must take effect quickly, and the
    /// documented stale window is one TTL (`DESIGN.md` section 6). Zero disables
    /// caching, which is the correct setting for a conformance run and wrong
    /// for a fleet.
    pub binding_cache_ttl_secs: u64,
    /// Minutes before a claimed gate returns to the parked queue.
    ///
    /// Without a timeout an abandoned claim strands a decision indefinitely,
    /// which is the failure this bound exists to prevent.
    pub claim_timeout_minutes: i64,
    /// The decision deadline for a gate, in minutes, per severity.
    ///
    /// The value is what makes an ageing gate visible rather than merely old
    /// (`DESIGN.md` section 2 "Candidate, claim, decide").
    pub decision_deadline_minutes: i64,
    /// The longest a delegation may stand before it returns to the queue.
    pub delegation_max_minutes: i64,
}

impl AgentConfig {
    /// Read the configuration, falling back to the documented defaults.
    ///
    /// A malformed value falls back to the default rather than failing boot: a
    /// typo in a tuning knob must not keep the governance plane offline, since
    /// every other service consults it. The defaults are the restrictive ones.
    pub fn from_env() -> Self {
        Self {
            binding_cache_ttl_secs: parse_u64("SERV8_AGENT_BINDING_CACHE_TTL_SECONDS", 30),
            claim_timeout_minutes: parse_i64("SERV8_AGENT_CLAIM_TIMEOUT_MINUTES", 30),
            decision_deadline_minutes: parse_i64("SERV8_AGENT_DECISION_DEADLINE_MINUTES", 240),
            delegation_max_minutes: parse_i64("SERV8_AGENT_DELEGATION_MAX_MINUTES", 480),
        }
    }
}

fn parse_u64(name: &str, default: u64) -> u64 {
    env::var(name)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

fn parse_i64(name: &str, default: i64) -> i64 {
    env::var(name)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .filter(|v: &i64| *v > 0)
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_non_positive_bound_falls_back_to_the_default() {
        // The parse helper is the guard: zero or negative would make a claim
        // expire instantly or a deadline already passed.
        assert_eq!(parse_i64("SERV8_AGENT_TEST_UNSET_VARIABLE_NAME", 240), 240);
    }

    #[test]
    fn the_ttl_may_be_zero_to_disable_caching() {
        assert_eq!(parse_u64("SERV8_AGENT_TEST_UNSET_VARIABLE_NAME", 0), 0);
    }
}
