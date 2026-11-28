// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! The Shiel policy bridge for Serv8:Agent.
//!
//! A thin re-export of the shared bridge (`sentin8::shield::runtime`), which is
//! the one implementation every platform and vertical service uses. Nothing here
//! is service-specific beyond the service identity.
//!
//! Handlers authenticate (steps 1 to 4) and then call [`require`], which is step
//! 5: the live evaluation of roles, relations and principal attributes, with an
//! enforced deny becoming a 403. No handler performs a scope comparison as its
//! authority check.
//!
//! See `DESIGN.md` section 5.

#[allow(unused_imports)]
pub use sentin8::shield::runtime::{
    check_policy, engine_for, policy_bus_client, request_ctx, spawn_hot_reload,
};
pub use sentin8::shield::PolicyEngine as Engine;

/// Step 5: evaluate the policy and turn an enforced deny into a 403.
pub use sentin8::shield::runtime::require_policy as require;
