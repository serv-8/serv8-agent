// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Agent
// SPDX-License-Identifier: Apache-2.0

//! Sentin8 Serv8:Agent - process ownership, agent bindings, the autonomy
//! ladder and the gate ledger.
//!
//! This service is the vertical's authority on *who may execute what*: every
//! other serv8 service asks it before an agent writes. Nothing here performs
//! the write itself; the domain service is the enforcement point and this
//! service is the decision.
//!
//! See `DESIGN.md` section 2 for the two runtime flows (binding resolution and
//! gate evaluation) and section 8 for the invariants the domain module proves.

#![deny(missing_docs)]

/// Request authentication - certificate first, bearer fallback.
/// The admin UI page definitions.
pub mod admin;
/// Request authentication.
pub mod auth;
/// Environment configuration beyond what the shell owns.
pub mod config;
/// Pure domain logic: the autonomy ladder and the gate decision order.
pub mod domain;
/// Bus consumer: seeds a new environment's governance vocabulary from
/// `sentin8:sys:env:created`.
pub mod event_consumer;
/// HTTP handlers.
pub mod handlers;
/// OpenAPI spec assembly.
/// The parked-gate surface and the owner-validity check.
pub mod notify;
/// OpenAPI spec assembly.
pub mod openapi;
/// Owner validation against the identity plane.
pub mod owner;
/// The Shield authorization bridge.
pub mod policy;
/// Service self-registration declarations.
pub mod registration;
/// Axum router and state construction.
pub mod server;
/// Storage: the SQL behind each handler.
/// Operational visibility.
pub mod status;
/// Storage: the SQL behind each handler.
pub mod store;
/// Form-time validation for binding composition.
pub mod validate;
