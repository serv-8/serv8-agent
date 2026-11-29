# Serv8:Agent - Detailed Design Document

> Audience: maintainers and reviewers modifying this service. For the vertical
> context read `../DESIGN.md`; for business functionality read `BUSINESS.md`.

## 1. Scope & Context

Serv8:Agent is the governance authority for the vertical. It owns the mapping
from a FitSM process to its named human owner, the binding of an AI agent to
that process, the autonomy level the agent currently holds, the risk classes
that are gated, and the record of every gate decision.

It owns **no** agent execution. Runs, prompts, tool dispatch, and approval state
belong to `sentin8-ai`; multi-step approval tasks belong to `sentin8-flow`. This
service is the policy source those planes read, and the enforcement point they
call.

**Owns:** `agent` schema - `processes`, `process_owners`, `agent_bindings`,
`risk_classes`, `autonomy_history`, `gate_decisions`, `outbox`,
`audit_journal`.

**Does not own:** agent run records (`sentin8-ai`), approval workflow execution
(`sentin8-flow`), identity and roles (`sentin8-auth`), the domain records an
agent acts on (the other ten services).

### System context

```mermaid
graph TD
    subgraph s8["serv8"]
        AGT["Serv8:Agent"]
        DOM["domain services<br/>ticket · cmdb · change · secops · ops"]
    end
    subgraph plat["platform"]
        AI["Sentin8:AI"]
        FLOW["Sentin8:Flow"]
        AUTH["Sentin8:Auth"]
        SYS["Sentin8:Sys"]
        BUS["Sentin8:Bus"]
        BFF["Sentin8:BFF"]
        DASH["Sentin8:Dash"]
    end
    HUM["Process owner<br/>(human)"]

    HUM -->|"user token via BFF"| BFF
    BFF -->|"promote / demote / configure"| AGT
    AI -->|"M2M: resolve binding for agent"| AGT
    DOM -->|"M2M: evaluate gate for action"| AGT
    FLOW -->|"approval decided (owner sub)"| AGT
    AGT -.->|"JWKS verify"| AUTH
    AGT -->|"outbox -> produce"| BUS
    AGT -->|"POST /v1/audit"| SYS
    DASH -->|"SDUI owner + binding pages"| AGT
```

### Container view

```mermaid
graph TD
    subgraph api["API layer"]
        RT1["/v1/processes"]
        RT2["/v1/owners"]
        RT3["/v1/bindings"]
        RT4["/v1/risk-classes"]
        RT5["/v1/gate/evaluate<br/>(M2M, internal)"]
        RT6["/v1/admin/* + /v1/admin/ui/{page}"]
    end
    subgraph dom["Domain layer"]
        RES["binding resolution<br/>agent -> process -> owner"]
        GATE["gate evaluation<br/>confidence | spend | risk class"]
        PROM["autonomy transition guard"]
    end
    subgraph store["Storage"]
        DB[("agent schema")]
        OB["agent.outbox"]
        AJ["agent.audit_journal"]
    end
    subgraph workers["Workers"]
        ENV["env-init consumer<br/>sentin8:sys:service:updated"]
        REL["outbox relay"]
        AU["audit pusher"]
    end
    RT1 & RT2 & RT3 & RT4 & RT6 --> RES
    RT5 --> GATE
    RT3 --> PROM
    RES & GATE & PROM --> DB
    RES --> OB
    GATE --> AJ
    ENV --> DB
    REL --> OB
    AU --> AJ
```

## 2. Runtime Architecture

### Binding resolution (the hot read)

Called by `sentin8-ai` before a run and by every domain service before a gated
write. It is a single indexed read plus a bounded parent-chain walk (a process
inherits its parent's owner when the child declares none), served from a
process-local cache refreshed on `serv8:agent:binding:changed`.

```mermaid
sequenceDiagram
    autonumber
    participant AI as Sentin8:AI
    participant AGT as Serv8:Agent
    participant DB as agent schema
    participant BUS as Sentin8:Bus

    AI->>AGT: M2M GET /v1/bindings/resolve?agent={name}
    AGT->>AGT: cache lookup (key: env + agent)
    alt cache hit and fresh
        AGT-->>AI: {process, owner_sub, autonomy, gated_risk_classes, thresholds}
    else miss
        AGT->>DB: SELECT binding JOIN process JOIN owner_chain
        DB-->>AGT: row
        AGT->>AGT: store with inserted_at
        AGT-->>AI: binding
    end
    Note over AGT,BUS: cache invalidated by<br/>serv8:agent:binding:changed
```

### Gate evaluation (the enforcement call)

```mermaid
sequenceDiagram
    autonumber
    participant DOM as domain service
    participant AGT as Serv8:Agent
    participant DB as agent schema
    participant FLOW as Sentin8:Flow

    DOM->>AGT: M2M POST /v1/gate/evaluate
    Note right of DOM: {agent, action_risk_class,<br/>confidence, spend_amount, record_id}
    AGT->>DB: load binding for agent
    alt binding missing or process ownerless
        AGT-->>DOM: deny (reason: no_owner) - FAIL CLOSED
    else confidence below threshold
        AGT->>DB: INSERT gate_decisions (tripped: confidence)
        AGT-->>DOM: park (reason: confidence)
    else spend above threshold
        AGT->>DB: INSERT gate_decisions (tripped: spend)
        AGT-->>DOM: park (reason: spend)
    else risk class in gated set
        AGT->>DB: INSERT gate_decisions (tripped: risk_class)
        AGT-->>DOM: park (reason: risk_class)
    else all gates pass
        AGT->>DB: INSERT gate_decisions (result: allow)
        AGT-->>DOM: allow
    end
    Note over DOM,FLOW: on park, the domain service<br/>creates the Flow approval task<br/>with approver = owner_sub
```

The decision is recorded whether it allows or parks. A gate decision row carries
the inputs (confidence, spend, risk class), the binding revision it was
evaluated against, and the resulting verdict, so a later reviewer can prove what
the policy was at that moment.

### Candidate, claim, decide

A parked decision is not addressed to a single person. It is offered to the
owner's group, claimed by one person, then decided. This three-step shape is what
an on-call rota needs: an owner who is unavailable must not block the process, and
two people must not both decide the same gate.

```mermaid
stateDiagram-v2
    [*] --> parked
    parked --> claimed: a person in candidate_group claims it
    claimed --> parked: claim released (timeout or manual)
    claimed --> delegated: claimer hands it to another eligible person
    delegated --> claimed: the delegatee claims it
    delegated --> parked: delegation expires or is revoked
    claimed --> suspended: paused (dependency, out-of-hours)
    suspended --> claimed: resumed
    claimed --> decided: claimer approves or denies
    delegated --> decided: delegatee approves or denies
    parked --> decided: a person in candidate_group decides directly
    decided --> [*]
```

* `candidate_group` is resolved from the process owner's group at park time, and
  is a relation rather than a single column, so several people and groups can be
  candidates at once.
* `claimed_by` / `claimed_at` record the claim; the claim has a timeout, after
  which it returns to `parked` so an abandoned claim cannot strand a gate.
* `delegated_to` / `delegation_expires_at` record a hand-off. Delegation is
  bounded: it expires, and an expired delegation returns the gate to `parked`
  rather than leaving it with an absent delegatee.
* `suspended_at` / `suspended_reason` record a pause. A suspended gate does not
  count toward the approval turnaround KPI, because nobody can act on it.
* `due_at` records the decision deadline for the risk class, so an ageing gate is
  visible rather than merely old.
* `decided_by` records the human who made the decision, which may differ from the
  claimer or the delegatee (a lead may decide a claimed gate).
* Only one person can move a given gate to `decided`; the transition is guarded
  by a conditional update, so a second decision is refused rather than
  overwriting.

There is no automatic decision, no auto-claim, and no unbounded delegation: an
unanswered gate does what section 6 says, and fails the run.

### Autonomy transition

```mermaid
sequenceDiagram
    autonumber
    participant O as Process owner
    participant BFF as Sentin8:BFF
    participant AGT as Serv8:Agent
    participant AUTH as Sentin8:Auth
    participant SYS as Sentin8:Sys
    participant BUS as Sentin8:Bus

    O->>BFF: POST /v1/bindings/{id}/promote
    BFF->>AGT: delegated token (owner identity)
    AGT->>AUTH: authorize serv8:agent:binding:promote + role check
    AUTH-->>AGT: allow (owner of this process)
    AGT->>AGT: validate transition (one step; evidence required)
    alt evidence missing or jump attempted
        AGT-->>BFF: 422 invalid_transition
    else valid
        AGT->>AGT: UPDATE binding + INSERT autonomy_history
        AGT->>AGT: INSERT outbox serv8:agent:autonomy:changed
        AGT->>SYS: POST /v1/audit (who promoted what, evidence ref)
        AGT-->>BFF: 200 new autonomy level
    end
    Note over AGT,BUS: M2M scope widening on the<br/>agent client is a separate,<br/>separately-audited auth step
```

Promotion changes the **policy**. Widening the agent's actual M2M scopes is a
second, independent action against `sentin8-auth`. Both are required for a new
capability, which is what makes the three-bound intersection in the vertical
design real.

## 3. Data Model

```mermaid
erDiagram
    PROCESSES ||--o{ PROCESS_OWNERS : "has"
    PROCESSES ||--o{ AGENT_BINDINGS : "executed by"
    PROCESSES }o--o| PROCESSES : "parent"
    AGENT_BINDINGS ||--o{ AUTONOMY_HISTORY : "records"
    AGENT_BINDINGS ||--o{ GATE_DECISIONS : "evaluated as"
    RISK_CLASSES ||--o{ AGENT_BINDINGS : "gated by"

    PROCESSES {
        uuid id PK
        text code "SPM|SLM|SRM|...|CSI"
        text name
        uuid parent_id FK
        uuid env_id
    }
    PROCESS_OWNERS {
        uuid id PK
        uuid process_id FK
        text owner_sub "user subject, never an m2m workload"
        text backup_sub
        timestamptz since
        uuid env_id
    }
    AGENT_BINDINGS {
        uuid id PK
        uuid process_id FK
        text agent_name "references ai.agents by name"
        text autonomy "shadow|advise|execute_gated|execute_auto"
        int confidence_threshold "basis points, 0-10000"
        numeric spend_threshold
        jsonb gated_risk_classes
        text state "enabled|suspended"
        uuid env_id
    }
    RISK_CLASSES {
        uuid id PK
        text code
        text severity
        boolean requires_approval
        uuid env_id
    }
    AUTONOMY_HISTORY {
        uuid id PK
        uuid binding_id FK
        text from_level
        text to_level
        text decided_by
        text evidence_ref
        timestamptz at
        uuid env_id
    }
    GATE_DECISIONS {
        uuid id PK
        uuid binding_id FK
        text agent_name
        text action
        text risk_class
        int confidence_bp
        numeric spend_amount
        text result "allow|park|deny"
        text reason
        text record_ref
        text candidate_group "role offered the decision"
        text claimed_by "person who took it"
        timestamptz claimed_at
        text delegated_to "handed to an eligible person"
        timestamptz delegation_expires_at
        timestamptz suspended_at
        text suspended_reason
        timestamptz due_at "decision deadline for the risk class"
        text decided_by "person who decided"
        uuid env_id
        timestamptz at
    }
```

| Table | RLS | Notes |
|---|---|---|
| `processes` | env-scoped | Seeded at enroll with the fourteen FitSM codes; a tenant may add child processes |
| `process_owners` | env-scoped | `owner_sub` must not authenticate as an M2M workload - checked at write |
| `agent_bindings` | env-scoped | Unique on `(env_id, agent_name)`; the autonomy CHECK constraint is the ladder |
| `risk_classes` | env-scoped | Seeded with a standard set (read, write, financial, production, identity, security) |
| `autonomy_history` | env-scoped | Append-only; the promotion evidence lives here |
| `gate_decisions` | env-scoped | Append-only; retention aligned with the audit window |

## 4. API Surface

| Method | Path | Audience | Authorization |
|---|---|---|---|
| GET | `/v1/processes` | user, agent | `serv8:agent:process:read` |
| POST | `/v1/processes` | admin | `serv8:agent:process:write` |
| GET | `/v1/owners` | user | `serv8:agent:owner:read` |
| PUT | `/v1/processes/{id}/owner` | admin | `serv8:agent:owner:write` |
| GET | `/v1/bindings` | user | `serv8:agent:binding:read` |
| POST | `/v1/bindings` | admin | `serv8:agent:binding:write` |
| POST | `/v1/bindings/{id}/promote` | process owner | `serv8:agent:binding:promote` |
| POST | `/v1/bindings/{id}/demote` | process owner | `serv8:agent:binding:demote` |
| POST | `/v1/bindings/{id}/suspend` | process owner | `serv8:agent:binding:suspend` |
| GET | `/v1/bindings/resolve` | M2M only | `serv8:agent:internal:resolve` |
| POST | `/v1/gate/evaluate` | M2M only | `serv8:agent:internal:gate` |
| GET | `/v1/gate/decisions` | user | `serv8:agent:gate:read` |
| GET | `/v1/admin/ui/{page}` | Dash | `serv8:agent:admin:ui:read` |

Emitted events: `serv8:agent:binding:changed`,
`serv8:agent:autonomy:changed`, `serv8:agent:gate:tripped`.

```mermaid
sequenceDiagram
    autonumber
    participant TKT as Serv8:Ticket
    participant AGT as Serv8:Agent
    participant BUS as Sentin8:Bus
    participant DASH as Sentin8:Dash

    TKT->>AGT: gate evaluate (M2M) -> park
    AGT->>AGT: INSERT gate_decisions
    AGT->>BUS: outbox -> serv8:agent:gate:tripped
    BUS-->>DASH: SSE consume (owner notification surface)
    DASH->>DASH: render pending approval on the owner dashboard
```

## 5. Cross-Cutting Concerns

- **Authentication.** M2M for `resolve` and `gate/evaluate`; user tokens for
  every governance mutation. A user token carries `owner_sub` and the service
  compares it against `process_owners.owner_sub` for the target process - a
  promotion by a non-owner is `403`, decided by Shield's live role resolution,
  not by a scope claim.
- **Tenant context.** `env_id` from the token; RLS context set on the same
  connection as the query.
- **Idempotency.** `POST /v1/gate/evaluate` accepts an idempotency key derived
  from `(run_id, tool_call_id)` so a retried evaluation does not double-record.
- **Audit.** Every governance mutation writes an `audit_journal` row; every gate
  decision is durable in `gate_decisions` regardless of the caller's audit path.
- **Drain.** Binding cache flushes are not needed; the cache is process-local and
  rebuilds on demand.

## 6. Failure Modes & Recovery

```mermaid
flowchart TD
    A["gate/evaluate call"] --> B{"binding found?"}
    B -->|no| C["deny: no_binding<br/>FAIL CLOSED"]
    B -->|yes| D{"owner exists?"}
    D -->|no| E["deny: no_owner<br/>FAIL CLOSED + alert"]
    D -->|yes| F{"confidence present?"}
    F -->|no| G["park: missing_confidence<br/>FAIL CLOSED"]
    F -->|yes| H{"evaluate thresholds"}
    H -->|pass| I["allow + record"]
    H -->|trip| J["park + record + gate:tripped event"]
    C --> K["domain service refuses the write"]
    E --> K
    G --> K
    J --> K
```

- **Agent plane unreachable.** Gate evaluation is called by the domain service,
  so an unreachable Agent service means gated writes cannot be evaluated. The
  domain service denies (fail closed) and the record stays untouched.
- **Flow unreachable at a park.** The park is durable locally; the Flow task is
  retried by the outbox relay. The record cannot advance until approval.
- **Cache staleness after promotion.** The promotion path publishes
  `binding:changed`; a consumer lag means a binding may be evaluated against its
  previous level for at most one cache TTL. A demotion additionally publishes
  and the domain service re-reads on `gate:tripped`; the design prefers a brief
  stale-demotion window to a synchronous cross-service call on the hot path.
- **Process owner leaves.** `owner_sub` becomes invalid. A scheduled check
  flags processes with an owner that no longer resolves in Auth, and the
  governance report surfaces them. There is no automatic reassignment.

## 7. Concurrency & Performance Model

- One axum listener, capped pool of 3 connections.
- Binding cache: `RwLock<HashMap<(env_id, agent_name), CachedBinding>>` with an
  insert timestamp; TTL 30 seconds; invalidated on `binding:changed` consume.
- Gate evaluation writes one row and reads one binding; no cross-service call
  inside the evaluation itself.
- The outbox relay and audit pusher are the only background tasks.

## 8. Invariants, Insecure-Defaults Rejected, Unsafe Rationale

1. A process cannot have a binding without an owner (enforced by a trigger and
   by the write path).
2. `owner_sub` is never an M2M workload identity. The subject is resolved
   against the identity plane at write time and refused when it is a machine,
   when it does not resolve at all, and when it is blank. The refusal carries a
   declared error code (`SERV8_AGENT_OWNER_NOT_A_PERSON`,
   `SERV8_AGENT_OWNER_UNKNOWN`, `SERV8_AGENT_OWNER_SUBJECT_EMPTY`) so a client
   branches on a string rather than on prose, and the check runs before the
   write so a refusal leaves the previous owner standing. The machine-prefix
   refusal is local and unconditional, which is what keeps the guard working
   while the identity plane is unreachable; the directory lookup is the second
   half and is skipped rather than failed when identity is down, because a
   governance plane that stops accepting owner assignments during an identity
   outage has converted an availability fault into a governance one.
3. The autonomy CHECK constraint admits exactly the four levels and the
   `suspended` state.
4. Promotion must move exactly one level and must carry `evidence_ref`;
   a same-level or multi-level jump is `422`.
5. Demotion may move any number of levels downward and needs no evidence.
6. `gate_decisions` is append-only; no update, no delete. The claim fields are
   the only mutable columns and they only move forward (unclaimed -> claimed ->
   decided).
7. A gate in `decided` cannot be decided a second time; the conditional update
   refuses rather than overwrites.
8. `decided_by` must be a member of `candidate_group` at the time of decision.
9. A missing binding, owner, or confidence resolves to deny or park, never to
   allow.
10. No insecure default: there is no default owner, no default binding, and no
    binding created at a level above `shadow`.

No `unsafe`.

## 9. Testing Strategy

| Layer | Covers |
|---|---|
| Unit | Autonomy transition guard, threshold comparison at boundary values, owner-chain resolution |
| Integration | RLS isolation, gate evaluate refuse/allow matrix, append-only enforcement, cache invalidation on event |
| Drift | Table parity with this document; seeded process codes match the fourteen FitSM processes |
| E2E | Owner promotion through the UI; a gated ticket action parking and being approved |

## 10. Open Questions

- Approval delegation with an expiry, for an unavailable owner.
- Whether a binding may be scoped to one catalogue item rather than a whole
  process (a per-service autonomy level).
- Whether gate decisions should carry their own hash chain for tamper evidence,
  or rely on the platform audit ingest.
