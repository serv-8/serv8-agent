# Serv8:Agent - Business Requirements & Functionality

> Audience: product owners and business analysts. For architecture read
> `README.md`; for wire-level detail read `DESIGN.md`.

## 1. Business Purpose

Serv8:Agent answers three governance questions the business cannot currently
answer from any ITSM tool: who is accountable for each process, what an AI agent
is allowed to do today, and who approved the action it just took.

- Every FitSM process has one named human owner, recorded in the system.
- Every agent is bound to a process and therefore to its owner.
- No agent starts with write access; each gains it one step at a time, by an
  owner decision.
- Every gate decision is recorded with its inputs and its verdict.

## 2. Business Scope (What the Service Provides)

| Capability | What the business gets |
|---|---|
| Process register | The fourteen FitSM processes as records, with an optional parent/child hierarchy for local sub-processes |
| Ownership | One named owner per process, with an optional backup |
| Agent binding | Which agent executes which process, at what autonomy, with which gated risk classes and thresholds |
| Risk classes | A declared set of action classes (read, write, financial, production, identity, security) that a binding can gate |
| Autonomy ladder | Shadow, advise, gated execution, autonomous execution - one-way up, immediate down |
| Gate evaluation | A service call the domain services make before a write, returning allow, park, or deny |
| Decision ledger | An append-only record of every gate evaluation and every autonomy change |
| Decision hand-off | A parked decision is offered to the owner's group, claimed by one person, optionally delegated with an expiry, suspended with a reason, and decided once |
| Decision deadline | A parked decision carries the deadline for its risk class, so an ageing gate is visible rather than merely old |

### What the service does NOT own (business boundary)

| Concern | Owner |
|---|---|
| Running the agent, holding its prompt and context | Sentin8:AI |
| Executing the approval task | Sentin8:Flow |
| The identity of the owner, and their roles | Sentin8:Auth |
| The domain record the agent acts on | The owning serv8 service |

## 3. Business Capabilities

| Capability | Business rule |
|---|---|
| Assign an owner | A process always has exactly one owner; a backup is optional |
| Bind an agent | An agent cannot be bound to an ownerless process; the system refuses |
| Set thresholds | Confidence and spend thresholds belong to the binding, not to the agent |
| Gate a risk class | A binding declares which risk classes require approval |
| Promote | One step at a time, decided by the owner, with an evidence reference |
| Demote | Immediate, any number of steps, no evidence required |
| Suspend | Stops the binding entirely; reinstatement returns to shadow |
| Evaluate a gate | Missing confidence, missing spend value, or an unknown risk class resolves to park, never allow |
| Record | Every evaluation and every transition is durable and append-only |
| Hand off a decision | A parked decision is offered to the owner's group, claimed by one person with a timeout, delegated with an expiry, or suspended with a reason; each of these moves is recorded |
| Age a decision | A parked decision carries the decision deadline for its risk class; a suspended decision does not count toward the turnaround metric, because nobody can act on it |
| Decide once | A decided gate cannot be decided a second time, and the decider must be a member of the group the decision was offered to |

## 4. Business Events (Outbound)

| Event | Fires when |
|---|---|
| `serv8:agent:binding:changed` | A binding is created, edited, suspended, or reinstated |
| `serv8:agent:autonomy:changed` | An owner promotes or demotes an agent |
| `serv8:agent:gate:tripped` | A gate parks an action for approval |

## 5. Business Rules & Invariants

1. Every process has exactly one named human owner.
2. An agent is never an owner.
3. A binding cannot exist for an ownerless process.
4. No binding starts above shadow.
5. Promotion moves one level and requires evidence; demotion is immediate.
6. An evaluated gate never returns allow for a missing input.
7. The decision ledger cannot be edited or deleted.
8. A decision that has been decided cannot be decided again.
9. The person who decides a parked gate must be a member of the group it was offered to.
10. An owner must be a named person; a machine identity is refused as an owner at the API boundary, not only by the authorization layer.

## 6. Target-User Roles & Use Cases

| Role | Use case |
|---|---|
| Process owner | Promote an agent after a shadow trial; approve or deny a gated action |
| Platform administrator | Register a process, assign an owner, create a binding at shadow |
| Auditor | Reconstruct why a specific action was allowed or parked, and at whose authority |
| AI agent (M2M) | Resolve its own binding before acting; call the gate before a write |

## 7. KPIs / Success Criteria

| KPI | Target |
|---|---|
| Owner coverage | 100 percent of the fourteen processes |
| Bindings above shadow without a recorded trial | Zero |
| Gate evaluations with a recorded verdict | 100 percent |
| Promotions with an evidence reference | 100 percent |
| Time to suspend a misbehaving agent | Immediate, no approval required |

## 8. Dependencies & Reliance on Other Services

| Dependency | Reliance | Degradation |
|---|---|---|
| Sentin8:Auth | Owner identity and role resolution | Governance mutations cannot be authorized; the system fails closed |
| Sentin8:AI | Agent run records correlated to gate decisions | Automation stops; governance records remain readable |
| Sentin8:Flow | Approval task execution for a parked decision | Parked actions cannot be approved; nothing advances unauthorised |
| Sentin8:Bus | Binding-change propagation to caches | Consumers may serve a stale binding for at most one cache TTL |

## 9. Acceptance Criteria

1. The system refuses to enable an agent bound to an unowned process.
2. A new agent can be created and operated in shadow with no write scope.
3. Promotion from shadow to advise requires an owner decision and evidence.
4. A jump of two levels is refused with a clear error.
5. Demotion is immediate and needs no approval.
6. A gate with no confidence score parks the action.
7. Every gate evaluation appears in the ledger with its inputs and verdict.
8. Suspending an agent prevents every subsequent write from that agent.

## 10. Open Business Questions

- Delegation with an expiry, for an absent owner.
- Whether autonomy may be granted per catalogue item rather than per process.
- Whether the gate ledger needs independent tamper evidence beyond the platform
  audit.
