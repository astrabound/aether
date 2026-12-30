# Authorization Architecture (Phase 1, Milestone 1.6)

> **Notice:** Aether is **not** yet a production-ready vault.

## Cedar Integration

Aether uses the official `github.com/cedar-policy/cedar-go` engine for
authorization. Policies are evaluated in-memory against an immutable
`policySnapshot` (`atomic.Pointer[policySnapshot]`), ensuring concurrent
authorization requests observe a consistent policy set without lock contention.

- **Default Deny:** An empty policy set denies all requests.
- **Forbid Overrides Permit:** Any matching `forbid` policy overrides any
  matching `permit` policy.
- **Fail Closed:** Evaluation errors, sealed vault state, or unavailable policy
  state always result in `Allowed: false`.

## Entity Model (`Aether` Namespace)

- **Principals:** `Aether::User`, `Aether::Workload`, `Aether::Service`
- **Resources:** `Aether::Secret`, `Aether::Policy`, `Aether::Vault`
- **Actions & Resource Mappings:**
  - `ReadSecret`, `WriteSecret`, `DeleteSecret`, `ListSecrets` ->
    `Aether::Secret`
  - `ReadPolicy`, `ManagePolicy` -> `Aether::Policy`
  - `ManageVault` -> `Aether::Vault`

Requests with unknown principal types, resource types, actions, or invalid
action-to-resource combinations are rejected before evaluation.

## Policy Example

```cedar
permit(
    principal == Aether::User::"alice",
    action == Aether::Action::"ReadSecret",
    resource == Aether::Secret::"prod/db"
);
```

## Policy Persistence & Atomic Activation

- Policies are persisted in SQLite (`sys/policies/<id>` and `sys/policy_index`)
  using atomic transactions and optimistic version locking (`expectedVersion`).
- On `CreatePolicy`, `UpdatePolicy`, `DeletePolicy`, or `Load`, all enabled
  policies are parsed and validated into a candidate `cedar.PolicySet`. Only if
  all policies validate does `Engine` atomically swap the active snapshot.

## Schema Validation Limitations

- `cedar-go` provides policy parsing and evaluation, but does not yet enforce
  full static Cedar JSON schema typechecking. Aether compensates by validating
  `SchemaVersion` at policy write time and validating entity types and
  action-to-resource mappings at request time.

## Security & Future Integration

- **Authentication:** `internal/policy` assumes callers (future AuthN
  middleware) supply verified `EntityRef` identities; it never trusts
  unauthenticated caller-supplied identities.
- **Sealed State:** Policy reads, writes, and `Authorize` checks are blocked
  with `ErrVaultSealed` when the vault is sealed.
- **Audit Integration:** Future milestones will log `Decision` (`Allowed`,
  `Reason`, `MatchingPolicies`) to the synchronous audit pipeline.
