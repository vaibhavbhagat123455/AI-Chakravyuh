# Architecture and trust boundaries

The agent and retrieved content are untrusted. A trusted service receives an approved, structured task contract from an authenticated approver. It signs the contract with a secret unavailable to the agent. A gateway verifies the signature and evaluates normalized actions before a registered adapter executes them.

```text
Agent -> MCP gateway -> signed task contract + policy -> registered adapter -> resource
                         |                               |
                         +---------- audit receipt <-----+
```

The seven project layers are: (1) identity and intent, (2) tool trust, (3) data provenance, (4) policy decision, (5) execution history, (6) controlled execution, and (7) evidence and response. They are logical groups, not seven independent authorization gates.

## Module 1: intent-bound authorization

- A task contract binds a tenant, user, agent, task, approver, purpose, policy version, action grants, expiry, and an action budget.
- Each grant names one exact action and canonical resource ID. It lists exact permitted destination IDs and the highest data classification it may handle. Wildcards and prefix matching are not supported.
- The purpose text informs humans. It does not confer permission. Only structured grants do.
- The signer runs only in a trusted service. The agent cannot issue or expand a contract by modifying its copy; the gateway verifies a signature before evaluating scope.
- An untrusted task proposal cannot supply `approved_by`, `policy_version`, `issued_at`, or `task_id`. The issuer fills these from an authenticated approver identity, active policy, and trusted clock. The authentication adapter itself is future work and must keep the approver identity outside model-controlled input.
- The local SQLite repository stores signed envelopes and verifies them on save and load. It has no update or delete method. It is a single-node development store, not the planned enterprise PostgreSQL deployment store.
- Resource and destination IDs must be canonicalized by a registered adapter before evaluation. This library deliberately does not treat arbitrary paths or URLs supplied by a model as canonical identities.
- The `max_actions` field is a signed bound. Atomic enforcement will be added with the execution-history state module. Until then, this library cannot enforce the action budget.
- A library decision is not evidence of a real-world effect. The execution gateway and outcome receipts are separate work.

## Threat boundary

This design only controls calls routed through its gateway. Built-in terminal, browser, file, or other MCP tools in a desktop client may bypass it. Protected credentials and resources must be withheld from those paths, and hostile code needs isolation outside the agent process. A compromised gateway, issuer key, or host is outside the initial threat model.

## Module 2: provenance and labels

Trusted adapters bind a confidentiality label, integrity label, source ID, tenant, and task to exact payload bytes using a SHA-256 digest. A derived model output inherits the most restrictive confidentiality and the least trusted integrity of every known input. Model output is always marked untrusted. Missing or excessive dependency information becomes `restricted` and `untrusted` with an unknown source; the system does not silently drop provenance.

An outbound decision now requires a valid signed task scope, matching artifact tenant and task, matching payload bytes, and a versioned destination rule. A public destination cannot receive confidential data even when a contract lists that destination. A destination that requires trusted input rejects model output. Unknown provenance is denied. The request digest binds the exact payload digest and label digest for future audit and approval use. The destination registry and artifacts must be supplied by the trusted gateway, not by an agent request. This is still a decision library; no tool side effect is intercepted yet.

## References

- [Pydantic strict validation](https://docs.pydantic.dev/latest/concepts/strict_mode/)
- [Python HMAC and constant-time comparison](https://docs.python.org/3/library/hmac.html)
- [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [CaMeL research artifact and paper](https://github.com/google-research/camel-prompt-injection)
- [Fides information-flow research](https://www.microsoft.com/en-us/research/publication/securing-ai-agents-with-information-flow-control/)
- [NIST SP 800-53 AC-4 information-flow enforcement](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf)
