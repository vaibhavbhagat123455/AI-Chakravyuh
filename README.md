# AI Chakravyuh

AI Chakravyuh is an in-progress, model-agnostic security gateway for tool-using AI agents. The gateway will mediate supported side effects using approved task contracts, policy, data provenance, execution history, and isolated tool adapters.

## Current implementation

Module 1, intent-bound authorization, is being built first. Its library validates immutable task contracts, issues and stores them after a trusted approval decision, and evaluates normalized actions against the signed scope. The package does **not** yet authenticate desktop-agent or approver sessions, intercept their tools, or provide an execution gateway. A connected agent is not protected until the relevant resource is reachable only through an enforced adapter.

Module 2 now has a conservative provenance core: trusted adapters can bind labels to task-scoped payload digests, and model output inherits all known input labels. Incomplete dependency information is treated as restricted and untrusted. Outbound decisions combine this label with a signed task contract and a versioned destination rule. The gateway that must enforce these decisions before a side effect is future work.

A local SQLite action ledger now reserves a slot against the signed action budget before an outbound side effect. It rejects duplicate invocation IDs and stops concurrent requests at the task limit. Actual tool interception and outcome receipts are still to be built.

A first synthetic execution gateway now loads the signed task and registered artifact from trusted state, normalizes the agent request, checks policy and budget, and writes through a fixed report adapter. It demonstrates real allowed and denied file effects locally. Desktop MCP connectivity, authenticated sessions, durable outcome receipts, and real resource adapters remain future work.

The synthetic gateway also requires a short-lived, one-invocation capability signed by a separate trusted issuer. The token binds the gateway audience, task, principals, exact action and target, artifact, policy version, and request digest. Reusing its invocation ID is denied by the durable budget ledger.

The local state store now supports durable task and single-invocation revocation. A new reservation checks revocation in the same transaction as its budget update. This stops future synthetic actions after revocation, but does not cancel an adapter call that has already started. A separate artifact repository persists trusted labels and payload digests without storing raw content.

An append-only local audit ledger records structured metadata without raw payloads. It verifies a SHA-256 event chain and can produce a separately signed checkpoint. The checkpoint must be retained outside the audit database to detect wholesale rewriting or truncation. The synthetic gateway records decisions, execution starts, outcomes and errors, and fails closed if it cannot record a decision. Independent checkpoint storage is still future work.

Module 3 now has a task-scoped execution graph store for action, agent, artifact, resource and destination relationships, action order, and data derivation. It supports persisted history and reachability queries. The synthetic gateway records decisions in this graph before a tool effect and fails closed if the graph write fails. History-aware pre-execution rules are still to be added.

A rule-based incident service can detect three distinct denied invocations within five minutes and revoke the task for future reservations. It is operator-only for now: the synthetic MCP endpoint does not expose containment, because unauthenticated callers must not be able to shut down another task by sending deliberate denials.

## Local MCP demonstration

Run `uv run --locked python -m ai_chakravyuh.demo_mcp` from the repository to start a local stdio MCP server. It exposes `security_status` and `try_synthetic_report`. The report content is fixed synthetic data. An internal destination writes only `demo_state/internal_report.txt`; an external destination is denied with no file or network effect. The server returns verdicts, not the confidential-labeled report bytes. `demo_state/` is ignored by Git.

Codex supports local stdio MCP servers. After installing dependencies, register this demo with `codex mcp add ai-chakravyuh-demo -- <absolute-path-to-repo>/.venv/Scripts/python.exe -m ai_chakravyuh.demo_mcp`, using the actual Windows path to `python.exe`. Confirm it with `codex mcp list`. ChatGPT desktop exposes custom servers under **Settings > MCP servers**; configure the same executable and module there when the local server option is available. This demo does not protect other built-in desktop tools or real accounts.

Run `uv run --locked python -m ai_chakravyuh.demo_run` for a one-command demonstration that tries the external and internal destinations and generates `demo_state/dashboard.html`. After separate MCP calls, run `uv run --locked python -m ai_chakravyuh.dashboard` to refresh the page. Open it locally to see allowed and denied decisions, execution stages, audit integrity, and whether the fixed internal report was written. The page is static, has no external requests, and never displays the confidential-labeled report bytes.

Run `uv run --locked python -m ai_chakravyuh.evaluation` for a deterministic eight-case policy comparison. It reports benign requests allowed and unauthorized requests blocked for unrestricted, keyword-filter, contract-only, and contract-plus-flow baselines. These are synthetic proposed actions without an LLM; the numbers are not an AgentDojo score or a production security claim.

## Development

Python 3.11 or newer and `uv` are required; this repository pins Python 3.13 for local development. The official MCP Python SDK is included for the upcoming desktop connector. No paid API or cloud account is needed for the local test suite.

```sh
uv sync --extra dev
uv run pytest
uv run ruff check .
```

This private repository uses a local pre-push gate instead of consuming hosted CI minutes. Install the versioned hook in a clone with `git config core.hooksPath .githooks`. It checks the locked dependencies, tests, lint, and formatting before a push. Run the same commands manually if hooks are unavailable. A local hook is a developer safeguard, not a server-side security control.

The intended architecture and trust boundaries are described in [docs/architecture.md](docs/architecture.md).

## Status

This repository is under active development. Do not use it to protect real credentials or production resources yet.
