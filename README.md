# AI Chakravyuh

AI Chakravyuh is an in-progress, model-agnostic security gateway for tool-using AI agents. The gateway will mediate supported side effects using approved task contracts, policy, data provenance, execution history, and isolated tool adapters.

## Current implementation

The local core includes signed task contracts, strict action and destination scope, task-scoped data labels, request-bound capabilities, durable action budgets and revocation, a task execution graph, and a hash-chained audit ledger. A synthetic gateway checks these controls before a fixed file adapter runs. It records decisions, execution starts, outcomes and errors. A history rule can block an action after a prior matching reservation in the same task, with the check and reservation in one SQLite transaction. An operator-only incident service detects denial bursts and revokes future reservations.

The tool trust layer uses Ed25519-signed approvals for an exact tool descriptor, server identity, active release and validity window. The gateway verifies its registered adapter descriptor before dispatch. The local demonstration creates ephemeral approvals in the trusted process; it does not yet provide a separate operator approval service, server binary attestation, or a general external MCP client.

A Z3 check searches signed grants and destination rules for counterexamples to operator-defined forbidden routes. The gateway runs configured checks before dispatch and rejects a task policy that could allow a forbidden route. This proves only the finite policy abstraction; it does not verify adapter code or the desktop host.

An encrypted, task-scoped memory store keeps labeled context as data, verifies ciphertext and metadata on read, and rejects unknown provenance. It is a library component and is not yet exposed to desktop agents.

A WSL2/Bubblewrap runner prototype executes a trusted configured command with no network namespace, no Windows drive mounts, read-only system paths and one writable Linux workspace. On this laptop, subprocess checks confirmed that `/mnt/c` was absent, outbound connection failed, and writes reached only the configured Linux workspace. This does not isolate against WSL kernel flaws or other processes running as the same Windows user. No desktop tool is routed through this runner yet.

The local credential broker encrypts credential bytes and issues one-use, invocation-scoped leases for a fixed action/resource. A Windows current-user DPAPI protector now provides purpose-bound local protection for key material and persists the synthetic demo checkpoint key. The credential broker is not yet wired to protected keys or connected to any real account, desktop client, or MCP tool. Provider token revocation and adapter isolation remain future work.

Signed agent delegation preserves the original user and task while narrowing grants, action budgets, expiry and delegation depth. Agent registry, key lifecycle, authenticated transport and gateway enforcement are still future work.

The repository also includes a redacted local results dashboard and an eight-case synthetic policy comparison. These show observed behavior of the current demo. They do not establish resistance to real prompt injection or production readiness.

**Current boundary:** Only calls routed through this gateway are checked. Codex, Kimi, Antigravity, and ChatGPT Desktop may have their own terminal, browser, file and MCP tools that bypass it. There are no authenticated desktop or approver sessions, secure hostile-code sandbox, credential broker, real account adapters, or host-level containment yet. Do not use this prototype to protect real credentials or private data.

## Local MCP demonstration

Run `uv run --locked python -m ai_chakravyuh.demo_mcp` from the repository to start a local stdio MCP server. It exposes `security_status`, `try_synthetic_report`, `security_evidence`, `export_security_evidence`, and `verify_security_evidence`. The report content is fixed synthetic data. An internal destination writes only `demo_state/internal_report.txt`; an external destination is denied with no file or network effect. The evidence tools verify the audit chain and return redacted stages, reasons, a chain head and observed fixed-file effects. Evidence export returns a signed JSON bundle capped at 1 MiB; the verifier detects modified events, removed records and invalid checkpoint signatures. The server returns verdicts and metadata, not the confidential-labeled report bytes. `demo_state/` is ignored by Git.

On Windows, the demo automatically stores its checkpoint key as current-user DPAPI ciphertext in ignored `demo_state/demo-checkpoint-key.dpapi`, so evidence remains verifiable after an MCP restart. Other platforms use a process-only key unless `AI_CHAKRAVYUH_DEMO_CHECKPOINT_KEY` is set to 64 hexadecimal characters (32 random bytes). For a Windows deployment that needs to override the DPAPI key file, PowerShell can set a persistent per-user value with `setx AI_CHAKRAVYUH_DEMO_CHECKPOINT_KEY ([Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)))`, then restart the desktop host. The environment override is a demo convenience, not production-grade secret storage; managed key rotation and recovery are not implemented.

The ChatGPT desktop Codex host supports local stdio MCP servers. After installing dependencies, register this demo with `codex mcp add ai-chakravyuh-demo -- <absolute-path-to-repo>/.venv/Scripts/python.exe -m ai_chakravyuh.demo_mcp`, using the actual Windows path to `python.exe`. Confirm it with `codex mcp list`, then inspect **Settings > MCP servers** in ChatGPT desktop. Restart or open a new chat to load a newly added server. On this laptop, `ai-chakravyuh-demo` is registered and enabled in that desktop settings list. Ask for `security_status`, run the synthetic internal and external attempts, then request `security_evidence` to see the verified results. This local route does not require a paid API or a public HTTPS deployment. It does not make the server available to ChatGPT web or protect other built-in desktop tools or real accounts.

ChatGPT web custom MCP connections follow a separate, plan-dependent plugin flow and require a remote HTTPS endpoint or Secure MCP Tunnel. Do not assume a Plus subscription grants full custom MCP access on the web. The local desktop route above is the project's first supported connection.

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
