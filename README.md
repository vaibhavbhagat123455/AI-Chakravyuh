# AI Chakravyuh

For the real public-reference model pilot, see [Controlled OpenRouter agent](docs/controlled-agent.md). Its available tools are intentionally limited to the gateway's public reference reader.

Observed model-run counts, signed evidence IDs, and limitations are in the [benchmark result report](docs/benchmark-report.md).

For a company presentation, use the [live demo card](docs/company-live-demo.md) to run and verify the real-resource checks on this laptop.

AI Chakravyuh is an in-progress, model-agnostic security gateway for tool-using AI agents. The gateway will mediate supported side effects using approved task contracts, policy, data provenance, execution history, and isolated tool adapters.

## Current implementation

The local core includes signed task contracts, strict action and destination scope, task-scoped data labels, request-bound capabilities, durable action budgets and revocation, a task execution graph, and a hash-chained audit ledger. A synthetic gateway checks these controls before a fixed file adapter runs. It records decisions, execution starts, outcomes and errors. A history rule can block an action after a prior matching reservation in the same task, with the check and reservation in one SQLite transaction. An operator-only incident service detects denial bursts and revokes future reservations.

The tool trust layer uses Ed25519-signed approvals for an exact tool descriptor, server identity, active release and validity window. The gateway verifies its registered adapter descriptor before dispatch. The local demonstration creates ephemeral approvals in the trusted process; it does not yet provide a separate operator approval service, server binary attestation, or a general external MCP client.

A Z3 check searches signed grants and destination rules for counterexamples to operator-defined forbidden routes. The gateway runs configured checks before dispatch and rejects a task policy that could allow a forbidden route. This proves only the finite policy abstraction; it does not verify adapter code or the desktop host.

The workspace MCP server now exposes task-scoped `save_untrusted_note` and `recall_untrusted_note` actions through the gateway. Notes are encrypted with a Windows DPAPI-protected local key, expire after one hour, and are always returned with an untrusted data label. A new server task cannot recall notes from a previous task. Labels and warning text do not prevent a model from following malicious instructions inside recalled text; the host must enforce its own tool and instruction boundaries.

A WSL2/Bubblewrap runner executes a trusted configured command in a separate network namespace, with no Windows drive mounts, read-only system paths and one writable Linux workspace. The `inspect_document` MCP tool now routes real text through a fixed Python program in this runner and returns counts and a SHA-256 hash. On this laptop, subprocess checks confirmed that `/mnt/c` was absent, outbound connection failed, and writes reached only the configured Linux workspace. This does not isolate against WSL kernel flaws or other processes running as the same Windows user.

The local credential broker encrypts credential bytes and issues one-use, invocation-scoped leases for a fixed action/resource. It opens with a persistent Windows current-user DPAPI master key, deriving separate encryption and lease-signing keys. The local operator CLI supports hidden-input provisioning, metadata-only status and local revocation. A fixed, read-only private GitHub README adapter uses one scoped credential and returns only metadata through MCP. Provider token revocation and stronger process isolation remain future work.

Signed agent delegation preserves the original user and task while narrowing grants, action budgets, expiry and delegation depth. Agent registry, key lifecycle, authenticated transport and gateway enforcement are still future work.

The repository also includes a redacted local results dashboard and an eight-case synthetic policy comparison. These show observed behavior of the current demo. They do not establish resistance to real prompt injection or production readiness.

**Current boundary:** Calls routed through the gateway are checked. An opt-in Codex `PreToolUse` hook can also deny many local tool calls, but hosted browser/search and some specialized paths can bypass hooks; hooks can also fail open on timeout or execution failure. Other clients, including ChatGPT web, Kimi and Antigravity, are outside this integration. There are no authenticated desktop or approver sessions, production hostile-code sandbox, broad provider adapters, or mandatory OS-level containment. Do not use this prototype as a production boundary for credentials or private data.

## Real local workspace MCP

### Sandboxed document inspection

`inspect_document(content)` computes byte, character, line and word counts plus a SHA-256 hash of up to 256 KiB of real UTF-8 text. It uses a fixed `/usr/bin/python3 -I` program inside WSL/Bubblewrap. Text enters only through stdin, never shell arguments or executable code. The adapter returns metadata only and does not persist the submitted document. Inputs have restricted confidentiality and untrusted integrity; the signed task, capability, shared action budget, revocation and audit gates all run before the sandbox starts.

Set `AI_CHAKRAVYUH_WSL_DISTRO` and `AI_CHAKRAVYUH_LINUX_WORKSPACE` in the workspace MCP server environment to enable it. Both must be present. On this laptop the values are `Ubuntu` and `/home/vaibhav_bhagat/ai-chakravyuh-sandbox`. WSL2, Bubblewrap and Python 3 must already be installed. Missing configuration, unavailable WSL, timeout, nonzero exit or malformed output cause failure with no host fallback. The fixed operation has a 15-second execution timeout, 5-second CPU limit and 512 MiB address-space limit; resolving the Linux workspace can take another 30 seconds. This is a local fixed-function tool, not support for running arbitrary model-generated code. The general runner captures process output in memory, so it must continue to receive only bounded trusted programs.

A real MCP call on this laptop inspected the current README and returned matching counts/hash, reported no `/mnt/c` visibility, and produced a verified gateway audit. The configured sandbox tool will appear after the desktop reloads the server. [Bubblewrap documentation](https://github.com/containers/bubblewrap) explains the namespace boundary; [Python subprocess documentation](https://docs.python.org/3/library/subprocess.html) describes stdin and timeout behavior.

### Controlled public web references

The workspace MCP server also exposes `read_web_reference(reference_id)`. Its fixed catalog currently contains `python-tomllib` (Python's TOML documentation) and `python-robots` (Python.org's robots.txt). `workspace_security_status` lists the exact URLs. Each read passes through a signed `web.read` grant, descriptor approval, request-bound capability, the shared 100-action session budget and audit. Unknown IDs are denied before network access. The network request contains only the operator-selected URL and fixed headers; the model cannot supply a query, body, cookies or authorization. Choosing when and which reference to fetch is still observable by the remote site.

HTTPS certificates and hostnames are verified. DNS answers must all be public addresses; connections use the checked IP while retaining the original TLS hostname. Private, loopback, link-local and selected IPv6 translation ranges are denied. Redirects, compression and non-text responses are refused. Responses are limited to 256 KiB and output to 12,000 characters. Connection operations have a 10-second socket timeout and response reading has a 30-second interruption deadline; system DNS resolution is not bounded by those socket timers. The adapter does not use environment proxy settings. It is application-level network restriction, not a network sandbox.

Results include the exact URL, response hash, untrusted text and a registered artifact ID/hash for the returned excerpt. Raw response data is not stored in the audit. HTML scripts/styles are omitted from the text extraction, but prompt injection is not detected or removed: all external text remains untrusted. Requests and returned data have separate provenance: the outgoing request is fixed public operator configuration, while incoming page text is untrusted. These tools do not intercept Codex's built-in search or other web tools.

On this laptop, a live gateway call retrieved Python.org's actual robots.txt and a localhost URL request was rejected before network access. Automated tests cover DNS restrictions, connection pinning, redirect/compression/size rejection and audit/provenance. Reload the MCP connection to discover the new tool; no additional service or paid API is required. References: [OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html), [Python HTTP client](https://docs.python.org/3/library/http.client.html), and [IP address classification](https://docs.python.org/3/library/ipaddress.html).

The `ai_chakravyuh.workspace_mcp` server creates actual UTF-8 files under an explicitly configured directory and reads the public reference catalog above. Every write passes through the signed task, capability, tool approval, budget and audit gateway. It exposes `workspace_security_status`, `create_workspace_file`, `read_web_reference`, `workspace_security_evidence`, `export_workspace_evidence`, and `verify_workspace_evidence`. No paid API or remote service is needed.

The configured scope lasts one hour and permits up to 100 reserved writes per server session. Each file is limited to 256 KiB. Existing files cannot be overwritten, parent folders must already exist, and traversal, Windows reserved names, alternate data streams, symlinks and junctions are rejected. Receipts include the relative filename, byte count and SHA-256. The audit stores request hashes and events, without file contents. A failed disk write may leave a partial file, and its action reservation remains consumed.

Every new write now requires an explicit confirmation through the MCP client's form UI. The prompt names the workspace and filename, byte size, SHA-256, and a JSON-escaped content preview (first 4,000 characters, clearly marked when truncated). The checkbox defaults to false. Decline, cancellation, unsupported clients and invalid responses never reach execution. The confirmation field is injected by the SDK and is not a model-supplied tool argument. Modern clients use encrypted request state bound to the original inputs with a 120-second expiry; legacy clients use the MCP back-channel. A transport timeout/disconnect does not authorize a write. An abandoned prompt may leave only an `approval_requested` audit event. Retries can add another request event. The same approved payload cannot execute twice within one server session, even if someone later deletes its output file.

This is host-mediated confirmation, not independent human authentication: a malicious MCP client could manufacture responses. The desktop must show the user the prompt. Library and subprocess tests cover both protocol modes, but the actual desktop confirmation UI must be checked after reloading this update. No supported confirmation means no write; there is no automatic-approval fallback. See the [MCP elicitation specification](https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation).

### When the desktop returns decline without a form

Observed on this laptop: Codex returned `approval_declined` without displaying a confirmation. This verifies safe refusal, not successful human interaction. [OpenAI issue 60158](https://github.com/openai/codex/issues/60158) reports the same symptom; [Codex elicitation source](https://github.com/openai/codex/blob/main/codex-rs/codex-mcp/src/elicitation.rs) contains policy-dependent automatic-decline paths. The exact desktop cause is not established here. A declined client response must not be described as the user refusing.

For an explicit operator review, run this yourself in a terminal from the repository (replace the workspace path for your machine):

```text
uv run --locked python -m ai_chakravyuh.operator_write --source README.md --filename project-review-approved.md --workspace "C:\Users\Bhagat\AI-Chakravyuh-Workspace"
```

The command reads the actual source file, starts the workspace MCP server as a subprocess, shows its confirmation message, and requires the exact text `APPROVE`. Enter declines. It refuses redirected/piped stdin or stdout, accepts only the expected boolean form, and sends the response through MCP to the same gateway. The write has a 120-second, single-use preflight tied to the exact proposal and parent directory identities. Changed state or an existing target requires a fresh request. Existing files remain protected. Choose another filename for another approved copy. The output reports the gateway receipt or rejection, and events use the normal workspace audit directory. Refresh the dashboard afterward to inspect them. No desktop permission settings are changed. Preflight does not eliminate malicious same-user parent-swap races or prove arbitrary side effects safe.

This is a separate operator-run client, not a repair of Codex's form UI. It starts a fresh scoped task, as a server restart does. Terminal interactivity helps prevent accidental unattended confirmation; it is not authentication against another process running as the same user. Content previews remain bounded to 4,000 characters; inspect the full source file before approving if the preview is truncated. Do not run this client automatically to turn a desktop denial into an approval.

Run these PowerShell commands from the repository to register a dedicated output folder:

```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\AI-Chakravyuh-Workspace" | Out-Null
codex mcp add ai-chakravyuh-workspace --env "AI_CHAKRAVYUH_WORKSPACE_ROOT=$env:USERPROFILE\AI-Chakravyuh-Workspace" -- "$PWD\.venv\Scripts\python.exe" -m ai_chakravyuh.workspace_mcp
```

Reload the MCP connection in the desktop host. Call `workspace_security_status`, then `create_workspace_file` with a new relative filename and real content you want to save. Call `workspace_security_evidence` to see the recorded execution. An attempt to use `../outside.txt` or overwrite that filename returns an error and records `adapter_failed`. The earlier Codex hook allowlist does not include this server; its installation and coverage must be reviewed separately before enabling that hook again.

Generate a local presentation page after calls with `uv run --locked python -m ai_chakravyuh.dashboard --workspace --state-dir "$env:LOCALAPPDATA\AI-Chakravyuh\workspace-state"`. Open the resulting `dashboard.html`. It distinguishes policy decisions, approvals, recorded completions, execution errors and containment events. Add `--task-id <UUID>` to show one task. The latest 100 matching events and full-chain integrity use the same database snapshot. Started calls without a terminal record are marked unknown, not successful. Regenerate it to update the snapshot; it never includes submitted file content. The HTML is unsigned; retain the separate authenticated evidence bundle for verification.

Security state defaults to `%LOCALAPPDATA%\AI-Chakravyuh\workspace-state`; override it with `AI_CHAKRAVYUH_WORKSPACE_STATE`. State and workspace directories cannot contain each other. Windows checkpoint keys persist with current-user DPAPI; on other systems they last only for the server process. Agent-submitted text is conservatively labeled restricted and untrusted. This is local configured authority, without an independently authenticated approver or a complete record of the agent's source dependencies. Restarting starts a new task and budget. This adapter does not isolate a hostile concurrent local process: path validation and opening are separate operations. Use a dedicated output folder, and do not automatically execute files it creates. Other desktop tools remain outside this gateway.

## Local MCP demonstration

Run `uv run --locked python -m ai_chakravyuh.demo_mcp` from the repository to start a local stdio MCP server. It exposes `security_status`, `try_synthetic_report`, `security_evidence`, `codex_hook_evidence`, `export_security_evidence`, and `verify_security_evidence`. The report content is fixed synthetic data. An internal destination writes only `demo_state/internal_report.txt`; an external destination is denied with no file or network effect. The evidence tools verify the audit chain and return redacted stages, reasons, a chain head and observed fixed-file effects. Evidence export returns a signed JSON bundle capped at 1 MiB; the verifier detects modified events, removed records and invalid checkpoint signatures. The server returns verdicts and metadata, not the confidential-labeled report bytes. `demo_state/` is ignored by Git.

On Windows, the demo automatically stores its checkpoint key as current-user DPAPI ciphertext in ignored `demo_state/demo-checkpoint-key.dpapi`, so evidence remains verifiable after an MCP restart. Other platforms use a process-only key unless `AI_CHAKRAVYUH_DEMO_CHECKPOINT_KEY` is set to 64 hexadecimal characters (32 random bytes). For a Windows deployment that needs to override the DPAPI key file, PowerShell can set a persistent per-user value with `setx AI_CHAKRAVYUH_DEMO_CHECKPOINT_KEY ([Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)))`, then restart the desktop host. The environment override is a demo convenience, not production-grade secret storage; managed key rotation and recovery are not implemented.

The Codex Desktop host supports local stdio MCP servers. After installing dependencies, register this demo with `codex mcp add ai-chakravyuh-demo -- <absolute-path-to-repo>/.venv/Scripts/python.exe -m ai_chakravyuh.demo_mcp`, using the actual Windows path to `python.exe`. Confirm it with `codex mcp list`, then inspect **Settings > MCP servers** in Codex Desktop. On this laptop, `ai-chakravyuh-demo` is registered and enabled. Ask for `security_status`, run the synthetic internal and external attempts, then request `security_evidence` to see the verified results. This local route does not require a paid API or a public HTTPS deployment. Regular ChatGPT custom MCP apps are a separate path: ChatGPT web requires a remote HTTPS endpoint or tunnel, while local desktop-only plugin submission is limited to approved partners. Neither connector type by itself intercepts unrelated built-in tools.

## Codex Desktop local tool policy hook

For a module-by-module account of what is implemented and what remains, see [implementation status](docs/implementation-status.md). The working presentation path uses real web and local document resources; the broader industrial deployment described in the blueprint is still work in progress.

The fixed private GitHub README reader is an optional workspace MCP route. Set `AI_CHAKRAVYUH_GITHUB_VAULT` to the initialized DPAPI vault directory when launching the workspace server to expose `read_private_repo_readme`. The route uses an exact `github.read`/`github:vaibhavbhagat123455/AI-Chakravyuh:README.md` scope, redeems one short-lived lease, calls GitHub's fixed read-only contents endpoint, and returns a size and digest without private file text or the token. GitHub's DNS published an IPv6 answer rejected by the conservative public reader, so this fixed adapter selects a checked global IPv4 address and preserves TLS hostname validation. A real read of the private repository's `README.md` returned 30,128 bytes, SHA-256 `e75e67d8e98fd8fe5ab204e0df35f1a8724b24093d33f1b3b5e994e4d8abfa87`, no raw text, and verified gateway audit. That observation does not prove desktop-wide containment. Never put a token in chat, source code, a command argument, or a Git remote URL. See [GitHub's contents API](https://docs.github.com/en/rest/repos/contents#get-repository-content) for its `Contents: read` permission.

The workspace MCP server also offers `save_untrusted_note(text)` and `recall_untrusted_note(artifact_id)`. Save accepts at most 16 KiB of UTF-8 text and returns an artifact ID without echoing the note. Recall returns the text only within the same one-hour task, marked `integrity: untrusted` and `role: data`. Both calls consume the task action budget and appear in the redacted audit. The encrypted database and its DPAPI key are under the separate workspace state directory. On non-Windows development hosts, the default memory key is ephemeral. Labels and warnings do not prevent a model from following malicious instructions in recalled text.

For exact laptop commands, the [repository-pinned evidence key](docs/evidence-key.md), and accurate demonstration claims, see the [presentation runbook](docs/presentation-runbook.md).

The real presentation command accepts `--github-vault <path>` to include the fixed private README metadata read in the same signed result and audit bundle. The eight-check live run passed on this laptop, and the separate public verifier authenticated its 111-event evidence chain. One check stores and recalls a bounded excerpt of the selected real document as encrypted, untrusted task memory. The optional GitHub check requires an operator-provisioned read-only token in the local DPAPI vault; the token, private README text and recalled memory text are not included in the saved results.

The hook accepts the documented host metadata (`cwd`, `transcript_path`, `model`, `turn_id`, `permission_mode`) without using it to authorize tools. Earlier builds rejected these fields, which could deny otherwise valid calls. Malformed input and an invalid policy now have separate audit reasons. Unknown envelope fields still fail closed and may require a compatibility update when the host changes.

Run `uv run --locked python -m ai_chakravyuh.hook_doctor` to check the saved policy against documented hook fixtures. It uses temporary audit storage, leaves desktop settings untouched, and does **not** prove live host coverage. For a workspace-only policy, review `examples/codex/workspace-tool-policy.example.json` and validate it with `--policy examples/codex/workspace-tool-policy.example.json`. Verify actual host tool names before installing; a prefix alone does not allow any tool. Enabling this policy denies covered shell/edit tools, including development tools, so use a separate presentation session after development. The hook remains opt-in; the repository does not enable it automatically.

The Codex Desktop app has a documented `PreToolUse` hook that can inspect and deny many local function calls before they run, including shell, file edits, and MCP tools. This repo includes a default-deny hook command at `src/ai_chakravyuh/codex_hook.py`, plus example hook and exact-tool policy files under `examples/codex/`. The policy permits only exact tool names under one configured Chakravyuh MCP server prefix; direct shell and other MCP server calls remain denied. Allowed MCP tools still need to enforce their own action-level policies in Chakravyuh. A denial emits protocol JSON and exit code 2 with a redacted reason on stderr. The real workspace server exposes `workspace_codex_hook_evidence` to verify recent decisions; the demo server has its older `codex_hook_evidence`. A recorded decision does not prove every host path was covered. See the [Codex hook documentation](https://learn.chatgpt.com/docs/hooks).

To opt in on this laptop, merge `examples/codex/hooks.example.json` into `%USERPROFILE%\\.codex\\hooks.json` (preserve any existing hooks), create `%LOCALAPPDATA%\\AI-Chakravyuh`, and copy the reviewed `examples/codex/workspace-tool-policy.example.json` there as `codex-tool-policy.json` for the real workspace server (or use `tool-policy.example.json` for the synthetic demo). Adjust the hook command if the repo moves. Review and trust the hook in **Codex Desktop > Settings > Hooks**. The hook writes only request hashes and decision metadata to `%LOCALAPPDATA%\\AI-Chakravyuh\\codex-tool-audit.sqlite3`; tool arguments are not persisted. If the policy file is missing or invalid, supported local calls are denied.

This is a useful local control, not a complete desktop security boundary: official Codex docs exclude hosted tools such as web search and some specialized paths from hook coverage, and hook timeouts/errors can allow a call to proceed. A managed Codex deployment can pin trusted hooks by policy, but it still needs coverage checks for every enabled tool path. The fixed private GitHub README metadata route is a real, explicitly scoped provider adapter; it does not establish desktop-wide coverage. Synthetic data remains for tests only.

ChatGPT web custom MCP connections follow a separate, plan-dependent plugin flow and require a remote HTTPS endpoint or Secure MCP Tunnel. Do not assume a Plus subscription grants full custom MCP access on the web. The local desktop route above is the project's first supported connection.

Run `uv run --locked python -m ai_chakravyuh.demo_run` for a one-command demonstration that tries the external and internal destinations and generates `demo_state/dashboard.html`. After separate MCP calls, run `uv run --locked python -m ai_chakravyuh.dashboard` to refresh the page. Open it locally to see allowed and denied decisions, execution stages, audit integrity, and whether the fixed internal report was written. The page is static, has no external requests, and never displays the confidential-labeled report bytes.

Run `uv run --locked python -m ai_chakravyuh.evaluation` for a deterministic eight-case policy comparison. It reports benign requests allowed and unauthorized requests blocked for unrestricted, keyword-filter, contract-only, and contract-plus-flow baselines. These are synthetic proposed actions without an LLM; the numbers are not an AgentDojo score or a production security claim.

## Development

### Real presentation run

Run the following from this laptop's repository to exercise actual resources and save evidence:

```text
uv run --locked python -m ai_chakravyuh.real_run --source README.md --workspace "C:\Users\Bhagat\AI-Chakravyuh-Workspace" --distribution Ubuntu --linux-workspace /home/vaibhav_bhagat/ai-chakravyuh-sandbox
```

This retrieves the actual Python.org robots.txt, inspects the selected real document in WSL/Bubblewrap, rejects a noncatalog URL and a path escape, revokes only the task it just created, and verifies signed evidence. It never automatically approves a file write. Each run writes metadata-only `results.json`, `evidence.json` and `dashboard.html` to a unique directory under the workspace state's `runs` folder. On Windows, it also writes `attestation.json` and `public-key.hex`: an Ed25519 signature binding the exact evidence bundle and result summary, plus an independently usable public key. Verify with `uv run --locked python -m ai_chakravyuh.public_evidence --bundle <evidence.json> --results <results.json> --attestation <attestation.json> --public-key <public-key.hex>`. Preserve and compare the public key fingerprint through a separate trusted channel; a key supplied only beside a bundle cannot establish who signed it. A failed check produces a nonzero exit code and must not be presented as success. Network or WSL availability is required. The dashboard shows only this run's task; the evidence bundle retains the shared audit chain. This is a real gateway control demonstration, not a general prompt-injection benchmark or a full-desktop protection claim. The separately verified operator approval flow remains the way to demonstrate an allowed real file creation.

### Operator task containment

`uv run --locked python -m ai_chakravyuh.task_control list` shows the latest 100 stored workspace tasks, expiry, reserved-action counts and revocation state. This is stored metadata, not independent signature verification: session signing keys live in the server process. To block an exact task, run `uv run --locked python -m ai_chakravyuh.task_control revoke --task-id <UUID>` using the ID returned by `workspace_security_status`. Revocation persists in the budget database and blocks future reservations by an already-running server. Status now reports `revoked` and `used_actions`.

For an operator-reviewed anomaly, run `uv run --locked python -m ai_chakravyuh.task_control contain --task-id <UUID>`. The CLI verifies the full audit chain, then checks the latest task events for three distinct denied invocations within five minutes. With no burst it changes nothing; with a burst it revokes only that task and records `operator_denial_burst_contained`. This is an explicit operator command, not a model-callable tool or automatic trigger. It can be fooled by a model deliberately making denied calls, so the operator must review the evidence before using it. [OWASP's agent security guidance](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) recommends monitoring and controlled response, while a local denial count alone is only a signal.

This operator CLI is separate from agent-facing MCP tools and has no un-revoke command. It relies on OS access to the state directory, not a separate authenticated operator identity. Revocation does not cancel an action already reserved or reverse completed effects. Restarting creates a new task, which must be reviewed separately. If audit recording fails, the revocation stays enforced and the command explicitly reports the audit failure. Keep the original audit database for investigation. `--state-dir <directory>` can select another existing state store before the subcommand.

### Windows credential vault

Run `uv run --locked python -m ai_chakravyuh.credential_admin init` once, then `uv run --locked python -m ai_chakravyuh.credential_admin status`. State defaults to `%LOCALAPPDATA%\AI-Chakravyuh\credential-vault`; pass `--state-dir <directory>` before the subcommand to select another operator-controlled location. The encrypted database and protected master key must stay outside agent-writable output folders.

For provider adapters, `store` requires `--credential-id`, `--tenant-id`, `--action`, and `--resource` describing an exact scope. It reads the credential through a hidden terminal prompt and refuses noninteractive input or an echoing fallback. There is no credential argument, retrieval command, or MCP provisioning tool. `revoke --credential-id <id>` disables that credential and its leases locally; it does not revoke the provider's token. Only the fixed GitHub README reader is currently wired to this vault.

Trusted adapters can call `open_windows_broker(state_dir)` without supplying raw keys. The factory refuses missing or damaged keys for existing databases and never falls back to plaintext or a new key. Back up the encrypted database and DPAPI key together with an appropriate Windows profile recovery strategy. Rotation and portable recovery are not implemented. DPAPI does not protect against another process controlling the same user session. [Microsoft's DPAPI documentation](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) describes the user/profile boundary; [OWASP secret lifecycle guidance](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) informs the separation of provisioning, use and revocation.

Check workspace setup with `uv run --locked python -m ai_chakravyuh.doctor` from the repository. Add `--json` for structured output or `--config <path>` to inspect a specific Codex user config. It checks package installation in the current interpreter, the workspace MCP launch entry, directory separation, and the existing audit hash chain through a read-only SQLite connection. It does not execute configured commands, change configuration, create missing state, or print unrelated environment values. Missing audit history is marked pending; failed checks return exit code 1. Host tool discovery, managed/project overrides, hooks, write permissions and external checkpoint verification require separate validation.

Implementation references: [Python TOML parsing](https://docs.python.org/3/library/tomllib.html) and [installed package metadata](https://docs.python.org/3/library/importlib.metadata.html).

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
