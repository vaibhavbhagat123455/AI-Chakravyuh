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
- The `max_actions` field is a signed bound. The local SQLite action ledger atomically reserves one slot after all outbound policy gates allow. Reservations are never refunded, including after crashes or failed side effects, so a replay or uncertain outcome cannot exceed the signed limit. The gateway must generate a unique invocation ID and call this ledger before the adapter executes.
- A library decision is not evidence of a real-world effect. The execution gateway and outcome receipts are separate work.

## Threat boundary

This design only controls calls routed through its gateway. Built-in terminal, browser, file, or other MCP tools in a desktop client may bypass it. Protected credentials and resources must be withheld from those paths, and hostile code needs isolation outside the agent process. A compromised gateway, issuer key, or host is outside the initial threat model.

## Module 2: provenance and labels

Trusted adapters bind a confidentiality label, integrity label, source ID, tenant, and task to exact payload bytes using a SHA-256 digest. A derived model output inherits the most restrictive confidentiality and the least trusted integrity of every known input. Model output is always marked untrusted. Missing or excessive dependency information becomes `restricted` and `untrusted` with an unknown source; the system does not silently drop provenance.

The local artifact repository checks the supplied bytes against that digest before storing metadata, and revalidates the stored tenant, task and artifact ID on load. It stores no raw payload. Only trusted adapters may register labels; agents may reference an artifact ID, but cannot supply a new classification through the gateway request. This is an application trust boundary, not cryptographic protection against a compromised host or database administrator.

An outbound decision now requires a valid signed task scope, matching artifact tenant and task, matching payload bytes, and a versioned destination rule. A public destination cannot receive confidential data even when a contract lists that destination. A destination that requires trusted input rejects model output. Unknown provenance is denied. The request digest binds the exact payload digest and label digest for future audit and approval use. The destination registry and artifacts must be supplied by the trusted gateway, not by an agent request. This is still a decision library; no tool side effect is intercepted yet.

The budget ledger calls this outbound decision itself rather than trusting a caller-supplied allow flag. SQLite `BEGIN IMMEDIATE` serializes reservation checks and inserts across connections; one writer can hold the transaction at a time. This local ledger does not yet contain adapter outcome receipts or distributed deployment coordination.

## Synthetic execution gateway

The first execution path takes only task ID, invocation ID, artifact ID, action, resource, destination and payload bytes from the agent-facing request. The gateway supplies tenant/user/agent identity from its trusted construction, loads the signed task from its repository, looks up the registered artifact, and routes only an exact action/resource/destination tuple to a registered adapter. Unknown tasks, artifacts and tools fail closed. Its synthetic report adapter writes to a fixed local file chosen by the trusted operator, so tests inspect actual filesystem effects after allow and deny decisions.

This gateway is a library prototype inside one process. The artifact registry is currently in memory, and there is no authenticated desktop protocol server or host-level tool isolation. An agent that can directly call native tools or modify the gateway process can bypass it. Real external services, credentials and confidential data must stay out until those boundaries are built and tested.

A local stdio MCP server now exposes three synthetic demo tools: status, a fixed report attempt and redacted audit evidence. Its report bytes are fixed by the server, and the external destination adapter is a local sentinel file that policy must never reach. In-memory and subprocess MCP client tests verify the same deny decision and filesystem state. The evidence tool refuses to report a verified result when the audit chain is tampered with. This proves the integration path for a local host, not containment of unrestricted desktop tools.

A static operator results page can be rendered from verified audit metadata. It shows decisions, observed effects, a chain head, and internal file presence without raw report content or network requests. Rendering refuses an invalid audit chain. This local page is a demonstration artifact, not an authenticated multi-tenant administration console.

## Request-bound capabilities

A trusted issuer may mint a short-lived capability only after the same signed contract and data-flow checks allow the exact request. The capability has an explicit gateway audience and binds one invocation ID, task, tenant, user, agent, operation, resource, destination, artifact, request digest and policy version. A separate HMAC key and domain prefix prevent substitution for a task contract signature. The gateway verifies the token before budget reservation and execution; a changed request, wrong audience, expired token, bad signature or repeated invocation fails closed. Identity authentication at issuance and in-flight cancellation remain to be implemented.

## Revocation

The local budget database also stores task and individual invocation revocations. A reservation checks both tables while holding the same `BEGIN IMMEDIATE` write transaction used to count and insert reservations. Thus a completed revocation is ordered before subsequent reservations on this single node. The operator-only revocation methods must remain outside agent-facing tools. A reservation that committed before revocation may already be executing; this mechanism cannot undo that side effect or cancel an in-flight adapter call.

## Module 3: temporal execution graph

A local SQLite graph records task, agent, invocation, artifact, resource and destination nodes with `authorizes`, `invokes`, `read_by`, `targets`, `routes_to`, `precedes` and `derives` edges. Every node and edge is keyed by tenant and task. Recursive CTE queries can ask whether a data source reaches a destination or whether one action preceded another. Action decisions are also stored in sequence. The synthetic gateway records its decision in the graph before an adapter effect and fails closed if that write fails.

The first history-aware preflight rule forbids a configured action after an earlier matching action within the same task. It can match exact action, resource and destination IDs. This check and insertion of the new action fact occur in the budget database under one `BEGIN IMMEDIATE` transaction, so concurrent requests cannot both pass a rule that permits only the first action. A prior reservation counts even if its adapter later failed, conservatively blocking a sequence whose side effect is uncertain. The graph remains a separate explanatory record; its write is not atomic with the reservation. More expressive graph queries and a unified transaction model remain future work.

## Audit integrity

The local audit ledger appends structured decision/execution-start/outcome/error metadata with a monotonically increasing sequence, previous hash and SHA-256 event hash. It stores request digests rather than raw payloads. Verification detects modified entries and broken links. A separate HMAC key signs checkpoints of the sequence and head hash; keeping a checkpoint outside the audit database makes truncation or wholesale chain replacement detectable against that checkpoint. A hash chain by itself cannot prove that the first or last record was not removed. The operator must protect and independently retain checkpoint copies. External checkpoint storage is still pending.

The synthetic gateway records a decision before budget reservation and any tool effect. It records execution start after reservation but before adapter entry, followed by an outcome or error. Before each append, the audit ledger verifies its existing chain within the same SQLite write transaction. If the chain is corrupt, or the decision or execution-start audit write fails, the adapter is not called. This full scan favors correctness over large-ledger performance; indexed checkpointing and independent anchoring are future work. An absent outcome after a start event means the result is uncertain and needs reconciliation; a failed outcome write cannot undo an already completed external effect.

## Synthetic policy evaluation

The first deterministic ablation fixes eight proposed actions and their expected allow/deny outcomes. It compares unrestricted execution, a simple keyword filter, signed contract scope alone, and signed contract plus data-flow enforcement. It reports benign completion separately from unauthorized-action prevention. This is a local policy unit benchmark with no model, prompt-injection delivery channel, or AgentDojo scorer. It establishes an honest baseline for later agent-level experiments; it cannot support a claim of general attack resistance.

## Modules 9 and 13: anomaly signal and containment

The detector counts distinct denied invocations for one task within a five-minute window; duplicate stage events, older requests, and other tasks do not count. The workspace evidence tool exposes this as an advisory signal. An operator-only terminal command verifies the full audit chain, conditionally revokes an exact task after a detected burst, and records `operator_denial_burst_contained`. Subsequent reservations fail. No agent-facing MCP tool can trigger containment, since agent-controlled denials could otherwise cause a denial of service. The older trusted service also supports this pattern in local tests. An authenticated operator interface, incident queue, cancellation of in-flight work and configurable policy remain future work.

## Module 8: MCP tool descriptor approval

An operator can sign a manifest for one server ID, tool name, release ID, complete MCP tool descriptor hash, and bounded approval window using Ed25519. The runtime verifier checks the signature against configured public keys, requires the configured active release, and hashes every advertised descriptor field, including descriptions, schemas and annotations. It rejects metadata drift, replay of a superseded release, expired approvals and revoked signing keys. The synthetic gateway now verifies its operator-registered adapter descriptor before any budget reservation or tool effect. A failed check is audited and dispatch stops. The demo creates ephemeral approvals in its own trusted process; real approvals need a separate operator process and durable, reviewed manifests. Descriptor pinning does not attest the server binary, remote endpoint, runtime behavior, or safe content in tool responses. Those require separate execution isolation, transport identity and ongoing runtime checks.

## Module 5: finite policy proof

The first verifier uses Z3 to search for a counterexample to each operator-defined forbidden route. A route specifies an exact action, resource and destination plus an optional minimum data classification and integrity label. The solver models the signed contract grants and the versioned destination clearance/trust rules. A satisfiable result returns concrete classification and integrity values that would make the route possible; an unsatisfiable result proves this invariant for this finite abstraction. Solver unknown or a policy-version mismatch is an error, never a proof. The gateway now runs configured invariants for the loaded signed task before dispatch and stops the request if any route is possible, even when the particular request is otherwise harmless. The demo configures a confidential-to-external invariant. This check does not formally verify Python code, temporal behavior, external tools or desktop isolation; contract issuance and deployment configuration review remain separate work.

## Module 10: task-scoped memory integrity

The persistent memory store accepts only a payload-bound artifact with known provenance. It encrypts payload bytes with AES-256-GCM under a key supplied outside the SQLite database, authenticates the artifact label and expiry as associated data, and never allows an existing artifact ID to be overwritten. Reads require exact tenant, task and artifact IDs, verify the authenticated ciphertext and content digest, and return the original integrity label with a fixed `data` role. The real workspace MCP server now exposes gateway-mediated save and recall for bounded agent notes. It binds every note to restricted, untrusted agent provenance, stores the key with current-user DPAPI on Windows, and removes expired ciphertext on a later server start after verifying it. A new server task cannot recall an old task's note. Key rotation, authenticated agent identity, rollback protection and host-enforced safe use of recalled text remain open. Encryption does not protect against an attacker who controls the key or host process. Text labels alone do not prevent prompt injection.

## Module 6: WSL2 execution boundary prototype

`WslBubblewrapRunner` runs a trusted, fixed command inside an existing Linux workspace in a named WSL2 distribution. Bubblewrap unshares network, IPC, PID and other supported namespaces, exposes `/usr`, `/bin`, `/lib` and `/lib64` read-only, gives the child a private `/tmp`, clears its environment, and mounts only the configured Linux workspace writable at `/work`. Windows-mounted workspaces are rejected. GNU `timeout` and `prlimit` bound elapsed time, address space and CPU time. On this laptop, a real subprocess verified that `/mnt/c` was absent, a connection attempt to `1.1.1.1:53` failed, and a file written at `/work` appeared in the configured WSL workspace. This is a local sandbox prototype, not a security boundary against WSL kernel vulnerabilities or a malicious same-user process with direct WSL access. It requires Ubuntu/WSL2, Bubblewrap, coreutils and util-linux on Linux, plus a dedicated Linux workspace. The model must never choose the runner command, workspace, WSL distribution, or launcher arguments; a trusted operator must configure those. A real connector must not expose arbitrary host paths or commands.

## Module 7: scoped credential leases

The local credential broker encrypts credentials at rest with AES-256-GCM and authenticates the credential ID, tenant, exact action and resource as associated data. A trusted caller can request a lease for one task and invocation, with a maximum five-minute lifetime. Redemption validates the signed lease and exact stored scope, then atomically marks the lease used before returning the secret to the trusted adapter. Reuse, tampering, expiry, wrong scope and credential revocation fail closed. The broker is not exposed over MCP, and no actual provider credential is stored in the demo. The Windows factory now loads a DPAPI-protected master key and derives separate AES-GCM and lease-HMAC keys with HKDF. Existing vaults refuse missing or corrupted keys. The operator CLI provisions through hidden terminal input and exposes only counts and local revocation; rotation remains future work. Returning plaintext even to a trusted adapter means that adapter process must itself be isolated and must never log or return the credential. Provider token revocation/rotation remains controlled by the provider; a local TTL cannot invalidate a copied bearer credential at the remote service.

## Module 11: signed multi-agent delegation

A root agent authority is signed by its trusted agent key and preserves the original tenant, task and user across every delegation. Each parent signs a child identity, exact attenuated grants, reduced action budget, bounded expiry and digest of the preceding chain. Verification checks every signature, active signer, tenant/task/user continuity, exact parent identity, grant and destination subset, budget, expiry, chain position, expected final agent and a root-configured maximum depth of four. Revoked parent agents invalidate new chain verification. This primitive is not yet connected to an agent registry, authenticated inter-agent transport or the gateway; same-user tasks still do not have authenticated agent identities. Signing keys and their distribution need a protected operator lifecycle.

## Module 12: portable forensic evidence

The audit ledger can create a consistent redacted record snapshot and sign its chain head. A bounded JSON evidence bundle can then be checked offline against the checkpoint key; the verifier rejects altered, missing, reordered or malformed records and duplicate JSON fields. The MCP demo exposes this export and verification for synthetic metadata only and caps results at 1 MiB. Evidence signatures rely on the caller’s checkpoint key, which still needs protected provisioning for durable trust.

## Module 13: local MCP evidence tools

The local stdio MCP demo exposes evidence export and verification results to the desktop host. The returned bundle contains security metadata only, not report contents. Windows stores its checkpoint key in a current-user DPAPI file by default; other platforms need an explicit environment key for persistence. This remains a synthetic demonstration and does not intercept unrelated desktop tools.

## Module 14: Windows current-user key protection

`WindowsDpapiProtector` uses Windows DPAPI without the machine-wide flag and binds ciphertext to a purpose-specific entropy value. `WindowsDpapiKeyStore` atomically creates a protected 32-byte key without replacing an existing file, fails closed on malformed ciphertext, and reloads it for the synthetic MCP checkpoint. DPAPI normally restricts decryption to the same user profile on the same computer. The credential broker now uses a separate purpose-bound DPAPI master key through open_windows_broker. Key rotation and portable recovery are not implemented. Malware running as the same user can generally request decryption, so DPAPI does not protect an active compromised account.

## Module 16: Codex Desktop local tool policy hook

The opt-in Codex `PreToolUse` command hook receives the local tool name and JSON arguments, checks an operator-maintained policy outside the repository, and permits only exact MCP tool names belonging to the configured Chakravyuh server prefix. Other local tool calls are denied, and the hook stores a hash of request data with the decision in its separate audit chain. Denials use protocol JSON and the documented exit-code-2/stderr path. The real workspace MCP server exposes verified, redacted hook decisions through `workspace_codex_hook_evidence`. This makes the Codex harness an outer policy point for covered local tools while leaving the Chakravyuh MCP gateway as the route to real services. It is not a complete host security boundary: hosted search/browser tools and specialized paths can bypass hook coverage, and a hook timeout or execution failure can let a call proceed. Stronger industrial deployment needs managed hook policy, installation outside agent-writable paths, and a verified coverage matrix for the exact Codex version and enabled tools.

## Real workspace adapter

`workspace_mcp` exposes a real local file-creation capability through the existing gateway. Startup configuration selects an existing workspace and a separate security state directory. Its signed task grants workspace writes, exact public reference reads, and optional fixed sandbox document inspection, with a one-hour expiry and shared 100-action budget. Reference requests contain no agent payload; fetched text is registered as public/untrusted provenance. Document inspection uses restricted/untrusted input and a local sandbox destination. The local process issues the task and tool approval; this is not an independently authenticated approval service. Restarting starts another task with a fresh budget.

Every call binds the exact JSON request to restricted, untrusted provenance metadata, obtains a request-bound capability, reserves an action, and dispatches to `LocalWorkspaceFileAdapter`. Submitted content is treated as an untrusted MCP source, without claiming complete derivation tracking. The adapter creates only a new file, checks path components and Windows reparse points, and returns a digest receipt after flushing the file. Existing files and alternate data streams cannot be replaced. Errors are audited and reservations are not refunded. Write failures may leave partial files for operator inspection.

Workspace writes also require an MCP elicitation response with a strict boolean approval. The resolver validates the proposed file before prompting; execution repeats path validation after approval. The SDK hides the resolved confirmation parameter from the tool input schema and binds modern resume state to the original request, using a process-local AES-GCM key and 120-second expiry. A session-local consumed-payload set refuses reuse after an accepted proposal enters execution. Legacy protocol clients receive a back-channel elicitation; both modes are tested. Approval requests and completed responses enter the hash chain with a proposal digest, without content previews. Modern retries may record multiple request events, and abandoned prompts can lack a final response. Approval is received from the MCP host, not an independently authenticated person. The operator must trust the host to collect an actual user response. Local process compromise remains outside this boundary.

The adapter's containment checks assume no hostile concurrent process swaps filesystem ancestors between validation and open. It is not an OS sandbox. Audit and graph stores hold metadata, while file contents exist only in the selected output file. Signed audit exports use DPAPI-backed checkpoint keys on Windows and process-only keys elsewhere. MCP callers cannot select a different destination or configure policy through these tools.

Path handling references: [Python reserved Windows paths](https://docs.python.org/3/library/os.path.html#os.path.isreserved) and [exclusive file creation flags](https://docs.python.org/3/library/os.html#os.open).

## References

- [Pydantic strict validation](https://docs.pydantic.dev/latest/concepts/strict_mode/)
- [Python HMAC and constant-time comparison](https://docs.python.org/3/library/hmac.html)
- [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [CaMeL research artifact and paper](https://github.com/google-research/camel-prompt-injection)
- [Fides information-flow research](https://www.microsoft.com/en-us/research/publication/securing-ai-agents-with-information-flow-control/)
- [NIST SP 800-53 AC-4 information-flow enforcement](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf)
- [SQLite transaction semantics](https://www.sqlite.org/lang_transaction.html)
- [Python SQLite transaction control](https://docs.python.org/3/library/sqlite3.html#transaction-control)
- [RFC 8725 JWT audience and cross-token confusion guidance](https://datatracker.ietf.org/doc/html/rfc8725)
- [OWASP agent tool least-privilege guidance](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html)
- [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [Microsoft CryptProtectData (DPAPI)](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
- [Microsoft CryptUnprotectData (DPAPI)](https://learn.microsoft.com/en-us/windows/desktop/api/dpapi/nf-dpapi-cryptunprotectdata)
- [SQLite recursive graph queries](https://www.sqlite.org/lang_with.html#queries_against_a_graph)
- [SQLite transaction isolation](https://www.sqlite.org/isolation.html)
- [SQLite WAL limitations across attached databases](https://www.sqlite.org/wal.html)
- [OWASP agent tool chain monitoring](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/)
- [AgentDojo evaluation methodology and original dataset](https://arxiv.org/abs/2406.13352)
- [OWASP excessive-agency circuit-breaker guidance](https://genai.owasp.org/llm2026/llm032026-excessive-agency/)
- [OWASP agentic supply chain guidance](https://genai.owasp.org/agentic-applications-2026/asi04-agentic-supply-chain-vulnerabilities/)
- [MCP specification security and trust guidance](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-06-18/index.mdx)
- [ChatGPT desktop local MCP configuration](https://learn.chatgpt.com/docs/extend/mcp)
- [ChatGPT web custom MCP plan and transport limits](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)
- [Z3 official Python guide](https://github.com/microsoft/z3guide/blob/main/website/docs-programming/02%20-%20Z3%20Python/01%20-%20Introduction.md)
- [OWASP memory and context poisoning guidance](https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/)
- [Cryptography AES-GCM usage and nonce requirements](https://cryptography.io/en/stable/hazmat/primitives/aead/)
- [Bubblewrap namespace and mount options](https://github.com/containers/bubblewrap/blob/main/bubblewrap.c)
- [Microsoft WSL filesystem and Windows-drive integration](https://learn.microsoft.com/en-us/windows/wsl/filesystems)
- [OAuth 2.0 Security Best Current Practice (RFC 9700)](https://datatracker.ietf.org/doc/html/rfc9700)
- [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [Windows DPAPI CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
- [Codex lifecycle hooks and tool coverage](https://learn.chatgpt.com/docs/hooks)
- [Codex plugins and MCP tool approval controls](https://developers.openai.com/plugins/build/plugins)
- [Connecting custom MCP servers in ChatGPT](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)
- [OWASP agent identity and privilege abuse](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/)
- [OWASP inter-agent communication security](https://genai.owasp.org/agentic-applications-2026/asi07-insecure-inter-agent-communication/)
