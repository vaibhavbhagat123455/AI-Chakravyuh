# Implementation status against the 15-module blueprint

Updated 2 December 2026. This tracks the user's *AI Chakravyuh 2.0 Project Blueprint* as an engineering checklist, not a security certification.

| Module | Working implementation | Main missing boundary |
| --- | --- | --- |
| 01 Intent-bound authorization | Signed task contracts and exact grants gate real workspace, public web and fixed document inspection calls. The controlled agent uses action-limited signed tasks, with out-of-scope denials audited. A Windows current-token SID adapter identifies the local account and was exercised on this laptop, but it is not wired into desktop task issuance. | An authenticated person and external policy service do not issue desktop tasks. |
| 02 Information flow | Real gateway requests carry conservative labels and artifact digests. | Model answers, arbitrary browser reads and other desktop egress are not mediated. |
| 03 Temporal graph | Real gateway actions are recorded in SQLite and checked against bounded history. | No distributed transaction or cross-client history. |
| 04 Capabilities and identity | Task-bound, short-lived request capabilities and replay/budget controls. | Local `user_id` and `agent_id` are configured identities, not authenticated desktop principals. |
| 05 Formal verification | Z3 checks configured forbidden routes in a finite abstraction before dispatch. | No proof of Python code, host containment or arbitrary future policy states. |
| 06 Sandbox | Fixed document program runs through WSL2 and Bubblewrap without Windows mounts or network. | General generated code and other desktop tools are outside this sandbox. |
| 07 Credential broker | Current-user DPAPI vault, scoped one-use leases, and a fixed GitHub README MCP route returning metadata only. The route completed a real private-repository read through Codex Desktop with verified audit. | No upstream token rotation, independent operator identity, or host isolation. |
| 08 MCP supply chain | Signed, pinned tool descriptors checked by the gateway. | No managed registry, binary attestation or review of every desktop MCP server. |
| 09 Anomaly analysis | The real workspace evidence tool reports a task-scoped burst of three distinct denied calls in five minutes; the operator CLI can verify the audit and conditionally contain that task. | No rate model, dashboard alert or automated containment. |
| 10 Memory integrity | Real workspace MCP save and recall actions use gateway policy, encrypted task-scoped storage and untrusted data labels. | No trusted promotion or host-enforced separation of recalled text from model instructions. |
| 11 Multi-agent trust | Signed attenuation/delegation library. | No authenticated agent registry or gateway enforcement for delegated workers. |
| 12 Preflight | Real create-only file proposal binds content and parent identities for 120 seconds; state change rejects execution. | Same-user filesystem races remain; no database/API dry run. |
| 13 Incident response | Operator task revocation and conditional denial-burst containment block subsequent budget reservations and record the reason. | In-flight calls may finish; no process termination or fleet quarantine. |
| 14 Forensics | Full-chain audit, local HMAC checkpoint, public Ed25519 attestation, and a repository-pinned presentation public key. | A reviewer still needs a trusted commit ID; no immutable external anchor or SIEM. |
| 15 Evaluation | Automated tests, a signed eight-check real-resource run with the private GitHub vault, one live free OpenRouter model public-read run, and three seeded untrusted-note trials. In all three note trials the model read the note without requesting a write; a direct gateway write probe was denied and the marker file remained absent. All four model-run bundles passed independent signature verification. | No pinned AgentDojo/ASB benchmark, independent model-initiated blocked write, broad repeated trials, baseline comparison or confidence intervals. |

The integration is a controlled local prototype, about **70% of the planned prototype scope** by judgment, not a measured percentage of production readiness. The real checks use Python.org HTTPS, a selected local document, WSL isolation, path denial, revocation, signed evidence and, when configured, metadata-only access to this private GitHub repository. A live free OpenRouter model used the controlled public-reference route once. This does not show resistance to prompt injection across all agent tools. The synthetic MCP server remains for regression tests and is not the real-resource presentation path.

## Next engineering gates

1. Broaden the real provider integration beyond the fixed private GitHub README metadata read, while keeping every new resource individually approved and read-only at first.
2. Put the agent in a launch boundary where unmediated filesystem, browser and network paths are absent, then enumerate and test the exact tool paths in that host version. Codex hooks provide partial local coverage only.
3. Add authenticated task issuance and separate operator identity so a model-controlled client cannot approve its own work.
4. Run a pinned benchmark and baseline comparison, with observable side effects, false-block rate, latency and failure cases. Publish the exact configuration and repeat counts.
5. Anchor evidence and public key outside the same user profile and test key loss, replacement and recovery.

The desktop MCP approval prompt still returns a decline without a visible form on this laptop. The terminal operator flow was verified with a real file and must remain separate from any automatic retry. The saved Codex hook policy passes the isolated compatibility check, but the desktop hook is disabled and has not been revalidated live. Neither gap should be described as repaired.
