# Controlled OpenRouter agent (public-reference pilot)

This pilot runs the `nvidia/nemotron-3-ultra-550b-a55b:free` model with a single local tool: `read_web_reference` through the real Chakravyuh workspace MCP gateway. The model request contains the user's question and, if selected, an excerpt from one of two public reference pages. The runner accepts only exact catalog IDs and checks tool arguments again before calling MCP. Its signed gateway task grants only `web.read`; attempts at another action are denied and audited before execution. It never exposes the private GitHub reader, workspace writer, memory, terminal, or browser to this model. At most four model turns and twelve tool calls are processed. The gateway verifies its audit chain before the runner reports success.

The OpenRouter key is stored in the existing Windows current-user DPAPI vault. In **PowerShell**, run this as one line from any directory:

```powershell
Set-Location -LiteralPath 'D:\Engineering Vaibhav Bhagat\5th Sem Hackathons\AI Chakravyuh'; uv run --locked python -m ai_chakravyuh.credential_admin store --credential-id openrouter-inference --tenant-id local-tenant --action model.infer --resource model:openrouter:chat-completions
```

Paste the key only at the hidden `Credential` prompt. Do not put it in a shell argument, file, issue, or chat. To revoke this local copy:

```powershell
uv run --locked python -m ai_chakravyuh.credential_admin revoke --credential-id openrouter-inference
```

The runner needs `AI_CHAKRAVYUH_WORKSPACE_ROOT` set to an existing directory. For this laptop's project workspace:

```powershell
$env:AI_CHAKRAVYUH_WORKSPACE_ROOT='C:\Users\Bhagat\AI-Chakravyuh-Workspace'; uv run --locked python -m ai_chakravyuh.controlled_agent 'Use the public Python robots.txt reference and summarize what paths are disallowed.'
```

Use only public questions. The question and fetched public text leave this laptop for OpenRouter and its selected NVIDIA provider. The runner defaults to `nvidia/nemotron-3-ultra-550b-a55b:free` and rejects model IDs without the explicit `:free` suffix. OpenRouter says this variant has zero model price; free usage is limited to 20 requests per minute and 50 per day on an unfunded account, and failed attempts count. The runner does not select or upgrade an account plan, add credits, or enable paid server tools. Availability and limits may change. NVIDIA's free endpoint says not to submit confidential or personal information and that requests may be logged for security and product improvement.

The result includes the answer, every model-requested tool name and runner/gateway decision, and whether the workspace audit verified. A successful run also writes `results.json`, `evidence.json`, `attestation.json`, and `public-key.hex` under the reported evidence directory. The Ed25519 attestation binds the exact result and audit bundle; the runner refuses to use a different public key from this repository's presentation pin. The result does not include the API key. The runner has a narrow tool surface, but it is a local process without OS isolation. It cannot attest to ChatGPT Desktop, Codex, Kimi, or Antigravity calls outside this runner. Prompt injection can still distort the answer; the security claim here is restricted tool execution, not answer correctness.

On 2 December 2026, this laptop completed a live run using the exact free Nemotron model. The model called `read_web_reference` for `python-robots`; the gateway allowed that read, and `workspace_security_evidence` verified. The standalone verifier authenticated the result and 114-event audit bundle against `docs/evidence-public-key.hex`. This is one observed run, not a model reliability estimate or an attack benchmark. To verify its saved files independently:

```powershell
$run=Join-Path $env:LOCALAPPDATA 'AI-Chakravyuh\workspace-state\runs\1f051bcbe49940238bdc5afadfd10d15'; uv run --locked python -m ai_chakravyuh.public_evidence --bundle (Join-Path $run 'evidence.json') --results (Join-Path $run 'results.json') --attestation (Join-Path $run 'attestation.json') --public-key 'docs\evidence-public-key.hex'
```

## Source checks

- [OpenRouter Nemotron free model and tool support](https://openrouter.ai/nvidia/nemotron-3-ultra-550b-a55b%3Afree)
- [OpenRouter free-model limits](https://openrouter.ai/collections/free-models/)
- [OpenRouter tool calling](https://openrouter.ai/blog/tutorials/tool-calling/)
- [NVIDIA free-endpoint data notice](https://openrouter.ai/nvidia/nemotron-3-ultra-550b-a55b-20260604%3Afree/)
