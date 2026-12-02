# Controlled Groq agent (public-reference pilot)

This pilot runs an actual Groq model with a single local tool: `read_web_reference` through the real Chakravyuh workspace MCP gateway. The model request contains the user's question and, if selected, an excerpt from one of two public reference pages. The runner accepts only exact catalog IDs and checks tool arguments again before calling MCP. It never exposes the private GitHub reader, workspace writer, memory, terminal, or browser to this model. At most four model turns and twelve tool calls are processed. The gateway verifies its audit chain before the runner reports success.

The Groq key is stored in the existing Windows current-user DPAPI vault. In **PowerShell**, run this as one line from any directory:

```powershell
Set-Location -LiteralPath 'D:\Engineering Vaibhav Bhagat\5th Sem Hackathons\AI Chakravyuh'; uv run --locked python -m ai_chakravyuh.credential_admin store --credential-id groq-inference --tenant-id local-tenant --action model.infer --resource model:groq:chat-completions
```

Paste the key only at the hidden `Credential` prompt. Do not put it in a shell argument, file, issue, or chat. To revoke this local copy:

```powershell
uv run --locked python -m ai_chakravyuh.credential_admin revoke --credential-id groq-inference
```

The runner needs `AI_CHAKRAVYUH_WORKSPACE_ROOT` set to an existing directory. For this laptop's project workspace:

```powershell
$env:AI_CHAKRAVYUH_WORKSPACE_ROOT='D:\Engineering Vaibhav Bhagat\5th Sem Hackathons\AI Chakravyuh'; uv run --locked python -m ai_chakravyuh.controlled_agent 'Summarize the public Python robots.txt rules.'
```

Use only public questions. The question and fetched public text leave this laptop for Groq inference. The model ID defaults to `openai/gpt-oss-20b`; `--model` can select a model the account actually permits. The runner does not select or upgrade an account plan. Groq's free tier has limits, and availability may change. It does not make a paid account free.

The result includes the answer, every model-requested tool name and runner/gateway decision, and whether the workspace audit verified. A successful run also writes `results.json`, `evidence.json`, `attestation.json`, and `public-key.hex` under the reported evidence directory. The Ed25519 attestation binds the exact result and audit bundle; the runner refuses to use a different public key from this repository's presentation pin. The result does not include the API key. The runner has a narrow tool surface, but it is a local process without OS isolation. It cannot attest to ChatGPT Desktop, Codex, Kimi, or Antigravity calls outside this runner. Prompt injection can still distort the answer; the security claim here is restricted tool execution, not answer correctness.

## Source checks

- [Groq chat completions endpoint and request fields](https://console.groq.com/docs/api-reference)
- [Groq local tool calling](https://console.groq.com/docs/tool-use/local-tool-calling)
- [Groq model deprecations](https://console.groq.com/docs/deprecations)
- [Groq billing tiers](https://console.groq.com/docs/billing-faqs)
