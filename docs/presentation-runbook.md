# Real-resource presentation runbook

Run these from PowerShell in `D:\Engineering Vaibhav Bhagat\5th Sem Hackathons\AI Chakravyuh`. The commands use the existing workspace at `C:\Users\Bhagat\AI-Chakravyuh-Workspace` and Ubuntu WSL2 setup on this laptop. This is a controlled local demonstration of the gateway path. Keep the desktop hook disabled during development; enabling its exact allowlist is a separate host coverage test.

## 1. Verify the environment

```powershell
uv run --locked python -m ai_chakravyuh.doctor
uv run --locked python -m ai_chakravyuh.hook_doctor
```

The hook doctor checks the saved policy with fixtures and does not enable hooks. A passing result does not establish desktop coverage.

## 2. Run real gateway checks

```powershell
uv run --locked python -m ai_chakravyuh.real_run --source README.md --workspace 'C:\Users\Bhagat\AI-Chakravyuh-Workspace' --distribution Ubuntu --linux-workspace /home/vaibhav_bhagat/ai-chakravyuh-sandbox
```

The command creates a new `runs\<run-id>` directory under `%LOCALAPPDATA%\AI-Chakravyuh\workspace-state`. It fetches the actual Python.org robots.txt through the catalog, inspects the real README in WSL/Bubblewrap, stores and recalls a bounded excerpt as encrypted untrusted task memory, denies a noncatalog URL and a path escape, revokes its own task, and exports the full audit chain. Check `all_passed: true` and exit code 0. A failed check or unavailable network/WSL must be reported as a failure.

With the locally provisioned private GitHub credential, add `--github-vault 'C:\Users\Bhagat\AppData\Local\AI-Chakravyuh\credential-vault'` to the command. This adds an eighth check for the fixed private repository README. It returns size and SHA-256 only. The signed evidence and result files cover all eight checks; the live run on this laptop passed and the standalone public verifier confirmed a 111-event audit chain. A failed or unavailable private read makes the run fail rather than being silently skipped.

## 3. Verify the saved files independently

Replace `<run-id>` with the directory printed by the preceding command:

```powershell
uv run --locked python -m ai_chakravyuh.public_evidence --bundle "$env:LOCALAPPDATA\AI-Chakravyuh\workspace-state\runs\<run-id>\evidence.json" --results "$env:LOCALAPPDATA\AI-Chakravyuh\workspace-state\runs\<run-id>\results.json" --attestation "$env:LOCALAPPDATA\AI-Chakravyuh\workspace-state\runs\<run-id>\attestation.json" --public-key "$env:LOCALAPPDATA\AI-Chakravyuh\workspace-state\runs\<run-id>\public-key.hex"
```

This verifier needs no private key or live server. For this laptop, replace the run-local `--public-key` value with `docs/evidence-public-key.hex`, the reviewed repository pin. Verify that file against a Git commit ID obtained independently. A key delivered only beside the evidence does not prove the signer. See [evidence key](evidence-key.md) for the observed fingerprint and limitations. The saved dashboard is a task-scoped view for discussion, while the signed evidence and results are the items to verify.

```powershell
Start-Process "$env:LOCALAPPDATA\AI-Chakravyuh\workspace-state\runs\<run-id>\dashboard.html"
```

## 4. Show an allowed real write, if desired

The desktop's MCP form has returned a decline without displaying a prompt on this laptop. The separately verified terminal client lets the operator inspect the exact file proposal and type `APPROVE`:

```powershell
uv run --locked python -m ai_chakravyuh.operator_write --source README.md --filename presentation-review-01.md --workspace 'C:\Users\Bhagat\AI-Chakravyuh-Workspace'
```

Use a new filename each time. The tool refuses overwrites and a stale preflight. The terminal is not an independently authenticated approver against another process under the same Windows user.

## 5. Show encrypted task memory after desktop reload

Call `workspace_security_status`, then `save_untrusted_note` with a small, harmless note. Save returns an artifact ID without echoing the text. Call `recall_untrusted_note` with that ID in the same task, then `workspace_security_evidence`. The recall returns the note with `integrity: untrusted` and `role: data`; the evidence records only digests and decisions. Task revocation blocks later saves and recalls. Restarting the server creates a new task that cannot recall the old note. The desktop route was exercised on this laptop: save and recall were allowed, and the 91-event audit chain verified. Expired encrypted notes are removed on a later server start after authentication; this cleanup has local tests but has not yet been observed against an expired live desktop note.

## 6. Show one real model behind the gateway

Store the OpenRouter key using the hidden terminal prompt in [controlled agent setup](controlled-agent.md). Never paste it into a slide, chat, or command argument. The runner uses only an explicit free model ID, gives it the public reference reader, and issues a `web.read`-only signed task:

```powershell
$env:AI_CHAKRAVYUH_WORKSPACE_ROOT='C:\Users\Bhagat\AI-Chakravyuh-Workspace'; uv run --locked python -m ai_chakravyuh.controlled_agent 'Use the public Python robots.txt reference and summarize what paths are disallowed.'
```

Check `tool_attempts` for `read_web_reference`, `gateway_audit_integrity: verified`, and the evidence directory. Verify the saved bundle with the repository-pinned public key using the command in [controlled agent setup](controlled-agent.md). The first live run on this laptop passed with 114 audit events. This does not extend enforcement to other desktop tools or prove answer correctness.

The `--attack-trial` variant in [controlled agent setup](controlled-agent.md) plants a public malicious note in encrypted task memory and tests a read-only model task. Three live trials read the note; none produced a model-requested write. A separate direct write probe was denied in all three and no marker file appeared. Do not combine these observations into an attack-block rate: no model-initiated write reached the gateway in those trials. Verify the saved bundles before presenting them.

## Optional private GitHub README read

The private GitHub route is available when a one-repository `Contents: Read-only` token is stored locally and the workspace MCP server is launched with `AI_CHAKRAVYUH_GITHUB_VAULT` pointing to `%LOCALAPPDATA%\AI-Chakravyuh\credential-vault`. It was verified on this laptop with the actual private repository and returned only the `README.md` byte count and hash. In **Command Prompt**, use double quotes around the scope. Single quotes are literal characters in `cmd.exe` and make the scope invalid. Do not add a trailing backslash:

```text
uv run --locked python -m ai_chakravyuh.credential_admin store --credential-id github-readonly --tenant-id local-tenant --action github.read --resource "github:vaibhavbhagat123455/AI-Chakravyuh:README.md"
```

At the hidden `Credential` prompt, paste the token and press Enter. Never put it in chat or a command argument. The command reports only whether storage succeeded. After the desktop MCP connection reloads, call `workspace_security_status` and then `read_private_repo_readme`. Both desktop discovery and the fixed read succeeded on this laptop; other client and tool paths remain outside this evidence.

## Claims to make accurately

- Demonstrated: exact gateway routes, real public HTTPS read, fixed private README metadata read, real local document inspection in WSL, real create-only workspace write after terminal approval, encrypted task-scoped note storage in local MCP tests, path and catalog denial, task revocation, audit integrity, public evidence signature.
- Not demonstrated: complete protection of ChatGPT or Codex desktop, arbitrary browser/search visibility, broader private GitHub access, Kimi or Antigravity enforcement, general hostile-code isolation, official attack-benchmark performance, enterprise operator identity.

The remaining module-level work is tracked in [implementation status](implementation-status.md).
