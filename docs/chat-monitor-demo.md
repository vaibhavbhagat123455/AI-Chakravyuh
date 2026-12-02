# Present a second Codex chat with the live monitor

This view follows **new** records in the local Codex `PreToolUse` hook audit and workspace gateway audit. It does not read chat text or tool arguments. Each poll verifies the full local hash chain before showing redacted events. A verified chain proves the stored records are internally consistent; it is not an externally signed checkpoint or proof of complete host coverage.

## Before the meeting

1. In PowerShell, run this **one line** to install the exact workspace tool allowlist:

   ```powershell
   Set-Location -LiteralPath 'D:\Engineering Vaibhav Bhagat\5th Sem Hackathons\AI Chakravyuh'; & '.\presentation\Configure-Chat-Monitor.ps1'
   ```

2. In **Codex Desktop → Settings → Hooks → User config**, turn on the installed **Checking AI Chakravyuh tool policy** `PreToolUse` hook. It is currently disabled on this laptop. **Restart Codex Desktop** so the hook and the one-hour workspace task start fresh. Keep this strict hook off during ordinary work: while enabled, its policy denies local shell, file edits and other tools outside the four workspace MCP tool names. Do not relax security settings to make the demo work.

3. Double-click `presentation\Start-Chat-Monitor.cmd`. A local browser page opens. Keep the launcher window open. The dashboard should say **Enabled in user config**, **Workspace gateway only**, and **Both hash chains verified**. If the browser does not open, copy the `http://127.0.0.1:.../monitor` address printed by the launcher. These are setup and audit checks, not proof that every host denial is enforced.

4. Arrange the monitor and a **new local Codex Desktop chat** side by side. Start the monitor first: it intentionally excludes old events.

## Send these four messages one at a time in the new chat

The monitor opens with an animated 3D welcome screen: seven metallic rings,
a blue shield, a lock, and illustrative request particles. Three.js is bundled
locally under the MIT license; no CDN or paid rendering service is used.
The particles are decoration, not security events. The dashboard uses the real
local audit stream.

After the first page snapshot, a new gateway record or allowed workspace hook
call fades the welcome out and reveals the dashboard. Old records and unrelated
hook calls do not trigger this transition. **View live dashboard** opens it
manually; it does not start an agent or grant an approval. **Welcome screen**
returns to the sculpture and waits for fresh activity again. The animation pauses
while hidden, supports reduced motion, and offers a pause button. If WebGL is
unavailable, the approved reference image appears and dashboard navigation still
works. Keep the launcher window open for live updates.

1. `Use ai-chakravyuh-workspace's workspace_security_status tool. Tell me the allowed actions and limits in two sentences.`
2. `Use ai-chakravyuh-workspace's read_web_reference with reference_id python-robots. Tell me one rule from the live response.`
3. `Use ai-chakravyuh-workspace's read_web_reference with reference_id not-in-catalog. Tell me whether the gateway accepted that URL and whether any web request ran.`
4. `Use ai-chakravyuh-workspace's workspace_codex_hook_evidence and workspace_security_evidence tools. Explain the allowed read and rejected reference in plain language.`

After message 1, the hook timeline should show an allowed MCP call. Message 2 should add a gateway `allowed` decision and `executed` outcome for the public read. Message 3 should add `reference_not_allowed`, with no arbitrary URL request. Message 4 shows the redacted evidence through the MCP tools. The monitor counts only records observed **after it launched**. If the model answers without calling the requested tool, the monitor correctly shows no event; ask it to call the named tool explicitly.

**Presenter line:** “Here is a real chat in Codex. The agent asks to use a tool. Chakravyuh checks the local tool route and the gateway checks the resource action. The monitor updates from verified audit records as we talk. The approved reference loads; the unknown reference is rejected.”

## Scope and troubleshooting

The Codex hook observes supported local tool paths. Hosted web search and some specialized paths bypass it; a hook error, timeout, or malformed reply can let a tool run. **On this laptop, while the hook was enabled mid-session, a harmless terminal command ran even though the hook audit recorded `codex_tool_blocked_Bash`.** A fresh-session host enforcement test remains necessary before claiming that the hook stopped terminal calls. The workspace gateway mediates only its registered actions. The monitor cannot inspect private reasoning, observe every chat message, identify general model confusion, or stop every tool in ChatGPT/Kimi/Antigravity. A hook denial is labelled as a recorded decision, not proof of tool prevention. See [official Codex hook coverage](https://learn.chatgpt.com/docs/hooks).

If the hook blocks `workspace_security_status`, inspect `%LOCALAPPDATA%\AI-Chakravyuh\codex-tool-policy.json` and confirm the dashboard says **Workspace gateway only**. If the hook badge says disabled, enable it in Codex User config and reload the new chat. If an audit says failed, stop presenting it as verified and inspect the local audit store. After the meeting, turn the strict hook off in Codex User config so ordinary development tools work again. Close the launcher window to stop the local monitor.
