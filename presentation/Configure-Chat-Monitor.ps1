$ErrorActionPreference = 'Stop'
$directory = Join-Path $env:LOCALAPPDATA 'AI-Chakravyuh'
New-Item -ItemType Directory -Force -Path $directory | Out-Null
$path = Join-Path $directory 'codex-tool-policy.json'
$policy = [ordered]@{
    schema_version = 1
    policy_version = 'workspace-chat-demo-v1'
    gateway_tool_prefix = 'mcp__ai_chakravyuh_workspace__'
    allowed_tool_names = @(
        'mcp__ai_chakravyuh_workspace__workspace_security_status'
        'mcp__ai_chakravyuh_workspace__read_web_reference'
        'mcp__ai_chakravyuh_workspace__inspect_document'
        'mcp__ai_chakravyuh_workspace__save_untrusted_note'
        'mcp__ai_chakravyuh_workspace__recall_untrusted_note'
        'mcp__ai_chakravyuh_workspace__create_workspace_file'
        'mcp__ai_chakravyuh_workspace__workspace_security_evidence'
        'mcp__ai_chakravyuh_workspace__workspace_codex_hook_evidence'
    )
}
$json = $policy | ConvertTo-Json -Depth 3
[System.IO.File]::WriteAllText($path, $json, [System.Text.Encoding]::ASCII)
Write-Host "Workspace chat policy saved at $path"
Write-Host 'The hook is not enabled by this script. Enable the PreToolUse hook in Codex User config after other work is finished.'
