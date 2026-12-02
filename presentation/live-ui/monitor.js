const badge = document.getElementById('connection-badge');
const list = document.getElementById('event-list');
const empty = document.getElementById('empty-stream');
function put(id, value) { document.getElementById(id).textContent = value; }
function setup(id, value, warning) {
  const element = document.getElementById(id);
  element.textContent = value;
  element.classList.toggle('warn', warning);
}
function friendlyTool(name) {
  if (name === 'Bash') return 'Terminal command';
  if (name.startsWith('mcp__')) return name.split('__').at(-1).replaceAll('_',' ');
  return name.replaceAll('_',' ');
}
function description(event) {
  if (event.reason.startsWith('codex_tool_blocked_')) return ['HOOK DENIAL RECORDED', `${friendlyTool(event.reason.slice(19))} · host effect unverified`];
  if (event.reason.startsWith('codex_tool_allowed_')) return ['Allowed to reach gateway', friendlyTool(event.reason.slice(19))];
  if (event.reason === 'allowed') return ['Gateway allowed action', 'Policy and capability checks passed'];
  if (event.reason === 'executed') return ['Real action executed', 'Gateway recorded the outcome'];
  if (event.reason === 'reference_not_allowed') return ['GATEWAY DENIED REFERENCE', 'Reference is outside the approved catalog'];
  if (event.kind === 'decision') return ['GATEWAY DENIAL RECORDED', event.reason.replaceAll('_',' ')];
  return [event.kind.replaceAll('_',' '), event.reason.replaceAll('_',' ')];
}
function render(state) {
  const config = state.configuration;
  const verified = state.hook.integrity === 'verified' && state.gateway.integrity === 'verified';
  const ready = config.enabled_in_user_config && config.workspace_policy && verified;
  badge.className = `live-badge ${ready ? 'complete' : 'running'}`;
  badge.lastChild.textContent = ready ? 'Watching audit live' : 'Setup needed';
  setup('hook-setup', config.enabled_in_user_config ? 'Enabled in user config' : 'Disabled — enable in Codex', !config.enabled_in_user_config);
  setup('policy-setup', config.workspace_policy ? 'Workspace gateway only' : 'Run the setup script', !config.workspace_policy);
  setup('integrity-setup', verified ? 'Both hash chains verified' : 'Audit source missing or failed', !verified);
  put('allowed-count', state.counts.allowed);
  put('blocked-count', state.counts.blocked);
  put('executed-count', state.counts.executed);
  put('hook-events', state.hook.event_count);
  put('gateway-events', state.gateway.event_count);
  put('hook-head', state.hook.head || '—');
  put('gateway-head', state.gateway.head || '—');
  const events = state.timeline;
  put('event-total', `${events.length} new events · updates every second`);
  empty.hidden = events.length !== 0;
  list.hidden = events.length === 0;
  list.replaceChildren();
  for (const event of events) {
    const row = document.createElement('li');
    const [headline, detail] = description(event);
    row.className = headline.includes('DENIAL') || headline.includes('DENIED') ? 'blocked' : headline.startsWith('Allowed') || headline.startsWith('Gateway allowed') ? 'allowed' : '';
    const source = document.createElement('span'); source.className = 'event-source'; source.textContent = event.source;
    const main = document.createElement('div'); main.className = 'event-main';
    const title = document.createElement('strong'); title.textContent = headline;
    const note = document.createElement('small'); note.textContent = `${detail} · session ${event.session}`;
    main.append(title, note);
    const time = document.createElement('time'); time.className = 'event-time'; time.textContent = new Date(event.time).toLocaleTimeString();
    row.append(source, main, time);
    list.append(row);
  }
}
async function refresh() {
  try {
    const response = await fetch('/api/monitor', {cache:'no-store'});
    if (!response.ok) throw new Error('monitor unavailable');
    render(await response.json());
  } catch (_) {
    badge.className = 'live-badge failed';
    badge.lastChild.textContent = 'Connection lost';
  }
}
refresh();
setInterval(refresh, 1000);
