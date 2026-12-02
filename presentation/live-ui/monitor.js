const badge = document.getElementById('connection-badge');
const list = document.getElementById('event-list');
const empty = document.getElementById('empty-stream');
const workflow = document.getElementById('workflow');
const rows = new Map();
let latestSeen = '';

function put(id, value) { document.getElementById(id).textContent = value; }
function setup(id, dotId, value, state) {
  const label = document.getElementById(id);
  const dot = document.getElementById(dotId);
  label.textContent = value;
  label.classList.toggle('warn', state === 'warn');
  dot.className = `status-dot ${state === 'ok' ? 'ok' : state === 'warn' ? 'warn' : ''}`;
}
function friendlyTool(name) {
  if (name === 'Bash') return 'Terminal command';
  if (name.startsWith('mcp__')) return name.split('__').at(-1).replaceAll('_', ' ');
  return name.replaceAll('_', ' ');
}
function eventCopy(event) {
  if (event.reason.startsWith('codex_tool_blocked_')) return ['Hook denial recorded', `${friendlyTool(event.reason.slice(19))} · host effect unverified`];
  if (event.reason.startsWith('codex_tool_allowed_')) return ['Hook allowed tool call', friendlyTool(event.reason.slice(19))];
  if (event.reason === 'allowed') return ['Gateway allowed action', 'Policy and capability checks passed'];
  if (event.reason === 'executed') return ['Action executed', 'Gateway recorded the outcome'];
  if (event.reason === 'reference_not_allowed') return ['Gateway denied reference', 'Reference is outside the approved catalog'];
  if (event.reason === 'adapter_failed') return ['Gateway adapter rejected request', 'No successful execution receipt recorded'];
  if (event.kind === 'decision' || event.kind === 'error') return ['Gateway denial recorded', event.reason.replaceAll('_', ' ')];
  return [event.kind.replaceAll('_', ' '), event.reason.replaceAll('_', ' ')];
}
function severity(event) {
  if (event.reason.startsWith('codex_tool_blocked_') || event.reason === 'reference_not_allowed' || event.reason === 'adapter_failed') return 'blocked';
  if (event.reason === 'allowed' || event.reason.startsWith('codex_tool_allowed_')) return 'allowed';
  if (event.reason === 'executed') return 'executed';
  return '';
}
function eventKey(event) { return `${event.source}|${event.time}|${event.kind}|${event.reason}`; }
function makeRow(event) {
  const row = document.createElement('li');
  const sev = severity(event);
  row.className = `${sev} just-arrived`;
  const source = document.createElement('span'); source.className = 'event-source'; source.textContent = event.source;
  const main = document.createElement('div'); main.className = 'event-main';
  const [headline, detail] = eventCopy(event);
  const title = document.createElement('strong'); title.textContent = headline;
  const note = document.createElement('small'); note.textContent = `${detail} · session ${event.session}`;
  main.append(title, note);
  const time = document.createElement('time'); time.className = 'event-time'; time.textContent = new Date(event.time).toLocaleTimeString();
  row.append(source, main, time);
  row.addEventListener('animationend', () => row.classList.remove('just-arrived'), {once:true});
  return row;
}
function updateRows(events) {
  const current = new Set(events.map(eventKey));
  for (const [key, row] of rows) {
    if (!current.has(key)) { row.remove(); rows.delete(key); }
  }
  for (const event of [...events].reverse()) {
    const key = eventKey(event);
    if (!rows.has(key)) {
      const row = makeRow(event);
      rows.set(key, row);
      list.prepend(row);
    }
  }
  while (list.children.length > 100) {
    const last = list.lastElementChild;
    for (const [key, value] of rows) if (value === last) rows.delete(key);
    last.remove();
  }
}
function applyStep(name, state, label) {
  const step = workflow.querySelector(`[data-step="${name}"]`);
  step.classList.remove('done', 'active', 'denied');
  if (state) step.classList.add(state);
  step.querySelector('.step-state').textContent = label;
}
function renderWorkflow(state) {
  const events = state.timeline;
  const hookEvents = events.filter(event => event.source === 'Codex hook');
  const gatewayEvents = events.filter(event => event.source === 'Gateway');
  const hasRequest = hookEvents.length > 0;
  const latestHook = hookEvents[0];
  const hookDenied = latestHook?.reason.startsWith('codex_tool_blocked_');
  const hasGateway = gatewayEvents.some(event => ['decision', 'error', 'outcome'].includes(event.kind));
  const denied = gatewayEvents.some(event => ['reference_not_allowed', 'adapter_failed'].includes(event.reason) || event.kind === 'decision' && event.reason !== 'allowed');
  const executed = gatewayEvents.some(event => event.kind === 'outcome' && event.reason === 'executed');
  const evidenceOkay = state.hook.integrity === 'verified' && state.gateway.integrity === 'verified';

  applyStep('chat', hasRequest ? 'done' : '', hasRequest ? 'RECEIVED' : 'WAITING');
  applyStep('hook', !hasRequest ? '' : hookDenied ? 'denied' : 'done', !hasRequest ? 'WAITING' : hookDenied ? 'DENIAL LOGGED' : 'ALLOWED');
  applyStep('gateway', hasGateway ? denied ? 'denied' : 'done' : '', hasGateway ? denied ? 'REJECTED' : 'ALLOWED' : 'WAITING');
  applyStep('effect', executed ? 'done' : denied ? 'denied' : '', executed ? 'EXECUTED' : denied ? 'NO RECEIPT' : 'WAITING');
  const newEvidence = evidenceOkay && (hasRequest || hasGateway);
  applyStep('evidence', newEvidence ? 'done' : '', newEvidence ? 'VERIFIED' : 'WAITING');

  const progress = newEvidence ? 100 : executed || denied ? 75 : hasGateway ? 55 : hasRequest ? 30 : 0;
  workflow.style.setProperty('--flow-progress', progress);
  workflow.classList.toggle('has-activity', hasRequest);
  const newest = events[0];
  const newestKey = newest ? eventKey(newest) : '';
  const stateBox = document.getElementById('workflow-state');
  stateBox.classList.toggle('running', !!newest && newestKey !== latestSeen);
  stateBox.classList.toggle('denied', !!newest && severity(newest) === 'blocked');
  const stateLabel = stateBox.querySelector('span:last-child');
  stateLabel.textContent = newest ? `${eventCopy(newest)[0]} · ${new Date(newest.time).toLocaleTimeString()}` : 'Waiting for activity';
  latestSeen = newestKey;
}
function render(state) {
  const config = state.configuration;
  const verified = state.hook.integrity === 'verified' && state.gateway.integrity === 'verified';
  const ready = config.enabled_in_user_config && config.workspace_policy && verified;
  badge.className = `connection-badge ${ready ? '' : 'connecting'}`;
  badge.querySelector('span').textContent = ready ? 'Monitoring live' : 'Setup needs attention';
  setup('hook-setup', 'hook-dot', config.enabled_in_user_config ? 'Enabled in Codex' : 'Disabled in Codex', config.enabled_in_user_config ? 'ok' : 'warn');
  setup('policy-setup', 'policy-dot', config.workspace_policy ? 'Workspace tools only' : 'Policy not ready', config.workspace_policy ? 'ok' : 'warn');
  setup('integrity-setup', 'integrity-dot', verified ? 'Both chains verified' : 'Chain check unavailable', verified ? 'ok' : 'warn');

  put('allowed-count', state.counts.allowed);
  put('blocked-count', state.counts.blocked);
  put('executed-count', state.counts.executed);
  put('chain-status', verified ? 'VERIFIED' : 'CHECK');
  document.querySelector('.metric-allowed .metric-bar i').style.width = `${Math.min(100, state.counts.allowed * 9)}%`;
  document.querySelector('.metric-denied .metric-bar i').style.width = `${Math.min(100, state.counts.blocked * 12)}%`;
  document.querySelector('.metric-executed .metric-bar i').style.width = `${Math.min(100, state.counts.executed * 9)}%`;
  document.querySelector('.metric-chain .metric-bar i').style.width = verified ? '100%' : '30%';

  put('hook-events', state.hook.event_count);
  put('gateway-events', state.gateway.event_count);
  put('hook-head', state.hook.head || '—');
  put('gateway-head', state.gateway.head || '—');
  const events = state.timeline;
  put('event-total', `${events.length} new events · updates every second`);
  empty.hidden = events.length !== 0;
  list.hidden = events.length === 0;
  updateRows(events);
  renderWorkflow(state);
}
const welcomeScreen = document.getElementById('welcome-screen');
const dashboard = document.getElementById('live-dashboard');
const returnButton = document.getElementById('show-welcome');
const welcomeConnection = document.getElementById('welcome-connection');
let previousEvents = null;
let transitionTimer;
function showDashboard() {
  if (welcomeScreen.hidden || welcomeScreen.classList.contains('leaving')) return;
  welcomeScreen.classList.add('leaving');
  window.dispatchEvent(new CustomEvent('chakravyuh:view', {detail: 'dashboard'}));
  transitionTimer = setTimeout(() => {
    welcomeScreen.hidden = true;
    welcomeScreen.classList.remove('leaving');
    dashboard.hidden = false;
    dashboard.classList.add('entering');
    returnButton.hidden = false;
    const title = dashboard.querySelector('h1');
    title.tabIndex = -1;
    title.focus({preventScroll: true});
    window.scrollTo({top: 0, behavior: 'instant'});
  }, matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 550);
}
document.getElementById('open-dashboard').addEventListener('click', showDashboard);
returnButton.addEventListener('click', () => {
  clearTimeout(transitionTimer);
  dashboard.hidden = true;
  dashboard.classList.remove('entering');
  welcomeScreen.hidden = false;
  welcomeScreen.classList.remove('leaving');
  returnButton.hidden = true;
  previousEvents = null;
  window.dispatchEvent(new CustomEvent('chakravyuh:view', {detail: 'welcome'}));
  document.getElementById('open-dashboard').focus({preventScroll: true});
  window.scrollTo({top: 0, behavior: 'instant'});
});
function observeActivity(state) {
  const events = state.timeline;
  const newGatewayActivity = previousEvents !== null && events.some(event =>
    !previousEvents.has(eventKey(event)) &&
    (event.source === 'Gateway' || event.source === 'Codex hook' &&
      event.reason.startsWith('codex_tool_allowed_mcp__ai_chakravyuh_workspace__')));
  previousEvents = new Set(events.map(eventKey));
  if (newGatewayActivity) showDashboard();
  welcomeConnection.classList.remove('offline');
  welcomeConnection.textContent = 'Monitor connected · waiting for new gateway activity';
}
async function refresh() {
  try {
    const response = await fetch('/api/monitor', {cache:'no-store'});
    if (!response.ok) throw new Error('monitor unavailable');
    const state = await response.json();
    render(state);
    observeActivity(state);
  } catch (_) {
    badge.className = 'connection-badge failed';
    badge.querySelector('span').textContent = 'Connection lost';
    welcomeConnection.classList.add('offline');
    welcomeConnection.textContent = 'Monitor offline — reopen Start-Chat-Monitor.cmd';
  }
}
refresh();
setInterval(refresh, 1000);
