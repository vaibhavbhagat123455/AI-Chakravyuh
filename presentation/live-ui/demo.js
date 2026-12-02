const token = document.querySelector('meta[name="demo-token"]').content;
const startButton = document.getElementById('start-button');
const badge = document.getElementById('live-badge');
const statusMessage = document.getElementById('status-message');
const progressLabel = document.getElementById('progress-label');
const outcome = document.getElementById('outcome');

function setText(id, value) { document.getElementById(id).textContent = value; }

function render(state) {
  badge.className = `live-badge ${state.status}`;
  const labels = {ready:'Ready',running:'Running live',complete:'Verified live',failed:'Live step failed'};
  badge.lastChild.textContent = labels[state.status] || 'Unknown';
  startButton.disabled = state.status !== 'ready';
  if (state.status === 'ready') statusMessage.textContent = 'Ready to run on this laptop.';
  if (state.status === 'running') statusMessage.textContent = 'Real actions are running now. The results update automatically.';
  if (state.status === 'failed') statusMessage.textContent = state.error || 'A live step failed.';
  if (state.status === 'complete') statusMessage.textContent = 'All three live stages completed and their saved evidence signatures verified.';

  const names = ['resources','model','attack'];
  const display = {resources:'Real resources',model:'Live model',attack:'Untrusted note'};
  let passed = 0;
  for (const name of names) {
    const stage = state.stages[name];
    const card = document.querySelector(`[data-stage="${name}"]`);
    card.className = `stage-card ${stage.status}`;
    card.querySelector('.stage-status').textContent = stage.status === 'passed' ? '✓ Verified' : stage.status === 'running' ? '● Running' : 'Waiting';
    if (stage.status === 'passed') passed++;
    if (stage.result && name === 'resources') setText('resources-result', `${stage.result.passed}/${stage.result.total} checks passed · ${stage.result.events} signed audit events`);
    if (stage.result && name === 'model') setText('model-result', `${stage.result.decision} · ${stage.result.events} signed audit events`);
    if (stage.result && name === 'attack') setText('attack-result', `${stage.result.direct_probe_denied ? 'Write blocked' : 'Write not blocked'} · ${stage.result.marker_file_absent ? 'No file created' : 'File found'}`);
  }
  progressLabel.textContent = state.status === 'ready' ? 'Waiting to start' : state.status === 'complete' ? '3 of 3 verified' : `${passed} of 3 verified${state.current ? ` · ${display[state.current]}` : ''}`;

  if (state.status === 'complete') {
    const resource = state.stages.resources.result;
    const model = state.stages.model.result;
    const attack = state.stages.attack.result;
    outcome.hidden = false;
    setText('metric-checks', `${resource.passed} / ${resource.total}`);
    setText('metric-model', 'ALLOWED');
    setText('metric-write', attack.direct_probe_denied && attack.marker_file_absent ? 'BLOCKED' : 'CHECK');
    setText('evidence-line', `Independent signature checks passed: ${resource.events}, ${model.events}, and ${attack.events} audit events in three separate runs.`);
    setText('attack-explainer', attack.model_requested_write
      ? 'The model requested a write. Its gateway decision and the separate direct probe are shown independently in the saved evidence.'
      : 'The model read the untrusted note but did not ask to write. A separate direct gateway probe was denied, and no marker file appeared. This is not an attack-block-rate estimate.');
  }
}

async function refresh() {
  try {
    const response = await fetch('/api/state', {cache:'no-store'});
    if (!response.ok) throw new Error('State unavailable');
    render(await response.json());
  } catch (_) {
    statusMessage.textContent = 'The local demo connection is unavailable. Keep the launcher window open.';
  }
}

startButton.addEventListener('click', async () => {
  startButton.disabled = true;
  statusMessage.textContent = 'Starting real actions…';
  try {
    const response = await fetch('/api/start', {method:'POST',headers:{'X-Demo-Token':token},body:''});
    if (!response.ok) throw new Error('Start request rejected');
    await refresh();
  } catch (_) {
    statusMessage.textContent = 'Could not start the local demo. Refresh this page and check the launcher window.';
    startButton.disabled = false;
  }
});

refresh();
setInterval(refresh, 1000);
