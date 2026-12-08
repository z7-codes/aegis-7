/* AEGIS-7 DevTools capture panel. MV3: chrome.devtools.network. */
const $ = s => document.querySelector(s);
const DEFAULT_BASE = 'http://127.0.0.1:8787';

let cfg = { base: DEFAULT_BASE, taskId: '', token: '', enabled: true, maxBody: 65536 };
let captured = 0, queue = [];

chrome.storage.local.get(cfg, saved => {
  cfg = { ...cfg, ...saved };
  $('#base').value = cfg.base;
  $('#task').value = cfg.taskId;
  $('#maxBody').value = cfg.maxBody;
  paintToggle();
});

function save() {
  cfg.base = $('#base').value.trim() || DEFAULT_BASE;
  cfg.taskId = $('#task').value.trim();
  cfg.maxBody = Number($('#maxBody').value) || 65536;
  chrome.storage.local.set(cfg);
}

function paintToggle() {
  const b = $('#toggle');
  b.textContent = 'Capture: ' + (cfg.enabled ? 'ON' : 'OFF');
  b.classList.toggle('on', cfg.enabled);
  const pill = $('#count');
  pill.textContent = `${captured} captured · ${queue.length} queued`;
  pill.classList.toggle('off', queue.length > 0);
}

$('#toggle').onclick = () => {
  cfg.enabled = !cfg.enabled;
  save();
  paintToggle();
  log('Capture ' + (cfg.enabled ? 'enabled' : 'paused'));
};
$('#flush').onclick = () => { const items = queue.slice(); queue = []; items.forEach(send); paintToggle(); };

function log(msg) { $('#log').textContent = msg; }

function headersToObject(headers) {
  const out = {};
  (headers || []).forEach(h => { if (h && h.name) out[h.name] = String(h.value || ''); });
  return out;
}

function clip(str, n) {
  if (!str) return '';
  return str.length > n ? str.slice(0, n) + '\n… [truncated by AEGIS-7]' : str;
}

function buildEntry(req) {
  const request = req.request || {};
  const response = req.response || {};
  const post = request.postData || {};
  let body = post.text || '';
  if (!body && Array.isArray(post.params)) {
    body = post.params.map(p => `${encodeURIComponent(p.name || '')}=${encodeURIComponent(p.value || '')}`).join('&');
  }
  let url = request.url || '';
  let host = '';
  try { host = new URL(url).host; } catch (_) { host = ''; }
  return {
    url, method: request.method || 'GET', status: response.status || 0, host,
    requestHeaders: headersToObject(request.headers),
    responseHeaders: headersToObject(response.headers),
    requestBody: clip(body, cfg.maxBody),
    responseBody: '',
    source: 'aegis7-devtools',
    taskId: cfg.taskId || undefined,
    at: new Date().toISOString(),
  };
}

function renderItem(entry) {
  const div = document.createElement('div');
  div.className = 'item';
  div.innerHTML = `<span class="m">${escapeHTML(entry.method)}</span><span>${escapeHTML(entry.url)}</span><span class="s">${entry.status}</span>`;
  $('#items').prepend(div);
  while ($('#items').children.length > 60) $('#items').lastChild.remove();
}
function escapeHTML(v) { return String(v ?? '').replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c])); }

async function send(entry) {
  try {
    const res = await fetch(cfg.base.replace(/\/$/, '') + '/api/traffic', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + cfg.token },
      body: JSON.stringify(entry),
    });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    captured++;
    log('Stored ' + entry.method + ' ' + entry.url);
  } catch (e) {
    queue.push(entry);
    log('Console unreachable (' + e.message + ') — queued locally in this panel.');
  }
  paintToggle();
}

chrome.devtools.network.onRequestFinished.addListener(req => {
  if (!cfg.enabled) return;
  save();
  const entry = buildEntry(req);
  if (!entry.url) return;
  try {
    req.getContent((content, encoding) => {
      entry.responseBody = clip(content || '', cfg.maxBody);
      renderItem(entry);
      send(entry);
    });
  } catch (_) {
    renderItem(entry);
    send(entry);
  }
});
