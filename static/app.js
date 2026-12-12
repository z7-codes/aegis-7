/* Aegis operator console — vanilla JS, no build step. */
const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => Array.from(root.querySelectorAll(s));
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const time = v => v ? String(v).replace('T',' ').replace('Z','') : '—';
const short = (v, n = 90) => { const s = String(v ?? ''); return s.length > n ? s.slice(0, n) + '…' : s; };
const lines = v => String(v ?? '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);

/* Motion (vanilla Motion / Framer team) — cosmetic only, never gates functionality. */
const MOTION = window.Motion || null;
const REDUCED = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
function motionIn(el, rise = 4) {
  if (!el || !MOTION || REDUCED) return;
  try {
    MOTION.animate(el,
      { opacity: [0, 1], transform: [`translateY(${rise}px)`, 'translateY(0px)'] },
      { duration: 0.12, easing: 'ease-out' });
  } catch (_) { /* animation is cosmetic; ignore */ }
}

/* theme + density */
function preferredTheme() {
  const saved = localStorage.getItem('aegis-theme');
  if (saved === 'light' || saved === 'dark') return saved;
  return 'dark';
}
function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('aegis-theme', theme);
  const b = $('#themeBtn'); if (b) b.textContent = theme === 'dark' ? 'Light' : 'Dark';
}
function toggleTheme() { applyTheme((document.documentElement.getAttribute('data-theme') || 'light') === 'dark' ? 'light' : 'dark'); }
function applyDensity(dense) {
  document.body.classList.toggle('dense', !!dense);
  localStorage.setItem('aegis-density', dense ? 'dense' : 'comfortable');
  const b = $('#densityBtn'); if (b) b.textContent = dense ? 'Comfort' : 'Density';
}
function toggleDensity() { applyDensity(!document.body.classList.contains('dense')); }

function initAmbient() {
  const canvas = $('#ambientCanvas');
  if (!canvas) return;
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  const gl = canvas.getContext('webgl', { alpha: false, antialias: false, powerPreference: 'low-power' });
  if (!gl) {
    document.documentElement.classList.add('ambient-fallback');
    return;
  }

  const vertexSource = `
    attribute vec2 a_position;
    void main() { gl_Position = vec4(a_position, 0.0, 1.0); }
  `;
  const fragmentSource = `
    precision mediump float;
    uniform vec2 u_resolution;
    uniform float u_time;
    uniform vec2 u_pointer;

    float glow(vec2 p, vec2 c, float spread) {
      vec2 d = p - c;
      return exp(-dot(d, d) * spread);
    }

    void main() {
      vec2 uv = gl_FragCoord.xy / u_resolution;
      float aspect = u_resolution.x / u_resolution.y;
      vec2 p = (uv - 0.5) * vec2(aspect, 1.0);
      float t = u_time * 0.11;
      vec2 cursor = (u_pointer - 0.5) * vec2(aspect, 1.0) * 0.16;
      vec2 q = p;
      q.x += sin(p.y * 3.2 + t) * 0.035 + cursor.x;
      q.y += cos(p.x * 2.4 - t * 0.8) * 0.025 + cursor.y;

      float a = glow(q, vec2(-0.25 + sin(t) * 0.08, 0.08), 5.2);
      float b = glow(q, vec2(0.28, -0.12 + cos(t * 0.8) * 0.07), 6.4);
      float c = glow(q, vec2(0.02 + cos(t * 0.7) * 0.16, 0.3), 8.0);
      float field = a * 0.78 + b * 0.66 + c * 0.52;
      float contour = exp(-abs(field - 0.55) * 17.0);
      float haze = smoothstep(0.2, 1.15, field);

      vec3 color = vec3(0.018, 0.023, 0.032);
      color += vec3(0.48, 0.22, 0.075) * (haze * 0.13 + contour * 0.026);
      color += vec3(0.06, 0.20, 0.23) * (b * 0.055 + c * 0.04);
      float vignette = 1.0 - smoothstep(0.12, 1.05, length(p * vec2(0.82, 1.0)));
      color *= 0.68 + vignette * 0.32;
      gl_FragColor = vec4(color, 1.0);
    }
  `;

  function compile(type, source) {
    const shader = gl.createShader(type);
    if (!shader) throw new Error('Unable to allocate ambient shader');
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      const error = gl.getShaderInfoLog(shader) || 'Unknown shader compilation error';
      gl.deleteShader(shader);
      throw new Error(error);
    }
    return shader;
  }

  let program;
  try {
    program = gl.createProgram();
    if (!program) throw new Error('Unable to allocate ambient WebGL program');
    gl.attachShader(program, compile(gl.VERTEX_SHADER, vertexSource));
    gl.attachShader(program, compile(gl.FRAGMENT_SHADER, fragmentSource));
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      throw new Error(gl.getProgramInfoLog(program) || 'Unable to link ambient WebGL program');
    }
  } catch (error) {
    document.documentElement.classList.add('ambient-fallback');
    console.warn('Aegis ambient background unavailable:', error);
    return;
  }

  const buffer = gl.createBuffer();
  if (!buffer) {
    document.documentElement.classList.add('ambient-fallback');
    console.warn('Aegis ambient background unavailable: unable to allocate vertex buffer');
    return;
  }
  gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
  gl.useProgram(program);
  const position = gl.getAttribLocation(program, 'a_position');
  gl.enableVertexAttribArray(position);
  gl.vertexAttribPointer(position, 2, gl.FLOAT, false, 0, 0);
  const resolution = gl.getUniformLocation(program, 'u_resolution');
  const clock = gl.getUniformLocation(program, 'u_time');
  const pointer = gl.getUniformLocation(program, 'u_pointer');
  const cursor = { x: 0.5, y: 0.5 };
  let frame = 0;
  let startedAt = performance.now();

  function draw(now) {
    frame = 0;
    const scale = Math.min(window.devicePixelRatio || 1, 1.25) * 0.62;
    const width = Math.max(1, Math.floor(window.innerWidth * scale));
    const height = Math.max(1, Math.floor(window.innerHeight * scale));
    if (canvas.width !== width || canvas.height !== height) {
      canvas.width = width;
      canvas.height = height;
      gl.viewport(0, 0, width, height);
    }
    gl.useProgram(program);
    gl.uniform2f(resolution, width, height);
    gl.uniform1f(clock, reduceMotion.matches ? 0 : (now - startedAt) / 1000);
    gl.uniform2f(pointer, cursor.x, cursor.y);
    gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
  }

  function schedule() {
    if (!frame && !document.hidden && document.documentElement.dataset.theme !== 'light') {
      frame = requestAnimationFrame(draw);
    }
  }

  window.addEventListener('pointermove', event => {
    if (reduceMotion.matches) return;
    cursor.x = event.clientX / Math.max(1, window.innerWidth);
    cursor.y = 1 - event.clientY / Math.max(1, window.innerHeight);
    schedule();
  }, { passive: true });
  window.addEventListener('resize', schedule, { passive: true });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      if (frame) cancelAnimationFrame(frame);
      frame = 0;
    } else {
      startedAt = performance.now();
      schedule();
    }
  });
  reduceMotion.addEventListener('change', () => {
    startedAt = performance.now();
    schedule();
  });
  const themeObserver = new MutationObserver(() => {
    if (document.documentElement.dataset.theme === 'light') {
      if (frame) cancelAnimationFrame(frame);
      frame = 0;
    } else {
      startedAt = performance.now();
      schedule();
    }
  });
  themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });

  if (reduceMotion.matches || document.documentElement.dataset.theme === 'light') draw(performance.now());
  else schedule();
}

function initPanelDepth() {
  if (REDUCED || !window.matchMedia('(hover: hover) and (pointer: fine)').matches) return;
  let pending = 0;
  let activePanel = null;
  $('#app').addEventListener('pointermove', event => {
    const panel = event.target.closest('.panel, .stat, .card');
    if (panel !== activePanel) {
      if (activePanel) {
        activePanel.style.removeProperty('--tilt-x');
        activePanel.style.removeProperty('--tilt-y');
      }
      activePanel = panel;
    }
    if (pending) cancelAnimationFrame(pending);
    pending = 0;
    if (!panel) return;
    const pointerX = event.clientX;
    const pointerY = event.clientY;
    pending = requestAnimationFrame(() => {
      const rect = panel.getBoundingClientRect();
      const x = (pointerX - rect.left) / Math.max(1, rect.width) - 0.5;
      const y = (pointerY - rect.top) / Math.max(1, rect.height) - 0.5;
      panel.style.setProperty('--tilt-x', `${(-y * 0.7).toFixed(2)}deg`);
      panel.style.setProperty('--tilt-y', `${(x * 0.7).toFixed(2)}deg`);
      pending = 0;
    });
  }, { passive: true });
  $('#app').addEventListener('pointerleave', () => {
    if (activePanel) {
      activePanel.style.removeProperty('--tilt-x');
      activePanel.style.removeProperty('--tilt-y');
      activePanel = null;
    }
  });
}

let S = { meta:{brand:{}}, targets:[], tasks:[], findings:[], assets:[], traffic:[], agents:[], logs:[], tools:[], approvals:[] };
let sessionToken = '';
let H = { taskId:'', limit:'1', advice:null, triage:null, playbooks:null, advising:false,
          form:{observation:'', evidence:'', url:'', host:'', createDraft:false} };
let view = 'overview', selTask = null, selFinding = null, selTraffic = null, taskTab = 'notes';
let hiddenTypes = new Set();

async function api(path, method = 'GET', body) {
  const opt = { method, headers: {} };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const mutating = !['GET', 'HEAD', 'OPTIONS'].includes(method.toUpperCase());
  if (mutating) opt.headers.Authorization = 'Bearer ' + await getSessionToken();
  let res = await fetch(path, opt);
  if (mutating && res.status === 401) {
    sessionToken = '';
    opt.headers.Authorization = 'Bearer ' + await getSessionToken();
    res = await fetch(path, opt);
  }
  const txt = await res.text();
  let data;
  try { data = txt ? JSON.parse(txt) : null; } catch { data = txt; }
  if (!res.ok) throw new Error(data?.error || `${res.status} ${res.statusText}`);
  return data;
}

async function getSessionToken() {
  if (sessionToken) return sessionToken;
  const res = await fetch('/api/session', {cache:'no-store'});
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.token) throw new Error(data.error || 'Could not obtain the local API session token');
  sessionToken = data.token;
  return sessionToken;
}

function toast(msg, bad = false) {
  const el = $('#toast');
  el.textContent = msg;
  el.style.borderColor = bad ? 'var(--fail)' : 'var(--rule)';
  el.style.color = bad ? 'var(--fail)' : 'var(--ink)';
  el.classList.add('show');
  motionIn(el, 4);
  clearTimeout(toast.t);
  toast.t = setTimeout(() => el.classList.remove('show'), 3200);
}

function skeleton(rows = 4) {
  return `<div class="skeleton-block">${Array.from({length: rows}).map((_,i)=>`<div class="skel" style="width:${90-(i*12)}%"></div>`).join('')}</div>`;
}

function modal(title, bodyHTML, footHTML = '') {
  $('#modalRoot').innerHTML = `<div class="modal-back"><div class="modal">
    <div class="modal-head"><h3>${esc(title)}</h3><button class="btn small" id="modalX">✕</button></div>
    <div class="modal-body">${bodyHTML}</div>
    ${footHTML ? `<div class="modal-foot">${footHTML}</div>` : ''}
  </div></div>`;
  $('#modalX').onclick = closeModal;
  $('.modal-back').onclick = e => { if (e.target === $('.modal-back')) closeModal(); };
  return $('#modalRoot');
}
function closeModal() { $('#modalRoot').innerHTML = ''; }

const VIEWS = {
  overview: ['Overview', 'Live operator situation report'],
  tasks: ['Tasks', 'Execution views · sessions · tool calls · notes · approvals'],
  approvals: ['Approvals', 'Human-in-the-loop decisions — nothing executes without you'],
  targets: ['Targets', 'Universal ingestion · URL · wildcard · IP/CIDR · mobile · device · source · AI · other'],
  engagement: ['Engagement', 'Program scope · exclusions · identification headers · request budget'],
  graph: ['Asset Graph', 'Domains · IPs · ports · sites · endpoints and their links'],
  traffic: ['Captured Traffic', 'Browser extension evidence, searchable'],
  hunt: ['Hunt', 'Evidence-driven next moves · attack patterns · impact triage'],
  findings: ['Findings', 'Human-validated reports with local fingerprint checks'],
  agents: ['Agents', 'Multi-agent swarm — every power, one cockpit'],
  llm: ['LLM Config', 'OpenCode · free / limitless · no paid AI dependency'],
  tools: ['Tools Registry', 'Any Linux PATH binary can be proposed and approved'],
  logs: ['Backend Logs', 'Structured activity from the local Go backend'],
};

function setView(v) {
  view = v;
  $$('.view').forEach(el => el.classList.toggle('active', el.dataset.view === v));
  $$('.nav-item').forEach(el => el.classList.toggle('active', el.dataset.view === v));
  $('#viewTitle').textContent = VIEWS[v][0];
  $('#viewSub').textContent = VIEWS[v][1];
  render();
  motionIn($('.view.active'), 10);
}

async function loadVersion() {
  try { const v = await api('/api/version'); if (S) S._version = v.version || ''; } catch {}
}

async function load() {
  try {
    S = await api('/api/state');
    S.approvals = (S.tasks || []).flatMap(t => (t.approvals || []).map(a => ({...a, taskTitle: t.title})));
    await loadVersion();
    render();
    $('#health').textContent = '● ONLINE';
  } catch (e) {
    $('#health').textContent = '● OFFLINE';
    toast('Cannot reach backend: ' + e.message, true);
  }
}

function brandSetup() {
  const b = S.meta?.brand || {};
  const ver = S._version ? ` ${S._version}` : (b.version ? ` ${b.version}` : '');
  const name = b.name || 'Aegis';
  const tag = b.tagline || 'Operator Console';
  const foot = b.footer || 'Local · Human approved';
  document.title = `${name} · Operator Console`;
  $('#brandName').textContent = name;
  $('#brandTag').textContent = tag;
  $('#footerMini').textContent = foot;
  $('#footer').textContent = `${foot} · ${name}${ver} · Authorized use only`;
}

function render() {
  brandSetup();
  pending();
  renderModeToggle();
  renderStatusStrip();
  if (view === 'overview') renderOverview();
  if (view === 'tasks') renderTasks();
  if (view === 'approvals') renderApprovals();
  if (view === 'targets') renderTargets();
  if (view === 'engagement') renderEngagement();
  if (view === 'graph') renderGraph('graphMain', false);
  if (view === 'traffic') renderTraffic();
  if (view === 'hunt') renderHunt();
  if (view === 'findings') renderFindings();
  if (view === 'agents') renderAgents();
  if (view === 'llm') renderLLM();
  if (view === 'tools') renderTools();
  if (view === 'logs') renderLogs();
}

function renderStatusStrip() {
  const e = S.engagement || {};
  const c = e.constraints || {};
  const mode = e.mode || 'manual';
  const set = (id, v) => { const el = $(id); if (el) el.textContent = v; };
  set('#stripMode', mode);
  set('#stripBudget', (e.maxRequests || e.requestBudget) ? String(e.maxRequests || e.requestBudget) : '—');
  set('#stripUsed', String(e.requestsUsed || 0));
  set('#stripRps', String((c.maxRps || e.maxRps || '—')));
  const flags = [];
  if (c.noCrawl) flags.push('no-crawl');
  if (c.noNuclei) flags.push('no-nuclei');
  if (c.noDirBrute) flags.push('no-dir-brute');
  if (c.allowStateChange) flags.push('state-change');
  set('#stripConstraints', flags.length ? flags.join(' · ') : 'none');
  const dot = $('#stripDot');
  if (dot) dot.className = 'dot' + ((mode === 'autopilot') ? ' live' : '');
}

function pending() {
  $('#badgeTasks').textContent = (S.tasks || []).filter(t => ['planned','running','awaiting_approval','approved'].includes(t.status)).length;
  $('#badgeApprovals').textContent = (S.approvals || []).filter(a => a.status === 'pending').length;
  $('#badgeFindings').textContent = (S.findings || []).length;
}

function renderModeToggle() {
  const mode = S.engagement?.mode || 'manual';
  const manual = $('#modeManual'), auto = $('#modeAutopilot');
  if (!manual || !auto) return;
  manual.className = 'btn small ' + (mode === 'manual' ? 'primary' : 'ghost');
  auto.className = 'btn small ' + (mode === 'autopilot' ? 'primary' : 'ghost');
  manual.setAttribute('aria-pressed', String(mode === 'manual'));
  auto.setAttribute('aria-pressed', String(mode === 'autopilot'));
}

async function setExecutionMode(mode) {
  try { await api('/api/engagement/mode', 'POST', { mode }); toast('Execution mode: ' + mode); await load(); }
  catch (e) { toast(e.message, true); }
}

function tag(text, cls = '') { return `<span class="tag ${cls}">${esc(text)}</span>`; }

/* ---------------- OVERVIEW ---------------- */
function renderOverview() {
  const tasks = S.tasks || [], findings = S.findings || [], assets = S.assets || [], traffic = S.traffic || [], logs = S.logs || [];
  const stats = [
    ['Program', S.engagement?.program || 'not set', `${S.engagement?.maxRps || 10} req/s · ${S.engagement?.username || 'no username'}`, 'hl'],
    ['Active tasks', tasks.filter(t => ['planned','running','awaiting_approval','approved'].includes(t.status)).length, 'across all phases', 'hl'],
    ['Pending approvals', (S.approvals||[]).filter(a => a.status === 'pending').length, 'HITL queue', 'warn'],
    ['Findings', findings.length, `${findings.filter(f=>f.validatedBy==='human').length} human validated`, ''],
    ['Assets', assets.length, `${new Set(assets.map(a=>a.type)).size} types`, ''],
    ['Traffic items', traffic.length, 'extension captures', ''],
    ['Tokens in / out', `${tasks.reduce((a,t)=>a+(t.tokensIn||0),0)}/${tasks.reduce((a,t)=>a+(t.tokensOut||0),0)}`, 'reported by agents', ''],
  ];
  $('#stats').innerHTML = stats.map(s => `<div class="stat ${s[3]}"><div class="label">${esc(s[0])}</div><div class="value">${esc(s[1])}</div><div class="sub">${esc(s[2])}</div></div>`).join('');

  $('#activity').innerHTML = logs.slice(-9).reverse().map(l => `<div class="row">
    <div class="r1"><span class="title" style="font-size:12px">${esc(short(l.message, 110))}</span>${tag(l.level, l.level.toLowerCase())}</div>
    <div class="meta"><span>${esc(l.component)}</span><span>${time(l.at)}</span></div></div>`).join('') || '<div class="empty">No activity yet.</div>';

  $('#latestFindings').innerHTML = findings.slice(-6).reverse().map(f => `<div class="row" data-goto="findings">
    <div class="r1"><span class="title">${esc(f.title)}</span>${tag(f.status, f.status==='validated'?'ok':'')}</div>
    <div class="meta"><span>${esc(short(f.asset,60))}</span><span>${esc(f.severity)}</span></div></div>`).join('') || '<div class="empty">No findings yet.</div>';
  $$('#latestFindings [data-goto]').forEach(el => el.onclick = () => setView(el.dataset.goto));

  $('#graphCount').textContent = `${(S.assets||[]).length} nodes`;
  renderGraph('graphPreview', true);
  renderDataGraphics();
}

function renderDataGraphics() {
  const e = S.engagement || {};
  const max = Number(e.maxRequests || e.requestBudget || 0);
  const used = Number(e.requestsUsed || 0);
  const pct = max > 0 ? Math.min(1, used / max) : 0;
  const gauge = $('#budgetGauge');
  if (gauge) {
    if (max <= 0) {
      gauge.innerHTML = '<div class="muted">No budget configured.</div>';
    } else {
      const r = 42, c = 2 * Math.PI * r;
      const off = c * (1 - pct);
      const color = pct > 0.9 ? 'var(--fail)' : (pct > 0.7 ? 'var(--signal)' : 'var(--pass)');
      gauge.innerHTML = `
        <svg width="110" height="110" viewBox="0 0 110 110" aria-label="Budget gauge">
          <circle cx="55" cy="55" r="${r}" fill="none" stroke="var(--rule)" stroke-width="8"/>
          <circle cx="55" cy="55" r="${r}" fill="none" stroke="${color}" stroke-width="8"
            stroke-dasharray="${c.toFixed(1)} ${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}"
            transform="rotate(-90 55 55)" stroke-linecap="butt"/>
          <text x="55" y="59" text-anchor="middle" font-size="14" font-family="var(--mono)" fill="var(--ink)">${Math.round(pct*100)}%</text>
        </svg>
        <div class="gauge-meta"><div class="big">${used} / ${max}</div><div class="sub">requests used · ${Math.max(0,max-used)} remaining</div></div>`;
    }
  }

  const spark = $('#reqSpark');
  if (spark) {
    const tasks = (S.tasks || []).slice(-12);
    const vals = tasks.map(t => {
      const reqs = Number(t.requestsUsed || t.requestCount || (t.toolCalls||[]).length || 0);
      const finds = (S.findings||[]).filter(f => f.taskId === t.id).length || 0;
      return finds > 0 ? (reqs / finds) : reqs;
    });
    if (!vals.length) { spark.innerHTML = '<div class="muted">No task data.</div>'; }
    else {
      const w=320,h=120,pad=18,maxV=Math.max(1,...vals);
      const pts = vals.map((v,i)=>{ const x=pad + (i*( (w-pad*2)/Math.max(1,vals.length-1) )); const y=h-pad - ((v/maxV)*(h-pad*2)); return `${x.toFixed(1)},${y.toFixed(1)}`; }).join(' ');
      const dots = vals.map((v,i)=>{ const x=pad + (i*((w-pad*2)/Math.max(1,vals.length-1))); const y=h-pad - ((v/maxV)*(h-pad*2)); return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.5" fill="var(--signal)"/>`; }).join('');
      spark.innerHTML = `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-label="Requests per finding sparkline">
        <line x1="${pad}" y1="${h-pad}" x2="${w-pad}" y2="${h-pad}" stroke="var(--rule)" stroke-width="1"/>
        <polyline points="${pts}" fill="none" stroke="var(--signal)" stroke-width="1.5"/>${dots}
      </svg><div class="muted" style="margin-top:6px">last ${vals.length} tasks · max ${maxV}</div>`;
    }
  }

  const funnel = $('#findingsFunnel');
  if (funnel) {
    const counts = {critical:0,high:0,medium:0,low:0,info:0};
    (S.findings||[]).forEach(f => { const m=(f.materiality||f.severity||'info').toLowerCase(); if (counts[m]===undefined) counts.info++; else counts[m]++; });
    const total = Object.values(counts).reduce((a,b)=>a+b,0);
    const rows = [
      ['critical','var(--fail)'],['high','var(--fail)'],['medium','var(--signal)'],['low','var(--muted)'],['info','var(--muted)']
    ];
    const w=320,h=120,pad=10,labelW=58,barW=w-pad*2-labelW-30;
    const maxC=Math.max(1,...Object.values(counts));
    const bars = rows.map(([k,color],i)=>{
      const y=pad + i*20;
      const v=counts[k];
      const bw = (v/maxC)*barW;
      return `<text x="${pad}" y="${y+10}" font-size="10" font-family="var(--mono)" fill="var(--muted)">${k}</text>
        <rect x="${pad+labelW}" y="${y+1}" width="${barW}" height="12" fill="transparent" stroke="var(--rule)" stroke-width="1"/>
        <rect x="${pad+labelW}" y="${y+1}" width="${Math.max(0,bw)}" height="12" fill="${color}" opacity="0.25" stroke="${color}" stroke-width="1"/>
        <text x="${pad+labelW+barW+6}" y="${y+10}" font-size="10" font-family="var(--mono)" fill="var(--ink)">${v}</text>`;
    }).join('');
    funnel.innerHTML = `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-label="Findings funnel by materiality">${bars}</svg><div class="muted" style="margin-top:6px">${total} total findings</div>`;
  }

  const heatmap = $('#findingsHeatmap');
  if (heatmap) {
    const sevRows = [['critical','var(--fail)'],['high','var(--fail)'],['medium','var(--signal)'],['low','var(--muted)'],['info','var(--muted)']];
    const findings = S.findings || [];
    const assetHost = a => String(a || '').replace(/^[a-z]+:\/\//i, '').split('/')[0] || 'unknown';
    const cols = [...new Set(findings.map(f => assetHost(f.asset)))].slice(0, 5);
    if (!findings.length || !cols.length) {
      heatmap.innerHTML = '<div class="muted">No findings.</div>';
    } else {
      const counts = {};
      let maxC = 1;
      findings.forEach(f => {
        const sev = String(f.materiality || f.severity || 'info').toLowerCase();
        const c = counts[sev + '|' + assetHost(f.asset)] = (counts[sev + '|' + assetHost(f.asset)] || 0) + 1;
        if (c > maxC) maxC = c;
      });
      const w = 520, h = 150, pad = 8, rowLabel = 58, cell = (w - pad * 2 - rowLabel) / cols.length, rowH = 24;
      let g = '';
      cols.forEach((c, i) => {
        g += `<text x="${pad + rowLabel + i * cell + cell / 2}" y="${pad + 9}" text-anchor="middle" font-size="9" font-family="var(--mono)" fill="var(--muted)">${esc(short(c, 14))}</text>`;
      });
      sevRows.forEach(([sev, color], r) => {
        const y = pad + 14 + r * rowH;
        g += `<text x="${pad}" y="${y + 14}" font-size="10" font-family="var(--mono)" fill="var(--muted)">${sev}</text>`;
        cols.forEach((c, i) => {
          const v = counts[sev + '|' + c] || 0;
          const x = pad + rowLabel + i * cell;
          const fill = v ? color : 'transparent';
          const op = v ? (0.12 + 0.55 * (v / maxC)).toFixed(2) : '0';
          g += `<rect x="${x}" y="${y}" width="${cell - 3}" height="${rowH - 4}" fill="${fill}" fill-opacity="${op}" stroke="var(--rule)" stroke-width="1" rx="1"/>`;
          if (v) g += `<text x="${x + (cell - 3) / 2}" y="${y + 14}" text-anchor="middle" font-size="10" font-family="var(--mono)" fill="var(--ink)">${v}</text>`;
        });
      });
      heatmap.innerHTML = `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img" aria-label="Finding heatmap by severity and asset">${g}</svg>
        <div class="heatmap-legend"><span><span class="swatch" style="background:var(--signal)"></span>1 finding</span><span><span class="swatch" style="background:var(--fail)"></span>critical / high</span><span>${findings.length} findings across ${cols.length} assets</span></div>`;
    }
  }
}

/* ---------------- GRAPH ---------------- */
const TYPE_COLORS = { domain:'#3ddc97', ip:'#38bdf8', port:'#f5b642', site:'#a78bfa', endpoint:'#ff8fab' };
function graphX(i, total) { return total <= 1 ? 500 : 100 + i * (800 / (total - 1)); }
function renderGraph(svgId, compact) {
  const svg = $('#' + svgId);
  if (!svg) return;
  const all = S.assets || [];
  const types = [...new Set(all.map(a => a.type))];
  const H = compact ? 420 : 620, W = 1000;
  const visible = all.filter(a => !hiddenTypes.has(a.type));
  const byType = {};
  types.forEach(t => byType[t] = visible.filter(a => a.type === t));
  const activeTypes = types.filter(t => byType[t].length);
  const pos = {};
  activeTypes.forEach((t, ti) => {
    const x = graphX(ti, activeTypes.length);
    byType[t].forEach((a, i) => {
      const n = byType[t].length;
      pos[a.id] = { x, y: 55 + (i + 0.5) * ((H - 110) / Math.max(1, n)) };
    });
  });
  let out = '<defs><pattern id="dots" width="26" height="26" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1" fill="#1a2735"/></pattern></defs>';
  out += `<rect width="${W}" height="${H}" fill="url(#dots)" opacity=".5"/>`;
  if (!visible.length) out += `<text x="${W/2}" y="${H/2}" fill="#73879d" text-anchor="middle" font-size="14">No assets. Use “Sync assets” or run a recon tool.</text>`;

  visible.forEach(a => {
    (a.links || []).forEach(link => {
      const target = visible.find(b => b.value === link || b.label === link);
      if (!target || !pos[a.id] || !pos[target.id]) return;
      out += `<path class="edge" d="M ${pos[a.id].x} ${pos[a.id].y} C ${(pos[a.id].x+pos[target.id].x)/2} ${pos[a.id].y}, ${(pos[a.id].x+pos[target.id].x)/2} ${pos[target.id].y}, ${pos[target.id].x} ${pos[target.id].y}"/>`;
    });
  });
  activeTypes.forEach((t, ti) => {
    const x = graphX(ti, activeTypes.length);
    out += `<text x="${x}" y="26" fill="${TYPE_COLORS[t]||'#8ea2b7'}" font-size="11" font-family="monospace" text-anchor="middle">${esc(t.toUpperCase())}</text>`;
  });
  visible.forEach(a => {
    const p = pos[a.id]; if (!p) return;
    const c = TYPE_COLORS[a.type] || '#8ea2b7';
    out += `<g class="node" data-id="${esc(a.id)}" style="color:${c}">
      <circle cx="${p.x}" cy="${p.y}" r="6" fill="#0d141d" stroke="${c}"/>
      <text x="${p.x+11}" y="${p.y+3}">${esc(short(a.label || a.value, compact?26:38))}</text></g>`;
  });
  svg.innerHTML = out;
  $$('.node', svg).forEach(n => n.onclick = () => {
    const a = all.find(x => x.id === n.dataset.id);
    if (a && $('#graphNodeInfo')) $('#graphNodeInfo').innerHTML = `<span style="color:${TYPE_COLORS[a.type]}">● ${esc(a.type)}</span> &nbsp; <b>${esc(a.value)}</b> &nbsp; <span class="muted">source: ${esc(a.source||'—')} · links: ${esc((a.links||[]).join(', ')||'none')}</span>`;
  });

  const filters = $('#graphFilters');
  if (filters && !compact) {
    filters.innerHTML = types.map(t => `<button class="chip ${hiddenTypes.has(t)?'':'on'}" data-type="${esc(t)}">${esc(t)}</button>`).join('');
    $$('.chip', filters).forEach(chip => chip.onclick = () => {
      const t = chip.dataset.type;
      if (hiddenTypes.has(t)) hiddenTypes.delete(t); else hiddenTypes.add(t);
      renderGraph('graphMain', false);
    });
  }
}

/* ---------------- TASKS ---------------- */
function renderTasks() {
  const tasks = S.tasks || [];
  $('#taskCount').textContent = `${tasks.length} tasks`;
  $('#taskList').innerHTML = tasks.slice().reverse().map(t => `<div class="row ${selTask===t.id?'selected':''}" data-id="${esc(t.id)}">
    <div class="r1"><span class="title">${esc(t.title)}</span>${tag(t.status, t.status==='awaiting_approval'?'warn':t.status==='running'?'info':'')}</div>
    <div class="meta"><span>${esc(short(t.target,44))}</span><span>${esc(t.phase)}</span><span>${time(t.updatedAt)}</span></div></div>`).join('') || '<div class="empty">No tasks yet. Create one.</div>';
  $$('#taskList .row').forEach(r => r.onclick = () => { selTask = r.dataset.id; renderTasks(); });
  if (!selTask || !tasks.find(t => t.id === selTask)) { $('#taskDetail').innerHTML = '<div class="empty">Select a task to open its execution view.</div>'; return; }
  renderTaskDetail(tasks.find(t => t.id === selTask));
}

function renderTaskDetail(t) {
  const box = $('#taskDetail');
  const calls = t.toolCalls || [], notes = t.notes || [], approvals = t.approvals || [], sessions = t.sessions || [];
  box.innerHTML = `<div class="detail-head">
      <div class="r1"><h2>${esc(t.title)}</h2>${tag(t.status, t.status==='awaiting_approval'?'warn':'')}</div>
      <div class="meta"><span>target: <b>${esc(t.target)}</b></span><span>phase: ${esc(t.phase)}</span><span>agent: ${esc(t.agentId||'none')}</span><span>tokens: ${t.tokensIn||0}/${t.tokensOut||0}</span></div>
      <div class="scope-line">SCOPE: ${esc((t.scope||[]).join(' · '))}</div>
      <div class="actions">
        ${['discover','enumerate','validate','report'].map(p => `<button class="btn small ${t.phase===p?'ok':''}" data-phase="${p}">${p}</button>`).join('')}
        <button class="btn small" id="noteBtn">+ Note</button>
        <button class="btn small" id="proposeBtn">Propose command</button>
        <button class="btn small" id="approvalBtn">Request approval</button>
        <button class="btn small" id="closeSessionBtn">Close session</button>
        <button class="btn small" id="startSessionBtn">Start session</button>
      </div>
    </div>
    <div class="tabs">
      ${[['notes','Notes'],['calls','Tool calls'],['approvals','Approvals'],['sessions','Sessions'],['findings','Findings']].map(([k,l]) => `<button class="tab ${taskTab===k?'active':''}" data-tab="${k}">${l} <span class="muted">${({notes:notes.length,calls:calls.length,approvals:approvals.length,sessions:sessions.length,findings:(t.findings||[]).length})[k]}</span></button>`).join('')}
    </div><div class="tab-body" id="taskTabBody"></div>`;

  $$('[data-phase]', box).forEach(b => b.onclick = async () => {
    try { await api('/api/tasks/' + t.id, 'PATCH', { phase: b.dataset.phase }); toast('Phase → ' + b.dataset.phase); load(); } catch(e) { toast(e.message, true); }
  });
  $('#closeSessionBtn').onclick = async () => {
    try { await api('/api/tasks/' + t.id + '/sessions', 'POST', {action:'end', summary:'Session closed by operator'}); toast('Session closed'); load(); } catch(e){ toast(e.message,true); }
  };
  $('#startSessionBtn').onclick = async () => {
    try { await api('/api/tasks/' + t.id + '/sessions', 'POST', {action:'start'}); toast('Session started'); load(); } catch(e){ toast(e.message,true); }
  };
  $('#noteBtn').onclick = () => noteModal(t.id);
  $('#proposeBtn').onclick = () => proposeModal(t);
  $('#approvalBtn').onclick = () => approvalModal(t.id);
  $$('.tab', box).forEach(b => b.onclick = () => { taskTab = b.dataset.tab; renderTaskDetail(t); });

  const body = $('#taskTabBody');
  if (taskTab === 'notes') {
    body.innerHTML = notes.slice().reverse().map(n => `<div class="note"><div class="nhead"><span>${esc(n.kind)} · ${esc(n.author)}</span><span>${time(n.at)}</span></div><div class="nbody">${esc(n.body)}</div></div>`).join('') || '<div class="empty">No notes recorded.</div>';
  } else if (taskTab === 'calls') {
    body.innerHTML = calls.slice().reverse().map(c => `<div class="note" style="border-color:${c.risk==='high'?'var(--crimson-live)':c.risk==='medium'?'var(--warn)':'var(--chrome)'}">
      <div class="nhead"><span>${esc(c.tool)} · ${tag(c.status, c.status==='done'?'ok':c.status==='proposed'?'warn':'')} ${tag(c.risk,c.risk)}</span><span>${time(c.at)} ${c.durationMs?`· ${c.durationMs}ms`:''}</span></div>
      <pre class="code">$ ${esc(c.command)}</pre>
      ${c.rationale?`<div class="nbody" style="margin-top:7px">why: ${esc(c.rationale)}</div>`:''}
      ${c.result?`<pre class="code" style="margin-top:7px">${esc(short(c.result,1500))}</pre>`:''}
      <div class="actions">${c.status==='proposed'?`<button class="btn small" data-decide="${esc(c.approvalId)}" data-choice="approve">Approve & run</button><button class="btn small danger" data-decide="${esc(c.approvalId)}" data-choice="reject">Reject</button>`:''}</div>
    </div>`).join('') || '<div class="empty">No tool calls. Propose one — it will wait for approval.</div>';
    $$('[data-decide]', body).forEach(b => b.onclick = () => decide(b.dataset.decide, b.dataset.choice));
  } else if (taskTab === 'approvals') {
    body.innerHTML = approvals.slice().reverse().map(a => `<div class="note" style="border-color:${a.status==='approved'?'var(--ok)':a.status==='rejected'?'var(--crimson-live)':'var(--warn)'}">
      <div class="nhead"><span>${esc(a.title)} · ${esc(a.status)}</span><span>${time(a.requestedAt)}</span></div>
      <pre class="code">${esc(a.action)}</pre>
      <div class="nbody">${esc(a.rationale||'')}</div>
      <div class="actions">${a.status==='pending'?`<button class="btn small ok" data-decide="${esc(a.id)}" data-choice="approve">Approve</button><button class="btn small danger" data-decide="${esc(a.id)}" data-choice="reject">Reject</button>`:`<span class="muted">decided by ${esc(a.decidedBy||'—')} ${esc(a.decisionNote?'· '+a.decisionNote:'')}</span>`}</div>
    </div>`).join('') || '<div class="empty">No approvals recorded.</div>';
    $$('[data-decide]', body).forEach(b => b.onclick = () => decide(b.dataset.decide, b.dataset.choice));
  } else if (taskTab === 'sessions') {
    body.innerHTML = sessions.map(s => `<div class="note"><div class="nhead"><span>${esc(s.summary||'session')} · ${esc(s.active?'ACTIVE':'closed')}</span><span>${time(s.startedAt)} → ${time(s.endedAt)}</span></div><div class="nbody">${esc(s.id)}</div></div>`).join('');
  } else {
    const fs = (S.findings||[]).filter(f => (t.findings||[]).includes(f.id));
    body.innerHTML = fs.map(f => `<div class="row" data-finding="${esc(f.id)}"><div class="r1"><span class="title">${esc(f.title)}</span>${tag(f.status)}</div><div class="meta">${esc(f.severity)} · ${esc(short(f.asset,60))}</div></div>`).join('') || '<div class="empty">No findings linked to this task.</div>';
    $$('[data-finding]', body).forEach(el => el.onclick = () => { selFinding = el.dataset.finding; setView('findings'); });
  }
}

function noteModal(taskId) {
  modal('Add research note', `<div class="form-grid">
    <label>Kind<select id="nKind"><option>research</option><option>hypothesis</option><option>observation</option><option>limitation</option></select></label>
    <label>Author<input id="nAuthor" value="operator"></label>
    <label style="grid-column:1/-1">Body<textarea id="nBody" placeholder="Observed facts vs inference…"></textarea></label></div>`,
    `<button class="btn" id="nCancel">Cancel</button><button class="btn primary" id="nSave">Add note</button>`);
  $('#nCancel').onclick = closeModal;
  $('#nSave').onclick = async () => {
    try { await api('/api/tasks/'+taskId+'/notes','POST',{kind:$('#nKind').value,author:$('#nAuthor').value,body:$('#nBody').value}); closeModal(); toast('Note added'); load(); } catch(e){ toast(e.message,true); }
  };
}

function proposeModal(task) {
  const tools = (S.tools||[]).filter(t=>t.enabled!==false);
  modal('Propose a command — approval required', `<p class="hint">Nothing is executed here. Aegis builds an argv array, checks scope and forbidden patterns, then queues a human decision.</p>
    <div class="form-grid">
      <label>Tool<select id="pTool">${tools.map(t=>`<option value="${esc(t.name)}">${esc(t.name)} · ${esc(t.category)} · ${esc(t.risk)} ${t.detected?'':'[not installed]'}</option>`).join('')}</select></label>
      <label>Domain (in scope)<input id="pDomain" placeholder="${esc((task.scope||[])[0]||'')}"></label>
      <label>URL<input id="pUrl" placeholder="https://…"></label>
      <label>Host<input id="pHost"></label>
      <label>Path (local source)<input id="pPath"></label>
      <label>Wordlist<input id="pWord"></label>
      <label style="grid-column:1/-1">Rationale<textarea id="pWhy" placeholder="Why is this low-impact and in scope?"></textarea></label>
    </div>`, `<button class="btn" id="pCancel">Cancel</button><button class="btn primary" id="pSave">Queue proposal</button>`);
  $('#pCancel').onclick = closeModal;
  $('#pSave').onclick = async () => {
    const params = {};
    [['domain','pDomain'],['url','pUrl'],['host','pHost'],['path','pPath'],['wordlist','pWord']].forEach(([k,id]) => { if ($('#'+id).value.trim()) params[k] = $('#'+id).value.trim(); });
    try { await api('/api/tools/propose','POST',{taskId:task.id,tool:$('#pTool').value,params,rationale:$('#pWhy').value}); closeModal(); toast('Proposal queued for approval'); load(); } catch(e){ toast(e.message,true); }
  };
}

function approvalModal(taskId) {
  modal('Request human approval', `<div class="form-grid">
    <label>Title<input id="aTitle" value="Manual action"></label>
    <label>Risk<select id="aRisk"><option>low</option><option>medium</option><option>high</option></select></label>
    <label style="grid-column:1/-1">Exact action<input id="aAction" placeholder="What will be done, to which asset?"></label>
    <label style="grid-column:1/-1">Rationale<textarea id="aWhy"></textarea></label></div>`,
    `<button class="btn" id="aCancel">Cancel</button><button class="btn primary" id="aSave">Request approval</button>`);
  $('#aCancel').onclick = closeModal;
  $('#aSave').onclick = async () => {
    try { await api('/api/tasks/'+taskId+'/approvals','POST',{title:$('#aTitle').value,action:$('#aAction').value,risk:$('#aRisk').value,rationale:$('#aWhy').value}); closeModal(); toast('Approval requested'); load(); } catch(e){ toast(e.message,true); }
  };
}

function decide(id, choice) {
  modal((choice==='approve'?'Approve':'Reject') + ' this action', `<p class="hint">${choice==='approve'?'You are authorizing exactly this recorded action.':'This action will be blocked and recorded as rejected.'}</p>
    <div class="form-grid"><label>Decided by<input id="dBy" value="operator"></label><label style="grid-column:1/-1">Note<textarea id="dNote"></textarea></label></div>`,
    `<button class="btn" id="dCancel">Cancel</button><button class="btn ${choice==='approve'?'ok':'danger'}" id="dGo">Confirm ${choice}</button>`);
  $('#dCancel').onclick = closeModal;
  $('#dGo').onclick = async () => {
    const by = $('#dBy').value, note = $('#dNote').value;
    // optimistic update with rollback
    const prev = JSON.parse(JSON.stringify(S.tasks || []));
    (S.tasks||[]).forEach(t => (t.approvals||[]).forEach(a => {
      if (a.id === id) { a.status = choice === 'approve' ? 'approved' : 'rejected'; a.decidedBy = by; a.note = note; }
    }));
    S.approvals = (S.tasks || []).flatMap(t => (t.approvals || []).map(a => ({...a, taskTitle: t.title})));
    render();
    closeModal();
    try {
      await api('/api/approvals/'+id+'/decide','POST',{decision:choice,decidedBy:by,note});
      toast('Decision recorded: '+choice);
      load();
    } catch(e) {
      S.tasks = prev;
      S.approvals = (S.tasks || []).flatMap(t => (t.approvals || []).map(a => ({...a, taskTitle: t.title})));
      render();
      toast('Decision failed (rolled back): '+e.message, true);
    }
  };
}

/* ---------------- APPROVALS ---------------- */
function renderApprovals() {
  const pendingA = (S.approvals||[]).filter(a=>a.status==='pending');
  $('#approvalList').innerHTML = (S.approvals||[]).slice().reverse().map(a => `<div class="row">
    <div class="r1"><span class="title">${esc(a.title)} · ${esc(a.taskTitle||'')}</span>${tag(a.status,a.status==='approved'?'ok':a.status==='pending'?'warn':'')}</div>
    <pre class="code" style="margin-top:8px">${esc(a.action)}</pre>
    <div class="meta"><span>risk: ${esc(a.risk||'—')}</span><span>by ${esc(a.requestedBy||'—')}</span><span>${time(a.requestedAt)}</span></div>
    ${a.status==='pending'?`<div class="actions"><button class="btn small ok" data-decide="${esc(a.id)}" data-choice="approve">Approve</button><button class="btn small danger" data-decide="${esc(a.id)}" data-choice="reject">Reject</button></div>`:`<div class="meta">decided by ${esc(a.decidedBy||'—')}</div>`}
  </div>`).join('') || '<div class="empty">Queue empty. Proposals and impactful actions land here.</div>';
  $$('#approvalList [data-decide]').forEach(b => b.onclick = () => decide(b.dataset.decide, b.dataset.choice));
}

/* ---------------- TARGETS ---------------- */
function targetSummary(t) {
  const plans = (t.playbook || []).map(p => p.tool).join(', ') || 'no automatic plan';
  return `<div class="row">
    <div class="r1"><span class="title">${tag(t.kind || 'unknown', 'ok')} ${esc(short(t.value || t.input, 120))}</span>
      <span>${tag(t.taskId ? 'task ready' : 'classified', t.taskId ? 'ok' : '')}</span></div>
    <div class="meta"><span>${esc(t.notes || '')}</span><span>scope: ${esc((t.scope || []).join(', '))}</span><span>plan: ${esc(plans)}</span></div>
  </div>`;
}

function renderTargets() {
  const targets = S.targets || [];
  $('#targetCount').textContent = String(targets.length);
  $('#targetList').innerHTML = targets.length
    ? targets.map(targetSummary).join('')
    : '<div class="empty">No targets yet. Classify or ingest one above.</div>';
}

function showTargetResult(label, data) {
  const t = data.target || data;
  const plans = (t.playbook || []).map(p => `${p.tool} (${Object.keys(p.params || {}).join(', ') || 'no params'})`).join(' · ') || 'none';
  const errors = (data.errors || []).length ? `<br><span style="color:var(--crimson-live)">${esc(data.errors.join('; '))}</span>` : '';
  $('#targetResult').innerHTML = `<strong>${esc(label)}</strong> · ${esc(t.kind || 'unknown')} · scope: ${esc((t.scope || []).join(', '))}<br>
    <span class="muted">value: ${esc(t.value || '')}</span><br>
    <span class="muted">plan: ${esc(plans)}</span>${errors}`;
}

$('#targetClassifyBtn').onclick = async () => {
  try {
    const t = await api('/api/targets/classify', 'POST', {input: $('#targetInput').value});
    showTargetResult('Classified — not stored', t);
    toast('Target classified; nothing was stored or executed');
  } catch(e) { toast(e.message, true); }
};

$('#targetIngestBtn').onclick = async () => {
  const scope = $('#targetScope').value.split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
  const body = {input: $('#targetInput').value, scope, queue: $('#targetQueue').checked};
  try {
    const r = await api('/api/targets', 'POST', body);
    showTargetResult('Ingested — task ' + r.task.id, r);
    toast(r.task ? 'Task created; proposals remain HITL-gated' : 'Target stored');
    load();
  } catch(e) { toast(e.message, true); }
};

/* ---------------- ENGAGEMENT ---------------- */
function renderEngagement() {
  const e = S.engagement || {};
  const set = (id, v) => { const el = $('#'+id); if (el && document.activeElement !== el) el.value = v ?? ''; };
  set('engProgram', e.program);
  set('engUsername', e.username);
  set('engRps', e.maxRps || 10);
  set('engScope', (e.scope || []).join('\n'));
  set('engExclusions', (e.exclusions || []).join('\n'));
  set('engNotes', e.notes);
  $('#engRate').textContent = `${e.maxRps || 10} req/s`;
  $('#engHint').textContent = e.username
    ? `Identified requests will use ${e.username}.`
    : 'Set a username before using identified HTTP tools.';
  $('#engHeaders').innerHTML = Object.entries(e.headers || {}).map(([k, v]) => `<div class="row">
    <div class="r1"><span class="title">${esc(k)}</span>${tag('required', 'warn')}</div>
    <pre class="code" style="margin-top:6px">${esc(v)}</pre></div>`).join('') || '<div class="empty">No headers configured.</div>';
}

/* ---------------- TRAFFIC ---------------- */
async function loadTraffic(q = '') {
  try {
    const data = await api('/api/traffic/search?q=' + encodeURIComponent(q) + '&limit=200');
    S.filteredTraffic = data;
    $('#trafficCount').textContent = `${data.length} shown`;
    $('#trafficList').innerHTML = data.map(e => `<div class="row ${selTraffic===e.id?'selected':''}" data-id="${esc(e.id)}">
      <div class="r1"><span class="title">${tag(e.method,'info')} ${esc(short(e.url,52))}</span>${tag(String(e.status), e.status>=400?'high':'low')}</div>
      <div class="meta"><span>${esc(e.host)}</span><span>${time(e.at)}</span><span>${esc(e.source)}</span></div></div>`).join('') || '<div class="empty">No traffic captured. Load the MV3 extension on an authenticated target.</div>';
    $$('#trafficList .row').forEach(r => r.onclick = () => { selTraffic = r.dataset.id; renderTraffic(); });
  } catch(e) { toast(e.message, true); }
}
function renderTraffic() {
  if ($('#trafficSearch').value === '') { /* keep user typing intact */ }
  loadTraffic($('#trafficSearch').value);
  const e = (S.filteredTraffic||[]).find(x=>x.id===selTraffic);
  if (!e) { $('#trafficDetail').innerHTML = '<div class="empty">Select a request to inspect it.</div>'; return; }
  const headers = o => Object.entries(o||{}).map(([k,v])=>`${esc(k)}: ${esc(v)}`).join('\n');
  $('#trafficDetail').innerHTML = `<div class="detail-head"><h2>${esc(e.method)} ${esc(short(e.url,90))}</h2>
    <div class="meta"><span>status ${esc(e.status)}</span><span>${esc(e.host)}</span><span>${time(e.at)}</span></div></div>
    <div class="detail-body">
      <h4>Request headers</h4><pre class="code">${headers(e.requestHeaders)||'(none)'}</pre>
      <h4>Request body</h4><pre class="code">${esc(e.requestBody || '(empty)')}</pre>
      <h4>Response headers</h4><pre class="code">${headers(e.responseHeaders) || '(none)'}</pre>
      <h4>Response body</h4><pre class="code">${esc(e.responseBody || '(empty)')}</pre>
    </div>`;
}

/* ---------------- HUNT ---------------- */
function captureHuntForm() {
  if ($('#huntObservation')) H.form.observation = $('#huntObservation').value;
  if ($('#huntEvidence')) H.form.evidence = $('#huntEvidence').value;
  if ($('#huntUrl')) H.form.url = $('#huntUrl').value;
  if ($('#huntHost')) H.form.host = $('#huntHost').value;
  if ($('#huntCreateDraft')) H.form.createDraft = $('#huntCreateDraft').checked;
  if ($('#huntLimit')) H.limit = $('#huntLimit').value;
}

function renderHunt() {
  captureHuntForm();
  const tasks = S.tasks || [];
  if (H.taskId && !tasks.some(t => t.id === H.taskId)) H.taskId = '';
  const opts = ['<option value="">— all tasks —</option>'].concat(tasks.map(t =>
    `<option value="${esc(t.id)}">${esc(t.title || t.target || t.id)}</option>`)).join('');
  if ($('#huntTask') && $('#huntTask').innerHTML !== opts) $('#huntTask').innerHTML = opts;
  $('#huntTask').value = H.taskId || '';
  $('#huntLimit').value = H.limit || '1';
  const setValue = (id, value) => { const el = $('#' + id); if (el && document.activeElement !== el) el.value = value || ''; };
  setValue('huntObservation', H.form.observation);
  setValue('huntEvidence', H.form.evidence);
  setValue('huntUrl', H.form.url);
  setValue('huntHost', H.form.host);
  $('#huntCreateDraft').checked = H.form.createDraft === true;

  const box = $('#huntAdvice');
  const c = H.advice?.recommendation;
  const adviseButton = $('#huntAdviseBtn');
  if (adviseButton) {
    adviseButton.disabled = H.advising;
    adviseButton.textContent = H.advising ? 'Reviewing evidence…' : 'Get next move';
  }
  box.setAttribute('aria-busy', String(H.advising));
  if (H.advising) {
    box.innerHTML = '<div class="advisor-message advisor-thinking"><span class="advisor-message-mark" aria-hidden="true"><span class="thinking-bars"><i></i><i></i><i></i><i></i></span></span><div><div class="advisor-message-label">Aegis · REVIEWING EVIDENCE</div><div class="advisor-message-copy">Checking task scope, observed surfaces, prior tests, and safety constraints before forming a proposal.</div><div class="thinking-context"><span>Scope</span><span>Evidence</span><span>Safety</span></div></div></div>';
  } else if (!H.advice) {
    box.innerHTML = '<div class="advisor-message"><span class="advisor-message-mark">A</span><div><div class="advisor-message-label">Aegis · READY</div><div class="advisor-message-copy">No advice loaded yet. Choose a task and ask for one carefully scoped next move.</div></div></div>';
  } else if (!c) {
    box.innerHTML = `<div class="advisor-message"><span class="advisor-message-mark">A</span><div><div class="advisor-message-label">Aegis · REVIEW COMPLETE</div><div class="advisor-message-copy">No safe untested step found. Reviewed ${H.advice.evidenceReviewed?.surfaces || 0} surfaces · ${H.advice.skippedDuplicate || 0} already tested · ${H.advice.skippedUnsafe || 0} blocked by scope policy.</div></div></div>`;
  } else {
    const field = (label, val) => `<div class="field"><div class="muted">${label}</div><div class="nbody" style="white-space:pre-wrap">${esc(val) || '—'}</div></div>`;
    const rankingFactors = (c.rankingFactors || []).map(f => `<li><span><b>${esc(f.name)}</b><small>${esc(f.reason)}</small></span><strong>${f.points > 0 ? '+' : ''}${esc(f.points)}</strong></li>`).join('');
    box.innerHTML = `<div class="advisor-message"><span class="advisor-message-mark">A</span><div class="advisor-reply"><div class="advisor-message-label">Aegis · NEXT MOVE</div><div class="advisor-message-copy">Based on the evidence reviewed, this is the next scoped check to consider.</div></div></div>
      <div class="detail-head"><h2>${tag('NEXT', 'ok')} ${esc(c.patternName)}</h2>
      <div class="meta"><span>${tag(c.tool, c.toolDetected ? 'ok' : '')}</span><span>${esc(short(c.surface, 90))}</span><span>${(c.hints || []).map(h => tag(h, 'info')).join(' ')}</span><span>score ${esc(c.score)}</span></div></div>
      <div class="detail-body">
        ${field('Why this is next', c.rationale)}${field('Expected evidence', c.expected)}${field('Constraint', c.requires)}
        <section class="ranking-breakdown"><h4>Why it ranked here</h4><p>Heuristic ordering only; this score is not severity, confidence, or proof.</p><ul>${rankingFactors || '<li><span>Ranking details unavailable</span></li>'}</ul></section>
        <h4>Approval-gated parameters</h4><pre class="code">${esc(JSON.stringify(c.params, null, 2))}</pre>
        <h4>Observed evidence</h4><pre class="code">${esc((c.evidence || []).map(e => e.source + ': ' + e.detail).join('\n') || '(none)')}</pre>
        <div class="scope-line">Reviewed ${H.advice.evidenceReviewed?.surfaces || 0} surfaces · ${H.advice.skippedDuplicate || 0} already tested · ${H.advice.skippedUnsafe || 0} blocked by safety · originality remains unknown.</div>
      </div>`;
  }

  const tr = $('#huntTriageResult');
  if (!H.triage) {
    tr.innerHTML = 'No triage result yet.';
  } else if (H.triage.status === 'rejected') {
    tr.innerHTML = `<div class="scope-line">${tag('REJECTED', 'high')} ${esc(H.triage.rejectionReason || 'Out of scope.')}</div>`;
  } else {
    tr.innerHTML = `<div class="detail-head"><h2>${tag('CANDIDATE', 'info')} ${esc(H.triage.title)}</h2>
      <div class="meta"><span>${esc(H.triage.category)}</span><span>${esc(short(H.triage.asset, 80))}</span>${H.triage.draftCreated ? tag('DRAFT CREATED', 'ok') : tag('NO DRAFT', '')}</div></div>
      <div class="detail-body"><h4>Impact to prove</h4><div class="nbody">${esc(H.triage.impact)}</div>
      <h4>Proof still required</h4><pre class="code">${esc((H.triage.needsProof || []).map(v => '- ' + v).join('\n'))}</pre>
      <h4>Evidence reviewed</h4><pre class="code">${esc((H.triage.evidence || []).join('\n'))}</pre>
      <div class="scope-line">readyToReport: ${H.triage.readyToReport ? 'yes' : 'no'} · originality: unknown · validatedBy: pending</div></div>`;
  }

  if (!H.playbooks) {
    $('#huntPlaybooks').innerHTML = '<div class="empty">Load playbooks to inspect the patterns.</div>';
  } else {
    $('#huntPlaybooks').innerHTML = (H.playbooks.patterns || []).map(p => `<div class="row">
      <div class="r1"><span class="title">${esc(p.name)}</span>${tag(p.tech, 'info')}</div>
      <div class="meta"><span>${esc(p.id)}</span><span>${(p.checks || []).length} checks</span><span>v${esc(H.playbooks.version)}</span></div>
      <div class="desc">${esc(p.description || '')}</div>
      <pre class="code" style="margin-top:7px">${esc((p.checks || []).map(c => c.id + ' → ' + c.tool + ' — ' + c.rationale).join('\n'))}</pre></div>`).join('') || '<div class="empty">No playbooks loaded.</div>';
  }
}

async function huntAdvise() {
  if (H.advising) return;
  H.advising = true;
  H.advice = null;
  try {
    H.taskId = $('#huntTask').value;
    H.limit = $('#huntLimit').value;
    renderHunt();
    H.advice = await api('/api/hunt/advice?taskId=' + encodeURIComponent(H.taskId) + '&limit=' + H.limit);
    toast(H.advice.recommendation ? 'Next move ready — still needs approval' : 'No safe next step found');
  } catch (e) { toast(e.message, true); }
  finally {
    H.advising = false;
    renderHunt();
  }
}

async function huntQueue() {
  try {
    const taskId = $('#huntTask').value || H.advice?.recommendation?.taskId;
    if (!taskId) { toast('Select a task first', true); return; }
    await api('/api/hunt/advice/queue', 'POST', { taskId, candidateId: H.advice?.recommendation?.id || '' });
    H.advice = null;
    toast('Queued for human approval');
    await load();
  } catch (e) { toast(e.message, true); }
}

async function huntLoadPlaybooks() {
  try { H.playbooks = await api('/api/hunt/playbooks'); renderHunt(); toast('Playbooks loaded'); }
  catch (e) { toast(e.message, true); }
}

async function huntTriage() {
  try {
    captureHuntForm();
    const body = {
      taskId: $('#huntTask').value,
      observation: $('#huntObservation').value,
      evidence: lines($('#huntEvidence').value),
      url: $('#huntUrl').value,
      host: $('#huntHost').value,
      createDraft: $('#huntCreateDraft').checked
    };
    H.triage = await api('/api/hunt/triage', 'POST', body);
    renderHunt();
    toast(H.triage.draftCreated ? 'Draft finding created — validation still pending' : 'Triage candidate ready');
    if (H.triage.draftCreated) await load();
  } catch (e) { toast(e.message, true); }
}

$('#huntTask').onchange = e => { H.taskId = e.target.value; };
$('#huntLimit').onchange = e => { H.limit = e.target.value; };
$('#huntAdviseBtn').onclick = huntAdvise;
$('#huntQueueBtn').onclick = huntQueue;
$('#huntPlaybooksBtn').onclick = huntLoadPlaybooks;
$('#huntTriageBtn').onclick = huntTriage;

/* ---------------- FINDINGS ---------------- */
function renderFindings() {
  const fs = S.findings || [];
  $('#findingList').innerHTML = fs.slice().reverse().map(f => `<div class="row ${selFinding===f.id?'selected':''}" data-id="${esc(f.id)}">
    <div class="r1"><span class="title">${esc(f.title)}</span>${tag(f.status,f.status==='validated'?'ok':f.status==='ready'?'info':'')}</div>
    <div class="meta"><span>${esc(f.severity)}</span><span>${esc(f.validatedBy)}</span>${f.duplicateLocal?tag('LOCAL DUP','high'):''}</div></div>`).join('') || '<div class="empty">No findings yet.</div>';
  $$('#findingList .row').forEach(r => r.onclick = () => { selFinding = r.dataset.id; renderFindings(); });
  const f = fs.find(x=>x.id===selFinding);
  if (!f) { $('#findingDetail').innerHTML = '<div class="empty">Select a finding to review it.</div>'; return; }
  const field = (label, val) => `<div class="field"><div class="muted">${label}</div><div class="nbody" style="white-space:pre-wrap">${esc(val)||'—'}</div></div>`;
  $('#findingDetail').innerHTML = `<div class="detail-head"><h2>${esc(f.title)}</h2>
    <div class="meta"><span>${tag(f.severity,f.severity==='high'||f.severity==='critical'?'high':'')}</span><span>status ${esc(f.status)}</span><span>validatedBy: <b>${esc(f.validatedBy)}</b></span></div>
    <div class="actions">
      <button class="btn small ok" id="fValidate">Mark human-validated</button>
      <button class="btn small" id="fReady">Mark ready</button>
      <button class="btn small" id="fEdit">Edit</button>
      <button class="btn small primary" id="fReport">Generate report</button>
      <button class="btn small" id="fExport" title="Download the finding and its linked evidence as JSON">Export evidence</button>
      <button class="btn small" id="fLink">Link traffic evidence</button>
      <button class="btn small" id="fReplay">Copy replay</button>
    </div></div>
    <div class="detail-body">
      ${field('Asset',f.asset)}${field('CVSS',f.cvss)}${field('Summary',f.summary)}
      ${field('Steps',f.steps)}${field('Minimal PoC',f.poc)}${field('Impact',f.impact)}${field('Remediation',f.remediation)}
      ${field('Scope compliance',f.scopeCompliance)}${field('Originality',f.originality)}
      <div class="scope-line">fingerprint: ${esc(f.fingerprint||'—')} · localDuplicate: ${f.duplicateLocal?'YES':'no'}</div>
    </div>`;
  $('#fValidate').onclick = async () => { try { await api('/api/findings/'+f.id,'PATCH',{validatedBy:'human',status:'validated'}); toast('Validated by human'); load(); } catch(e){toast(e.message,true);} };
  $('#fReady').onclick = async () => { try { await api('/api/findings/'+f.id,'PATCH',{status:'ready'}); toast('Marked ready'); load(); } catch(e){toast(e.message,true);} };
  $('#fEdit').onclick = () => findingModal(f);
  $('#fReport').onclick = () => reportModal(f.id);
  $('#fExport').onclick = () => exportFindingEvidence(f.id);
  $('#fLink').onclick = () => linkTrafficModal(f);
  const replayBtn = $('#fReplay');
  if (replayBtn) replayBtn.onclick = async () => {
    const replay = f.poc && String(f.poc).trim() ? String(f.poc) :
      (f.asset ? `curl -i '${String(f.asset).replace(/'/g, "'\''")}'` : `# no replay data\n# title: ${f.title||''}`);
    try { await navigator.clipboard.writeText(replay); toast('Replay copied'); }
    catch(e) { toast('Copy failed: '+e.message, true); }
  };
}

function findingModal(f) {
  const v = f || {};
  const inp = (id,label,val,area=false) => `<label style="${area?'grid-column:1/-1':''}">${label}${area?`<textarea id="${id}">${esc(val)}</textarea>`:`<input id="${id}" value="${esc(val)}">`}</label>`;
  modal(f?'Edit finding':'New finding', `<div class="form-grid">
    ${inp('fTitle','Title',v.title)}${inp('fAsset','Affected asset',v.asset)}
    ${inp('fSeverity','Severity',v.severity||'medium')}${inp('fCVSS','CVSS vector',v.cvss)}
    ${inp('fSummary','Summary',v.summary,true)}${inp('fSteps','Steps to reproduce',v.steps,true)}
    ${inp('fPoC','Minimal PoC (request/response)',v.poc,true)}${inp('fImpact','Impact',v.impact,true)}
    ${inp('fRemediation','Remediation',v.remediation,true)}
    <label>Task<select id="fTask"><option value="">— none —</option>${(S.tasks||[]).map(t=>`<option value="${esc(t.id)}" ${v.taskId===t.id?'selected':''}>${esc(t.title)}</option>`).join('')}</select></label>
  </div>`, `<button class="btn" id="fCancel">Cancel</button><button class="btn primary" id="fSave">Save finding</button>`);
  $('#fCancel').onclick = closeModal;
  $('#fSave').onclick = async () => {
    const body = { title:$('#fTitle').value, asset:$('#fAsset').value, severity:$('#fSeverity').value, cvss:$('#fCVSS').value,
      summary:$('#fSummary').value, steps:$('#fSteps').value, poc:$('#fPoC').value, impact:$('#fImpact').value,
      remediation:$('#fRemediation').value, taskId:$('#fTask').value };
    try {
      if (f) await api('/api/findings/'+f.id,'PATCH',body); else await api('/api/findings','POST',body);
      closeModal(); toast(f?'Finding updated':'Finding created'); load();
    } catch(e){ toast(e.message,true); }
  };
}

async function reportModal(id) {
  try {
    const r = await api('/api/reports/generate','POST',{findingId:id});
    modal('Paste-ready report', `${r.duplicateLocal?`<div class="scope-line">⚠ LOCAL FINGERPRINT MATCH — this signature already exists in your findings DB. Do not resubmit unchanged.</div>`:''}
      <pre class="code" id="reportText" style="max-height:52vh">${esc(r.markdown)}</pre>`,
      `<span class="muted">fingerprint ${esc(short(r.fingerprint,16))}… · private program DB not accessible</span>
       <button class="btn" id="rCopy">Copy</button><button class="btn primary" id="rDownload">Download .md</button>`);
    $('#rCopy').onclick = async () => { await navigator.clipboard.writeText(r.markdown); toast('Report copied'); };
    $('#rDownload').onclick = () => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([r.markdown],{type:'text/markdown'}));
      a.download = 'aegis-report-'+id+'.md'; a.click(); URL.revokeObjectURL(a.href);
    };
  } catch(e){ toast(e.message,true); }
}

async function exportFindingEvidence(id) {
  try {
    const pack = await api('/api/findings/' + encodeURIComponent(id) + '/export');
    const blob = new Blob([JSON.stringify(pack, null, 2)], {type:'application/json'});
    const objectURL = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const safeID = String(id).replace(/[^A-Za-z0-9._-]/g, '_') || 'finding';
    link.href = objectURL;
    link.download = `aegis-evidence-${safeID}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(objectURL), 1000);
    toast('Evidence pack downloaded');
  } catch(e) {
    toast('Evidence export failed: ' + e.message, true);
  }
}

async function exportFindingsSARIF() {
  try {
    const report = await api('/api/findings/export/sarif');
    const blob = new Blob([JSON.stringify(report, null, 2)], {type:'application/sarif+json'});
    const objectURL = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = objectURL;
    link.download = 'aegis-findings.sarif.json';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(objectURL), 1000);
    toast('SARIF export downloaded');
  } catch(e) {
    toast('SARIF export failed: ' + e.message, true);
  }
}

function linkTrafficModal(f) {
  const items = (S.traffic||[]).slice(-30).reverse();
  modal('Link traffic evidence', `<p class="hint">Select a captured request. A note with the request/response excerpt is appended to the task linked to this finding.</p>
    <div class="list">${items.map(e=>`<label class="row" style="display:block"><input type="radio" name="tr" value="${esc(e.id)}" style="width:auto;margin-right:8px">${tag(e.method,'info')} ${esc(short(e.url,80))} <span class="muted">${esc(e.status)}</span></label>`).join('')||'<div class="empty">No traffic captured yet.</div>'}</div>`,
    `<button class="btn" id="lCancel">Cancel</button><button class="btn primary" id="lGo">Link evidence</button>`);
  $('#lCancel').onclick = closeModal;
  $('#lGo').onclick = async () => {
    const picked = $('input[name=tr]:checked');
    if (!picked) { toast('Select one request', true); return; }
    try {
      await api('/api/traffic/' + picked.value + '/link', 'POST', {findingId: f.id});
      closeModal(); toast('Evidence linked to finding'); load();
    } catch(err){ toast(err.message,true); }
  };
}

/* ---------------- AGENTS ---------------- */
function renderAgents() {
  $('#agentGrid').innerHTML = (S.agents||[]).map(a => `<div class="card">
    <div class="cname">${esc(a.name)} ${tag(a.enabled?'enabled':'disabled',a.enabled?'ok':'')}</div>
    <div class="role">${esc(a.mode)} · ${esc(a.role)}</div>
    <div class="desc">${esc(a.description||'')}</div>
    <div class="meta" style="margin-top:8px">model: ${esc(a.model||'opencode/free')}</div>
    <div class="actions"><button class="btn small" data-toggle="${esc(a.id)}" data-enabled="${a.enabled}">${a.enabled?'Disable':'Enable'}</button><button class="btn small" data-edit="${esc(a.id)}">Edit</button></div>
  </div>`).join('');
  $$('[data-toggle]').forEach(b => b.onclick = async () => {
    const a = (S.agents||[]).find(x=>x.id===b.dataset.toggle);
    try { await api('/api/agents','PUT',{...a,enabled:b.dataset.enabled!=='true'}); toast('Agent updated'); load(); } catch(e){toast(e.message,true);}
  });
  $$('[data-edit]').forEach(b => b.onclick = () => { const a=(S.agents||[]).find(x=>x.id===b.dataset.edit); agentModal(a); });
}
function agentModal(a) {
  const v = a||{};
  modal(a?'Edit agent':'Add agent', `<div class="form-grid">
    <label>Name<input id="gName" value="${esc(v.name||'')}"></label>
    <label>Role<input id="gRole" value="${esc(v.role||'recon')}"></label>
    <label>Mode<input id="gMode" value="${esc(v.mode||'custom')}"></label>
    <label>Model<input id="gModel" value="${esc(v.model||'opencode/free')}"></label>
    <label style="grid-column:1/-1">Description<textarea id="gDesc">${esc(v.description||'')}</textarea></label></div>`,
    `<button class="btn" id="gCancel">Cancel</button><button class="btn primary" id="gSave">Save</button>`);
  $('#gCancel').onclick = closeModal;
  $('#gSave').onclick = async () => {
    try { await api('/api/agents','PUT',{id:v.id||'',name:$('#gName').value,role:$('#gRole').value,mode:$('#gMode').value,model:$('#gModel').value,description:$('#gDesc').value,enabled:v.enabled!==false}); closeModal(); toast('Agent saved'); load(); } catch(e){toast(e.message,true);}
  };
}

/* ---------------- LLM ---------------- */
function renderLLM() {
  const l = S.llm || {};
  const set = (id,v) => { const el=$('#'+id); if (el && document.activeElement!==el) el.value=v??''; };
  set('llmProvider',l.provider); set('llmBase',l.baseUrl); set('llmModel',l.model);
  set('llmBinary',l.binary); set('llmArgs',(l.args||[]).join(' ')); set('llmEnv',l.envKey);
  const cb = $('#llmApproval'); if (document.activeElement!==cb) cb.checked = l.requireApproval !== false;
}
$('#llmSave').onclick = async () => {
  try { await api('/api/llm','PUT',{provider:$('#llmProvider').value,baseUrl:$('#llmBase').value,model:$('#llmModel').value,
    binary:$('#llmBinary').value,args:$('#llmArgs').value.split(/\s+/).filter(Boolean),envKey:$('#llmEnv').value,
    requireApproval:$('#llmApproval').checked}); toast('LLM config saved'); load(); } catch(e){toast(e.message,true);}
};

/* ---------------- TOOLS ---------------- */
function renderTools() {
  $('#toolList').innerHTML = (S.tools||[]).map(t => `<div class="row">
    <div class="r1"><span class="title">${tag(t.detected?'DETECTED':'MISSING',t.detected?'ok':'')} ${esc(t.name)}</span>
      <span>${tag(t.risk,t.risk)} ${tag(t.category,'')}</span></div>
    <div class="meta"><span>${esc(t.description||'')}</span><span>binary: ${esc(t.binary)}</span><span>timeout: ${t.timeoutSec}s</span></div>
    <pre class="code" style="margin-top:7px">${esc((t.argsTemplate||[]).join(' '))||'(no default args)'}</pre></div>`).join('');
}
$('#refreshToolsBtn').onclick = async () => { try { await api('/api/tools/refresh','POST',{}); toast('PATH rescanned'); load(); } catch(e){toast(e.message,true);} };
$('#copyExtensionTokenBtn').onclick = async () => {
  try {
    await navigator.clipboard.writeText(await getSessionToken());
    toast('Local extension token copied');
  } catch(e) { toast('Could not copy the extension token: ' + e.message, true); }
};
$('#toolAddBtn').onclick = async () => {
  const body = {name:$('#toolName').value,binary:$('#toolBinary').value,category:$('#toolCategory').value,
    risk:$('#toolRisk').value,timeoutSec:Number($('#toolTimeout').value||120),argsTemplate:$('#toolArgs').value.split(/\s+/).filter(Boolean)};
  try { await api('/api/tools','POST',body); ['#toolName','#toolBinary','#toolCategory','#toolArgs'].forEach(s=>$(s).value=''); toast('Tool registered'); load(); } catch(e){toast(e.message,true);}
};

/* ---------------- LOGS ---------------- */
async function renderLogs() {
  try {
    const logs = await api('/api/logs?level='+encodeURIComponent($('#logLevel').value)+'&limit=300');
    $('#logList').innerHTML = logs.map(l => `<div class="logline"><span class="lvl ${esc(l.level)}">${esc(l.level)}</span><span class="comp">${esc(l.component)}</span><span class="msg">${esc(l.message)}</span><span class="muted">${time(l.at)}</span></div>`).join('');
  } catch(e){ toast(e.message,true); }
}
$('#logLevel').onchange = renderLogs;

/* ---------------- GLOBAL ACTIONS ---------------- */
$('#modeManual').onclick = () => setExecutionMode('manual');
$('#modeAutopilot').onclick = () => setExecutionMode('autopilot');
$('#newTaskBtn').onclick = () => {
  modal('New authorized task', `<div class="form-grid">
    <label>Title<input id="tTitle" placeholder="e.g. lab web API — access control"></label>
    <label>Target<input id="tTarget" placeholder="target or lab URL"></label>
    <label style="grid-column:1/-1">Scope (comma separated, explicit in-scope assets)<input id="tScope" placeholder="lab.example.test, api.lab.example.test"></label>
    <label>Agent<select id="tAgent"><option value="">coordinator (default)</option>${(S.agents||[]).map(a=>`<option value="${esc(a.id)}">${esc(a.name)}</option>`).join('')}</select></label>
    <label>Phase<select id="tPhase"><option>discover</option><option>enumerate</option><option>validate</option><option>report</option></select></label>
  </div><div class="scope-line">Scope is mandatory. Out-of-scope targets are rejected by the command proposer.</div>`,
  `<button class="btn" id="tCancel">Cancel</button><button class="btn primary" id="tCreate">Create task</button>`);
  $('#tCancel').onclick = closeModal;
  $('#tCreate').onclick = async () => {
    try { const t = await api('/api/tasks','POST',{title:$('#tTitle').value,target:$('#tTarget').value,scopeText:$('#tScope').value,agentId:$('#tAgent').value,phase:$('#tPhase').value});
      selTask=t.id; closeModal(); setView('tasks'); toast('Task created — scope locked'); load(); } catch(e){toast(e.message,true);}
  };
};
$('#heroTaskBtn').onclick = () => $('#newTaskBtn').click();
$('#newFindingBtn').onclick = () => findingModal(null);
$('#exportSarifBtn').onclick = exportFindingsSARIF;
$('#newAgentBtn').onclick = () => agentModal(null);
$('#engSave').onclick = async () => {
  const body = {
    program: $('#engProgram').value,
    username: $('#engUsername').value,
    maxRps: Number($('#engRps').value || 10),
    scope: lines($('#engScope').value),
    exclusions: lines($('#engExclusions').value),
    headers: S.engagement?.headers || {},
    notes: $('#engNotes').value,
  };
  try { await api('/api/engagement', 'PUT', body); toast('Rules of engagement saved'); load(); } catch(e) { toast(e.message, true); }
};
$('#engApplyPreset').onclick = async () => {
  const name = $('#engPreset').value;
  if (!name) { toast('Choose a preset first', true); return; }
  try {
    const r = await api('/api/engagement/preset/' + encodeURIComponent(name), 'POST', {username: $('#engUsername').value});
    toast('Applied: ' + r.engagement.program);
    load();
  } catch(e) { toast(e.message, true); }
};
$('#syncBtn').onclick = () => {
  modal('Sync assets from external source', `<p class="hint">Paste JSON with domains, ips, ports, sites and endpoints. See <code>examples/assets.json</code> in the repo.</p>
    <textarea id="syncJSON" style="min-height:260px;font-family:var(--mono);font-size:11px">{
  "source": "external-sync",
  "domains": ["lab.example.test"],
  "ips": [],
  "ports": [{"host":"lab.example.test","port":"443","protocol":"tcp"}],
  "sites": ["https://lab.example.test"],
  "endpoints": [{"url":"https://lab.example.test/api/v1","method":"GET"}]
}</textarea>`,
  `<button class="btn" id="sCancel">Cancel</button><button class="btn primary" id="sGo">Import</button>`);
  $('#sCancel').onclick = closeModal;
  $('#sGo').onclick = async () => {
    try { const data = JSON.parse($('#syncJSON').value); const r = await api('/api/assets/sync','POST',data); closeModal(); toast('Imported: '+JSON.stringify(r.added)); load(); } catch(e){toast('Import failed: '+e.message,true);}
  };
};
$('#trafficSearchBtn').onclick = () => loadTraffic($('#trafficSearch').value);
$('#trafficSearch').onkeydown = e => { if (e.key==='Enter') loadTraffic(e.target.value); };

$$('.nav-item').forEach(b => b.onclick = () => setView(b.dataset.view));
$$('[data-goto]').forEach(b => b.onclick = () => setView(b.dataset.goto));

/* command palette */
const PALETTE_ACTIONS = () => [
  ...Object.entries(VIEWS).map(([id, v]) => ({label: `Go to ${v[0]}`, hint: v[1], run: () => setView(id)})),
  {label:'Toggle theme', hint:'light / dark', run: () => toggleTheme()},
  {label:'Toggle density', hint:'comfortable / dense', run: () => toggleDensity()},
  {label:'New task', hint:'create authorized task', run: () => $('#newTaskBtn').click()},
  {label:'Sync assets', hint:'import JSON', run: () => $('#syncBtn').click()},
  {label:'Manual mode', hint:'HITL per action', run: () => setExecutionMode('manual')},
  {label:'Autopilot mode', hint:'autonomous with hard stops', run: () => setExecutionMode('autopilot')},
];
let paletteIdx = 0;
function openPalette() {
  const root = $('#paletteRoot'); if (!root) return;
  root.classList.add('show'); root.setAttribute('aria-hidden','false');
  const inp = $('#paletteInput'); inp.value=''; renderPalette(''); inp.focus();
}
function closePalette() {
  const root = $('#paletteRoot'); if (!root) return;
  root.classList.remove('show'); root.setAttribute('aria-hidden','true');
}
function renderPalette(q) {
  const list = $('#paletteList'); if (!list) return;
  const ql = q.toLowerCase().trim();
  const items = PALETTE_ACTIONS().filter(a => !ql || a.label.toLowerCase().includes(ql) || (a.hint||'').toLowerCase().includes(ql)).slice(0, 12);
  paletteIdx = Math.min(paletteIdx, Math.max(0, items.length-1));
  list.innerHTML = items.map((a,i)=>`<div class="palette-item ${i===paletteIdx?'active':''}" data-pi="${i}">
    <span>${esc(a.label)}</span><span class="k">${esc(a.hint||'')}</span></div>`).join('') || '<div class="palette-item"><span class="muted">No matches</span></div>';
  $$('.palette-item[data-pi]', list).forEach(el => {
    el.onclick = () => { const a = items[Number(el.dataset.pi)]; if (a) { closePalette(); a.run(); } };
  });
  list._items = items;
}
document.addEventListener('keydown', (e) => {
  const tag = (document.activeElement && document.activeElement.tagName || '').toLowerCase();
  const typing = tag === 'input' || tag === 'textarea' || tag === 'select' || document.activeElement?.isContentEditable;
  if (e.key === '/' && !typing) { e.preventDefault(); openPalette(); return; }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); return; }
  if (e.key === 'Escape') closePalette();
  const root = $('#paletteRoot');
  if (root && root.classList.contains('show')) {
    const list = $('#paletteList'); const items = list?._items || [];
    if (e.key === 'ArrowDown') { e.preventDefault(); paletteIdx = Math.min(paletteIdx+1, Math.max(0,items.length-1)); renderPalette($('#paletteInput').value); }
    if (e.key === 'ArrowUp') { e.preventDefault(); paletteIdx = Math.max(paletteIdx-1, 0); renderPalette($('#paletteInput').value); }
    if (e.key === 'Enter') { e.preventDefault(); const a = items[paletteIdx]; if (a) { closePalette(); a.run(); } }
  }
});
$('#paletteBtn').onclick = openPalette;
$('#paletteRoot').onclick = (e) => { if (e.target === $('#paletteRoot')) closePalette(); };
$('#paletteInput').addEventListener('input', (e) => { paletteIdx = 0; renderPalette(e.target.value); });

/* theme + density boot */
applyTheme(preferredTheme());
applyDensity(localStorage.getItem('aegis-density') === 'dense');
initAmbient();
initPanelDepth();
$('#themeBtn').onclick = toggleTheme;
$('#densityBtn').onclick = toggleDensity;

load();
setInterval(() => { if (!$('#modalRoot').innerHTML) load(); }, 4000);
