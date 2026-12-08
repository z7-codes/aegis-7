const $ = s => document.querySelector(s);
const DEFAULT_BASE = 'http://127.0.0.1:8787';
const cfg = { base: DEFAULT_BASE, taskId: '', token: '', enabled: true };

chrome.storage.local.get(cfg, saved => {
  $('#base').value = saved.base || DEFAULT_BASE;
  $('#task').value = saved.taskId || '';
  $('#token').value = saved.token || '';
  $('#enabled').checked = saved.enabled !== false;
});

$('#save').onclick = () => {
  chrome.storage.local.set({
    base: $('#base').value.trim() || DEFAULT_BASE,
    taskId: $('#task').value.trim(),
    token: $('#token').value.trim(),
    enabled: $('#enabled').checked,
  }, () => { $('#save').textContent = 'Saved'; setTimeout(() => $('#save').textContent = 'Save', 1200); });
};
$('#open').onclick = () => chrome.tabs.create({ url: ($('#base').value || DEFAULT_BASE) });
