'use strict';
const LEVELS = ['critical', 'high', 'medium', 'low'], KINDS = { added: 'New file', removed: 'Removed', modified: 'Changed', moved: 'Moved', permissions: 'Permissions' };
const act = (path, body, label, cls = '') => h('button', { class: 'btn ' + cls, onclick: (e) => busy(e.currentTarget, async () => { await api(path, body); await window.refresh(); }), text: label });
const size = (n) => n > 9999 ? `${(n / 1024).toFixed(1)} KB` : `${n} bytes`;
/* One square per approved file, so a change stands out in the whole folder. */
const field = (o) => { const hit = new Map(o.changes.flatMap((c) => [[c.path, c], ...(c.from_path ? [[c.from_path, c]] : [])])), all = [...o.watched.map((f) => f.path), ...o.changes.filter((c) => c.kind === 'added' || c.kind === 'moved').map((c) => c.path)].sort();
  return h('ul', { css: { display: 'grid', 'grid-template-columns': 'repeat(auto-fill, minmax(9.5rem, 1fr))', gap: '4px' } }, all.map((p) => { const c = hit.get(p); return h('li', { css: { border: `1px solid var(--${c ? c.severity : 'line'})`, padding: '0.4rem 0.6rem', 'overflow-wrap': 'anywhere', background: 'var(--ground)' } }, h('code', { text: p }), h('div', { class: 'small ' + (c ? c.severity : 'ok'), text: c ? KINDS[c.kind] : 'As approved' })); })); };

const overview = async () => {
  const o = await api('overview');
  return [o.alarm ? h('p', { class: 'error', role: 'alert', text: o.alarm }) : null,
    stats([['Approved files', o.files], ['Changes waiting', o.changes.length, o.changes.length ? 'high' : 'ok'], ...LEVELS.slice(0, 2).map((s) => [s[0].toUpperCase() + s.slice(1), o.counts[s], o.counts[s] ? s : '']), ['Last check', `${Math.round(o.seconds * 1000)} ms`], ['Own records', o.journal.ok ? 'Intact' : 'Altered', o.journal.ok ? 'ok' : 'critical']]),
    h('div', { class: 'grid fill' }, panel('The watched folder', field(o), { cls: 'c8', extra: !DEMO && h('div', { class: 'row' }, act('watching', { on: !o.watching }, o.watching ? 'Stop watching' : 'Watch all the time', 'go'), act('check', { now: true }, 'Check now')) }),
      panel('Try a change', [h('p', { text: 'These act only on a practice folder that this program created.' }), DEMO ? h('ul', { class: 'stack' }, Object.values(o.actions).map((t) => h('li', { text: t }))) : h('div', { class: 'stack' }, Object.entries(o.actions).map(([k, t]) => act('act', { name: k }, t)), act('reset', { all: true }, 'Put everything back')), h('p', { class: 'small muted', text: 'A normal log line is not reported, because the policy lets logs grow.' })], { cls: 'c4' }))].filter(Boolean);
};
const changes = async (path) => {
  const o = await api('overview'), box = h('div', { class: 'c7' });
  if (!o.changes.length) return panel('Changes', h('p', { text: 'Everything is as approved. Make a practice change on the Overview page to see one here.' }));
  const show = (c) => {
    const reason = h('input', { type: 'text', id: 'reason', maxlength: 300 });
    box.replaceChildren(panel(c.path, [h('div', { class: 'row' }, sev(c.severity), h('strong', { text: KINDS[c.kind] }), c.faked && h('span', { class: 'tag critical', text: 'Date was put back' })), h('p', { text: c.note }), h('p', { class: 'muted', text: c.why }),
      kv(['before', 'after'].map((k) => [k === 'before' ? 'Approved' : 'Now', c[k] ? [h('div', { text: `${size(c[k].size)}, ${c[k].mode}` }), h('code', { text: c[k].sha256 })] : 'Not there'])),
      c.diff && c.diff.length ? h('pre', {}, c.diff.slice(2).map((l) => h('div', { class: l[0] === '+' ? 'ok' : l[0] === '-' ? 'critical' : 'muted', text: l }))) : null,
      !DEMO && h('div', { class: 'stack' }, h('label', { for: 'reason', text: 'Reason for approving this change' }), reason, h('div', {}, h('button', { class: 'btn', onclick: (e) => busy(e.currentTarget, async () => { await api('approve', { paths: [c.path], reason: reason.value }); await window.refresh(); }), text: 'Approve' })))]));
  };
  show(o.changes.find((c) => c.path === path) || o.changes[0]);
  return h('div', { class: 'grid' }, panel('Changes, most serious first', table(['Severity', 'Change', 'File'], o.changes.map((c) => [sev(c.severity), KINDS[c.kind], h('code', { text: c.path })]), (i) => show(o.changes[i])), { cls: 'c5', flush: true }), box);
};
const journal = async () => {
  const j = await api('journal');
  return panel('Journal, newest first', [h('p', { css: { padding: '0.8rem 1rem' }, class: '' + (j.check.ok ? 'ok' : 'critical'), text: j.check.ok ? `All ${j.check.entries} entries fit together. None was changed or removed.` : j.check.problem }), table(['#No.', 'Time', 'Event', 'File or detail', 'Seal'], j.entries.map((e) => [e.number, e.time, e.event[0].toUpperCase() + e.event.slice(1), [h('code', { text: e.detail.path || `${e.detail.files} files` }), e.detail.reason && h('div', { class: 'small muted', text: e.detail.reason })], h('code', { text: e.seal.slice(0, 16) })]))], { flush: true });
};
const policy = async () => { const p = await api('policy'), o = await api('overview'); return h('div', { class: 'grid' }, panel('Policy file', h('pre', { css: { 'max-height': 'none' }, text: p.text }), { cls: 'c7' }), panel('What it means here', table(['File', 'Severity'], o.watched.map((f) => [h('code', { text: f.path }), sev(f.severity)])), { cls: 'c5', flush: true })); };
start('Baseline', { overview: ['Overview', overview], changes: ['Changes', changes], journal: ['Journal', journal], policy: ['Policy', policy] });
/* While watching, the page follows the monitor. */
if (!DEMO) setInterval(async () => { const at = location.hash.slice(1); if (document.hidden || (at && at !== 'overview') || document.activeElement?.disabled) return; const o = await api('overview').catch(() => null); if (o?.watching && o.checked !== window.lastCheck) { window.lastCheck = o.checked; const focus = document.activeElement?.textContent; await window.refresh(); [...document.querySelectorAll('button')].find((b) => b.textContent === focus)?.focus(); } }, 1500);
