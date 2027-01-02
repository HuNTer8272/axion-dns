// AxionDNS dashboard. No libraries. Every string from the server (query names, zone names,
// client addresses) is untrusted: it only ever reaches the page through textContent.
'use strict';

const $ = (id) => document.getElementById(id);
const SVG = 'http://www.w3.org/2000/svg';
const nf = new Intl.NumberFormat();
const nf1 = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
const nf2 = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
let data = null;
let paused = false;
const charts = {};

function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v;
    else if (k === 'style') e.style.cssText = v; // via CSSOM: the page's CSP forbids inline style attributes
    else e.setAttribute(k, v);
  }
  for (const c of children) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}

function svg(tag, attrs = {}) {
  const e = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}

/** A palette role resolved to a concrete color: SVG attributes do not reliably take var(). */
function col(name) {
  return getComputedStyle(document.querySelector('.viz-root')).getPropertyValue(name).trim();
}

function clock(ms) {
  return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function duration(ms) {
  const s = Math.floor(ms / 1000);
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${s % 60}s`;
  return `${s}s`;
}

/** A rate: whole numbers once it is large enough that decimals are noise. */
function rate(v) {
  return v >= 100 ? nf.format(Math.round(v)) : nf1.format(v);
}

function compact(n) {
  if (n >= 1e6) return nf1.format(n / 1e6) + 'M';
  if (n >= 1e4) return nf1.format(n / 1e3) + 'K';
  return nf.format(n);
}

/** Clean axis ticks: 1, 2 or 5 times a power of ten. */
function niceTicks(max, count = 4) {
  if (!(max > 0)) max = 1;
  const raw = max / count;
  const pow = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 5, 10].map((m) => m * pow).find((s) => s >= raw);
  const ticks = [];
  for (let v = 0; v <= max + step * 0.001; v += step) ticks.push(v);
  if (ticks[ticks.length - 1] < max) ticks.push(ticks[ticks.length - 1] + step);
  return ticks;
}

function statusIcon(kind) {
  // Status never rides on color alone: an icon shape plus a word.
  const s = svg('svg', { width: 12, height: 12, viewBox: '0 0 12 12', 'aria-hidden': 'true' });
  if (kind === 'good') {
    s.append(svg('circle', { cx: 6, cy: 6, r: 6, fill: col('--good') }),
      svg('path', { d: 'M3.2 6.2l1.8 1.8 3.8-4', stroke: '#fff', 'stroke-width': 1.6, fill: 'none', 'stroke-linecap': 'round' }));
  } else {
    s.append(svg('path', { d: 'M6 0.8L11.4 11H0.6z', fill: kind === 'critical' ? col('--critical') : col('--warning') }),
      svg('rect', { x: 5.3, y: 4, width: 1.4, height: 3.6, fill: kind === 'critical' ? '#fff' : '#0b0b0b' }),
      svg('rect', { x: 5.3, y: 8.4, width: 1.4, height: 1.4, fill: kind === 'critical' ? '#fff' : '#0b0b0b' }));
  }
  return s;
}

function setStatus(node, kind, text) {
  node.replaceChildren(el('span', { class: 'status' }, statusIcon(kind), text));
}

// ---------- line chart: 2px lines, hairline grid, crosshair + one tooltip for every series ----------

function lineChart(container, series, opts) {
  const points = series[0].values.length;
  container.replaceChildren();
  if (points < 2) {
    container.append(el('div', { class: 'empty' }, 'Waiting for traffic samples…'));
    return;
  }
  const W = container.clientWidth, H = container.clientHeight;
  const m = { top: 8, right: opts.endLabels ? 46 : 12, bottom: 22, left: 44 };
  const iw = W - m.left - m.right, ih = H - m.top - m.bottom;
  const all = series.flatMap((s) => s.values).filter((v) => v != null && isFinite(v));
  let ticks, y;
  if (opts.log) {
    // Latency spans orders of magnitude (0.05 ms from cache, seconds for a cold lookup): log axis.
    const lo = Math.floor(Math.log10(Math.max(0.01, Math.min(...all.filter((v) => v > 0), 1))));
    const hi = Math.ceil(Math.log10(Math.max(...all, opts.minMax || 1)));
    ticks = [];
    for (let e = lo; e <= Math.max(hi, lo + 1); e++) ticks.push(Math.pow(10, e));
    const a = Math.log10(ticks[0]), b = Math.log10(ticks[ticks.length - 1]);
    y = (v) => m.top + ih - (Math.log10(Math.max(v, ticks[0])) - a) / (b - a) * ih;
  } else {
    ticks = niceTicks(Math.max(...all, opts.minMax || 0));
    const yMax = ticks[ticks.length - 1];
    y = (v) => m.top + ih - v / yMax * ih;
  }
  const x = (i) => m.left + (points === 1 ? 0 : i / (points - 1) * iw);

  const root = svg('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none' });
  for (const t of ticks) {
    root.append(svg('line', { x1: m.left, x2: m.left + iw, y1: y(t), y2: y(t),
      stroke: t === ticks[0] ? col('--axis') : col('--grid'), 'stroke-width': 1 }));
    const label = svg('text', { x: m.left - 6, y: y(t) + 4, 'text-anchor': 'end' });
    label.textContent = opts.format(t);
    root.append(label);
  }
  const times = opts.times;
  for (const i of [0, Math.floor((points - 1) / 2), points - 1]) {
    const label = svg('text', { x: x(i), y: H - 4, 'text-anchor': i === 0 ? 'start' : i === points - 1 ? 'end' : 'middle' });
    label.textContent = clock(times[i]);
    root.append(label);
  }
  series.forEach((s, si) => {
    let d = '', pen = false;
    s.values.forEach((v, i) => {
      if (v == null || !isFinite(v)) { pen = false; return; }
      d += `${pen ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`;
      pen = true;
    });
    if (opts.area && si === 0) {
      const first = s.values.findIndex((v) => v != null), last = points - 1;
      root.append(svg('path', { d: `${d}L${x(last)},${y(0)}L${x(first)},${y(0)}Z`, fill: s.color, 'fill-opacity': 0.1 }));
    }
    root.append(svg('path', { d, fill: 'none', stroke: s.color, 'stroke-width': 2,
      'stroke-linejoin': 'round', 'stroke-linecap': 'round', class: `line s${si + 1}` }));
  });
  // End markers with a surface ring, and end labels for the latest value.
  const ends = [];
  series.forEach((s) => {
    const last = s.values[points - 1];
    if (last == null || !isFinite(last)) return;
    root.append(svg('circle', { cx: x(points - 1), cy: y(last), r: 4, fill: s.color, stroke: col('--surface-1'), 'stroke-width': 2 }));
    ends.push({ y: y(last), text: opts.format(last, true), name: s.name });
  });
  if (opts.endLabels) {
    ends.sort((a, b) => a.y - b.y);
    for (let i = 1; i < ends.length; i++) if (ends[i].y - ends[i - 1].y < 13) ends[i].hide = true; // never stack
    for (const e of ends) {
      if (e.hide) continue;
      const t = svg('text', { x: m.left + iw + 8, y: e.y + 4, class: 'end-label' });
      t.textContent = `${e.name} ${e.text}`;
      root.append(t);
    }
  }
  const cross = svg('line', { y1: m.top, y2: m.top + ih, stroke: col('--axis'), 'stroke-width': 1, visibility: 'hidden' });
  root.append(cross);
  container.append(root);

  const chart = { points, index: null };
  const show = (i, clientX, clientY) => {
    chart.index = i;
    cross.setAttribute('x1', x(i)); cross.setAttribute('x2', x(i));
    cross.setAttribute('visibility', 'visible');
    const tip = $('tip');
    const rows = series.map((s) => el('div', { class: 'r' },
      el('i', { class: 'key', style: `background:${s.color}` }),
      el('b', {}, s.values[i] == null || !isFinite(s.values[i]) ? '–' : opts.format(s.values[i], true)),
      el('span', {}, s.name)));
    tip.replaceChildren(el('div', { class: 't' }, clock(times[i])), ...rows);
    tip.hidden = false;
    const rect = container.getBoundingClientRect();
    const px = clientX ?? rect.left + x(i), py = clientY ?? rect.top + m.top;
    tip.style.left = Math.min(px + 14, window.innerWidth - tip.offsetWidth - 8) + 'px';
    tip.style.top = Math.max(8, py - tip.offsetHeight - 10) + 'px';
  };
  const hide = () => { chart.index = null; cross.setAttribute('visibility', 'hidden'); $('tip').hidden = true; };
  container.onpointermove = (ev) => {
    const rect = container.getBoundingClientRect();
    const fx = (ev.clientX - rect.left - m.left) / iw;
    show(Math.max(0, Math.min(points - 1, Math.round(fx * (points - 1)))), ev.clientX, ev.clientY);
  };
  container.onpointerleave = hide;
  container.onblur = hide;
  container.onkeydown = (ev) => {
    if (ev.key !== 'ArrowLeft' && ev.key !== 'ArrowRight') return;
    ev.preventDefault();
    const i = chart.index ?? points - 1;
    show(Math.max(0, Math.min(points - 1, i + (ev.key === 'ArrowLeft' ? -1 : 1))));
  };
  charts[container.id] = chart;
}

function fillTable(table, head, rows) {
  table.replaceChildren(
    el('thead', {}, el('tr', {}, ...head.map((h, i) => el('th', i ? { class: 'num' } : {}, h)))),
    el('tbody', {}, ...rows.map((r) => el('tr', {}, ...r.map((c, i) => el('td', i ? { class: 'num' } : {}, c))))));
}

// ---------- ranked horizontal bars: one hue, value at the tip ----------

function rcodeBars(rcodes) {
  const box = $('rcodes');
  const entries = Object.entries(rcodes).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((s, [, n]) => s + n, 0);
  if (!total) { box.replaceChildren(el('div', { class: 'empty' }, 'No queries yet')); return; }
  const max = entries[0][1];
  box.replaceChildren(...entries.map(([code, n]) => {
    const pct = n / total * 100;
    const row = el('div', { class: 'bar-row', tabindex: '0' },
      el('div', { class: 'name' }, code),
      el('div', { class: 'bar-track' },
        el('div', { class: 'bar', style: `width:calc((100% - 90px) * ${n / max})` }),
        el('span', { class: 'bar-value' }, compact(n))));
    row.setAttribute('aria-label', `${code}: ${nf.format(n)} responses, ${nf1.format(pct)} percent`);
    const tipOn = (ev) => {
      const tip = $('tip');
      tip.replaceChildren(el('div', { class: 't' }, code),
        el('div', { class: 'r' }, el('b', {}, nf.format(n)), el('span', {}, `${nf1.format(pct)}% of responses`)));
      tip.hidden = false;
      const r = row.getBoundingClientRect();
      tip.style.left = Math.min((ev.clientX ?? r.left + 120) + 14, window.innerWidth - tip.offsetWidth - 8) + 'px';
      tip.style.top = Math.max(8, r.top - tip.offsetHeight - 6) + 'px';
    };
    row.onpointermove = tipOn;
    row.onfocus = tipOn;
    row.onpointerleave = row.onblur = () => { $('tip').hidden = true; };
    return row;
  }));
}

// ---------- render ----------

function render() {
  const d = data;
  const css = getComputedStyle(document.querySelector('.viz-root'));
  const c1 = css.getPropertyValue('--series-1').trim(), c2 = css.getPropertyValue('--series-2').trim();
  $('version').textContent = `v${d.version}`;
  $('mode').textContent = d.mode;

  const h = d.history;
  const last = h.length ? h[h.length - 1] : null;
  $('k-qps').textContent = last ? rate(last.qps) : '–';
  const peak = h.reduce((p, s) => Math.max(p, s.qps), 0);
  $('k-qps-sub').textContent = h.length ? `peak ${rate(peak)} in the last ${h.length}s` : '';
  $('k-total').textContent = compact(d.queries);
  $('k-total-sub').textContent = `${compact(d.authoritative)} from local zones`;

  if (d.cache) {
    const lookups = d.cache.hits + d.cache.misses;
    $('k-cache').textContent = lookups ? `${nf1.format(d.cache.hits / lookups * 100)}%` : '–';
    $('k-cache-sub').textContent = `${compact(d.cache.entries)} entries · ${compact(d.coalesced ?? 0)} coalesced`;
  } else {
    $('k-cache').textContent = 'off';
    $('k-cache-sub').textContent = 'authoritative only';
  }
  if (d.dnssec) {
    const { secure, insecure, bogus } = d.dnssec;
    const n = secure + insecure + bogus;
    $('k-dnssec').textContent = n ? `${nf1.format(secure / n * 100)}%` : '–';
    const sub = $('k-dnssec-sub');
    if (bogus > 0) setStatus(sub, 'critical', `${compact(bogus)} bogus rejected · ${compact(insecure)} unsigned`);
    else sub.textContent = `${compact(secure)} secure · ${compact(insecure)} unsigned · 0 bogus`;
  } else {
    $('k-dnssec').textContent = 'off';
    $('k-dnssec-sub').textContent = d.cache ? 'validation disabled' : 'not resolving';
  }
  if (d.blocking) {
    const b = d.blocking;
    $('k-blocked').textContent = compact(b.blocked);
    const share = d.queries ? b.blocked / d.queries * 100 : 0;
    const sub = $('k-blocked-sub');
    const text = `${nf1.format(share)}% of queries · ${compact(b.rules)} names listed`;
    const broken = b.sources.filter((src) => src.error);
    if (broken.length) setStatus(sub, 'warning', `${broken.length} of ${b.sources.length} lists failed to load`);
    else sub.textContent = text;
  } else {
    $('k-blocked').textContent = 'off';
    $('k-blocked-sub').textContent = 'no blocklists';
  }
  $('blocked-card').hidden = !d.blocking;
  if (d.blocking) {
    const b = d.blocking;
    $('blocked-info').textContent = `Answered with ${b.mode === 'nxdomain' ? 'NXDOMAIN' : '0.0.0.0 / ::'} · ${b.sources.length} ${b.sources.length === 1 ? 'list' : 'lists'}`
      + (b.allowed ? ` · ${compact(b.allowed)} allowed` : '');
    $('top-blocked').tBodies[0].replaceChildren(...(b.top.length ? b.top.map((n) =>
      el('tr', {}, el('td', { class: 'name', title: n.name }, n.name), el('td', { class: 'num' }, nf.format(n.count))))
      : [el('tr', {}, el('td', { colspan: '2' }, 'Nothing blocked yet'))]));
  }
  if (d.upstream) {
    $('k-up').textContent = compact(d.upstream.failed);
    const rate = d.upstream.sent ? d.upstream.failed / d.upstream.sent * 100 : 0;
    const sub = $('k-up-sub');
    const text = `${nf2.format(rate)}% of ${compact(d.upstream.sent)} sent`;
    if (rate >= 5) setStatus(sub, 'warning', text); else sub.textContent = text;
  } else {
    $('k-up').textContent = '–';
    $('k-up-sub').textContent = 'no upstream';
  }
  $('k-uptime').textContent = duration(d.now - d.startedAt);
  $('k-uptime-sub').textContent = `since ${new Date(d.startedAt).toLocaleString()}`;

  const times = h.map((s) => s.t);
  lineChart($('chart-qps'), [{ name: 'queries/s', color: c1, values: h.map((s) => s.qps) }],
    { times, area: true, minMax: 1, format: (v, exact) => exact ? rate(v) : compact(v) });
  lineChart($('chart-lat'), [
    { name: 'p50', color: c1, values: h.map((s) => s.p50) },
    { name: 'p99', color: c2, values: h.map((s) => s.p99) }],
  { times, endLabels: true, log: true, minMax: 1, format: (v) => (v < 0.1 ? String(+v.toPrecision(2)) : v < 1 ? nf2.format(v) : nf1.format(v)) });
  const recentRows = h.slice(-30).reverse();
  fillTable($('tbl-qps'), ['Time', 'Queries/s'], recentRows.map((s) => [clock(s.t), rate(s.qps)]));
  fillTable($('tbl-lat'), ['Time', 'p50 ms', 'p99 ms'],
    recentRows.map((s) => [clock(s.t), s.p50 == null ? '–' : nf2.format(s.p50), s.p99 == null ? '–' : nf2.format(s.p99)]));

  rcodeBars(d.rcodes);

  $('top').tBodies[0].replaceChildren(...(d.topNames.length ? d.topNames.map((n) =>
    el('tr', {}, el('td', { class: 'name', title: n.name }, n.name), el('td', { class: 'num' }, nf.format(n.count))))
    : [el('tr', {}, el('td', { colspan: '2' }, 'No queries yet'))]));

  $('zones').tBodies[0].replaceChildren(...(d.zones.length ? d.zones.map((z) => {
    const zoneCell = el('td', { class: 'zone' }, z.origin);
    if (z.source === 'secondary') {
      if (!z.loaded) {
        const tag = el('span', { class: 'flag' });
        setStatus(tag, 'critical', z.lastTransfer ? 'expired' : 'waiting');
        zoneCell.append(' ', tag);
      } else {
        zoneCell.append(' ', el('span', { class: 'flag' }, 'secondary'));
        if (z.error) zoneCell.append(' ', el('span', { class: 'flag' }, 'stale'));
      }
    }
    const title = z.source === 'secondary'
      ? `copied from ${z.primary}` + (z.lastTransfer ? ` · transferred ${clock(z.lastTransfer)}` : '')
        + (z.lastCheck ? ` · checked ${clock(z.lastCheck)}` : '') + (z.error ? ` · last check failed: ${z.error}` : '')
      : z.file;
    return el('tr', { title }, zoneCell,
      el('td', { class: 'num' }, z.loaded === false ? '–' : String(z.serial)),
      el('td', { class: 'num' }, z.loaded === false ? '–' : nf.format(z.records)));
  })
    : [el('tr', {}, el('td', { colspan: '3' }, 'No zones loaded'))]));
  $('reload').hidden = !d.reload;
  const info = $('reload-info');
  if (d.reload) {
    if (d.reload.error) setStatus(info, 'critical', `Last reload failed: ${d.reload.error}`);
    else info.textContent = `${nf.format(d.reload.count)} ${d.reload.count === 1 ? 'reload' : 'reloads'} · last at ${clock(d.reload.last)} · files are watched`;
  } else if (d.zones.length) {
    info.textContent = 'Copied from primaries; hover a zone for details';
  } else {
    info.textContent = 'Serve zone files with --zone';
  }

  if (!paused) {
    $('log').tBodies[0].replaceChildren(...d.recent.map((q) => {
      const flags = el('td', {});
      if (q.aa) flags.append(el('span', { class: 'flag', title: 'authoritative answer' }, 'aa'));
      if (q.ad) flags.append(el('span', { class: 'flag', title: 'DNSSEC validated' }, 'ad'));
      if (q.blocked) flags.append(el('span', { class: 'flag', title: 'answered from the blocklist' }, 'blocked'));
      return el('tr', {}, el('td', {}, clock(q.t)), el('td', {}, q.client), el('td', {}, q.protocol),
        el('td', { class: 'name', title: q.name }, q.name), el('td', {}, q.type), el('td', {}, q.rcode),
        el('td', { class: 'num' }, String(q.answers)), flags, el('td', { class: 'num' }, nf2.format(q.ms)));
    }));
  }
}

async function poll() {
  const conn = $('conn');
  try {
    const res = await fetch('/api/stats', { cache: 'no-store' });
    if (!res.ok) throw new Error(res.status);
    data = await res.json();
    conn.className = 'conn live';
    $('conn-text').textContent = `Live · updated ${clock(data.now)}`;
    render();
  } catch (e) {
    conn.className = 'conn down';
    $('conn-text').textContent = 'Disconnected, retrying…';
  }
  setTimeout(poll, 1000);
}

$('pause').onclick = () => {
  paused = !paused;
  $('pause').textContent = paused ? 'Resume' : 'Pause';
  $('pause').setAttribute('aria-pressed', String(paused));
};

$('reload').onclick = async () => {
  const btn = $('reload'), msg = $('reload-msg');
  btn.disabled = true;
  msg.textContent = 'Reloading…';
  try {
    const res = await fetch('/api/reload', { method: 'POST' });
    const body = await res.json().catch(() => ({ message: `HTTP ${res.status}` }));
    if (res.ok) setStatus(msg, 'good', `Reloaded: ${body.message}`);
    else setStatus(msg, 'critical', `Not reloaded: ${body.message}`);
  } catch (e) {
    setStatus(msg, 'critical', 'Reload request failed');
  } finally {
    btn.disabled = false;
  }
};

window.addEventListener('resize', () => { if (data) render(); });
poll();
