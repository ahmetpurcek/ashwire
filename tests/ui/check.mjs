// Opens the console in demo mode in a real browser and uses it like a person.
// node tests/ui/check.mjs <ashwire binary> [browser]     (Node 22, no packages needed)
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, openSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const [bin = './build/ashwire', browser = 'google-chrome'] = process.argv.slice(2);
const dir = mkdtempSync(join(tmpdir(), 'ashwire-ui-'));
const PORT = 18556, DEBUG = 19334, URL_ = `https://127.0.0.1:${PORT}/`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const engine = spawn(bin, ['--demo', '--bind', '127.0.0.1', '--port', PORT, '--config-dir', join(dir, 'c'), '--data-dir', join(dir, 'd')],
  { stdio: ['ignore', openSync(join(dir, 'log'), 'a'), 'ignore'] });
const chrome = spawn(browser, ['--headless=new', '--no-sandbox', '--ignore-certificate-errors', `--remote-debugging-port=${DEBUG}`,
  `--user-data-dir=${join(dir, 'p')}`, '--window-size=1440,900', 'about:blank'], { stdio: 'ignore' });

let failed = 0, id = 0;
const waiting = new Map(), pageErrors = [];
const check = (name, ok, info = '') => {
  if (!ok) failed++;
  console.log(ok ? 'ok   ' : 'FAIL ', name, ok ? '' : JSON.stringify(info));
};

async function connect() {
  for (let i = 0; i < 60; i++) {
    try {
      const tab = (await (await fetch(`http://127.0.0.1:${DEBUG}/json`)).json()).find((t) => t.type === 'page');
      const ws = new WebSocket(tab.webSocketDebuggerUrl);
      await new Promise((ok, no) => { ws.onopen = ok; ws.onerror = no; });
      ws.onmessage = (m) => {
        const d = JSON.parse(m.data);
        if (d.method === 'Runtime.exceptionThrown') pageErrors.push(d.params.exceptionDetails.exception?.description ?? d.params.exceptionDetails.text);
        waiting.get(d.id)?.(d.result ?? d);
        waiting.delete(d.id);
      };
      return ws;
    } catch { await sleep(250); }
  }
  throw new Error('the browser did not start');
}

try {
  const ws = await connect();
  const cdp = (method, params = {}) => new Promise((r) => { waiting.set(++id, r); ws.send(JSON.stringify({ id, method, params })); });
  const js = async (expression) => {
    const r = await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(`${expression}\n${r.exceptionDetails.exception?.description}`);
    return r.result?.value;
  };
  /** waits until the expression is true, at most 8 s */
  const until = async (expression) => {
    for (let i = 0; i < 80; i++) { if (await js(expression).catch(() => false)) return true; await sleep(100); }
    return false;
  };
  const text = (q) => js(`document.querySelector(${JSON.stringify(q)})?.innerText.trim() ?? ''`);
  const click = (q, i = 0) => js(`document.querySelectorAll(${JSON.stringify(q)})[${i}].click()`);
  const press = (label) => js(`[...document.querySelectorAll('button')].filter((b) => b.offsetParent && b.innerText.trim() === ${JSON.stringify(label)}).pop().click()`);
  const go = (h) => js(`location.hash = ${JSON.stringify(h)}`);
  const hash = () => js('location.hash');
  const size = async (width, height, mobile) => { await cdp('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile }); await sleep(300); };

  await cdp('Page.enable');
  await cdp('Runtime.enable');
  await size(1440, 900, false);
  for (let i = 0; i < 40; i++) {
    await cdp('Page.navigate', { url: URL_ });
    await sleep(500);
    if (await js("document.title.includes('Ashwire')")) break;
  }
  await js(`fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'admin', password: 'ashwire-demo' }) }).then((r) => r.status)`);
  await cdp('Page.navigate', { url: `${URL_}#/dashboard` });
  await cdp('Page.reload');
  check('the dashboard says what to do', await until("document.querySelectorAll('.dash-todo-item').length > 0"));

  const list = await js("fetch('/api/warden/alerts?sort=urgency&limit=200').then((r) => r.json())");
  const status = await js("fetch('/api/system/status').then((r) => r.json())");
  const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const key = (a) => (a.status === 3 ? 1e9 : 0) + rank[a.severity.toUpperCase()] * 1e6 - a.index;
  check('alerts: false alarms last, then by severity, then the newest', list.alerts.every((a, i) => !i || key(list.alerts[i - 1]) <= key(a)));
  const open = list.alerts.filter((a) => a.status !== 3).length;
  const shown = [list.open.total, status.open_alerts, Number(await text('.nav-count')), await js("Number(document.querySelectorAll('.kpi-value')[1].innerText)")];
  check('the same number of open alerts everywhere', shown.every((n) => n === open), [open, shown]);

  await click('.dash-todo-item button');
  check('the most urgent device opens in WARDEN', await until("/^#\\/warden\\/\\d+\\.\\d+/.test(location.hash) && document.querySelectorAll('.warden-alert-row').length > 0"), await hash());
  await click('.warden-alert-row', 2);
  await until("/warden\\/\\d+$/.test(location.hash)");
  const address = await hash(), name = await text('.warden-inspector-sig');
  await cdp('Page.reload');
  await sleep(500);
  check('reloading keeps the page and the alert', (await until(`document.querySelector('.warden-inspector-sig')?.innerText === ${JSON.stringify(name)}`)) && (await hash()) === address, [address, name]);
  await go('#/warden/999999');
  check('a link to a deleted alert says so', await until("document.body.innerText.includes('no longer in the list')"));
  await go('#/sonar/10.42.0.10');
  await until("document.title.startsWith('SONAR')");
  await js('history.back()');
  check('the back button works', await until("location.hash === '#/warden/999999' && document.title.startsWith('WARDEN')"));
  for (const odd of ['#/nonsense', '#/dossier/%E0%A4%A', '#setup=ABC']) {
    await go(odd);
    await sleep(400);
    check(`an odd address does no harm: ${odd}`, (await text('.topbar-title')).length > 3);
  }

  await go('#/dashboard');
  await until("document.querySelectorAll('.action-menu-btn').length > 5");
  await click('.action-menu-btn', 3);
  await sleep(200);
  check('the menu of a device is on the screen', await js("(() => { const r = document.querySelector('.action-menu').getBoundingClientRect(); return r.height > 50 && r.left >= 0 && r.top >= 0 && r.right <= innerWidth && r.bottom <= innerHeight; })()"));
  await press('Block');
  check('blocking a device asks first', await until("!!document.querySelector('.dialog-content')"));
  await press('Cancel');
  await sleep(300);
  await click('.action-menu-btn', 0);
  await sleep(200);
  check('the router cannot be blocked', await js("[...document.querySelectorAll('.action-menu-item')].find((b) => b.innerText.trim() === 'Block').disabled"));
  await js("document.querySelector('.action-menu').hidePopover()");
  await go('#/warden');
  await until("document.querySelectorAll('.warden-alert-row').length > 0");
  await press('Clear all');
  check('deleting all alerts asks first', await until("document.querySelector('.dialog-content')?.innerText.includes('cannot be undone')"));
  await press('Cancel');

  for (const [w, h, mobile] of [[1440, 900, false], [390, 844, true]]) {
    await size(w, h, mobile);
    for (const page of ['dashboard', 'atlas', 'warden', 'siphon', 'sonar', 'arbiter', 'aegis', 'dossier', 'sensors', 'settings']) {
      await go(`#/${page}`);
      await sleep(700);
      const bad = await js(`(() => {
        const box = (e) => e.getBoundingClientRect(), out = [];
        if (document.documentElement.scrollWidth > innerWidth) out.push('page wider than the screen');
        const scrolls = (e) => { for (; e && e !== document.body; e = e.parentElement) if (/auto|scroll/.test(getComputedStyle(e).overflowX) && e.scrollWidth > e.clientWidth) return true; return false; };
        for (const b of document.querySelectorAll('button')) if (b.offsetParent && box(b).right > innerWidth + 1 && !b.closest('.nav-sidebar') && !scrolls(b)) out.push('cut: ' + (b.innerText || b.title));
        for (const row of document.querySelectorAll('.console-split, .console-work')) {
          const k = [...row.children].map(box).filter((r) => r.width && r.height);
          k.forEach((a, i) => k.slice(i + 1).forEach((c) => { if (Math.min(a.right, c.right) - Math.max(a.left, c.left) > 2 && Math.min(a.bottom, c.bottom) - Math.max(a.top, c.top) > 2) out.push('panels overlap'); }));
        }
        for (const e of document.querySelectorAll('.console-rail')) if (innerWidth <= 1160 && e.scrollHeight > e.clientHeight + 2) out.push('panel shorter than its content');
        for (const e of document.querySelectorAll('.app-main *')) if (e.offsetParent && [...e.childNodes].some((c) => c.nodeType === 3 && c.textContent.trim()) && parseFloat(getComputedStyle(e).fontSize) < 12) { out.push('small text: ' + e.textContent.slice(0, 30)); break; }
        return [...new Set(out)];
      })()`);
      check(`${page} at ${w} px`, bad.length === 0, bad);
    }
  }
  check('no script error on any page', pageErrors.length === 0, pageErrors.slice(0, 3));
} catch (e) {
  check('the check itself ran', false, String(e));
} finally {
  chrome.kill();
  engine.kill();
  await sleep(800);
  rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
}
console.log(failed ? `${failed} failed` : 'all passed');
process.exit(failed ? 1 : 0);
