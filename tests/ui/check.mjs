// Opens the console in demo mode in a real browser and uses it like a person.
// node tests/ui/check.mjs <ashwire binary> [browser]     (Node 22, no packages needed)
// PART=flows or PART=pages runs one half; both halves can run at the same time.
import { spawn } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { mkdtempSync, rmSync, openSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const [bin = './build/ashwire', browser = 'google-chrome'] = process.argv.slice(2);
const dir = mkdtempSync(join(tmpdir(), 'ashwire-ui-'));
const part = process.env.PART ?? '', shift = part === 'pages' ? 10 : 0;
const PORT = 18556 + shift, DEBUG = 19334 + shift, URL_ = `https://127.0.0.1:${PORT}/`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const engine = spawn(bin, ['--demo', '--bind', '127.0.0.1', '--port', PORT, '--config-dir', join(dir, 'c'), '--data-dir', join(dir, 'd')],
  { stdio: ['ignore', openSync(join(dir, 'log'), 'a'), 'ignore'] });
// The internet takes calls and never answers: the console has to work all the same.
const silent = createServer(() => {}).listen(PORT + 1, '127.0.0.1');
const chrome = spawn(browser, ['--headless=new', '--no-sandbox', `--host-resolver-rules=MAP * 127.0.0.1:${PORT + 1}, EXCLUDE 127.0.0.1`, '--ignore-certificate-errors', `--remote-debugging-port=${DEBUG}`,
  `--user-data-dir=${join(dir, 'p')}`, '--window-size=1440,900', 'about:blank'], { stdio: 'ignore' });

let failed = 0, id = 0;
const waiting = new Map(), pageErrors = [];
const check = (name, ok, info = '') => {
  if (!ok) failed++;
  console.log(ok ? 'ok   ' : 'FAIL ', name, ok ? '' : JSON.stringify(info));
  if (!ok && process.env.GITHUB_ACTIONS) console.log(`::error title=Browser check::${`${name} ${JSON.stringify(info)}`.replace(/%/g, '%25').replace(/\n/g, '%0A')}`);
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
  const press = (label, inside = 'body') => js(`[...document.querySelectorAll(${JSON.stringify(`${inside} button`)})].filter((b) => b.offsetParent && b.innerText.trim() === ${JSON.stringify(label)}).pop().click()`);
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
  check('the dashboard says what to do', await until("document.querySelectorAll('.need-main').length > 0"));

  if (part !== 'pages') {
  const list = await js("fetch('/api/warden/alerts?sort=urgency&limit=200').then((r) => r.json())");
  const status = await js("fetch('/api/system/status').then((r) => r.json())");
  const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const key = (a) => (a.status === 3 ? 1e9 : 0) + rank[a.severity.toUpperCase()] * 1e6 - a.index;
  check('alerts: false alarms last, then by severity, then the newest', list.alerts.every((a, i) => !i || key(list.alerts[i - 1]) <= key(a)));
  const open = list.alerts.filter((a) => a.status !== 3).length;
  const shown = [list.open.total, status.open_alerts, parseInt(await text('.nav-count'), 10), await js("Number(document.querySelector('.kpi-value').innerText)")];
  check('the same number of open alerts everywhere', shown.every((n) => n === open), [open, shown]);

  /* the device panel */
  await js("[...document.querySelectorAll('.need-main')].find((b) => b.innerText.includes('critical')).click()");
  check('one click shows the alerts of a device', await until("document.querySelectorAll('.dv .dv-item').length > 3 && location.hash.endsWith('?d=10.42.0.199')"), await hash());
  await click('.dv-item summary');
  await js("document.querySelector('.dv-item .btn').click()");
  check('the second click shows the evidence', await until("/^#\\/warden\\/\\d+$/.test(location.hash) && !!document.querySelector('.case-detail .case-why')"), await hash());
  await go('#/siphon?d=10.42.0.22');
  check('a device opens next to any page', await until("document.title.startsWith('SIPHON') && document.querySelector('.dv h2')?.innerText === 'cam-lobby-02'"));
  const tab = (t) => js(`[...document.querySelectorAll('.dv-list button')].find((b) => b.innerText.startsWith('${t}')).dispatchEvent(new MouseEvent('mousedown', { bubbles: true, button: 0 }))`);
  for (const [t, says] of [['Alerts', 'Slow \\(Stealth\\) Port Scan'], ['Packets', '185\\.220\\.101\\.42'], ['Ports', 'lighttpd'], ['Policy', 'telemetry\\.c2-relay\\.net'], ['History', 'Address changed to 10\\.42\\.0\\.22'], ['Report', 'What to do']]) {
    await tab(t);
    check(`its ${t.toLowerCase()} are there`, await until(`/${says}/.test(document.querySelector('.dv-body').innerText)`), await text('.dv-body'));
  }
  await js(`(() => { const e = document.querySelector('.dv textarea'); Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(e, 'Moved to the store room'); e.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  await sleep(100);
  await press('Save');
  check('a note is stored', await until("fetch('/api/dossier/summary?ip=10.42.0.22').then((r) => r.json()).then((d) => d.hosts.length === 1 && d.hosts[0].analyst_note === 'Moved to the store room')"));
  await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
  check('Esc closes the panel, not the page', await until("!document.querySelector('.dv') && location.hash === '#/siphon'"), await hash());

  /* the list */
  await go('#/dashboard');
  await until("document.querySelectorAll('.dt-body .dt-row').length > 8");
  await js("document.querySelector('.dt-body .dt-name').focus()");
  for (let i = 0; i < 2; i++) await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'ArrowDown', code: 'ArrowDown', windowsVirtualKeyCode: 40 });
  await sleep(150);
  check('arrow keys move through the list', await js("document.activeElement.closest('[data-row]')?.dataset.row === '2'"));
  await click('.dt-head .tick');
  await until("!!document.querySelector('.bulk')");
  await js("document.querySelector('.bulk .btn-white').click()");
  check('blocking many names how many, and what stays', await until("(() => { const t = document.querySelector('.dialog-content')?.innerText ?? ''; return /Block 9 devices\\?/.test(t) && /3 devices of your selection stay/.test(t); })()"), await text('.dialog-content'));
  await press('Cancel');
  await sleep(300);
  await js("document.querySelector('.bulk [aria-label=\"Clear the selection\"]').click()");
  await js("[...document.querySelectorAll('.ask button')].find((b) => b.innerText.startsWith('Block telemetry')).click()");
  check('a question of AEGIS is answered on the dashboard', await until("fetch('/api/aegis/events').then((r) => r.json()).then((d) => d.events.find((e) => e.id === 5).status !== 0)"));

  await js("document.querySelector('[aria-label=\"Actions for smart-tv-lounge\"]').click()");
  await sleep(200);
  await press('Stop redirecting');
  await until("!!document.querySelector('.dialog-effects')");
  await press('Stop redirecting');
  check('redirection of one device ends', await until("fetch('/api/devices').then((r) => r.json()).then((d) => d.devices.find((x) => x.ip === '10.42.0.72').redirected === false && d.devices.find((x) => x.ip === '10.42.0.48').redirected)"));
  /* the map: the same whether this browser has 3D or not */
  await go('#/atlas');
  check('the map opens with the building, because floors are set', await until("document.querySelector('.seg [aria-pressed=true]')?.innerText === 'Building' && document.querySelectorAll('.atlas-group').length === 3 && !!document.querySelector('.atlas-stage canvas, .atlas-flat')"));
  await press('Connections');
  check('its groups are the kinds of device now', await until("document.querySelector('.atlas-left').innerText.includes('Servers and network')"));
  await cdp('Page.reload');
  check('the choice is remembered', await until("document.querySelector('.seg [aria-pressed=true]')?.innerText === 'Connections'"));
  check('names inside the network are not on the internet', await js("fetch('/api/atlas/graph').then((r) => r.json()).then((d) => d.nodes.filter((n) => n.kind === 7).length > 3 && !d.nodes.some((n) => /\\.(lan|local)$/.test(n.domain)))"));
  await until("document.querySelectorAll('.atlas-site').length > 3");
  await js("[...document.querySelectorAll('.atlas-site')].find((b) => b.innerText.startsWith('github.com')).click()");
  await until("document.querySelector('.atlas-right h2')?.innerText === 'github.com'");
  await press('Block for all');
  check('blocking a place for everybody says so first', await until("document.querySelector('.dialog-effects')?.innerText.includes('No device can reach it')"));
  await press('Cancel');
  await sleep(300);
  await js("[...document.querySelectorAll('.atlas-right .atlas-site')].find((b) => b.innerText.includes('dev-macbook-pro')).click()");
  await until("!!document.querySelector('.dv')");
  await press('Building');
  await sleep(500);
  check('the device stays chosen in the other view', (await hash()) === '#/atlas?d=10.42.0.41' && await js("document.querySelector('.dv h2').innerText === 'dev-macbook-pro'"), await hash());
  await press('Edit floors');
  await until("!!document.querySelector('.places')");
  await press('Paste a list');
  const fill = (q, v) => js(`(() => { const e = document.querySelector(${JSON.stringify(q)}); Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e), 'value').set.call(e, ${JSON.stringify(v)}); e.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  await fill('.places-paste', 'x; no floor');
  await sleep(100);
  check('a wrong line is named', (await text('.places [role=status]')).includes('Line 1'));
  await fill('.places-paste', '3; Attic; 10.42.9.0/24\n4; Roof; 10.42.8.0/24');
  await sleep(100);
  await press('Save 2 rooms');
  check('floors come from a list', await until("fetch('/api/zones').then((r) => r.json()).then((d) => d.zones.length === 5)") && await until("document.querySelectorAll('.atlas-group').length === 5"));
  await js("document.querySelector('.places [aria-label=Close]').click()");

  await go('#/warden');
  check('WARDEN sorts alerts into incidents, the worst first', await until("document.querySelectorAll('.inbox-row').length === 3 && document.querySelector('.inbox-row').innerText.includes('rogue-kali-99')"), await text('.inbox'));
  await click('.inbox-fold');
  await until("document.querySelectorAll('.inbox-alert').length > 2");
  await click('.inbox-alert', 2);
  await until("/warden\\/\\d+$/.test(location.hash) && !!document.querySelector('.case-why')");
  const address = await hash(), name = await text('.case-why');
  await cdp('Page.reload');
  await sleep(500);
  check('reloading keeps the page and the alert', (await until(`document.querySelector('.case-why')?.innerText === ${JSON.stringify(name)}`)) && (await hash()) === address, [address, name]);
  await go('#/warden/999999');
  check('a link to a deleted alert says so', await until("document.body.innerText.includes('no longer in the list')"));
  await go('#/sonar/10.42.0.10');
  await until("document.title.startsWith('SONAR')");
  await js('history.back()');
  check('the back button works', await until("location.hash === '#/warden/999999' && document.title.startsWith('WARDEN')"));

  /* what an analyst does with an alert */
  const alert = (n) => `fetch('/api/warden/alerts?seq=${n}').then((r) => r.json()).then((d) => d.alerts[0])`;
  await go('#/warden/12');
  await until("!!document.querySelector('.case-status')");
  await press('Reviewing');
  check('an alert gets a status', await until(`${alert(12)}.then((a) => a.status === 1)`));
  await until("!!document.querySelector('.toast button')");
  await press('Undo', '.toast');
  check('and Undo takes it back', await until(`${alert(12)}.then((a) => a.status === 0)`));
  await fill('.case-note input', 'Seen it');
  await sleep(100);
  await press('Save', '.case-note');
  check('and a note', await until(`${alert(12)}.then((a) => a.note === 'Seen it')`));
  await js("document.querySelector('[aria-label=\"More for this alert\"]').click()");
  await sleep(200);
  await press('Mute this rule');
  await until("!!document.querySelector('.dialog-content')");
  check('muting wants a reason', await js("document.querySelector('.dialog-footer .btn-white').disabled"));
  await fill('.dialog-content input', 'Test of the DNS server');
  await sleep(100);
  await js("document.querySelector('.dialog-footer .btn-white').click()");
  check('and keeps it', await until("fetch('/api/warden/suppress').then((r) => r.json()).then((d) => d.rules.some((r) => r.host_ip === '10.42.0.199' && r.reason === 'Test of the DNS server'))"));
  for (const [part, says] of [['stories', 'Who against whom[\\s\\S]*nas-vault-01'], ['attack', 'Log4Shell[\\s\\S]*Not covered'], ['behavior', 'cdn-sync\\.malicious-c2\\.test[\\s\\S]*Usual upload'], ['hunt', '45\\.142\\.212\\.61[\\s\\S]*Known bad'], ['rules', 'Test of the DNS server[\\s\\S]*Spamhaus[\\s\\S]*How strict']]) {
    await go(`#/warden/${part}`);
    check(`WARDEN ${part}`, await until(`/${says}/.test(document.querySelector('.ward')?.innerText ?? '')`), await text('.ward'));
  }
  await js("document.querySelector('.rule-own').open = true");
  await fill('.rule-own textarea', 'alert tcp any any -> any 80 (msg:"Test rule"; content:"beacon"; sid:900001; rev:1;)');
  await fill('.rule-own form:last-child textarea', 'GET /beacon');
  await sleep(100);
  await press('Try it');
  check('a rule can be tried first', await until("document.querySelector('.rule-own [role=status]').innerText === 'It would raise an alert.'"), await text('.rule-own [role=status]'));
  await press('Load the rules');
  check('and loaded', await until("[...document.querySelectorAll('.tbl')].some((t) => t.innerText.includes('Test rule'))"));
  await go('#/warden/kql:ti:true');
  check('a hunt has an address', await until("document.querySelectorAll('.hunt .tbl tbody tr').length === 2"), await text('.hunt'));

  /* SIPHON: device, packet, bytes, all on one screen */
  await go('#/siphon');
  check('SIPHON lists the packets next to the devices', await until("document.querySelectorAll('.pk-body .pk-row').length > 10 && document.querySelectorAll('.talkers > div > button').length > 6 && document.querySelectorAll('.busiest button').length > 5"));
  await js("[...document.querySelectorAll('.talkers > div > button')].find((b) => b.innerText.includes('cam-lobby-02')).click()");
  check('one click shows the packets of a device', await until("document.querySelectorAll('.pk-body .pk-row').length > 0 && [...document.querySelectorAll('.pk-body .pk-row')].every((r) => r.innerText.includes('10.42.0.22'))") && decodeURIComponent(await hash()) === '#/siphon/ip == 10.42.0.22', await hash());
  check('a packet is a sentence', await js("[...document.querySelectorAll('.pk-say')].some((r) => /^(Looks up|Opens an encrypted connection to|Answers|Tries)/.test(r.innerText.trim()))"), await text('.pk-body'));
  check('the timeline stays where it is under the mouse', await js(`(async () => {
    const svg = document.querySelector('.pulse svg'), at = () => { const b = svg.getBoundingClientRect(); return b.left + ' ' + b.width; }, was = at(), said = new Set();
    for (let i = 1; i < 40; i++) {
      const b = svg.getBoundingClientRect();
      svg.dispatchEvent(new MouseEvent('mousemove', { bubbles: true, clientX: b.left + (b.width * i) / 40, clientY: b.top + 9 }));
      await new Promise((q) => requestAnimationFrame(() => requestAnimationFrame(q)));
      if (at() !== was) return false;
      said.add(document.querySelector('.pulse-tip')?.innerText);
    }
    svg.dispatchEvent(new MouseEvent('mouseout', { bubbles: true }));
    return said.size > 10;
  })()`));
  await js("document.querySelectorAll('.pk-body .pk-row')[1].click()");
  check('one more its layers and bytes, the list stays', await until("document.querySelector('.insp-read h2')?.innerText.length > 5 && document.querySelectorAll('.insp .layers > div').length > 2 && document.querySelectorAll('.pk-body .pk-row').length > 0"));
  await press('Hex dump');
  await js("document.querySelector('.insp .layers button').click()");
  check('a layer marks its bytes', await until("!!document.querySelector('.insp .hex mark') && !!document.querySelector('.insp .layers dl')"));
  await sleep(2500);
  check('the list waits, with the packet that is read in view', await js("(() => { const r = document.querySelector('.pk-row[data-chosen=true]')?.getBoundingClientRect(), b = document.querySelector('.pk-body').getBoundingClientRect(); return !!r && r.top >= b.top - 1 && r.bottom <= b.bottom + 1; })()"));
  await js("[...document.querySelectorAll('.talkers > div > button')].find((b) => b.innerText.includes('cam-lobby-02')).click()");
  await js("[...document.querySelectorAll('.deck-main .fchip')].find((b) => b.innerText.startsWith('HTTP')).click()");
  check('a protocol filters too', await until("document.querySelectorAll('.pk-body .pk-row').length > 0 && [...document.querySelectorAll('.pk-body .pk-row > span:last-child small')].every((b) => b.innerText === 'HTTP')"));
  await js("[...document.querySelectorAll('.deck-main .fchip')].find((b) => b.innerText.startsWith('HTTP')).click()");
  await press('Pause');
  const held = await js("document.querySelector('.pk-body .pk-row:last-child').innerText");
  await sleep(2500);
  await press('Normal');
  check('the normal list is one click away', await until("document.querySelector('.pk-head').innerText.includes('Info') && /GET|HTTP/.test(document.querySelector('.pk-body').innerText)"));
  await press('Advanced');
  await until("!!document.querySelector('.pk-say')");
  check('Pause holds the list', (await js("document.querySelector('.pk-body .pk-row:last-child').innerText")) === held);
  await press('Resume');

  /* the row of devices: it moves, and "All devices" is in it and in the list on the left */
  await until("document.querySelectorAll('.strip > button').length > 6");
  check('the row of devices is wider than its place, and an arrow says so', await js("(() => { const s = document.querySelector('.strip'); return s.scrollWidth > s.clientWidth + 100 && [...s.querySelectorAll('.strip-more:not([hidden])')].length > 0; })()"));
  check('the wheel moves it to the last device', await js(`new Promise((r) => { const s = document.querySelector('.strip');
    s.dispatchEvent(new WheelEvent('wheel', { deltaY: 9999, bubbles: true, cancelable: true }));
    setTimeout(() => { const l = [...s.querySelectorAll('button:not(.strip-more)')].pop().getBoundingClientRect(), b = s.getBoundingClientRect(); r(s.scrollLeft > 100 && l.right <= b.right + 2); }, 200); })`));
  await js("document.querySelector('.strip-everybody').click()");
  check('"All devices" in the row ends the choice of one', await until("!decodeURIComponent(location.hash).includes('ip ==') && document.querySelector('.talker-all').innerText.trim() === 'All devices'"), await hash());
  await js("[...document.querySelectorAll('.strip > button')].find((b) => b.innerText.includes('cam-lobby-02')).click()");
  await until("document.querySelector('.talker-all').innerText.includes('cam-lobby-02')");
  await click('.talker-all');
  await until("!!document.querySelector('.picker-all')");
  await click('.picker-all');
  check('the list closes after a choice, and stays closed', await until("!document.querySelector('.pop')") && (await sleep(600), await js("!document.querySelector('.pop')")));
  check('and in the list on the left too', await until("!decodeURIComponent(location.hash).includes('ip ==') && document.querySelector('.strip-everybody').getAttribute('aria-pressed') === 'true'"), await hash());

  /* the third way to show packets: three panes, as in Wireshark */
  await go('#/siphon');
  await press('Wireshark');
  check('Wireshark shows list, fields and bytes, the capture stays', await until("document.querySelectorAll('.wire-body .wire-row').length > 3 && !!document.querySelector('.wire-tree') && !!document.querySelector('.cap') && !document.querySelector('.pk')"));
  const picked = () => js("Number(document.querySelector('.wire-body [data-chosen] span')?.innerText)"), wireKey = (k, ctrl = false) => js(`document.body.dispatchEvent(new KeyboardEvent('keydown', { key: '${k}', ctrlKey: ${ctrl}, bubbles: true, cancelable: true }))`);
  await until("[...document.querySelectorAll('.wire-body .wire-row')].slice(0, -2).some((r) => r.innerText.includes('DNS'))");
  await js("[...document.querySelectorAll('.wire-body .wire-row')].find((r) => r.innerText.includes('DNS')).click()");
  await until("document.querySelectorAll('.wire-tree [aria-expanded]').length > 4");
  const one = await picked();
  await wireKey('F8');
  await sleep(300);
  const two = await picked();
  await wireKey('ArrowUp', true);
  await sleep(300);
  check('F8 and Ctrl with an arrow walk through the packets', two > one && (await picked()) === one, [one, two]);
  await until("document.querySelector('.wire-tree').innerText.includes('Domain Name System')");
  await js("[...document.querySelectorAll('.wire-tree [aria-expanded]')].find((b) => b.innerText.startsWith('Internet Protocol')).click()");
  await js("[...document.querySelectorAll('.wire-field [role=treeitem]')].find((b) => b.innerText.startsWith('Source: ')).click()");
  check('a field marks exactly its bytes', await until(`(() => {
    const ip = /Source: ([\\d.]+)/.exec([...document.querySelectorAll('.wire-field [role=treeitem]')].find((b) => b.innerText.startsWith('Source: ')).innerText)[1];
    return [...document.querySelectorAll('.wire-bytes .hex-n mark')].map((m) => m.innerText).join(' ').trim().split(/ +/).map((h) => parseInt(h, 16)).join('.') === ip;
  })()`));
  await press('Length', '.wire-head');
  check('a column sorts', await until("(() => { const n = [...document.querySelectorAll('.wire-body .wire-row')].map((r) => Number(r.children[5].innerText)); return n.length > 3 && n.every((x, i) => !i || n[i - 1] <= x); })()"));
  await js("[...document.querySelectorAll('.wire-field')].find((d) => d.innerText.startsWith('Source: ')).querySelector('.wire-filter').click()");
  check('a field becomes the filter', await until("decodeURIComponent(location.hash).includes('ip.src == ')"), await hash());
  await go('#/siphon');
  await press('Advanced');
  check('the advanced list is back as it was', await until("document.querySelectorAll('.pk-body .pk-row .pk-say').length > 3 && !document.querySelector('.wire')"));

  await press('Conversations');
  check('conversations say who sends', await until("/rogue-kali-99[\\s\\S]*to the right/.test(document.querySelector('.talks')?.innerText ?? '')") && await js("!!document.querySelector('.talkers button')"));
  await press('Graph');
  check('the graph is drawn', await until("document.querySelectorAll('.gr path.gr-line').length === 5"));
  await go('#/siphon/stream:10.42.0.199,51492,10.42.0.10,4444');
  check('a stream is put together', await until("document.querySelector('.stream-sides')?.innerText.includes('meterpreter_beacon')"));
  const frame = (a, b, sp, dp, seq, data) => {
    const ip = (x) => x.split('.').map(Number), be = (n, l) => Array.from({ length: l }, (_, i) => (n >>> (8 * (l - 1 - i))) & 255), le = (n) => be(n, 4).reverse(), body = [...Buffer.from(data)];
    const f = [2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0, 0x45, 0, ...be(40 + body.length, 2), 0, 7, 0x40, 0, 64, 6, 0, 0, ...ip(a), ...ip(b), ...be(sp, 2), ...be(dp, 2), ...be(seq, 4), 0, 0, 0, 1, 0x50, 0x18, 0xfa, 0xf0, 0, 0, 0, 0, ...body];
    return [...le(1798700000 + seq), ...le(0), ...le(f.length), ...le(f.length), ...f];
  };
  const pcap = [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, ...Array(8).fill(0), 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ...frame('10.42.0.41', '10.42.0.15', 50111, 80, 1, 'GET /plan.txt HTTP/1.1\r\nHost: files.lan\r\n\r\n'),
    ...frame('10.42.0.15', '10.42.0.41', 80, 50111, 2, 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nmeet at six')];
  const give = (name) => js(`(() => { const i = document.querySelector('.bench-dialog input[type=file]'), d = new DataTransfer(); d.items.add(new File([new Uint8Array(${JSON.stringify(pcap)})], '${name}')); i.files = d.files; i.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  await go('#/siphon');
  await press('Open file');
  await until("!!document.querySelector('.modes')");
  await give('apart.pcap');
  check('a recording is checked in a sandbox', await until("document.querySelector('.report')?.innerText.includes('2 packets')"), await text('.bench-dialog'));
  await js("document.querySelectorAll('.modes button')[1].click()");
  await give('look.pcap');
  await until("document.querySelectorAll('.dialog-content').length === 2");
  await press('Open');
  check('and opened, with a way to close it', await until("!document.querySelector('.dialog-content') && document.querySelector('.deck-main')?.innerText.includes('look.pcap is open')"), await text('.deck-main'));
  await press('Files');
  check('the file inside is found', await until("/plan\\.txt[\\s\\S]*text\\/plain/.test(document.querySelector('.deck-main').innerText)"), await text('.deck-main'));
  await js("[...document.querySelectorAll('.cap button')].find((b) => b.innerText === 'Close file').click()");
  check('closing it goes back to the live packets', await until("!document.querySelector('.deck-main').innerText.includes('is open')"));

  /* SONAR: targets, ports and weaknesses on one screen */
  await go('#/sonar');
  check('SONAR shows targets, ports and CVEs at once', await until("document.querySelectorAll('.target').length === 12 && document.querySelectorAll('.target:not([data-new])').length === 5 && document.querySelectorAll('.holes button').length === 6 && document.querySelectorAll('.cve').length > 3"));
  await until("[...document.querySelectorAll('.target')].some((b) => b.innerText.includes('ci-runner-01'))");
  await js("[...document.querySelectorAll('.target')].find((b) => b.innerText.includes('ci-runner-01')).querySelector('.target-open').click()");
  check('one click shows the ports of another target', await until("/2375[\\s\\S]*Docker Engine 26\\.0\\.1/.test(document.querySelector('.holes').innerText)") && (await hash()) === '#/sonar/10.42.0.35', await hash());
  await js("[...document.querySelectorAll('.holes button')].find((r) => r.innerText.startsWith('8080')).click()");
  check('one more the CVEs of a port', await until("/8080\\/tcp[\\s\\S]*CVE-2024-23897/.test(document.querySelector('[aria-label^=\"Weaknesses\"], [aria-label=\"Behind the port\"]').innerText)"), await text('[aria-label^=\"Weaknesses\"], [aria-label=\"Behind the port\"]'));
  await js("[...document.querySelectorAll('.target')].find((b) => b.innerText.includes('iphone-elvan')).querySelector('.target-tick').click()");
  check('a tick in the list chooses a device for the scan; the demo has nothing to scan', await until("document.querySelector('.scan-go').innerText === 'Scan iphone-elvan' && document.querySelector('.scan-go').disabled"), await text('.scan-bar'));
  check('the tick leaves the open result alone', (await hash()) === '#/sonar/10.42.0.35' && (await js("document.querySelector('.target[data-open]').innerText.includes('ci-runner-01')")));
  await js("[...document.querySelectorAll('.network .fchip')].find((b) => b.innerText.startsWith('Never')).click()");
  await sleep(200);
  await js("[...document.querySelectorAll('.network-pick button')].find((b) => b.innerText === 'Choose all 7').click()");
  check('all that were never scanned are two clicks away', await until("document.querySelector('.scan-go').innerText === 'Scan 7 targets'"), await text('.scan-bar'));
  await js("[...document.querySelectorAll('.cve-data button')].find((b) => b.innerText.startsWith('Data and checks')).click()");
  await until("!!document.querySelector('.pop')");
  await js("[...document.querySelectorAll('button')].find((b) => b.innerText.startsWith('Custom checks')).click()");
  await until("!!document.querySelector('.bench-dialog textarea')");
  await press('Save the check');
  check('a check of your own is loaded', await until("document.querySelector('.bench-dialog .tbl')?.innerText.includes('open-debug-page')"));
  await js("document.querySelector('.bench-dialog [aria-label=Close]').click()");

  /* ARBITER: choose devices, block, see it, take it back */
  const answer = async (label) => {
    await until("!!document.querySelector('.dialog-content')");
    await press(label, '.dialog-content');
    await until("!document.querySelector('.dialog-content')");
  };
  const count = (path, what) => js(`fetch('${path}').then((r) => r.json()).then((d) => ${what})`);
  await go('#/arbiter');
  check('ARBITER lists the blocked sites with who and when', await until("document.querySelectorAll('.blocks tbody tr').length === 8 && /ads.trackers.io[\\s\\S]*All devices[\\s\\S]*ago/.test(document.querySelector('.blocks').innerText)"));
  await fill('.new-block input', 'https://www.example.org/x, *.example.net');
  await sleep(250);
  await press('Block for all devices', '.new-block');
  check('blocking for everybody says so first', await until("document.querySelector('.dialog-content')?.innerText.includes('any of the 12 devices')"));
  await answer('Block');
  check('two sites in one line are two rules', await until("fetch('/api/arbiter/rules').then((r) => r.json()).then((d) => d.rules.some((r) => r.ip === '*' && r.domain === 'www.example.org') && d.rules.length === 10)"));
  await js("[...document.querySelectorAll('.choose .picker-row')].find((b) => b.innerText.includes('cam-lobby-02')).click()");
  await sleep(250);
  await fill('.new-block input', 'only.example.org');
  await sleep(250);
  await press('Block for cam-lobby-02', '.new-block');
  check('the list beside it is about the chosen device', await until("[...document.querySelectorAll('.blocks tbody tr')].every((r) => /cam-lobby-02|All devices/.test(r.innerText))"));
  check('a chosen device gets a rule of its own', await until("[...document.querySelectorAll('.blocks tr')].some((r) => /only.example.org[\\s\\S]*cam-lobby-02/.test(r.innerText))"));
  await js("[...document.querySelectorAll('.blocks tr')].find((r) => r.innerText.includes('only.example.org')).querySelector('td:last-child button').click()");
  check('and is let go again', await until("fetch('/api/arbiter/rules').then((r) => r.json()).then((d) => d.rules.length === 10)"));
  await press('Pause blocking');
  await answer('Pause the blocks');
  check('a pause is seen on every screen', await until("document.querySelector('.status-strip').innerText.includes('Site blocks paused')"));
  await until("[...document.querySelectorAll('.tab-head button')].some((b) => b.innerText === 'Resume blocking')");
  await press('Resume blocking');
  await until("!document.querySelector('.status-strip').innerText.includes('Site blocks paused')");
  await go('#/arbiter/limits');
  check('the choice stays from tab to tab', await until("document.querySelector('.choose-all')?.innerText.includes('1 chosen')"));
  await js("[...document.querySelectorAll('.choose .picker-row')].find((b) => b.innerText.includes('dev-macbook-pro')).click()");
  await sleep(250);
  await press('Browsing');
  await sleep(250);
  await js("[...document.querySelectorAll('.new-limit button')].pop().click()");
  check('a speed limit is set for the chosen', await until("[...document.querySelectorAll('.arb-limits tr')].some((r) => /dev-macbook-pro[\\s\\S]*5 Mbit/.test(r.innerText))"));
  await go('#/arbiter/10.42.0.48');
  await until("document.querySelector('.choose-all')?.innerText.includes('1 chosen')");
  check('visited sites follow the chosen device', await until("document.querySelectorAll('section[aria-label^=Visited] tbody tr').length === 2 && [...document.querySelectorAll('section[aria-label^=Visited] tbody tr')].every((r) => r.innerText.includes('win11-finance'))"));
  await js("[...document.querySelectorAll('section[aria-label^=Visited] tr')].find((r) => r.innerText.includes('ads.trackers.io')).querySelector('.btn').click()");
  check('letting go of a rule for all is said first', await until("document.querySelector('.dialog-content')?.innerText.includes('Every other device')"));
  await press('Cancel', '.dialog-content');

  /* AEGIS: what it may do, its rules, what it did, whom it spares */
  await go('#/aegis/rules');
  check('AEGIS says each rule as a sentence', await until("document.querySelectorAll('.play').length === 6 && document.querySelector('.play').innerText.includes('WARDEN raises an alert that is critical')"));
  await press('Auto');
  check('Auto names the rules that will act', await until("document.querySelector('.dialog-content')?.innerText.includes('ARP Spoof / MITM Quarantine')"));
  await press('Cancel', '.dialog-content');
  await until("!document.querySelector('.dialog-content')");
  check('and a no changes nothing', (await count('/api/aegis/mode', 'd.mode')) === 2);
  await press('New rule');
  await until("!!document.querySelector('.rule-dialog')");
  await fill('.rule-dialog input', 'Test rule');
  await sleep(250);
  await press('Visited site');
  await sleep(250);
  await fill('.rule-dialog .rule-grid input', '*youtube*');
  await sleep(250);
  check('a new rule shows what it would have answered', await until("document.querySelector('.rule-dialog')?.innerText.includes('smart-tv-lounge')"));
  await press('Add the rule');
  check('and is added', await until("[...document.querySelectorAll('.play')].some((p) => p.innerText.includes('Test rule'))"));
  await js("[...document.querySelectorAll('.play')].pop().querySelector('.action-menu-btn').click()");
  await until("!!document.querySelector('.action-menu')");
  await press('Delete');
  await answer('Delete the rule');
  check('and deleted after a question', await until("document.querySelectorAll('.play').length === 6"));
  await go('#/aegis/safe');
  await press('Protect devices');
  await until("document.querySelectorAll('[role=dialog] .picker-row').length > 5");
  await js("[...document.querySelectorAll('[role=dialog] .picker-row')].find((b) => b.innerText.includes('prod-web-01')).click()");
  await sleep(250);
  await press('Protect 1 device');
  check('a safe device is kept by its MAC address', await until("fetch('/api/aegis/safelist').then((r) => r.json()).then((d) => d.safelist.some((s) => /^00:1b:21/.test(s.value) && s.note === 'prod-web-01'))"));
  await until("[...document.querySelectorAll('section[aria-label^=Safe] tr')].some((r) => r.innerText.includes('prod-web-01'))");
  await js("[...document.querySelectorAll('section[aria-label^=Safe] tr')].find((r) => r.innerText.includes('prod-web-01')).querySelector('td:last-child button').click()");
  await answer('Stop protecting');
  check('and can be released', await until("fetch('/api/aegis/safelist').then((r) => r.json()).then((d) => d.safelist.length === 3)"));
  await go('#/aegis');
  check('Now shows what waits and what runs', await until("document.querySelectorAll('[aria-label=Waiting] .ticket').length === 1 && document.querySelectorAll('[aria-label=Running] .ticket').length >= 1"), await text('.aegis'));
  await js("document.querySelector('.exam .tabs button:nth-child(2)').click()");
  check('History what is over', await until("document.querySelectorAll('section[aria-label=History] tbody tr').length >= 3"), await text('.aegis'));
  await go('#/aegis/rules');
  await until("document.querySelectorAll('.play').length === 6");
  await js("document.querySelector('.play footer .link').click()");
  check('a rule shows only what it did', await until("location.hash.startsWith('#/aegis/rule') && document.querySelectorAll('section[aria-label=History] tbody tr').length > 0 && [...document.querySelectorAll('section[aria-label=History] tbody tr')].every((t) => t.innerText.includes('ARP Spoof / MITM Quarantine'))"));

  /* False alarms: hidden by the engine, and learned from a verdict */
  const openAlerts = () => js("fetch('/api/warden/alerts?limit=1').then((r) => r.json()).then((d) => d.open)");
  await go('#/warden');
  await until("[...document.querySelectorAll('.fchip')].some((b) => b.innerText.startsWith('Hide false alarms'))");
  const before = await openAlerts();
  await js("[...document.querySelectorAll('.fchip')].find((b) => b.innerText.startsWith('Hide false alarms')).click()");
  check('"Hide false alarms" is kept by the engine', await until(`[...document.querySelectorAll('.fchip')].some((b) => b.innerText.startsWith('Hide false alarms') && b.getAttribute('aria-pressed') === 'true') && fetch('/api/warden/alerts?limit=1').then((r) => r.json()).then((d) => d.hide_doubtful === true && d.open.total + d.open.hidden === ${before.total})`), [before, await openAlerts()]);
  await js("[...document.querySelectorAll('.fchip')].find((b) => b.innerText.startsWith('Hide false alarms')).click()");
  check('and come back', await until(`fetch('/api/warden/alerts?limit=1').then((r) => r.json()).then((d) => d.open.total === ${before.total})`));
  await go('#/warden/10.42.0.22');
  await until("[...document.querySelectorAll('.case .dv-foot button')].some((b) => b.innerText.trim() === 'False alarm')");
  await press('False alarm', '.case .dv-foot');
  check('a false alarm is remembered for the device', await until("fetch('/api/warden/verdicts').then((r) => r.json()).then((d) => d.verdicts.length > 0)"));
  await js("[...document.querySelectorAll('.toast')].find((t) => t.innerText.includes('comes in closed')).querySelector('button').click()");
  check('Undo takes the verdict back', await until("fetch('/api/warden/verdicts').then((r) => r.json()).then((d) => d.verdicts.length === 0)"));
  await go('#/warden/rules');
  check('what was learned stands under Rules', await until("document.body.innerText.includes('Learned from you')"));

  /* A device that no tool touches */
  await js("fetch('/api/devices').then((r) => r.json()).then(() => 0)");
  await go('#/aegis/safe');
  await until("document.querySelectorAll('section[aria-label^=Safe] tr').length > 2");
  check('the safe list says from what', await js("document.querySelector('section[aria-label^=Safe] thead').innerText.toLowerCase().includes('safe from')"));

  /* DOSSIER: the grade, a device's file, what to do, the report */
  await go('#/dossier');
  const worst = await js("fetch('/api/dossier/summary').then((r) => r.json()).then((d) => d.hosts.filter((h) => h.measured).sort((a, b) => b.risk_total - a.risk_total)[0].hostname)");
  check('DOSSIER opens with the grade and the riskiest device', await until(`document.querySelector('.grade')?.innerText === 'F' && document.querySelectorAll('.files .target').length === 12 && document.querySelector('.file h2')?.innerText.startsWith(${JSON.stringify(worst)})`), [worst, await text('.file h2')]);
  await js("[...document.querySelectorAll('.files .target')].find((b) => b.innerText.includes('prod-web-01')).querySelector('button').click()");
  await until("document.querySelector('.file h2')?.innerText.startsWith('prod-web-01')");
  check('the holes of a program are one task', await until("[...document.querySelectorAll('.file-task')].some((x) => /Update Apache httpd to 2\\.4\\.\\d+ or newer[\\s\\S]*closes 11 CVEs/.test(x.innerText))"), await text('.file-body'));
  await js("[...document.querySelectorAll('.files .target')].find((b) => b.innerText.includes('nas-vault-01')).querySelector('button').click()");
  check('a click opens the file of another device', await until("document.querySelector('.file h2')?.innerText.startsWith('nas-vault-01')") && (await hash()) === '#/dossier/10.42.0.15', await hash());
  await fill('.file-note input', 'Backup server');
  await sleep(250);
  await press('Save');
  check('a label is kept', await until("fetch('/api/dossier/summary?ip=10.42.0.15').then((r) => r.json()).then((d) => d.hosts[0].analyst_tag === 'Backup server')"));
  await go('#/dossier/todo');
  await until("document.querySelectorAll('.todo tbody tr').length > 10");
  await js("[...document.querySelectorAll('.todo tr')].find((r) => r.innerText.includes('Update OpenSSH')).querySelector('.unfold').click()");
  check('one update names all its devices and CVEs', await until("document.querySelectorAll('.todo tr.sub').length === 3 && document.querySelectorAll('.todo-holes li').length > 10"));
  await go('#/dossier/timeline');
  check('a port scan is one event of the timeline', await until("[...document.querySelectorAll('.tbl tr')].filter((r) => /Port scan: 26 known CVEs/.test(r.innerText)).length === 1"));
  await go('#/dossier/history');
  check('the history draws three lines and lists the days', await until("document.querySelectorAll('.trends .gr-line').length === 3 && document.querySelectorAll('.tbl tbody tr').length === 6"));
  await go('#/dossier/controls');
  check('controls stand with their proof, the unmet first', await until("document.querySelectorAll('.met').length === 16 && document.querySelector('.met').innerText.includes('Not met')"));
  await go('#/dossier/report:10.42.0.22');
  await until("!!document.querySelector('.builder')");
  await js("window.sent = null; window.realFetch = window.fetch; window.fetch = (u, o) => (String(u).includes('dossier/export') && (window.sent = JSON.parse(o.body)), window.realFetch(u, o))");
  await js("[...document.querySelectorAll('.formats button')].find((b) => b.innerText.startsWith('Markdown')).click()");
  await js("[...document.querySelectorAll('.parts label')].find((b) => b.innerText.startsWith('Timeline')).querySelector('input').click()");
  await fill('.names label:nth-child(2) input', 'Target Bank');
  await sleep(250);
  await press('Make the report');
  check('the report is made as it was put together', await until("window.sent?.format === 'md' && window.sent.host_ip === '10.42.0.22' && window.sent.client === 'Target Bank' && window.sent.inc_timeline === false && window.sent.inc_sonar === true && document.body.innerText.includes('The report is in your downloads')"), JSON.stringify(await js('window.sent')));
  await js('window.fetch = window.realFetch');

  /* Sensors: listen, install, certificates, routers, probes */
  await go('#/sensors');
  check('Sensors says that nothing else reports', await until("document.querySelector('.sensors h2')?.innerText === 'Only this computer watches the network'"));
  await press('Add a computer');
  await until("!!document.querySelector('.sheet')");
  await press('Make the line');
  check('one line installs the agent', await until("/curl .*install\\.sh\\?token=.*sudo sh/s.test(document.querySelector('.sheet pre')?.innerText ?? '')"));
  await press('Windows');
  check('also for Windows', await until("document.querySelector('.sheet pre').innerText.includes('powershell')"));
  await js("document.querySelector('.sheet [aria-label=Close]').click()");
  await go('#/sensors/certificates');
  await until("!!document.querySelector('.must')");
  await press('New certificate');
  await until("!!document.querySelector('.sheet input')");
  await fill('.sheet input', 'prod-01');
  await sleep(250);
  await press('Make the certificate');
  check('a certificate is made, its key shown once', await until("document.querySelector('.sheet')?.innerText.includes('client.key') && document.querySelector('.sheet').innerText.includes('cannot be shown again')"));
  await js("document.querySelector('.sheet [aria-label=Close]').click()");
  await until("[...document.querySelectorAll('.tbl tr')].some((r) => /prod-01[\\s\\S]*Valid/.test(r.innerText))");
  await press('Revoke');
  await until("!!document.querySelector('.sheet')");
  await fill('.sheet input', 'Laptop was stolen');
  await sleep(250);
  await press('Revoke it');
  check('and revoked with a reason', await until("[...document.querySelectorAll('.tbl tr')].some((r) => /prod-01[\\s\\S]*Revoked[\\s\\S]*Laptop was stolen/.test(r.innerText))"));
  await go('#/sensors/routers');
  await until("!!document.querySelector('.allow-add input') && document.querySelectorAll('.router-how .fchip').length === 6");
  await fill('.allow-add input', '10.42.0.1');
  await sleep(250);
  await press('Allow');
  check('only named routers may report', await until("document.querySelector('.allow')?.innerText.includes('10.42.0.1') && document.querySelector('.router-state').innerText.includes('Only these addresses')"));
  await js("document.querySelector('.allow button').click()");
  check('and a name can go again', await until("!document.querySelector('.allow')"));
  await go('#/sensors/probes');
  await press('Add a probe');
  await until("!!document.querySelector('.sheet .names input')");
  await fill('.sheet .names label:nth-child(1) input', 'Branch office');
  await fill('.sheet .names label:nth-child(2) input', '127.0.0.1:1');
  await sleep(250);
  await press('Connect');
  check('a probe is in the list with its state', await until("[...document.querySelectorAll('.tbl tr')].some((r) => /Branch office[\\s\\S]*Not connected/.test(r.innerText))"));
  await js("document.querySelector('.tbl .action-menu-btn').click()");
  await until("!!document.querySelector('.action-menu')");
  await press('Remove');
  await answer('Remove the probe');
  check('and removed after a question', await until("fetch('/api/sensors/probes').then((r) => r.json()).then((d) => d.probes.length === 0)"));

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
  await js("document.querySelector('[aria-label=\"Actions for gw-core-01\"]').click()");
  await sleep(200);
  check('the router cannot be blocked', await js("[...document.querySelectorAll('.action-menu-item')].find((b) => b.innerText.trim() === 'Block').disabled"));
  await js("document.querySelector('.action-menu').hidePopover()");
  await go('#/warden');
  await until("document.querySelectorAll('.inbox-row').length > 0");
  await click('.ward-tools .action-menu-btn');
  await sleep(200);
  await press('Delete all alerts');
  check('deleting all alerts asks first', await until("document.querySelector('.dialog-content')?.innerText.includes('cannot be undone')"));
  await press('Cancel');

  /* the frame: find, block, undo, keys, health */
  const hit = async (k, ctrl = false) => {
    for (const type of ['keyDown', 'keyUp']) await cdp('Input.dispatchKeyEvent', { type, key: k, code: k.length === 1 ? `Key${k.toUpperCase()}` : k, modifiers: ctrl ? 2 : 0, windowsVirtualKeyCode: { Enter: 13, Escape: 27, ArrowDown: 40, Backspace: 8 }[k] ?? k.toUpperCase().charCodeAt(0), ...(type === 'keyDown' && k.length === 1 && !ctrl ? { text: k } : {}), ...(type === 'keyDown' && k === 'Enter' ? { text: '\r' } : {}) });
    await sleep(150);
  };
  const write = (t) => cdp('Input.insertText', { text: t });
  const strip = (t) => until(`document.querySelector('.iv-strip')?.innerText.includes(${JSON.stringify(t)})`);
  await go('#/dashboard');
  await until("document.title.startsWith('Dashboard')");
  check('what runs is on the screen with its way back', (await strip('cut off from the internet')) && (await js("[...document.querySelectorAll('.iv')].every((e) => /\\d:\\d\\d/.test(e.innerText) && e.innerText.includes('Undo'))")));
  await hit('k', true);
  await until("!!document.querySelector('.palette input')");
  await write('smart-tv');
  check('Ctrl+K finds a device', await until("document.querySelector('.palette-item[aria-selected=true]')?.innerText.includes('smart-tv-lounge')"));
  await hit('Enter');
  await write('block');
  await until("document.querySelector('.palette-item[aria-selected=true]')?.innerText.includes('Block smart-tv-lounge')");
  await hit('Enter');
  check('and blocks it only after asking', await until("document.querySelector('.dialog-effects')?.innerText.includes('can still reach it')"));
  await press('Block smart-tv-lounge');
  await until("!!document.querySelector('.toast')");
  await js("document.querySelector('.iv-more').click()");
  check('a device blocked by hand is in the list of what runs', await until("document.querySelector('.iv-list')?.innerText.includes('smart-tv-lounge blocked by hand')"));
  await js("[...document.querySelectorAll('.iv-row')].find((r) => r.innerText.includes('smart-tv-lounge')).querySelector('.btn-white').click()");
  await until("document.querySelector('.dialog-content:last-child h2')?.innerText.includes('Put smart-tv-lounge back')");
  await press('Put it back');
  check('Undo puts it back', await until("fetch('/api/devices').then((r) => r.json()).then((d) => !d.blocked_devices.some((b) => b.ip === '10.42.0.72'))"));
  await hit('Escape');
  await sleep(300);
  await js("document.querySelector('.iv-more')?.click()");
  await until("[...document.querySelectorAll('.iv-row button')].some((b) => b.innerText === 'Keep blocked')");
  await press('Keep blocked');
  check('Keep blocked takes a timed cut over from AEGIS', await until("document.querySelector('.iv-list')?.innerText.includes('rogue-kali-99 blocked by hand')"));
  await hit('Escape');
  await sleep(400);
  await js('document.activeElement.blur()');
  await hit('g');
  await hit('w');
  check('G then W opens WARDEN', await until("document.title.startsWith('WARDEN')"));
  await until("!!document.querySelector('.ward-tools input')");
  await js("document.querySelector('.page-viewport input').focus()");
  await hit('g');
  await hit('d');
  check('typing in a field is not a shortcut', (await hash()).startsWith('#/warden'));
  await js('document.activeElement.blur()');
  await click('.status-strip');
  check('system health names version and storage', await until("/Version[\\s\\S]*2\\.0\\.0[\\s\\S]*Database/.test(document.querySelector('.health')?.innerText ?? '')"));
  await hit('Escape');
  await sleep(300);

  /* accounts: add somebody, change the role, sign in with a phone code, delete */
  const type = (q, v) => js(`(() => { const e = document.querySelector(${JSON.stringify(q)});
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(e), 'value').set.call(e, ${JSON.stringify(v)}); e.dispatchEvent(new Event('input', { bubbles: true })); })()`);
  const seen = (t) => until(`document.body.innerText.includes(${JSON.stringify(t)})`);
  const totp = (secret, step) => {
    const bits = [...secret].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
    const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2))), msg = Buffer.alloc(8);
    msg.writeBigUInt64BE(BigInt(step));
    const mac = createHmac('sha1', key).update(msg).digest();
    return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1e6).padStart(6, '0');
  };
  const signIn = async (user, pass) => {
    await until("!!document.querySelector('#login-pass')");
    await type('#login-user', user);
    await type('#login-pass', pass);
    await press('Sign in');
  };
  await go('#/settings/data');
  await until("!!document.querySelector('.set-line input')");
  await type('.set-line input', '30');
  await js("document.querySelector('.set-line button').click()");
  check('keeping records for a shorter time says what is deleted', await until("document.querySelector('.dialog-content')?.innerText.includes('older than 30 days are deleted now')"));
  await press('Cancel');
  await type('.set-line input', '120');
  await js("document.querySelector('.set-line button').click()");
  check('the sentence on top follows a change', await until("document.querySelector('.exam-say').innerText.includes('kept for 120 days')", 4000));
  await js("[...document.querySelectorAll('.set-row')].find((r) => r.innerText.startsWith('Ask online')).querySelector('button').click()");
  check('a switch is saved at once, and alone', await until("fetch('/api/settings').then((r) => r.json()).then((s) => s.geoip_online && s.retention_days === 120)"));
  await go('#/settings/notifications');
  await until("document.querySelectorAll('.set-nav button').length === 8");
  await js("[...document.querySelectorAll('.set-nav button')].find((b) => b.innerText.startsWith('Slack')).click()");
  await until("!!document.querySelector('#n-slack_webhook')");
  check('a place that is not set up cannot be switched on', await js("document.querySelector('.set-panel .switch-root').disabled"));
  await type('#n-slack_webhook', 'https://hooks.slack.com/services/T/B/x');
  await press('Save Slack');
  check('filling it in switches it on', await until("[...document.querySelectorAll('.set-nav button')].find((b) => b.innerText.startsWith('Slack')).innerText.includes('On')"));
  check('the saved secret does not come back', await js("fetch('/api/notifications').then((r) => r.text()).then((t) => !t.includes('hooks.slack.com') && document.querySelector('#n-slack_webhook').value === '')"));
  await go('#/settings/log');
  check('the audit log tells it in words', await until("/Notifications: changed/.test(document.querySelector('.audit')?.innerText ?? '')"));
  await press('AI Analyst', '.nav-sidebar');
  await until("!!document.querySelector('.ai-panel')");
  check('the AI Analyst opens beside the page', await js("!document.querySelector('.dialog-overlay') && !!document.querySelector('.audit')"));
  check('without a model it offers one, and the summary all the same', await until("/(Download it|llama-server)[\\s\\S]*In English/.test(document.querySelector('.ai-panel').innerText)"));
  await press('In English');
  check('the alerts are summed up', await until("(document.querySelector('.ai-say .md')?.innerText.length ?? 0) > 80"));
  await hit('Escape');
  await until("!document.querySelector('.ai-panel')");

  await go('#/settings/users');
  await until("!!document.querySelector('.users-table')");
  await press('Add a user');
  await until("!!document.querySelector('#user-name')");
  await type('#user-name', 'dilek');
  await type('#user-pass', 'short');
  check('a short password cannot be sent', await until("[...document.querySelectorAll('.sheet button')].find((b) => b.innerText === 'Add user').disabled"));
  await type('#user-pass', 'three green tea cups');
  await press('Add user');
  check('a new user is in the list', await until("[...document.querySelectorAll('.users-table tr')].some((r) => r.innerText.includes('dilek') && r.innerText.includes('never'))"));
  await press('Sign out');
  await signIn('dilek', 'three green tea cups');
  await until("!!document.querySelector('.nav-user-name')");
  await go('#/settings/account');
  await until("!!document.querySelector('#pw-now')");
  check('an analyst sees the own account, not the others', await js("!document.querySelector('.users-table') && !!document.querySelector('#pw-now')"));
  check('an analyst sees what runs, without Undo', (await until("!!document.querySelector('.iv')")) && await js("![...document.querySelectorAll('.iv-strip button')].some((b) => b.innerText.includes('Undo'))"));
  await press('Set it up');
  await until("!!document.querySelector('.account-qr')");
  const secret = (await text('.set-qr code')).replace(/ /g, '');
  const step = Math.floor(Date.now() / 30000);
  await type('#two-step-pass', 'three green tea cups');
  await type('#two-step-code', totp(secret, step));
  await press('Switch on');
  check('two-step sign-in shows ten recovery codes', await until("document.querySelectorAll('.set-codes li').length === 10"));
  await press('Sign out');
  await signIn('dilek', 'three green tea cups');
  check('signing in asks for the code', await until("!!document.querySelector('#login-code')"));
  await type('#login-code', '000000');
  await press('Confirm the code');
  check('a wrong code is refused', await seen('wrong or was already used'));
  await type('#login-code', totp(secret, step + 1));
  await press('Confirm the code');
  check('the right code signs in', await until("document.querySelector('.nav-user-name')?.innerText.includes('dilek')"));
  await press('Sign out');
  await signIn('admin', 'ashwire-demo');
  await until("!!document.querySelector('.nav-user-name')");
  await go('#/settings/users');
  await until("document.querySelectorAll('.users-table .action-menu-btn').length === 1");
  await click('.users-table .action-menu-btn');
  await sleep(200);
  await press('Delete user');
  check('deleting a user asks first', await until("document.querySelector('.dialog-content')?.innerText.includes('Delete dilek?')"));
  await press('Delete user');
  check('the user is gone', await until("!document.querySelector('.users-table').innerText.includes('dilek')"));

  }
  if (part !== 'flows') {
  for (const [w, h, mobile] of [[1440, 900, false], [390, 844, true]]) {
    await size(w, h, mobile);
    for (const page of ['dashboard', 'dashboard?d=10.42.0.22', 'atlas', 'warden', 'siphon', 'sonar', 'arbiter', 'arbiter/visited', 'arbiter/limits', 'arbiter/router', 'aegis', 'aegis/history', 'aegis/rules', 'aegis/safe', 'dossier', 'dossier/todo', 'dossier/timeline', 'dossier/history', 'dossier/controls', 'dossier/report', 'sensors', 'sensors/programs', 'sensors/certificates', 'sensors/routers', 'sensors/probes', 'settings', 'settings/notifications', 'settings/data', 'settings/ai', 'settings/tls', 'settings/account', 'settings/users', 'settings/log']) {
      await go(`#/${page}`);
      await sleep(page.includes('?') ? 1500 : 700);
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
  }
  check('no script error on any page', pageErrors.length === 0, pageErrors.slice(0, 3));
} catch (e) {
  check('the check itself ran', false, String(e));
} finally {
  chrome.kill();
  engine.kill();
  silent.close();
  await sleep(800);
  rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
}
console.log(failed ? `${failed} failed` : 'all passed');
process.exit(failed ? 1 : 0);
