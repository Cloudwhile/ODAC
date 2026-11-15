'use strict';
// Run with: node --test tests/frontend/settings_view_test.cjs
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const resDir = path.join(__dirname, '../../luci-app-device-access/htdocs/luci-static/resources');
const source = fs.readFileSync(path.join(resDir, 'view/device-access/settings.js'), 'utf8');
const commonSource = fs.readFileSync(path.join(resDir, 'odac/common.js'), 'utf8');

function makeDom() {
  const nodes = [];
  class FakeNode {}
  function E(tag, attrs = {}, children = []) {
    if (Array.isArray(tag)) return tag;
    const classes = new Set(String(attrs['class'] || '').split(/\s+/).filter(Boolean));
    const listeners = {};
    const node = Object.assign(new FakeNode(), {
      tag, attrs, children: [], value: attrs.value != null ? String(attrs.value) : '',
      id: attrs.id || undefined, type: attrs.type, checked: false, hidden: false,
      /* Mirror LuCI dom.attr(): ANY non-null attrs.disabled disables the element. */
      disabled: 'disabled' in attrs && attrs.disabled != null,
      files: [], parentNode: null,
      classList: {
        add: (...c) => c.forEach(x => classes.add(x)),
        remove: (...c) => c.forEach(x => classes.delete(x)),
        toggle: (x, force) => (force === undefined ? (classes.has(x) ? classes.delete(x) : classes.add(x)) : (force ? classes.add(x) : classes.delete(x))),
        contains: x => classes.has(x)
      },
      get firstChild() { return this.children[0] || null; },
      appendChild(child) {
        if (child && typeof child === 'object') child.parentNode = this;
        this.children.push(child);
        return child;
      },
      removeChild(child) {
        const i = this.children.indexOf(child);
        if (i >= 0) this.children.splice(i, 1);
        return child;
      },
      remove() { if (this.parentNode) this.parentNode.removeChild(this); },
      focus() { this.focused = true; },
      setAttribute(k, v) { this.attrs[k] = v; },
      addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
      dispatchEvent(ev) {
        for (const fn of (listeners[ev.type || ev] || [])) fn.call(this, ev);
      },
      querySelector(sel) {
        const cls = sel.startsWith('.') ? sel.slice(1) : null;
        for (const ch of this.children) {
          if (!ch || typeof ch !== 'object' || !ch.classList) continue;
          if (cls ? ch.classList.contains(cls) : ch.tag === sel) return ch;
          const sub = ch.querySelector(sel);
          if (sub) return sub;
        }
        return null;
      },
      querySelectorAll(sel) {
        const out = [], cls = sel.startsWith('.') ? sel.slice(1) : null;
        for (const ch of this.children) {
          if (!ch || typeof ch !== 'object' || !ch.classList) continue;
          if (cls ? ch.classList.contains(cls) : ch.tag === sel) out.push(ch);
          out.push(...ch.querySelectorAll(sel));
        }
        return out;
      }
    });
    Object.defineProperty(node, 'className', {
      get() { return [...classes].join(' '); },
      set(v) { classes.clear(); String(v || '').split(/\s+/).filter(Boolean).forEach(x => classes.add(x)); }
    });
    Object.defineProperty(node, 'textContent', {
      get() { return this.children.map(c => c == null ? '' : (typeof c === 'object' ? c.textContent : String(c))).join(''); },
      set(v) { this.children = v === '' || v == null ? [] : [String(v)]; }
    });
    const list = Array.isArray(children) ? children : (children == null ? [] : [children]);
    for (const c of list) {
      if (Array.isArray(c)) c.forEach(x => x != null && node.appendChild(x));
      else if (c != null) node.appendChild(c);
    }
    if (tag === 'button' && attrs.click) node.activate = event => { if (!node.disabled) attrs.click(event || { currentTarget: node }); };
    nodes.push(node);
    return node;
  }
  const head = E('head');
  const doc = {
    head,
    body: E('body'),
    createTextNode: s => Object.assign(new FakeNode(), { textContent: String(s), children: [] }),
    getElementById: id => nodes.find(n => n.id === id) || null,
    addEventListener: () => {},
    removeEventListener: () => {}
  };
  return { E, nodes, doc, Node: FakeNode };
}

function loadCommon(dom) {
  const fn = new Function('baseclass', 'rpc', 'ui', 'E', '_', 'L', 'document', 'location', 'history', 'Node', commonSource);
  return fn(
    { extend: o => o },
    { declare: () => async () => ({ ok: true, data: {} }) },
    { addNotification: () => {}, showModal: () => {}, hideModal: () => {} },
    dom.E, x => x,
    { resource: p => '/luci-static/resources/' + p, url: (...a) => '/cgi-bin/luci/' + a.join('/') },
    dom.doc, {}, {}, dom.Node
  );
}

function render(overrides = {}, job = async () => ({}), confirmChoice = true, callImpl = null) {
  const dom = makeDom();
  const { E, nodes } = dom;
  const realC = loadCommon(dom);
  const calls = [], errors = [], uploads = [], successes = [], confirms = [];
  let extended;
  const C = Object.assign({}, realC, {
    confirm: (title, text, label, danger, go, cancel) => {
      confirms.push({ title, text, label, danger });
      if (confirmChoice) go(); else if (cancel) cancel();
    },
    notify: e => errors.push(e),
    ok: message => successes.push(message),
    runJob: (method, params) => { calls.push({ method, params }); return job(method, params); },
    act: (method, params) => calls.push({ method, params }),
    call: async (method, params) => { calls.push({ method, params }); return callImpl ? callImpl(method, params) : {}; }
  });
  const settings = { enabled: true, daemon_available: true, portal_enabled: 1, session_seconds: 3600, max_users: 200, max_devices: 500,
    default_devices: 3, max_sessions: 64, upload_kbps: 10000, download_kbps: 30000, max_audit: 500,
    wan_interval: 15, db_max_kib: 2048, interface: 'br-guest', gateway: '192.168.20.1',
    portal_hostname: 'portal.example.com', portal_https_port: 8443, portal_port: 2080,
    upstream: '', tls_cert: '/etc/odac/tls/cert.pem', ...overrides };
  const View = new Function('view', 'ui', 'fs', 'C', 'E', '_', 'window', 'location', 'document', source)(
    { extend: proto => { extended = proto; function ExtendedView() {} ExtendedView.prototype = proto; return ExtendedView; } },
    { uploadFile: async (target, file) => { uploads.push({ target, file }); } }, {}, C, E, x => x, { setTimeout: () => {} }, {}, dom.doc);
  const view = new View();
  view.render({ data: settings });
  const button = text => nodes.find(n => n.tag === 'button' && n.textContent === text);
  return { nodes, calls, errors, uploads, successes, confirms, button, input: id => nodes.find(n => n.id === id), view, extended, C };
}
const flush = () => new Promise(resolve => setImmediate(resolve));

test('common helpers satisfy real LuCI dom.attr disabled rules', () => {
  const dom = makeDom();
  const realC = loadCommon(dom);
  assert.equal(realC.flag(false), null);
  assert.equal(realC.flag(true), '');
  const enabledBtn = realC.button('OK', 'cbi-button-save', () => {}, { disabled: realC.flag(false) });
  const disabledBtn = realC.button('NO', 'cbi-button-save', () => {}, { disabled: realC.flag(true) });
  assert.equal(enabledBtn.disabled, false);
  assert.equal(disabledBtn.disabled, true);
  const sw = realC.toggle(true, 'Portal', () => {}, false);
  assert.equal(sw.input.disabled, false);
  assert.equal(sw.input.checked, true);
});

test('daemon-available keeps DB-backed buttons and portal switch interactive', () => {
  const v = render({ daemon_available: true, portal_enabled: 1 });
  const sw = v.nodes.find(n => n.attrs.role === 'switch');
  assert.ok(sw);
  assert.equal(sw.disabled, false);
  assert.equal(sw.checked, true);
  for (const text of ['保存门户文字', '全部恢复默认', '保存运行参数', '下载备份', '恢复']) {
    const b = v.button(text);
    assert.ok(b, 'missing button ' + text);
    assert.equal(b.disabled, false, text + ' must not be disabled');
    assert.equal(b.attrs.disabled, null, text + ' must not emit non-null disabled attr');
  }
});

test('portal switch and action button toggle portal_enabled and honor empty backend reply', async () => {
  const v = render({ portal_enabled: 1 }, async () => ({}), true, async () => ({}));
  const sw = v.nodes.find(n => n.attrs.role === 'switch');
  const stopBtn = v.button('停用认证门户');
  assert.ok(stopBtn && !stopBtn.disabled);
  stopBtn.activate();
  await flush();
  assert.deepEqual(v.calls, [{ method: 'settings_update', params: { portal_enabled: 0 } }]);
  assert.equal(sw.checked, false);
  assert.equal(sw.disabled, false);
  assert.ok(v.button('启用认证门户'));
  assert.deepEqual(v.successes, ['认证门户已停用']);
});

test('portal switch cancel reverts checkbox without RPC call', () => {
  const v = render({ portal_enabled: 1 }, async () => ({}), false);
  const sw = v.nodes.find(n => n.attrs.role === 'switch');
  sw.checked = false;
  sw.dispatchEvent({ type: 'change' });
  assert.equal(v.calls.length, 0);
  assert.equal(sw.checked, true);
});

test('portal texts sanitize whitespace, save, and reset to empty', async () => {
  const v = render({}, async () => ({}), true, async (_m, p) => p);
  const titleInput = v.nodes.find(n => n.attrs.placeholder === '网络接入认证');
  assert.ok(titleInput);
  titleInput.value = ' 自定义\t门户\n标题 ';
  titleInput.dispatchEvent({ type: 'input' });
  v.button('保存门户文字').activate();
  await flush();
  assert.equal(v.calls[0].method, 'settings_update');
  assert.equal(v.calls[0].params.portal_title, '自定义 门户 标题');
  assert.deepEqual(v.successes, ['门户文字已保存，客户端刷新门户页后生效']);
  v.button('全部恢复默认').activate();
  await flush();
  assert.equal(titleInput.value, '');
  assert.equal(v.calls[1].method, 'settings_update');
  assert.equal(v.calls[1].params.portal_title, '');
});

test('normal save includes supported operational settings only', () => {
  const v = render();
  v.button('保存运行参数').attrs.click();
  assert.equal(v.calls[0].method, 'settings_update');
  assert.equal(v.calls[0].params.wan_interval, 15);
  assert.equal(v.calls[0].params.db_max_kib, 2048);
  assert.equal(v.calls[0].params.session_seconds, 3600);
  assert.equal('interface' in v.calls[0].params, false);
});

test('daemon-unavailable disables DB-backed fields but permits system setup', () => {
  const v = render({ daemon_available: false });
  assert.equal(typeof v.view.load, 'function');
  assert.equal(v.extended.handleSave, null);
  assert.equal(v.extended.handleSaveApply, null);
  assert.equal(v.extended.handleReset, null);
  const sw = v.nodes.find(n => n.attrs.role === 'switch');
  assert.equal(sw.disabled, true);
  const daemonInputs = v.nodes.filter(n => (n.tag === 'input' || n.tag === 'textarea') &&
    !(n.id || '').startsWith('odac-net-') && n.attrs.accept !== '.pem,.cer,.crt' && n.attrs.accept !== '.pem,.key');
  assert.ok(daemonInputs.length && daemonInputs.every(n => n.disabled));
  for (const text of ['保存运行参数', '保存门户文字', '全部恢复默认', '下载备份', '恢复']) {
    assert.equal(v.button(text).disabled, true);
    v.button(text).activate();
  }
  assert.equal(v.button('应用网络设置').disabled, false);
  assert.equal(v.button('上传并应用证书').disabled, false);
  assert.equal(v.input('odac-net-interface').disabled, false);
  assert.equal(v.calls.length, 0);
});

test('active config prevents changing controlled interface in UI', () => {
  const v = render({ config_enabled: true });
  assert.equal(v.input('odac-net-interface').disabled, true);
  assert.equal(v.input('odac-net-gateway').disabled, false);
});

test('network save uses dedicated RPC and string values', async () => {
  const v = render();
  v.input('odac-net-portal_https_port').value = '9443';
  const b = v.button('应用网络设置');
  b.attrs.click({ currentTarget: b });
  await flush();
  assert.equal(v.errors.length, 0);
  assert.equal(v.calls[0].method, 'network_update');
  assert.equal(v.calls[0].params.interface, 'br-guest');
  assert.equal(v.calls[0].params.gateway, '192.168.20.1');
  assert.equal(v.calls[0].params.portal_https_port, '9443');
  assert.equal(v.calls[0].params.portal_port, '2080');
  assert.equal(v.calls[0].params.portal_hostname, 'portal.example.com');
  assert.equal(v.calls[0].params.upstream, '');
  assert.equal(b.disabled, false);
});

test('network save reports success only after the job completes', async () => {
  let finish;
  const v = render({}, () => new Promise(resolve => { finish = resolve; }));
  const b = v.button('应用网络设置');
  b.activate();
  await flush();
  assert.equal(b.disabled, true);
  assert.equal(v.successes.length, 0);
  finish({});
  await flush();
  assert.deepEqual(v.successes, ['网络设置已保存']);
  assert.equal(b.disabled, false);
});

test('failed transaction never reports a successful save', async () => {
  const v = render({}, async () => { throw { code: 'APPLY', message: 'Failed; rolled back' }; });
  const b = v.button('应用网络设置');
  b.activate();
  await flush();
  assert.equal(v.errors[0].code, 'APPLY');
  assert.equal(v.successes.length, 0);
  assert.equal(b.disabled, false);
});

for (const port of ['443', '2050', '8443.5', '65536', '']) test('network save rejects port ' + JSON.stringify(port), () => {
  const v = render();
  v.input('odac-net-portal_https_port').value = port;
  v.button('应用网络设置').attrs.click({ currentTarget: v.button('应用网络设置') });
  assert.equal(v.calls.length, 0);
  assert.equal(v.errors[0].code, 'INVALID');
});

test('TLS upload sends files through cgi-io and no key content in RPC', async () => {
  const v = render();
  const fileInputs = v.nodes.filter(n => n.type === 'file');
  fileInputs[0].files = [{ name: 'cert.pem', size: 1000 }];
  fileInputs[1].files = [{ name: 'key.pem', size: 1000 }];
  const b = v.button('上传并应用证书');
  b.attrs.click({ currentTarget: b });
  await flush();
  assert.deepEqual(v.uploads.map(x => x.target), ['/tmp/odac-upload-cert.pem', '/tmp/odac-upload-key.pem']);
  assert.deepEqual(v.calls, [{ method: 'upload_cert', params: {} }]);
  assert.equal(b.disabled, false);
});

test('all LuCI views parse cleanly, render, and never pass raw boolean false to disabled', () => {
  const payloads = {
    dashboard: [{ data: { wan: { state: 'ONLINE', forwarding: true }, devices_online: 1, devices_authorized: 2, registrations_pending: 1, users: 3, whitelist: 1, blacklist: 0, upload_kbps: 100, download_kbps: 200, recent_events: [] } }, { data: [] }],
    registrations: { data: [{ id: 1, username: 'alice', created_at: 1700000000, mac: '00:11:22:33:44:55', ipv4: '192.168.30.10', hostname: 'phone' }] },
    accounts: [{ data: [{ id: 1, username: 'alice', status: 'ACTIVE', device_count: 1, max_devices: 3, last_login: 1700000000, expires_at: null, upload_kbps: 0, download_kbps: null }] }, { data: [] }],
    devices: { data: [{ mac: '00:11:22:33:44:55', ipv4: '192.168.30.10', hostname: 'phone', alias: null, username: 'alice', online: true, auth_state: 'Authenticated', policy: 'NONE', access_type: 'wifi', upload_bytes: 1024, download_bytes: 2048, upload_kbps: null, download_kbps: null, first_seen: 1700000000, last_seen: 1700000000 }] },
    bandwidth: [{ data: { upload_kbps: 0, download_kbps: 0 } }, { data: [] }, { data: [] }],
    wan: { data: { state: 'ONLINE', forwarding: true, upstream: '10.80.80.249', checked_at: 1700000000, last_success: 1700000000, script_running: true, retry: 0 } }
  };
  for (const [name, payload] of Object.entries(payloads)) {
    const viewSrc = fs.readFileSync(path.join(resDir, 'view/device-access', name + '.js'), 'utf8');
    assert.equal(/['"]disabled['"]\s*:\s*false/.test(viewSrc), false, name + '.js must never pass disabled: false');
    const dom = makeDom();
    const C = Object.assign({}, loadCommon(dom), { confirm: () => {}, notify: () => {}, ok: () => {} });
    let ext;
    const View = new Function('view', 'ui', 'fs', 'C', 'E', 'L', '_', 'poll', 'window', 'location', 'document', viewSrc)(
      { extend: p => { ext = p; function V() {} V.prototype = p; return V; } },
      { showModal: () => {}, hideModal: () => {} }, {}, C, dom.E,
      { url: (...a) => '/cgi-bin/luci/' + a.join('/'), bind: (f, ctx) => f.bind(ctx) },
      x => x, { add: () => {} }, { setTimeout: () => {} }, {}, dom.doc
    );
    const inst = new View();
    assert.equal(typeof inst.load, 'function', name + ' has load');
    assert.equal(ext.handleSave, null, name + ' handleSave is null');
    const root = inst.render(payload);
    assert.ok(root && root.classList.contains('odac-page'), name + ' renders inside C.page');
    assert.equal(dom.nodes.some(n => 'disabled' in n.attrs && n.attrs.disabled === false), false, name + ' never sets boolean false disabled attr');
  }
});

test('devices view keeps last known name, ip and offline status for offline records', () => {
  const dom = makeDom();
  const C = Object.assign({}, loadCommon(dom), { confirm: () => {}, notify: () => {}, ok: () => {} });
  const devSrc = fs.readFileSync(path.join(resDir, 'view/device-access/devices.js'), 'utf8');
  let ext;
  const View = new Function('view', 'ui', 'fs', 'C', 'E', 'L', '_', 'poll', 'window', 'location', 'document', devSrc)(
    { extend: p => { ext = p; function V() {} V.prototype = p; return V; } },
    { showModal: () => {}, hideModal: () => {} }, {}, C, dom.E,
    { url: (...a) => '/cgi-bin/luci/' + a.join('/'), bind: (f, ctx) => f.bind(ctx) },
    x => x, { add: () => {} }, { setTimeout: () => {} }, {}, dom.doc
  );
  const root = new View().render({ data: [
    { mac: '02:00:00:00:00:22', ipv4: '192.168.30.50', hostname: 'Pixel-8', alias: '', username: null, online: false, auth_state: null, policy: 'NONE', access_type: 'wifi', ssid: 'DormWiFi', upload_bytes: 1234, download_bytes: 5678, upload_kbps: null, download_kbps: null, first_seen: 1700000000, last_seen: 1700000100 }
  ] });
  const text = root.textContent;
  assert.ok(text.includes('Pixel-8'), 'offline device renders preserved hostname');
  assert.ok(text.includes('192.168.30.50'), 'offline device renders preserved IPv4');
  assert.ok(text.includes('离线'), 'offline device renders offline badge');
  const sel = dom.nodes.find(n => n.tag === 'select');
  sel.value = 'offline';
  sel.dispatchEvent({ type: 'change' });
  assert.ok(dom.nodes.some(n => n.tag === 'td' && n.textContent.includes('Pixel-8')));
});

test('switch CSS hardens against theme overrides and CSS link is cache-busted', () => {
  const cssSrc = fs.readFileSync(path.join(resDir, 'odac/odac.css'), 'utf8');
  assert.ok(cssSrc.includes('.odac-page .odac-switch input[type=checkbox]'));
  assert.ok(cssSrc.includes('position:absolute!important') && cssSrc.includes('opacity:0!important'));
  assert.ok(cssSrc.includes('width:100%!important') && cssSrc.includes('height:100%!important'));
  assert.ok(cssSrc.includes('.odac-tab-pane[hidden]{display:none!important}'));
  const dom = makeDom();
  const realC = loadCommon(dom);
  realC.page([]);
  const link = dom.doc.getElementById('odac-css');
  assert.ok(link && /\?v=/.test(link.attrs.href), 'odac.css includes cache-busting query string');
});

test('textarea controls use cbi-input-textarea and dark-theme CSS tokens', () => {
  const v = render();
  const textareas = v.nodes.filter(n => n.tag === 'textarea');
  assert.equal(textareas.length, 2);
  for (const ta of textareas) assert.equal(ta.attrs.class, 'cbi-input-textarea');
  const inputs = v.nodes.filter(n => n.tag === 'input' && n.type === 'text');
  assert.ok(inputs.length > 0 && inputs.every(n => n.attrs.class === 'cbi-input-text'));
  const cssSrc = fs.readFileSync(path.join(resDir, 'odac/odac.css'), 'utf8');
  for (const needle of [
    '.odac-field textarea',
    '.odac-field textarea::placeholder',
    'data-darkmode=true',
    'data-argon-mode=dark',
    'forced-colors:active',
    'color-scheme:dark'
  ]) assert.ok(cssSrc.includes(needle), 'odac.css missing ' + needle);
});

test('accounts view enforces 2-admin limit in UI and submits is_admin updates', () => {
  const dom = makeDom();
  const calls = [];
  const C = Object.assign({}, loadCommon(dom), {
    confirm: (_t, _b, _l, _d, fn) => fn && fn(),
    notify: () => {},
    ok: () => {},
    act: (m, p) => { calls.push({ method: m, params: p }); }
  });
  const accSrc = fs.readFileSync(path.join(resDir, 'view/device-access/accounts.js'), 'utf8');
  let ext, modalBody;
  const View = new Function('view', 'ui', 'fs', 'C', 'E', 'L', '_', 'poll', 'window', 'location', 'document', accSrc)(
    { extend: p => { ext = p; function V() {} V.prototype = p; return V; } },
    { showModal: (_t, body) => { modalBody = body; }, hideModal: () => {} }, {}, C, dom.E,
    { url: (...a) => '/cgi-bin/luci/' + a.join('/'), bind: (f, ctx) => f.bind(ctx) },
    x => x, { add: () => {} }, { setTimeout: () => {} }, {}, dom.doc
  );
  const root = new View().render([
    { data: [
      { id: 1, username: 'admin1', status: 'ACTIVE', is_admin: 1, device_count: 1, max_devices: 3 },
      { id: 2, username: 'admin2', status: 'ACTIVE', is_admin: 1, device_count: 0, max_devices: 3 },
      { id: 3, username: 'user3', status: 'ACTIVE', is_admin: 0, device_count: 0, max_devices: 3 }
    ] },
    { data: [] }
  ]);
  assert.ok(root.textContent.includes('2 / 2'), 'renders 2 / 2 admin stat');
  /* Open edit modal for user3 when 2 admins already exist: checkbox must be disabled. */
  const editBtns = dom.nodes.filter(n => n.tag === 'button' && n.textContent === '编辑');
  assert.equal(editBtns.length, 3);
  editBtns[2].activate();
  const checkboxes = dom.nodes.filter(n => n.tag === 'input' && n.type === 'checkbox');
  assert.equal(checkboxes[checkboxes.length - 1].disabled, true, '3rd account admin checkbox is disabled when 2 admins exist');
  /* Open detail modal for admin1 and demote from admin. */
  const manageBtns = dom.nodes.filter(n => n.tag === 'button' && n.textContent === '管理');
  manageBtns[0].activate();
  const unsetBtn = dom.nodes.find(n => n.tag === 'button' && n.textContent === '取消管理员');
  assert.ok(unsetBtn, 'admin account has 取消管理员 action');
  unsetBtn.activate();
  assert.deepEqual(calls[0], { method: 'user_update', params: { id: 1, action: 'update', is_admin: 0 } });
});
