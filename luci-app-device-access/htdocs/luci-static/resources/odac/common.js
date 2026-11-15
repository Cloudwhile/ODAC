'use strict';
'require baseclass';
'require rpc';
'require ui';

/*
 * Shared helpers for ODAC LuCI views.
 * Every backend call goes through rpcd object "odac"; each method takes one
 * argument "params" (object) and returns {ok:true,data} or
 * {ok:false,error:{code,message}}. Backend values are always inserted as text
 * nodes (txt()), never as HTML.
 */

var METHODS = [ 'overview', 'users', 'registrations', 'devices', 'wan', 'audit', 'settings',
	'user_update', 'approve', 'reject', 'device_update', 'disconnect', 'settings_update',
	'backup', 'restore', 'network_update', 'upload_cert', 'network_job_status' ];

var raw = {};
METHODS.forEach(function(m) {
	raw[m] = rpc.declare({ object: 'odac', method: m, params: [ 'params' ] });
});

function OdacError(code, message) {
	this.code = code || 'UNKNOWN';
	this.message = message || _('后端未返回错误信息');
}
OdacError.prototype = Object.create(Error.prototype);

function unwrap(res) {
	if (res && res.ok === true) return res.data;
	if (res && res.ok === false && res.error)
		throw new OdacError(res.error.code, res.error.message);
	throw new OdacError('BAD_RESPONSE', _('后端响应格式无效'));
}

function call(method, params) {
	return raw[method](params || {}).then(unwrap, function(err) {
		throw new OdacError('RPC', (err && err.message) ? err.message : String(err));
	});
}

/**
 * Submit a system change once and wait for its final transaction result.
 * Each status RPC is short; transient transport failures never resubmit changes.
 * The UI deadline stops polling only: the server may still be applying/rolling back.
 * @param {string} method network_update or upload_cert
 * @param {Object} params Validated method arguments
 * @returns {Promise<Object>} Settings after successful application
 */
function runJob(method, params) {
	return call(method, params).then(function(start) {
		if (!start || typeof start.job !== 'string' || !/^[0-9a-f]{32}$/.test(start.job))
			throw new OdacError('BAD_RESPONSE', _('后端未返回有效的工作编号；请核对当前设置'));
		var deadline = Date.now() + 600000;
		function poll() {
			if (Date.now() >= deadline)
				return Promise.reject(new OdacError('TIMEOUT', _('等待结果超时；后台可能仍在应用或回滚。请稍后重新加载并核对设置，勿立即重复提交。')));
			return call('network_job_status', { job: start.job }).then(function(status) {
				if (status && status.done === true) return unwrap(status.result);
				if (!status || status.done !== false)
					throw new OdacError('BAD_RESPONSE', _('后台工作状态无效；请核对当前设置'));
				return wait();
			}, function(err) {
				if (err.code !== 'RPC') throw err;
				return wait();
			});
		}
		function wait() {
			return new Promise(function(resolve) { window.setTimeout(resolve, 2000); }).then(poll);
		}
		return poll();
	});
}

/* Safe wrapper for page load: resolves to {data} or {error}. */
function load(method, params) {
	return call(method, params).then(function(d) { return { data: d }; },
		function(e) { return { error: e }; });
}

function txt(v) {
	return document.createTextNode((v === null || v === undefined || v === '') ? '—' : String(v));
}

function el(tag, attrs, children) {
	var n = E(tag, attrs || {});
	(Array.isArray(children) ? children : (children == null ? [] : [ children ])).forEach(function(c) {
		if (c == null || c === false) return;
		n.appendChild((c instanceof Node) ? c : txt(c));
	});
	return n;
}

function fmtTime(ts) {
	if (ts === null || ts === undefined || ts === '' || ts === 0) return '—';
	var d = new Date(typeof ts === 'number' ? ts * 1000 : ts);
	if (isNaN(d.getTime())) return String(ts);
	function p(x) { return (x < 10 ? '0' : '') + x; }
	return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' +
		p(d.getHours()) + ':' + p(d.getMinutes());
}

function fmtBytes(b) {
	if (b === null || b === undefined) return '—';
	var u = [ 'B', 'KiB', 'MiB', 'GiB', 'TiB' ], i = 0;
	b = Number(b);
	while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
	return (i ? b.toFixed(1) : b) + ' ' + u[i];
}

/* kb/s -> label. null = inherit, 0 = unlimited. */
function fmtRate(k, inheritLabel) {
	if (k === null || k === undefined) return inheritLabel || _('继承');
	if (Number(k) === 0) return _('不限速');
	k = Number(k);
	return (k >= 1000 ? (k / 1000).toFixed(k % 1000 ? 1 : 0) + ' Mbps' : k + ' kb/s');
}

var STATUS = {
	ACTIVE: [ '正常', 'ok' ], PENDING: [ '待审批', 'warn' ], REJECTED: [ '已拒绝', 'muted' ],
	DISABLED: [ '已暂停', 'muted' ], BANNED: [ '已封禁', 'bad' ], ADMIN: [ '管理员', 'info' ],
	ONLINE: [ '在线', 'ok' ], REAUTHENTICATING: [ '重新认证中', 'warn' ],
	AUTH_REQUIRED: [ '需要认证', 'bad' ], OFFLINE: [ '离线', 'bad' ], UNKNOWN: [ '未知', 'muted' ],
	WHITELIST: [ '白名单', 'ok' ], BLACKLIST: [ '黑名单', 'bad' ], NONE: [ '默认', 'muted' ]
};

function badge(v) {
	var s = STATUS[v] || [ v == null ? '—' : String(v), 'muted' ];
	return el('span', { 'class': 'odac-badge odac-' + s[1] }, s[0]);
}

function errorBox(e, what) {
	if (e.code === 'NOT_ENABLED')
		return el('div', { 'class': 'alert-message notice odac-note', 'role': 'status' }, [
			el('strong', {}, _('ODAC 尚未启用。')), ' ',
			_('后端服务 odacd 只在启用后运行，因此暂无数据。请在路由器上运行 '),
			el('code', {}, '/usr/libexec/odac-setup --enable'),
			_('（带预检与失败回滚）。网络与 TLS 参数可先在“系统设置”中修改。')
		]);
	return el('div', { 'class': 'alert-message warning odac-error' }, [
		el('strong', {}, (what ? what + '：' : '') + _('加载失败')), ' ',
		el('code', {}, e.code), ' ', e.message
	]);
}

function notify(e, what) {
	ui.addNotification(null, el('p', {}, [ (what || _('操作失败')) + '：', el('code', {}, e.code), ' ', e.message ]), 'danger');
}

function ok(msg) {
	ui.addTimeLimitedNotification(null, el('p', {}, msg), 4000, 'info');
}

/* Run an admin action, report real backend result, then reload. */
function act(method, params, okMsg, after) {
	return call(method, params).then(function(d) {
		ok(okMsg || _('操作已完成'));
		return after ? after(d) : window.setTimeout(function() { location.reload(); }, 400);
	}, function(e) { notify(e); });
}

function confirmDialog(title, body, label, danger, fn, onCancel) {
	var done = false;
	function cancel() { if (done) return; done = true; ui.hideModal(); if (onCancel) onCancel(); }
	ui.showModal(title, [
		el('div', { 'class': 'odac-modal-body' }, body),
		el('div', { 'class': 'right odac-modal-actions' }, [
			E('button', { 'type': 'button', 'class': 'btn', 'click': cancel }, _('取消')), ' ',
			E('button', { 'type': 'button', 'class': 'btn ' + (danger ? 'cbi-button-negative' : 'cbi-button-positive'),
				'click': function() { done = true; ui.hideModal(); fn(); } }, label)
		])
	]);
}

function uploadFile(path, file, uiFallback) {
	if (typeof FormData !== 'undefined' && typeof fetch === 'function' && typeof L !== 'undefined' && L.env && L.env.cgi_base) {
		var data = new FormData();
		data.append('sessionid', (rpc && typeof rpc.getSessionID === 'function') ? rpc.getSessionID() : (L.env.sessionid || ''));
		data.append('filename', path);
		data.append('filedata', file);
		return fetch(L.env.cgi_base + '/cgi-upload', { method: 'POST', body: data, credentials: 'same-origin' }).then(function(res) {
			return res.json().catch(function() { return null; }).then(function(reply) {
				if (!res.ok || (reply && reply.failure))
					throw new OdacError('UPLOAD', (reply && (reply.message || reply.failure)) || ('HTTP ' + res.status));
				return reply;
			});
		}, function(err) {
			throw new OdacError('UPLOAD', (err && err.message) ? err.message : String(err));
		});
	}
	return (uiFallback || ui).uploadFile(path, file);
}

/*
 * LuCI's E()/dom.attr() calls setAttribute() for every non-null value, so a
 * boolean attribute given as false is still PRESENT ("disabled=false") and
 * the control is disabled. Boolean attributes must be '' (on) or null (off).
 */
function flag(on) { return on ? '' : null; }

/* Card: themed cbi-section with header (title, description, tools), body and footer actions. */
function card(title, children, opts) {
	opts = opts || {};
	var head = (title || opts.tools) ? el('div', { 'class': 'odac-card-head' }, [
		el('div', { 'class': 'odac-card-title' }, [
			title ? el('h3', {}, title) : null,
			opts.count != null ? el('span', { 'class': 'odac-count' }, String(opts.count)) : null
		]),
		opts.tools ? el('div', { 'class': 'odac-card-tools' }, opts.tools) : null
	]) : null;
	return el('div', { 'class': 'cbi-section odac-card' + (opts.cls ? ' ' + opts.cls : ''), 'id': opts.id || null }, [
		head,
		opts.descr ? el('p', { 'class': 'odac-card-descr' }, opts.descr) : null,
		el('div', { 'class': 'odac-card-body' }, children),
		opts.actions ? el('div', { 'class': 'odac-card-foot' }, opts.actions) : null
	]);
}

/* Stat tile. tone: ok | warn | bad | info | muted. href makes it a link. */
function stat(label, value, opts) {
	opts = opts || {};
	var inner = [
		el('div', { 'class': 'odac-stat-label' }, label),
		el('div', { 'class': 'odac-stat-value' }, value),
		opts.hint ? el('div', { 'class': 'odac-stat-hint' }, opts.hint) : null
	];
	return el(opts.href ? 'a' : 'div', { 'class': 'odac-stat odac-tone-' + (opts.tone || 'muted'), 'href': opts.href || null }, inner);
}

function button(label, cls, fn, attrs) {
	var a = Object.assign({ 'type': 'button', 'class': 'btn cbi-button' + (cls ? ' ' + cls : ''), 'click': fn }, attrs || {});
	if ('disabled' in a && !a.disabled && a.disabled !== '') a.disabled = null;
	return E('button', a, label);
}

/* Accessible switch (styled checkbox). */
function toggle(checked, label, onChange, disabled) {
	var id = 'odac-sw-' + (++fieldSeq);
	var input = E('input', { 'id': id, 'type': 'checkbox', 'role': 'switch', 'aria-label': label });
	input.checked = !!checked; input.disabled = !!disabled;
	if (onChange) input.addEventListener('change', function() { onChange(input.checked, input); });
	return { input: input, node: el('label', { 'for': id, 'class': 'odac-switch' + (disabled ? ' is-disabled' : '') }, [ input, el('span', { 'class': 'odac-switch-track', 'aria-hidden': 'true' }), el('span', { 'class': 'odac-switch-label' }, label) ]) };
}

/* Simple tabs; the active tab survives reloads through location.hash. */
function tabs(list) {
	var nav = el('div', { 'class': 'odac-tabs', 'role': 'tablist' }), panes = el('div', { 'class': 'odac-tab-panes' });
	var want = (location.hash || '').replace(/^#/, ''), btns = [];
	if (!list.some(function(t) { return t.id === want; })) want = list[0].id;
	function show(id) {
		list.forEach(function(t, i) {
			var on = t.id === id;
			btns[i].setAttribute('aria-selected', on ? 'true' : 'false');
			btns[i].classList.toggle('is-active', on);
			t.pane.hidden = !on;
		});
		if (typeof history !== 'undefined' && history.replaceState) history.replaceState(null, '', '#' + id);
	}
	list.forEach(function(t) {
		var b = E('button', { 'type': 'button', 'class': 'odac-tab', 'role': 'tab', 'click': function() { show(t.id); } }, t.title);
		btns.push(b); nav.appendChild(b);
		t.pane = el('div', { 'class': 'odac-tab-pane', 'role': 'tabpanel' }, t.content);
		panes.appendChild(t.pane);
	});
	show(want);
	return el('div', { 'class': 'odac-tabset' }, [ nav, panes ]);
}

/* Page root: scopes the stylesheet and keeps every view on one layout. */
function page(children) {
	css();
	return el('div', { 'class': 'odac-page' }, children);
}

/* Rate editor: select inherit / unlimited / custom + Mbps number. */
function rateField(label, value) {
	var mode = (value === null || value === undefined) ? 'inherit' : (Number(value) === 0 ? 'unlimited' : 'custom');
	var num = E('input', { 'type': 'number', 'min': '0.001', 'max': '1000', 'step': 'any', 'class': 'cbi-input-text odac-num',
		'value': mode === 'custom' ? String(Number(value) / 1000) : '', 'aria-label': label + ' Mbps' });
	var sel = E('select', { 'class': 'cbi-input-select', 'aria-label': label }, [
		E('option', { 'value': 'inherit' }, _('继承上级')),
		E('option', { 'value': 'unlimited' }, _('不限速')),
		E('option', { 'value': 'custom' }, _('自定义 (Mbps)'))
	]);
	sel.value = mode;
	function sync() { num.disabled = sel.value !== 'custom'; }
	sel.addEventListener('change', sync); sync();
	return {
		node: el('div', { 'class': 'odac-field' }, [ el('label', {}, label), el('div', { 'class': 'odac-inline' }, [ sel, num ]) ]),
		get: function() {
			if (sel.value === 'inherit') return null;
			if (sel.value === 'unlimited') return 0;
			var m = parseFloat(num.value);
			if (!(m >= 0.001) || m > 1000) throw new OdacError('INVALID', label + _('：请输入 0.001–1000 Mbps'));
			return Math.round(m * 1000);
		}
	};
}

function field(label, input, hint, suffix) {
	var id = input.id || ('odac-f-' + (++fieldSeq));
	input.id = id;
	return el('div', { 'class': 'odac-field' }, [
		el('label', { 'for': id }, label),
		suffix ? el('div', { 'class': 'odac-input-group' }, [ input, el('span', { 'class': 'odac-suffix' }, suffix) ]) : input,
		hint ? el('small', {}, hint) : null
	]);
}
var fieldSeq = 0;

/*
 * Sortable/searchable table. cols: [{key,label,render?(row),sort?(row)}]
 * opts: {rows, empty, filter?(row)->bool, search?(row)->string, onRow?}
 */
function table(cols, rows, opts) {
	opts = opts || {};
	var state = { key: opts.sortKey || null, dir: 1, q: '' };
	var tbody = E('tbody');
	var wrap = el('div', { 'class': 'odac-table-wrap' });
	var thead = E('tr');
	var t = el('table', { 'class': 'table odac-table' }, [ el('thead', {}, thead), tbody ]);

	cols.forEach(function(c) {
		var th = el('th', { 'scope': 'col' }, c.label);
		if (c.key && c.sortable !== false) {
			th.classList.add('odac-sortable');
			th.tabIndex = 0;
			th.setAttribute('aria-sort', 'none');
			var go = function() {
				state.dir = state.key === c.key ? -state.dir : 1;
				state.key = c.key;
				thead.querySelectorAll('th').forEach(function(x) { x.setAttribute('aria-sort', 'none'); });
				th.setAttribute('aria-sort', state.dir > 0 ? 'ascending' : 'descending');
				draw();
			};
			th.addEventListener('click', go);
			th.addEventListener('keydown', function(ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); go(); } });
		}
		thead.appendChild(th);
	});

	function val(r, c) { return c.sort ? c.sort(r) : r[c.key]; }

	function draw() {
		var list = rows.filter(function(r) {
			if (opts.filter && !opts.filter(r)) return false;
			if (!state.q) return true;
			var s = opts.search ? opts.search(r) : cols.map(function(c) { return r[c.key]; }).join(' ');
			return String(s).toLowerCase().indexOf(state.q) >= 0;
		});
		if (state.key) {
			var c = cols.filter(function(x) { return x.key === state.key; })[0];
			list.sort(function(a, b) {
				var x = val(a, c), y = val(b, c);
				if (x == null) return 1; if (y == null) return -1;
				return (x > y ? 1 : x < y ? -1 : 0) * state.dir;
			});
		}
		while (tbody.firstChild) tbody.removeChild(tbody.firstChild);
		if (!list.length) {
			tbody.appendChild(el('tr', {}, el('td', { 'colspan': String(cols.length), 'class': 'odac-empty' },
				rows.length ? _('没有匹配的记录') : (opts.empty || _('暂无数据')))));
		}
		list.forEach(function(r) {
			var tr = E('tr');
			cols.forEach(function(c) {
				var v = c.render ? c.render(r) : r[c.key];
				tr.appendChild(el('td', { 'data-title': c.label }, v));
			});
			tbody.appendChild(tr);
		});
		if (opts.onDraw) opts.onDraw(list);
	}

	wrap.appendChild(t);
	draw();
	return {
		node: wrap,
		redraw: draw,
		setQuery: function(q) { state.q = String(q || '').trim().toLowerCase(); draw(); }
	};
}

function searchBox(placeholder, tbl) {
	var i = E('input', { 'type': 'search', 'class': 'cbi-input-text odac-search', 'placeholder': placeholder, 'aria-label': placeholder });
	i.addEventListener('input', function() { tbl.setQuery(i.value); });
	return i;
}

function css() {
	if (typeof document === 'undefined' || document.getElementById('odac-css')) return;
	var ver = (typeof L !== 'undefined' && L.env && L.env.resource_version) ? String(L.env.resource_version) : '';
	var l = E('link', { 'id': 'odac-css', 'rel': 'stylesheet', 'href': L.resource('odac/odac.css') + '?v=' + encodeURIComponent((ver ? ver + '-' : '') + '20261115-2') });
	document.head.appendChild(l);
}

function header(title, sub, tools) {
	css();
	return el('div', { 'class': 'odac-head' }, [
		el('div', { 'class': 'odac-head-text' }, [ el('h2', {}, title), sub ? el('p', { 'class': 'cbi-section-descr' }, sub) : null ]),
		tools ? el('div', { 'class': 'odac-head-tools' }, tools) : null
	]);
}

function macWarning() {
	return el('div', { 'class': 'alert-message warning odac-note', 'role': 'note' }, [
		el('strong', {}, _('安全提示：')),
		_('MAC 白名单/黑名单只是便捷的准入手段，并不能证明设备身份。MAC 地址可以被伪造；手机等设备默认启用的“随机/私有 MAC”会让同一设备在不同网络或重连后显示为新设备，导致白名单失效或黑名单被绕过。重要设备请改用账号登录。')
	]);
}

return baseclass.extend({
	call: call, runJob: runJob, load: load, txt: txt, el: el, fmtTime: fmtTime, fmtBytes: fmtBytes, fmtRate: fmtRate,
	badge: badge, errorBox: errorBox, notify: notify, ok: ok, act: act, confirm: confirmDialog, uploadFile: uploadFile,
	rateField: rateField, field: field, table: table, searchBox: searchBox, header: header,
	macWarning: macWarning, OdacError: OdacError, STATUS: STATUS,
	flag: flag, card: card, stat: stat, button: button, toggle: toggle, tabs: tabs, page: page
});
