'use strict';
'require view';
'require ui';
'require odac.common as C';

function drawer(d) {
	var bg = E('div', { 'class': 'odac-drawer-bg' });
	var alias = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'maxlength': '64', 'value': d.alias || '' });
	var pol = E('select', { 'class': 'cbi-input-select' }, [
		E('option', { value: 'NONE' }, _('默认（需登录）')),
		E('option', { value: 'WHITELIST' }, _('白名单（免登录放行）')),
		E('option', { value: 'BLACKLIST' }, _('黑名单（拒绝）'))
	]);
	pol.value = d.policy || 'NONE';
	var exp = E('input', { 'type': 'datetime-local', 'class': 'cbi-input-text' });
	if (d.expires_at) { var t = new Date(d.expires_at * 1000); exp.value = new Date(t - t.getTimezoneOffset() * 60000).toISOString().slice(0, 16); }
	var up = C.rateField(_('上传限速'), d.upload_kbps), dn = C.rateField(_('下载限速'), d.download_kbps);
	function close() { bg.remove(); dr.remove(); document.removeEventListener('keydown', esc); }
	function esc(e) { if (e.key === 'Escape' && !dr.hidden) close(); }
	function hideDuring(title, body, label, danger, fn) {
		bg.hidden = true; dr.hidden = true;
		C.confirm(title, body, label, danger, function() { close(); fn(); }, function() { bg.hidden = false; dr.hidden = false; });
	}
	function row(k, v) { return [ C.el('dt', {}, k), C.el('dd', {}, v) ]; }
	function mono(v) { return v ? C.el('span', { 'class': 'odac-mono' }, v) : null; }
	var acts = [
		C.button(_('保存策略'), 'cbi-button-positive', function() {
			var p;
			try {
				p = { mac: d.mac, alias: alias.value.trim() || null, policy: pol.value,
					expires_at: exp.value ? Math.floor(new Date(exp.value).getTime() / 1000) : null,
					upload_kbps: up.get(), download_kbps: dn.get() };
			} catch (e) { return C.notify(e, _('输入无效')); }
			var go = function() { close(); C.act('device_update', p, _('设备策略已更新')); };
			if (p.policy === 'BLACKLIST' && d.policy !== 'BLACKLIST')
				hideDuring(_('加入黑名单'), _('该设备将立即被断开，且无论使用哪个账号都无法上网。'), _('加入黑名单'), true, go);
			else go();
		})
	];
	if (d.online) acts.push(C.button(_('强制下线'), 'cbi-button-negative', function() {
		hideDuring(_('强制下线'), _('立即撤销该设备的当前会话？'), _('强制下线'), true, function() {
			C.act('disconnect', { mac: d.mac }, _('已下线'));
		});
	}));
	var dr = C.el('aside', { 'class': 'odac-drawer', 'role': 'dialog', 'aria-modal': 'true', 'aria-label': _('设备详情') }, [
		C.el('div', { 'class': 'odac-toolbar' }, [
			C.el('div', { 'style': 'flex:1;min-width:0' }, [
				C.el('h3', { 'style': 'margin:0 0 4px' }, d.alias || d.hostname || d.mac),
				C.badge(d.policy || 'NONE')
			]),
			C.button(_('关闭'), '', close)
		]),
		C.card(_('设备信息'), C.el('dl', { 'class': 'odac-dl' }, [].concat(
			row('MAC', mono(d.mac)),
			row('IPv4', mono(d.ipv4)),
			row('IPv6', mono(d.ipv6)),
			row(_('主机名'), d.hostname),
			row(_('接入'), [ d.access_type, d.ssid, d.interface ].filter(Boolean).join(' · ') || null),
			row(_('关联账号'), d.username),
			row(_('在线'), d.online == null ? null : C.el('span', { 'class': 'odac-badge ' + (d.online ? 'odac-ok' : 'odac-muted') }, d.online ? _('在线') : _('离线'))),
			row(_('认证状态'), d.auth_state),
			row(_('首次发现'), C.fmtTime(d.first_seen)),
			row(_('最近活动'), C.fmtTime(d.last_seen)),
			row(_('流量 上/下'), C.fmtBytes(d.upload_bytes) + ' / ' + C.fmtBytes(d.download_bytes))
		))),
		C.card(_('访问与限速策略'), [
			C.macWarning(),
			C.el('div', { 'style': 'margin-top:10px' }, [
				C.field(_('备注'), alias),
				C.field(_('访问策略'), pol),
				C.field(_('策略有效期'), exp, _('留空=永久；到期后恢复为默认策略')),
				up.node,
				dn.node,
				C.el('small', { 'class': 'odac-muted' }, _('“继承上级”= 使用关联账号默认，否则系统默认。'))
			])
		], { actions: acts })
	]);
	document.body.appendChild(bg); document.body.appendChild(dr);
	bg.addEventListener('click', close); document.addEventListener('keydown', esc); alias.focus();
}

return view.extend({
	load: function() { return C.load('devices'); },
	render: function(r) {
		var body = [ C.header(_('设备管理'), _('查看接入设备实时状态，管理备注、白/黑名单策略、单设备限速与强制下线。离线超过 24 小时的设备将自动从列表中移除。')) ];
		if (r.error) return C.page(body.concat([ C.errorBox(r.error, _('设备列表')) ]));
		var rows = Array.isArray(r.data) ? r.data : [];
		var onlineCnt = 0, wlCnt = 0, blCnt = 0;
		rows.forEach(function(d) {
			if (d.online) onlineCnt++;
			if (d.policy === 'WHITELIST') wlCnt++;
			else if (d.policy === 'BLACKLIST') blCnt++;
		});
		body.push(C.el('div', { 'class': 'odac-stats' }, [
			C.stat(_('全部设备'), rows.length, { tone: 'info' }),
			C.stat(_('当前在线'), onlineCnt, { tone: onlineCnt > 0 ? 'ok' : 'muted', hint: (rows.length - onlineCnt) + _(' 台离线') }),
			C.stat(_('白名单'), wlCnt, { tone: 'ok', hint: _('免登录放行') }),
			C.stat(_('黑名单'), blCnt, { tone: blCnt > 0 ? 'bad' : 'muted', hint: _('拒绝访问') })
		]));
		body.push(C.macWarning());
		var f = E('select', { 'class': 'cbi-input-select', 'aria-label': _('筛选') }, [
			[ '', _('全部设备') ], [ 'online', _('在线') ], [ 'offline', _('离线') ],
			[ 'WHITELIST', _('白名单') ], [ 'BLACKLIST', _('黑名单') ], [ 'NONE', _('默认策略') ]
		].map(function(o) { return E('option', { value: o[0] }, o[1]); }));
		var shown = C.el('span', { 'class': 'odac-muted' });
		var t = C.table([
			{ key: 'alias', label: _('设备名称'), sort: function(d) { return d.alias || d.hostname || d.mac || ''; }, render: function(d) {
				var name = d.alias || d.hostname || '—';
				var meta = [ d.access_type, d.ssid ].filter(Boolean).join(' · ');
				return C.el('div', {}, [ C.el('div', {}, name), meta ? C.el('small', { 'class': 'odac-muted' }, meta) : null ]);
			} },
			{ key: 'mac', label: 'MAC / IP', render: function(d) {
				return C.el('div', { 'class': 'odac-mono' }, [
					C.el('div', {}, d.mac),
					d.ipv4 ? C.el('div', { 'class': 'odac-muted' }, d.ipv4) : null
				]);
			} },
			{ key: 'username', label: _('账号') },
			{ key: 'online', label: _('状态'), render: function(d) {
				var b = d.online == null ? C.el('span', {}, '—') : C.el('span', { 'class': 'odac-badge ' + (d.online ? 'odac-ok' : 'odac-muted') }, d.online ? _('在线') : _('离线'));
				return C.el('div', {}, [ b, d.auth_state ? C.el('div', { 'class': 'odac-muted', 'style': 'font-size:.82em;margin-top:2px' }, d.auth_state) : null ]);
			} },
			{ key: 'policy', label: _('策略'), render: function(d) { return C.badge(d.policy || 'NONE'); } },
			{ key: 'download_bytes', label: _('流量 上/下'), render: function(d) { return C.fmtBytes(d.upload_bytes) + ' / ' + C.fmtBytes(d.download_bytes); } },
			{ key: 'upload_kbps', label: _('限速 上/下'), render: function(d) { return C.fmtRate(d.upload_kbps) + ' / ' + C.fmtRate(d.download_kbps); } },
			{ key: 'last_seen', label: _('最近活动'), render: function(d) { return C.fmtTime(d.last_seen); } },
			{ key: null, label: _('操作'), sortable: false, render: function(d) {
				var base = { mac: d.mac, alias: d.alias, expires_at: d.expires_at, upload_kbps: d.upload_kbps, download_kbps: d.download_kbps };
				function setp(p, msg) { return function() { C.act('device_update', Object.assign({}, base, { policy: p }), msg); }; }
				return C.el('div', { 'class': 'odac-actions' }, [
					C.button(_('详情'), '', function() { drawer(d); }),
					d.policy === 'WHITELIST' ? C.button(_('移出白名单'), '', setp('NONE', _('已移出白名单'))) :
						(d.policy !== 'BLACKLIST' ? C.button(_('白名单'), 'cbi-button-positive', setp('WHITELIST', _('已加入白名单'))) : null),
					d.policy === 'BLACKLIST' ? C.button(_('移出黑名单'), '', setp('NONE', _('已移出黑名单'))) :
						C.button(_('黑名单'), 'cbi-button-negative', function() {
							C.confirm(_('加入黑名单'), _('设备 ') + d.mac + _(' 将立即被断开且任何账号均无法放行。'), _('加入黑名单'), true, setp('BLACKLIST', _('已加入黑名单')));
						})
				]);
			} }
		], rows, {
			sortKey: 'last_seen',
			empty: _('尚未发现设备'),
			search: function(d) { return [ d.mac, d.ipv4, d.ipv6, d.hostname, d.alias, d.username ].join(' '); },
			filter: function(d) { var v = f.value; if (!v) return true; if (v === 'online') return !!d.online; if (v === 'offline') return d.online === false; return (d.policy || 'NONE') === v; },
			onDraw: function(list) { shown.textContent = list.length === rows.length ? '' : (_('显示 ') + list.length + ' / ' + rows.length); }
		});
		f.addEventListener('change', t.redraw);
		body.push(C.card(_('设备列表'), [
			C.el('div', { 'class': 'odac-toolbar' }, [ C.searchBox(_('搜索 MAC / IP / 名称 / 账号'), t), f, shown ]),
			t.node
		], {
			count: rows.length,
			descr: _('点击任意设备的“详情”按钮可在右侧抽屉查看完整接入信息并编辑限速与策略有效期。')
		}));
		return C.page(body);
	},
	handleSave: null, handleSaveApply: null, handleReset: null
});
