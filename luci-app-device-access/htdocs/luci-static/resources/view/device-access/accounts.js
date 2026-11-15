'use strict';
'require view';
'require ui';
'require odac.common as C';

function editUser(u, adminCount) {
	var maxd = E('input', { 'type': 'number', 'min': '1', 'max': '256', 'class': 'cbi-input-text', 'value': u.max_devices == null ? '' : String(u.max_devices), 'placeholder': _('留空=系统默认') });
	var exp = E('input', { 'type': 'datetime-local', 'class': 'cbi-input-text' });
	if (u.expires_at) { var d = new Date(u.expires_at * 1000); exp.value = new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16); }
	var up = C.rateField(_('上传限速'), u.upload_kbps), dn = C.rateField(_('下载限速'), u.download_kbps);
	var canSetAdmin = !!u.is_admin || (adminCount || 0) < 2;
	var adm = E('input', { 'type': 'checkbox', 'checked': u.is_admin ? 'checked' : null, 'disabled': canSetAdmin ? null : 'disabled' });
	ui.showModal(_('编辑账号：') + u.username, [
		C.el('div', { 'class': 'odac-modal-body' }, [
			C.field(_('管理员权限（单 AP 管理）'), C.el('label', { 'style': 'display:inline-flex;align-items:center;gap:8px;cursor:' + (canSetAdmin ? 'pointer' : 'not-allowed') }, [
				adm,
				C.el('span', {}, _('设为管理员账号（登录后可从认证门户 AP 直接访问管理后台与 SSH）'))
			]), canSetAdmin ? (_('有且仅能设置最多 2 个管理员账号（当前已设置 ') + (adminCount || 0) + _(' / 2 个）')) : _('已达 2 个管理员账号上限，如需将此账号设为管理员，请先取消其他管理员账号。')),
			C.field(_('最大同时在线设备数'), maxd, _('1–256；留空表示恢复系统默认'), _('台')),
			C.field(_('有效期'), exp, _('留空表示永久有效')),
			C.el('div', { 'class': 'odac-form-grid' }, [ up.node, dn.node ]),
			C.el('p', { 'class': 'cbi-section-descr' }, _('限速优先级：设备自定义 > 账号默认 > 系统默认。'))
		]),
		C.el('div', { 'class': 'odac-modal-actions' }, [
			C.button(_('取消'), '', ui.hideModal),
			C.button(_('保存'), 'cbi-button-positive', function() {
				var p, rawMax = maxd.value.trim();
				try {
					var maxVal = null;
					if (rawMax !== '') {
						if (!/^\d+$/.test(rawMax)) throw new C.OdacError('INVALID', _('最大同时在线设备数必须为 1–256 的整数'));
						maxVal = parseInt(rawMax, 10);
						if (maxVal < 1 || maxVal > 256) throw new C.OdacError('INVALID', _('最大同时在线设备数范围：1–256'));
					}
					p = { id: u.id, action: 'update', max_devices: maxVal,
						is_admin: adm.checked ? 1 : 0,
						expires_at: exp.value ? Math.floor(new Date(exp.value).getTime() / 1000) : null,
						upload_kbps: up.get(), download_kbps: dn.get() };
				} catch (e) { return C.notify(e, _('输入无效')); }
				ui.hideModal(); C.act('user_update', p, _('账号已更新'));
			})
		])
	]);
}

function resetPw(u) {
	var a = E('input', { 'type': 'password', 'class': 'cbi-input-text', 'autocomplete': 'new-password', 'minlength': '6' });
	var b = E('input', { 'type': 'password', 'class': 'cbi-input-text', 'autocomplete': 'new-password' });
	ui.showModal(_('重置密码：') + u.username, [
		C.el('div', { 'class': 'odac-modal-body' }, [
			C.field(_('新密码（至少 6 位）'), a),
			C.field(_('确认新密码'), b),
			C.el('p', { 'class': 'cbi-section-descr' }, _('重置后该账号所有在线设备会被断开，用户需用新密码重新登录。'))
		]),
		C.el('div', { 'class': 'odac-modal-actions' }, [
			C.button(_('取消'), '', ui.hideModal),
			C.button(_('重置密码'), 'cbi-button-negative', function() {
				if (a.value.length < 6) return C.notify(new C.OdacError('INVALID', _('密码至少 6 位')));
				if (a.value !== b.value) return C.notify(new C.OdacError('INVALID', _('两次输入不一致')));
				ui.hideModal(); C.act('user_update', { id: u.id, action: 'reset_password', password: a.value }, _('密码已重置'));
			})
		])
	]);
}

function uact(u, action, msg, danger, text) {
	return function() {
		C.confirm(msg + '：' + u.username, text || _('确认执行此操作？'), msg, danger, function() {
			C.act('user_update', { id: u.id, action: action }, msg + _(' 已完成'));
		});
	};
}

function detail(u, devs, adminCount) {
	var mine = devs.filter(function(d) { return d.username === u.username; });
	var acts = [];
	if (u.status === 'PENDING') {
		acts.push(C.button(_('批准'), 'cbi-button-positive', function() { ui.hideModal(); C.act('approve', { ids: [ u.id ] }, _('已批准')); }));
		acts.push(C.button(_('拒绝'), 'cbi-button-negative', uact(u, 'reject', _('拒绝'), true)));
	} else {
		acts.push(C.button(_('编辑'), 'cbi-button-edit', function() { editUser(u, adminCount); }));
		if (u.is_admin) {
			acts.push(C.button(_('取消管理员'), '', function() {
				C.confirm(_('取消管理员：') + u.username, _('取消后该账号在门户登录后将不再拥有访问路由器后台与 SSH 的管理权限。'), _('取消管理员'), true, function() {
					C.act('user_update', { id: u.id, action: 'update', is_admin: 0 }, _('已取消管理员权限'));
				});
			}));
		} else {
			acts.push(C.button(_('设为管理员'), 'cbi-button-action', function() {
				C.confirm(_('设为管理员：') + u.username, _('设为管理员后，该账号在认证门户登录成功时可从门户 AP 直接访问路由器后台（LuCI）与 SSH（最多可设 2 个管理员账号）。'), _('设为管理员'), false, function() {
					C.act('user_update', { id: u.id, action: 'update', is_admin: 1 }, _('已设为管理员账号'));
				});
			}, (adminCount || 0) >= 2));
		}
		acts.push(C.button(_('重置密码'), '', function() { resetPw(u); }));
		if (u.status === 'ACTIVE') acts.push(C.button(_('暂停'), '', uact(u, 'disable', _('暂停'), true, _('暂停后该账号无法登录，并断开其所有在线设备。可随时恢复。'))));
		if (u.status === 'DISABLED') acts.push(C.button(_('恢复'), 'cbi-button-positive', uact(u, 'enable', _('恢复'))));
		if (u.status === 'BANNED') acts.push(C.button(_('解除封禁'), 'cbi-button-positive', uact(u, 'unban', _('解除封禁'))));
		else acts.push(C.button(_('封禁'), 'cbi-button-negative', uact(u, 'ban', _('封禁'), true, _('封禁会立即撤销该账号授予的全部设备会话，并阻止重新登录。'))));
		acts.push(C.button(_('断开全部设备'), '', uact(u, 'disconnect', _('断开全部设备'), true)));
	}
	acts.push(C.button(_('删除账号'), 'cbi-button-remove', uact(u, 'delete', _('删除账号'), true, _('删除不可撤销：账号与其设备绑定会被移除，在线会话立即断开。如需保留记录请改用“暂停”。'))));
	ui.showModal(_('账号详情：') + u.username, [
		C.el('div', { 'class': 'odac-modal-body' }, [
			C.el('dl', { 'class': 'odac-dl' }, [
				C.el('dt', {}, _('角色')), C.el('dd', {}, u.is_admin ? C.badge('ADMIN') : _('普通账号')),
				C.el('dt', {}, _('状态')), C.el('dd', {}, C.badge(u.status)),
				C.el('dt', {}, _('注册时间')), C.el('dd', {}, C.fmtTime(u.created_at)),
				C.el('dt', {}, _('最后登录')), C.el('dd', {}, C.fmtTime(u.last_login)),
				C.el('dt', {}, _('有效期')), C.el('dd', {}, u.expires_at ? C.fmtTime(u.expires_at) : _('永久')),
				C.el('dt', {}, _('最大设备')), C.el('dd', {}, u.max_devices == null ? _('系统默认') : String(u.max_devices)),
				C.el('dt', {}, _('默认限速 上/下')), C.el('dd', {}, C.fmtRate(u.upload_kbps) + ' / ' + C.fmtRate(u.download_kbps))
			]),
			C.el('h4', { 'style': 'margin:16px 0 8px' }, _('关联设备') + ' (' + mine.length + ')'),
			C.table([
				{ key: 'mac', label: 'MAC', render: function(d) { return C.el('span', { 'class': 'odac-mono' }, d.mac); } },
				{ key: 'hostname', label: _('名称'), render: function(d) { return d.alias || d.hostname; } },
				{ key: 'online', label: _('在线'), render: function(d) { return C.el('span', { 'class': 'odac-badge ' + (d.online ? 'odac-ok' : 'odac-muted') }, d.online ? _('在线') : _('离线')); } }
			], mine, { empty: _('无关联设备') }).node,
			C.el('h4', { 'style': 'margin:16px 0 8px' }, _('账号操作')),
			C.el('div', { 'class': 'odac-actions' }, acts)
		]),
		C.el('div', { 'class': 'odac-modal-actions' }, C.button(_('关闭'), '', ui.hideModal))
	]);
}

return view.extend({
	load: function() { return Promise.all([ C.load('users'), C.load('devices') ]); },
	render: function(r) {
		var body = [ C.header(_('账号管理'), _('管理用户状态、单 AP 管理员权限（最多 2 个）、并发设备上限、有效期与账号默认限速。')) ];
		if (r[0].error) return C.page(body.concat([ C.errorBox(r[0].error, _('账号列表')) ]));
		var users = Array.isArray(r[0].data) ? r[0].data : [], devs = (r[1].data && Array.isArray(r[1].data)) ? r[1].data : [];
		var cnt = { ACTIVE: 0, PENDING: 0, DISABLED: 0, BANNED: 0 }, adminCount = 0;
		users.forEach(function(u) {
			if (cnt[u.status] != null) cnt[u.status]++;
			if (u.is_admin) adminCount++;
		});
		body.push(C.el('div', { 'class': 'odac-stats' }, [
			C.stat(_('全部账号'), users.length, { tone: 'info' }),
			C.stat(_('管理员账号'), adminCount + ' / 2', { tone: adminCount > 0 ? 'info' : 'muted', hint: _('单 AP 后台与 SSH 管理权限') }),
			C.stat(_('正常可用'), cnt.ACTIVE, { tone: cnt.ACTIVE > 0 ? 'ok' : 'muted' }),
			C.stat(_('待审核'), cnt.PENDING, {
				tone: cnt.PENDING > 0 ? 'warn' : 'muted',
				hint: cnt.PENDING > 0 ? _('点击打开注册审批') : _('暂无待审'),
				href: cnt.PENDING > 0 ? L.url('admin', 'services', 'device-access', 'registrations') : null
			}),
			C.stat(_('暂停 / 封禁'), cnt.DISABLED + cnt.BANNED, {
				tone: (cnt.DISABLED + cnt.BANNED) > 0 ? 'bad' : 'muted',
				hint: cnt.DISABLED + _(' 暂停 · ') + cnt.BANNED + _(' 封禁')
			})
		]));
		var flt = E('select', { 'class': 'cbi-input-select', 'aria-label': _('状态筛选') }, [
			E('option', { value: '' }, _('全部状态')),
			E('option', { value: 'ADMIN' }, _('仅管理员账号'))
		].concat(
			[ 'PENDING', 'ACTIVE', 'DISABLED', 'BANNED', 'REJECTED' ].map(function(s) { return E('option', { value: s }, C.STATUS[s][0]); })));
		var shown = C.el('span', { 'class': 'odac-muted' });
		var t = C.table([
			{ key: 'username', label: _('用户名'), render: function(u) {
				return C.el('div', { 'style': 'display:flex;align-items:center;gap:6px;flex-wrap:wrap' }, [
					C.el('span', {}, u.username),
					u.is_admin ? C.badge('ADMIN') : null
				]);
			} },
			{ key: 'status', label: _('状态'), render: function(u) { return C.badge(u.status); } },
			{ key: 'device_count', label: _('设备数'), render: function(u) { return (u.device_count == null ? '—' : u.device_count) + ' / ' + (u.max_devices == null ? _('默认') : u.max_devices); } },
			{ key: 'last_login', label: _('最后登录'), render: function(u) { return C.fmtTime(u.last_login); } },
			{ key: 'expires_at', label: _('有效期'), render: function(u) { return u.expires_at ? C.fmtTime(u.expires_at) : _('永久'); } },
			{ key: 'upload_kbps', label: _('限速 上/下'), render: function(u) { return C.fmtRate(u.upload_kbps) + ' / ' + C.fmtRate(u.download_kbps); } },
			{ key: null, label: _('操作'), sortable: false, render: function(u) {
				var a = [ C.button(_('管理'), '', function() { detail(u, devs, adminCount); }) ];
				if (u.status === 'PENDING') {
					a.push(C.button(_('批准'), 'cbi-button-positive', function() { C.act('approve', { ids: [ u.id ] }, _('已批准')); }));
					a.push(C.button(_('拒绝'), 'cbi-button-negative', uact(u, 'reject', _('拒绝'), true)));
				} else {
					a.push(C.button(_('编辑'), 'cbi-button-edit', function() { editUser(u, adminCount); }));
					if (u.status === 'ACTIVE') a.push(C.button(_('暂停'), '', uact(u, 'disable', _('暂停'), true, _('暂停后该账号无法登录，并断开其所有在线设备。可随时恢复。'))));
					else if (u.status === 'DISABLED') a.push(C.button(_('恢复'), 'cbi-button-positive', uact(u, 'enable', _('恢复'))));
					else if (u.status === 'BANNED') a.push(C.button(_('解除封禁'), 'cbi-button-positive', uact(u, 'unban', _('解除封禁'))));
				}
				return C.el('div', { 'class': 'odac-actions' }, a);
			} }
		], users, {
			sortKey: 'username',
			empty: _('暂无注册账号'),
			filter: function(u) {
				if (!flt.value) return true;
				if (flt.value === 'ADMIN') return !!u.is_admin;
				return u.status === flt.value;
			},
			search: function(u) { return u.username; },
			onDraw: function(list) { shown.textContent = list.length === users.length ? '' : (_('显示 ') + list.length + ' / ' + users.length); }
		});
		flt.addEventListener('change', t.redraw);
		body.push(C.card(_('账号列表'), [
			C.el('div', { 'class': 'odac-toolbar' }, [ C.searchBox(_('搜索用户名'), t), flt, shown ]),
			t.node
		], {
			count: users.length,
			descr: _('点击行内“管理”可查看关联设备、重置密码、封禁、断开全部在线设备或删除账号。')
		}));
		if (r[1].error) body.push(C.errorBox(r[1].error, _('设备列表（账号详情中的关联设备不可用）')));
		return C.page(body);
	},
	handleSave: null, handleSaveApply: null, handleReset: null
});
