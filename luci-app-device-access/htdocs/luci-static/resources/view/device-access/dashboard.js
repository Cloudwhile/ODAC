'use strict';
'require view';
'require ui';
'require odac.common as C';

return view.extend({
	load: function() { return Promise.all([ C.load('overview'), C.load('audit', { limit: 10 }) ]); },
	render: function(r) {
		var ov = r[0], au = r[1];
		var body = [ C.header(_('设备准入控制 · 总览'), _('数据实时取自 odacd 后端；未知值显示为 —。'),
			C.button(_('刷新'), '', function() { location.reload(); })) ];
		if (ov.error && ov.error.code === 'NOT_ENABLED') return C.page(body.concat([ C.errorBox(ov.error) ]));
		var cols = [];
		if (ov.error) body.push(C.errorBox(ov.error, _('总览')));
		else {
			var d = ov.data || {}, w = d.wan || {};
			var wanTone = w.state === 'ONLINE' ? 'ok' : (w.state === 'AUTH_REQUIRED' ? 'bad' : (w.state ? 'warn' : 'muted'));
			var pendTone = d.registrations_pending > 0 ? 'warn' : 'ok';
			body.push(C.el('div', { 'class': 'odac-stats' }, [
				C.stat(_('WAN 认证'), C.badge(w.state || 'UNKNOWN'), {
					tone: wanTone,
					hint: w.forwarding == null ? null : (w.forwarding ? _('下游转发已放行') : _('下游转发已暂停')),
					href: L.url('admin', 'services', 'device-access', 'wan')
				}),
				C.stat(_('在线设备'), d.devices_online, {
					tone: d.devices_online > 0 ? 'ok' : 'muted',
					href: L.url('admin', 'services', 'device-access', 'devices')
				}),
				C.stat(_('已授权设备'), d.devices_authorized, {
					tone: 'info',
					href: L.url('admin', 'services', 'device-access', 'devices')
				}),
				C.stat(_('待审核账号'), d.registrations_pending, {
					tone: pendTone,
					hint: d.registrations_pending > 0 ? _('点击前往审批') : _('暂无待审申请'),
					href: L.url('admin', 'services', 'device-access', 'registrations')
				}),
				C.stat(_('注册用户'), d.users, {
					tone: 'muted',
					href: L.url('admin', 'services', 'device-access', 'accounts')
				}),
				C.stat(_('白 / 黑名单'), (d.whitelist == null ? '—' : d.whitelist) + ' / ' + (d.blacklist == null ? '—' : d.blacklist), {
					tone: d.blacklist > 0 ? 'warn' : 'muted',
					hint: _('免登录 / 拒绝策略'),
					href: L.url('admin', 'services', 'device-access', 'devices')
				}),
				C.stat(_('当前上传'), d.upload_kbps == null ? '—' : C.fmtRate(d.upload_kbps), {
					tone: 'info',
					href: L.url('admin', 'services', 'device-access', 'bandwidth')
				}),
				C.stat(_('当前下载'), d.download_kbps == null ? '—' : C.fmtRate(d.download_kbps), {
					tone: 'info',
					href: L.url('admin', 'services', 'device-access', 'bandwidth')
				})
			]));
			var ev = Array.isArray(d.recent_events) ? d.recent_events : [];
			cols.push(C.card(_('最近登录事件'), C.table([
				{ key: 'time', label: _('时间'), render: function(x) { return C.fmtTime(x.time); } },
				{ key: 'type', label: _('事件') },
				{ key: 'username', label: _('账号') },
				{ key: 'mac', label: 'MAC', render: function(x) { return C.el('span', { 'class': 'odac-mono' }, x.mac); } }
			], ev, { empty: _('暂无事件') }).node, { count: ev.length, descr: _('来自 odacd 的最近认证会话动态。') }));
		}
		var audits = Array.isArray(au.data) ? au.data : [];
		cols.push(C.card(_('最近管理操作'), au.error ? C.errorBox(au.error, _('审计日志')) : C.table([
			{ key: 'time', label: _('时间'), render: function(x) { return C.fmtTime(x.time); } },
			{ key: 'actor', label: _('操作者') },
			{ key: 'action', label: _('操作') },
			{ key: 'target', label: _('对象') },
			{ key: 'detail', label: _('详情') }
		], audits, { empty: _('暂无操作记录') }).node, { count: au.error ? null : audits.length, descr: _('后台审批、策略调整与配置变更记录。') }));
		body.push(C.el('div', { 'class': 'odac-cols' }, cols));
		return C.page(body);
	},
	handleSave: null, handleSaveApply: null, handleReset: null
});
