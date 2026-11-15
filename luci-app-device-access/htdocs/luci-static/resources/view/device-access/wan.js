'use strict';
'require view';
'require ui';
'require odac.common as C';

'require poll';

return view.extend({
	load: function() { return C.load('wan'); },
	box: null,
	draw: function(r) {
		var b = this.box; while (b.firstChild) b.removeChild(b.firstChild);
		if (r.error) { b.appendChild(C.errorBox(r.error, _('WAN 状态'))); return; }
		var w = r.data || {};
		var stateTone = w.state === 'ONLINE' ? 'ok' : (w.state === 'AUTH_REQUIRED' ? 'bad' : (w.state ? 'warn' : 'muted'));
		var fwdTone = w.forwarding == null ? 'muted' : (w.forwarding ? 'ok' : 'bad');
		function row(k, v) { return [ C.el('dt', {}, k), C.el('dd', {}, v) ]; }
		var fw = w.forwarding == null ? '—' : (w.forwarding ? C.el('span', { 'class': 'odac-badge odac-ok' }, _('已放行（已授权设备）')) : C.el('span', { 'class': 'odac-badge odac-bad' }, _('已暂停')));
		b.appendChild(C.el('div', { 'class': 'odac-stats' }, [
			C.stat(_('WAN 认证状态'), C.badge(w.state || 'UNKNOWN'), { tone: stateTone }),
			C.stat(_('下游转发'), w.forwarding == null ? '—' : (w.forwarding ? _('已放行') : _('已暂停')), {
				tone: fwdTone,
				hint: w.forwarding == null ? null : (w.forwarding ? _('已授权设备可访问外网') : _('未认证期已阻断转发'))
			}),
			C.stat(_('自动登录脚本'), w.script_running == null ? '—' : (w.script_running ? _('运行中') : _('未检测到')), {
				tone: w.script_running ? 'info' : 'muted',
				hint: _('仅进程诊断，不代表已认证')
			}),
			C.stat(_('最近检测'), C.fmtTime(w.checked_at), {
				tone: 'muted',
				hint: w.retry == null ? null : (_('自动重试：') + String(w.retry))
			})
		]));
		b.appendChild(C.card(_('状态与诊断详情'), C.el('dl', { 'class': 'odac-dl' }, [].concat(
			row(_('WAN 认证状态'), C.badge(w.state || 'UNKNOWN')),
			row(_('下游转发'), fw),
			row(_('上游认证地址'), w.upstream),
			row(_('最近检测'), C.fmtTime(w.checked_at)),
			row(_('最近成功'), C.fmtTime(w.last_success)),
			row(_('最近失败'), C.fmtTime(w.last_failure)),
			row(_('自动登录脚本'), w.script_running == null ? '—' : (w.script_running ? _('进程运行中（仅诊断，不代表已认证）') : _('未检测到进程'))),
			row(_('自动重试'), w.retry == null ? '—' : String(w.retry)),
			row(_('最近错误'), w.error)
		)), {
			tools: C.el('span', { 'class': 'odac-muted' }, _('每 15 秒自动刷新'))
		}));
	},
	render: function(r) {
		var self = this;
		this.box = C.el('div', { 'style': 'display:flex;flex-direction:column;gap:16px', 'aria-live': 'polite' });
		this.draw(r);
		var refresh = function() { return C.load('wan').then(L.bind(self.draw, self)); };
		poll.add(refresh, 15);
		return C.page([
			C.header(_('上游认证'), _('只读适配器：上游认证由管理员自己的脚本负责，ODAC 只读取脚本写入的状态文件，不显示上游密码、Cookie 或 Token。'),
				C.button(_('立即刷新'), '', refresh)),
			this.box,
			C.el('div', { 'class': 'alert-message notice odac-note', 'role': 'note' }, [
				C.el('strong', {}, _('说明：')),
				_('上游认证失效时，普通下游设备的 WAN 转发会被暂停；路由器自身仍可访问上游门户以完成自动登录。管理员脚本每次尝试后应立即写入状态（'),
				C.el('span', { 'class': 'odac-mono' }, '/usr/libexec/odac-wan-state <状态>'),
				_('），以缩短失效到生效之间的窗口；期间个别请求仍可能收到上游重定向。')
			])
		]);
	},
	handleSave: null, handleSaveApply: null, handleReset: null
});
