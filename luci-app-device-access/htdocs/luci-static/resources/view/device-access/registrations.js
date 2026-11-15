'use strict';
'require view';
'require ui';
'require odac.common as C';

return view.extend({
	load: function() { return C.load('registrations'); },
	render: function(r) {
		var body = [ C.header(_('注册审批'), _('审批前请核对用户名、申请时间与申请设备。设备名称由系统自动识别，所有审批操作由后端写入审计日志。')) ];
		if (r.error) return C.page(body.concat([ C.errorBox(r.error, _('待审核列表')) ]));
		var rows = Array.isArray(r.data) ? r.data : [], sel = {}, boxes = {}, visible = rows.slice();
		var cnt = C.el('span', { 'class': 'odac-muted' }, _('已选 0 项'));
		var allChk = E('input', { 'type': 'checkbox', 'aria-label': _('全选当前结果') });
		var allWrap = C.el('label', { 'class': 'odac-inline', 'style': 'cursor:pointer;align-items:center' }, [ allChk, _('全选当前结果') ]);
		var bulkBtns = [];
		function ids() { return Object.keys(sel).filter(function(k) { return sel[k]; }).map(function(k) { return isNaN(+k) ? k : +k; }); }
		function upd() {
			var n = Object.keys(sel).filter(function(k) { return sel[k]; }).length;
			cnt.textContent = _('已选 ') + n + _(' 项');
			var visSel = visible.filter(function(x) { return !!sel[x.id]; }).length;
			allChk.disabled = visible.length === 0;
			allChk.checked = visible.length > 0 && visSel === visible.length;
			allChk.indeterminate = visSel > 0 && visSel < visible.length;
			bulkBtns.forEach(function(b) { b.disabled = n === 0; });
			return n;
		}
		allChk.addEventListener('change', function() {
			var on = allChk.checked;
			visible.forEach(function(x) {
				sel[x.id] = on;
				if (boxes[x.id]) boxes[x.id].checked = on;
			});
			upd();
		});
		function bulk(m, label, danger) {
			var btn = C.button(label, danger ? 'cbi-button-negative' : 'cbi-button-positive', function() {
				var l = ids(); if (!l.length) return C.notify(new C.OdacError('NONE', _('请先勾选申请')));
				C.confirm(label, _('将对 ') + l.length + _(' 个申请执行“') + label + _('”。'), label, danger, function() {
					C.act(m, { ids: l }, label + _('：已提交 ') + l.length + _(' 项'));
				});
			});
			bulkBtns.push(btn);
			return btn;
		}
		var t = C.table([
			{ key: null, label: _('选择'), sortable: false, render: function(x) {
				var c = E('input', { 'type': 'checkbox', 'aria-label': _('选择 ') + x.username });
				c.checked = !!sel[x.id];
				boxes[x.id] = c;
				c.addEventListener('change', function() { sel[x.id] = c.checked; upd(); });
				return c;
			} },
			{ key: 'username', label: _('用户名') },
			{ key: 'created_at', label: _('申请时间'), render: function(x) { return C.fmtTime(x.created_at); } },
			{ key: 'mac', label: _('申请设备'), render: function(x) {
				var addr = [ x.mac, x.ipv4 ].filter(Boolean).join(' · ');
				if (!addr && !x.hostname) return '—';
				return C.el('div', {}, [
					addr ? C.el('div', { 'class': 'odac-mono' }, addr) : null,
					x.hostname ? C.el('div', { 'class': 'odac-muted' }, x.hostname) : null
				]);
			} },
			{ key: null, label: _('操作'), sortable: false, render: function(x) {
				return C.el('div', { 'class': 'odac-actions' }, [
					C.button(_('批准'), 'cbi-button-positive', function() { C.act('approve', { ids: [ x.id ] }, _('已批准 ') + x.username); }),
					C.button(_('拒绝'), 'cbi-button-negative', function() {
						C.confirm(_('拒绝申请'), _('拒绝 ') + x.username + _(' 的注册申请？'), _('拒绝'), true, function() {
							C.act('reject', { ids: [ x.id ] }, _('已拒绝'));
						});
					})
				]);
			} }
		], rows, {
			sortKey: 'created_at',
			empty: _('当前没有待审核的注册申请'),
			search: function(x) { return [ x.username, x.mac, x.ipv4, x.hostname ].join(' '); },
			onDraw: function(list) { visible = list; upd(); }
		});
		var approveBtn = bulk('approve', _('批量批准')), rejectBtn = bulk('reject', _('批量拒绝'), true);
		upd();
		body.push(C.card(_('待审核列表'), [
			C.el('div', { 'class': 'odac-toolbar' }, [ C.searchBox(_('搜索用户名 / MAC / IP / 设备名'), t), allWrap, cnt ]),
			t.node
		], {
			count: rows.length,
			tools: [ approveBtn, rejectBtn ],
			descr: rows.length ? _('批准后账号立即可以登录；拒绝后该申请从待审列表移除。') : null
		}));
		return C.page(body);
	},
	handleSave: null, handleSaveApply: null, handleReset: null
});
