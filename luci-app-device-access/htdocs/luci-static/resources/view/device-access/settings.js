'use strict';
'require view';
'require ui';
'require fs';
'require odac.common as C';

/**
 * Validate an integer range.
 * @returns {string|null} error text or null when valid
 */
function validateRange(n, min, max, label) {
	if (isNaN(n) || n < min || n > max)
		return label + _(' 应在 ') + min + '–' + max + _(' 之间');
	return null;
}

function validateTextLength(text, maxLen, label) {
	return text.length > maxLen ? label + _(' 超过 ') + maxLen + _(' 个字符') : null;
}

/* key, label, scale, min, max, hint, unit, group */
var EDIT = [
	[ 'session_seconds', _('默认会话有效期'), 60, 1, 10080, _('登录后会话时长，1 分钟–7 天'), _('分钟'), 'session' ],
	[ 'default_devices', _('新账号默认设备数'), 1, 1, 64, _('账号未单独设置时可同时登录的设备数'), _('台'), 'session' ],
	[ 'max_sessions', _('最大并发认证会话'), 1, 1, 256, null, _('个'), 'session' ],
	[ 'max_users', _('最大注册账号数'), 1, 1, 2000, null, _('个'), 'capacity' ],
	[ 'max_devices', _('最大设备记录数'), 1, 1, 5000, _('数据库中保留的设备记录上限'), _('条'), 'capacity' ],
	[ 'upload_kbps', _('默认上行限速'), 1, 0, 1000000, _('0 表示不限速'), 'kb/s', 'rate' ],
	[ 'download_kbps', _('默认下行限速'), 1, 0, 1000000, _('0 表示不限速'), 'kb/s', 'rate' ],
	[ 'wan_interval', _('WAN 检测周期'), 1, 5, 30, _('范围 5–30 秒'), _('秒'), 'maint' ],
	[ 'max_audit', _('审计日志最大条数'), 1, 10, 10000, _('超出后自动清理最旧记录'), _('条'), 'maint' ],
	[ 'db_max_kib', _('数据库软上限'), 1, 512, 65536, _('范围 512–65536'), 'KiB', 'maint' ]
];
var GROUPS = { session: _('会话'), capacity: _('容量'), rate: _('默认限速'), maint: _('检测与维护') };

/* key, label, max length, textarea, built-in default shown when empty */
var TEXTS = [
	[ 'portal_title', _('门户标题'), 64, false, '网络接入认证' ],
	[ 'portal_subtitle', _('标题下方说明'), 128, false, '登录账号后即可访问互联网' ],
	[ 'portal_register_hint', _('注册表单提示'), 256, true, '每个设备只能注册一个账号，请牢记用户名和密码。' ],
	[ 'portal_footer', _('页脚说明'), 512, true, '本网络仅供授权用户使用。如遇到连接问题，请联系网络管理员。' ]
];

/* System configuration uses a separate RPC with preflight and rollback. */
var NET_EDIT = [
	[ 'interface', _('受控网络接口'), 'text', _('ODAC 已配置 network/zone 对应的独立接口，如 br-odac；ODAC 不会迁移接口或网段') ],
	[ 'gateway', _('门户网关地址'), 'text', _('受控接口现有的静态 IPv4 地址') ],
	[ 'portal_hostname', _('门户主机名（HTTPS）'), 'text', _('必须与证书匹配，并在受控网络内解析到网关') ],
	[ 'portal_https_port', _('门户 HTTPS 端口'), 'number', _('默认 8443；1025–65535，不可用 2050') ],
	[ 'portal_port', _('门户 HTTP 端口（仅跳转）'), 'number', _('默认 2080；1025–65535，不可用 2050') ],
	[ 'upstream', _('上游认证 IPv4 地址'), 'text', _('多个地址以空格分隔，可留空；受控客户端将无法直接访问这些地址') ]
];

/* Must stay within the cgi-io upload allowance; the backup RPC itself is capped at 64 KiB. */
var MAX_RESTORE_BYTES = 8 * 1024 * 1024;

function saveBlob(name, blob) {
	var a = E('a', { 'href': URL.createObjectURL(blob), 'download': name });
	document.body.appendChild(a); a.click(); a.remove();
	URL.revokeObjectURL(a.href);
}

function doBackup() {
	return C.call('backup', {}).then(function(d) {
		if (!d || !d.path) throw new C.OdacError('BAD_RESPONSE', _('后端未返回备份文件路径'));
		return fs.read_direct(d.path, 'blob').then(function(blob) {
			saveBlob('odac-backup-' + new Date((d.created_at || Date.now() / 1000) * 1000).toISOString().slice(0, 10) + '.json', blob);
			C.ok(_('备份已生成并下载（') + (d.size == null ? '?' : d.size) + _(' 字节）'));
		});
	});
}

/* Run an action while the button shows progress; never leaves it stuck disabled. */
function busy(btn, promise) {
	btn.disabled = true; btn.classList.add('spinning');
	return Promise.resolve(promise).then(function(v) { btn.disabled = false; btn.classList.remove('spinning'); return v; },
		function(e) { btn.disabled = false; btn.classList.remove('spinning'); throw e; });
}

return view.extend({
	load: function() { return C.load('settings'); },

	renderStatus: function(s, daemonAvailable) {
		var portalOn = s.portal_enabled !== 0;
		var url = s.portal_hostname ? 'https://' + s.portal_hostname + (s.portal_https_port && s.portal_https_port !== 443 ? ':' + s.portal_https_port : '') + '/' : null;
		this.portalStat = C.stat(_('认证门户'), portalOn ? _('已启用') : _('已停用'),
			{ tone: portalOn ? 'ok' : 'warn', hint: portalOn ? _('设备需登录或在白名单内') : _('除黑名单外全部放行') });
		return C.el('div', { 'class': 'odac-stats' }, [
			C.stat(_('准入服务'), s.enabled ? _('运行中') : _('未启用'), { tone: s.enabled ? 'ok' : 'muted', hint: s.interface ? _('受控接口 ') + s.interface : null }),
			this.portalStat,
			C.stat(_('后端 odacd'), daemonAvailable ? _('可用') : _('不可用'), { tone: daemonAvailable ? 'ok' : 'bad', hint: daemonAvailable ? null : _('运行参数暂不可修改') }),
			C.stat(_('门户地址'), url ? C.el('span', { 'class': 'odac-mono', 'style': 'font-size:.62em' }, url) : '—', { tone: 'info', hint: s.gateway ? _('网关 ') + s.gateway : null })
		]);
	},

	renderPortal: function(s, daemonAvailable) {
		var self = this, portalOn = s.portal_enabled !== 0;
		var descr = C.el('p', {}, ''), sw, actionBtn;
		function syncPortalUI(on) {
			portalOn = on;
			descr.textContent = on ? _('设备需要登录账号或加入白名单才能访问互联网。')
				: _('受控网络内除黑名单设备外的所有设备均可直接上网，新的注册与登录被拒绝。');
			if (sw) {
				sw.input.checked = on;
				var label = sw.node.querySelector('.odac-switch-label');
				if (label) label.textContent = on ? _('认证已启用') : _('认证已停用');
			}
			if (actionBtn) {
				actionBtn.textContent = on ? _('停用认证门户') : _('启用认证门户');
				actionBtn.className = 'btn cbi-button ' + (on ? 'cbi-button-negative' : 'cbi-button-save');
			}
			if (self.portalStat) {
				var v = self.portalStat.querySelector('.odac-stat-value'), h = self.portalStat.querySelector('.odac-stat-hint');
				if (v) v.textContent = on ? _('已启用') : _('已停用');
				if (h) h.textContent = on ? _('设备需登录或在白名单内') : _('除黑名单外全部放行');
				self.portalStat.className = 'odac-stat odac-tone-' + (on ? 'ok' : 'warn');
			}
		}
		function applyPortal(want) {
			function revert() { syncPortalUI(!want); }
			C.confirm(want ? _('启用认证门户') : _('停用认证门户'),
				want ? _('启用后，设备需要登录账号或加入白名单才能访问互联网。是否继续？')
					: _('停用后，受控网络内除黑名单设备外的所有设备都可直接访问互联网，无需登录。是否继续？'),
				want ? _('启用') : _('停用'), !want, function() {
					sw.input.disabled = true;
					sw.node.classList.add('is-disabled');
					busy(actionBtn, C.call('settings_update', { portal_enabled: want ? 1 : 0 })).then(function(d) {
						var on = (d && d.portal_enabled != null) ? (d.portal_enabled !== 0) : want;
						syncPortalUI(on);
						C.ok(on ? _('认证门户已启用') : _('认证门户已停用'));
					}, function(e) {
						revert();
						C.notify(e, _('切换认证门户失败'));
					}).then(function() {
						sw.input.disabled = !daemonAvailable;
						sw.node.classList.toggle('is-disabled', !daemonAvailable);
						actionBtn.disabled = !daemonAvailable;
					});
				}, revert);
		}
		sw = C.toggle(portalOn, portalOn ? _('认证已启用') : _('认证已停用'), function(want) {
			applyPortal(want);
		}, !daemonAvailable);
		actionBtn = C.button(portalOn ? _('停用认证门户') : _('启用认证门户'),
			portalOn ? 'cbi-button-negative' : 'cbi-button-save',
			function() { applyPortal(!portalOn); },
			{ 'disabled': C.flag(!daemonAvailable) });
		syncPortalUI(portalOn);
		return C.card(_('认证门户'), [
			C.el('div', { 'class': 'odac-portal-state' }, [ C.el('div', {}, [ sw.node, descr ]), actionBtn ])
		], { descr: _('只改变准入策略，不改动网络与防火墙。停用期间黑名单与策略过期仍然生效。') });
	},

	renderTexts: function(s, daemonAvailable) {
		var texts = {}, prev = {};
		var preview = C.el('div', { 'class': 'odac-preview', 'aria-label': _('门户预览') }, [
			C.el('div', { 'class': 'odac-preview-bar' }, [ E('i'), E('i'), E('i'), C.el('span', {}, s.portal_hostname || 'portal') ]),
			C.el('div', { 'class': 'odac-preview-body' }, [
				C.el('div', { 'class': 'odac-preview-brand' }, [ C.el('div', { 'class': 'odac-preview-mark' }),
					C.el('div', {}, [ prev.portal_title = C.el('h4', {}, ''), prev.portal_subtitle = C.el('p', { 'class': 'odac-preview-sub' }, '') ]) ]),
				C.el('div', { 'class': 'odac-preview-card' }, [ C.el('div', { 'class': 'odac-preview-input' }), C.el('div', { 'class': 'odac-preview-input' }),
					C.el('div', { 'class': 'odac-preview-btn' }, _('注册')), prev.portal_register_hint = C.el('p', { 'class': 'odac-preview-hint' }, '') ]),
				prev.portal_footer = C.el('p', { 'class': 'odac-preview-foot' }, '')
			])
		]);
		function clean(v) { return v.replace(/[\r\n\t]+/g, ' ').trim(); }
		function sync(k) {
			var f = texts[k][1], v = clean(texts[k][0].value);
			prev[k].textContent = v || f[4];
			prev[k].classList.toggle('is-default', !v);
		}
		var fields = TEXTS.map(function(f) {
			var i = E(f[3] ? 'textarea' : 'input', { 'class': f[3] ? 'cbi-input-textarea' : 'cbi-input-text', 'maxlength': String(f[2]), 'rows': '3', 'placeholder': f[4] });
			if (!f[3]) i.type = 'text';
			i.disabled = !daemonAvailable;
			i.value = s[f[0]] == null ? '' : String(s[f[0]]);
			texts[f[0]] = [ i, f ];
			i.addEventListener('input', function() { sync(f[0]); });
			return C.field(f[1], i, _('最多 ') + f[2] + _(' 个字符；留空使用默认文字'));
		});
		Object.keys(texts).forEach(sync);
		var save = C.button(_('保存门户文字'), 'cbi-button-save', function() {
			var p = {};
			for (var k in texts) {
				var v = clean(texts[k][0].value), f = texts[k][1];
				var err = validateTextLength(v, f[2], f[1]);
				if (err) return C.notify(new C.OdacError('INVALID', err));
				p[k] = v;
			}
			busy(save, C.call('settings_update', p)).then(function(d) {
				d = d || {};
				for (var k in texts) { texts[k][0].value = d[k] == null ? p[k] : String(d[k]); sync(k); }
				C.ok(_('门户文字已保存，客户端刷新门户页后生效'));
			}, function(e) { C.notify(e, _('保存门户文字失败')); });
		}, { 'disabled': C.flag(!daemonAvailable) });
		var reset = C.button(_('全部恢复默认'), 'cbi-button-reset', function() {
			var p = {};
			for (var k in texts) { texts[k][0].value = ''; sync(k); p[k] = ''; }
			busy(reset, C.call('settings_update', p)).then(function(d) {
				d = d || {};
				for (var k in texts) { texts[k][0].value = d[k] == null ? '' : String(d[k]); sync(k); }
				C.ok(_('门户文字已恢复默认并保存'));
			}, function(e) { C.notify(e, _('恢复默认门户文字失败')); });
		}, { 'disabled': C.flag(!daemonAvailable) });
		return C.card(_('门户页面文字'), C.el('div', { 'class': 'odac-cols odac-cols-wide' }, [ C.el('div', {}, fields), preview ]), {
			descr: _('修改客户端登录页上显示的文字。不支持换行与 HTML；右侧为实时预览，灰色斜体表示使用默认文字。'),
			actions: [ C.el('span', { 'class': 'odac-foot-note' }, _('点击“保存门户文字”或“全部恢复默认”立即生效')), reset, save ]
		});
	},

	renderRuntime: function(s, daemonAvailable) {
		var inputs = {}, grid = C.el('div', { 'class': 'odac-form-grid' }), last = null;
		EDIT.forEach(function(f) {
			if (f[7] !== last) { grid.appendChild(C.el('div', { 'class': 'odac-group-title' }, GROUPS[f[7]])); last = f[7]; }
			var v = s[f[0]]; if (v != null && f[2] !== 1) v = Math.round(v / f[2]);
			var i = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'min': String(f[3]), 'max': String(f[4]), 'step': '1', 'value': v == null ? '' : String(v) });
			i.disabled = !daemonAvailable;
			inputs[f[0]] = [ i, f ];
			grid.appendChild(C.field(f[1], i, f[5], f[6]));
		});
		var save = C.button(_('保存运行参数'), 'cbi-button-save', function() {
			var p = {};
			for (var k in inputs) {
				var i = inputs[k][0], f = inputs[k][1], n = Number(i.value);
				if (i.value === '') continue;
				var err = validateRange(n, f[3], f[4], f[1]) || (Number.isInteger(n) ? null : f[1] + _(' 必须是整数'));
				if (err) { i.focus(); return C.notify(new C.OdacError('INVALID', err)); }
				p[k] = n * f[2];
			}
			busy(save, C.call('settings_update', p)).then(function() { C.ok(_('运行参数已保存')); },
				function(e) { C.notify(e, _('保存运行参数失败')); });
		}, { 'disabled': C.flag(!daemonAvailable) });
		return C.card(_('运行参数'), grid, {
			descr: _('即时生效，无需重启服务。账号或设备单独设置的值优先于这里的默认值。'),
			actions: [ save ]
		});
	},

	renderNetwork: function(s) {
		var net = {}, grid = C.el('div', { 'class': 'odac-form-grid' });
		NET_EDIT.forEach(function(f) {
			var i = E('input', { 'id': 'odac-net-' + f[0], 'type': f[2], 'class': 'cbi-input-text', 'value': s[f[0]] == null ? '' : String(s[f[0]]) });
			if (f[2] === 'number') { i.min = '1025'; i.max = '65535'; i.step = '1'; }
			if (f[0] === 'interface' && s.config_enabled) i.disabled = true;
			net[f[0]] = [ i, f ];
			grid.appendChild(C.field(f[1], i, f[3]));
		});
		var save = C.button(_('应用网络设置'), 'cbi-button-save', function() {
			var p = {};
			for (var k in net) {
				var i = net[k][0], f = net[k][1], v = i.value.trim();
				if (i.disabled) continue;
				if (f[2] === 'number') {
					var n = Number(v), err = validateRange(n, 1025, 65535, f[1]);
					if (err || !Number.isInteger(n) || n === 2050) {
						i.focus(); return C.notify(new C.OdacError('INVALID', err || _('端口必须是整数且不可使用 2050')));
					}
				}
				if (!v && k !== 'upstream') { i.focus(); return C.notify(new C.OdacError('INVALID', f[1] + _(' 不能为空'))); }
				p[k] = v;
			}
			if (p.portal_port === p.portal_https_port) return C.notify(new C.OdacError('INVALID', _('HTTP 与 HTTPS 端口不可相同')));
			C.confirm(_('应用网络设置'), _('保存并应用这些设置？已启用时会断开受控客户端会话。失败时自动恢复原配置。'), _('应用'), true, function() {
				busy(save, C.runJob('network_update', p)).then(function() {
					C.ok(_('网络设置已保存')); window.setTimeout(function() { location.reload(); }, 800);
				}, function(e) { C.notify(e, _('网络设置失败')); });
			});
		});
		return C.card(_('网络与门户'), [
			s.config_enabled ? C.el('div', { 'class': 'alert-message notice odac-note' }, _('准入已启用：受控接口不可切换。如需更换接口，请先停用准入，再修改并重新执行启用预检。')) : null,
			grid
		], { descr: _('变更经过预检，应用失败自动回滚；已启用时会暂时中断受控客户端连接。'), actions: [ save ] });
	},

	renderCert: function(s) {
		var certFile = E('input', { 'type': 'file', 'accept': '.pem,.cer,.crt' });
		var keyFile = E('input', { 'type': 'file', 'accept': '.pem,.key' });
		var save = C.button(_('上传并应用证书'), 'cbi-button-save', function() {
			var cf = certFile.files[0], kf = keyFile.files[0];
			if (!cf || !kf) return C.notify(new C.OdacError('INVALID', _('请同时选择证书与私钥')));
			if (!cf.size || !kf.size || cf.size > 1048576 || kf.size > 1048576) return C.notify(new C.OdacError('INVALID', _('文件须非空且每个不超过 1 MiB')));
			C.confirm(_('更新 TLS 证书'), _('上传并应用新证书？已启用时会暂时断开受控客户端连接。'), _('上传并应用'), true, function() {
				busy(save, C.uploadFile('/tmp/odac-upload-cert.pem', cf, ui)
					.then(function() { return C.uploadFile('/tmp/odac-upload-key.pem', kf, ui); })
					.then(function() { return C.runJob('upload_cert', {}); }))
					.then(function() { C.ok(_('证书已保存')); window.setTimeout(function() { location.reload(); }, 800); },
						function(e) { C.notify(e, _('证书更新失败')); });
			});
		});
		return C.card(_('TLS 证书'), [
			C.el('dl', { 'class': 'odac-dl', 'style': 'margin-bottom:12px' }, [
				C.el('dt', {}, _('主机名')), C.el('dd', { 'class': 'odac-mono' }, s.portal_hostname),
				C.el('dt', {}, _('当前证书')), C.el('dd', { 'class': 'odac-mono' }, s.tls_cert)
			]),
			C.el('div', { 'class': 'odac-form-grid' }, [
				C.el('div', { 'class': 'odac-file' }, [ C.field(_('证书文件（PEM，含完整链）'), certFile) ]),
				C.el('div', { 'class': 'odac-file' }, [ C.field(_('私钥文件（PEM，未加密）'), keyFile) ])
			])
		], { descr: _('服务器会验证有效期、主机名与密钥匹配，应用失败时恢复原证书。'), actions: [ save ] });
	},

	renderBackup: function(daemonAvailable) {
		var file = E('input', { 'type': 'file', 'accept': '.json,application/json' });
		var conf = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': _('输入“恢复”以确认') });
		file.disabled = !daemonAvailable; conf.disabled = !daemonAvailable;
		var dl = C.button(_('下载备份'), 'cbi-button-action', function() {
			busy(dl, doBackup()).catch(function(e) { C.notify(e, _('备份失败')); });
		}, { 'disabled': C.flag(!daemonAvailable) });
		var restore = C.button(_('恢复'), 'cbi-button-negative', function() {
			var f = file.files[0];
			if (!f) return C.notify(new C.OdacError('INVALID', _('请选择备份文件')));
			if (f.size > MAX_RESTORE_BYTES) return C.notify(new C.OdacError('TOO_LARGE', _('备份文件超过 ') + (MAX_RESTORE_BYTES / 1048576) + ' MiB'));
			if (conf.value.trim() !== '恢复') { conf.focus(); return C.notify(new C.OdacError('CONFIRM', _('请输入“恢复”以确认'))); }
			busy(restore, f.text().then(function(t) {
				try { JSON.parse(t); } catch (e) { throw new C.OdacError('INVALID', _('文件不是有效的 JSON 备份')); }
				return doBackup().then(function() { return C.uploadFile('/tmp/odac-restore.json', f, ui); });
			}).then(function() { return C.call('restore', { path: '/tmp/odac-restore.json' }); }))
				.then(function() { C.ok(_('恢复完成')); window.setTimeout(function() { location.reload(); }, 800); },
					function(e) { C.notify(e, _('恢复失败，请检查后端日志并核对当前数据')); });
		}, { 'disabled': C.flag(!daemonAvailable) });
		return C.el('div', { 'class': 'odac-cols' }, [
			C.card(_('数据备份'), C.el('p', { 'style': 'margin:0' }, _('备份包含账号（仅密码哈希）、设备策略与设置。文件含敏感信息，请妥善保管。')), { actions: [ dl ] }),
			C.card(_('从备份恢复'), [
				C.el('div', { 'class': 'alert-message warning odac-note', 'style': 'margin-bottom:12px!important' }, _('恢复会替换全部账号、设备策略与设置，并断开所有在线会话。执行前会自动下载一份当前数据备份。')),
				C.el('div', { 'class': 'odac-file' }, [ C.field(_('备份文件（.json）'), file) ]),
				C.el('div', { 'style': 'margin-top:12px' }, C.field(_('确认'), conf))
			], { actions: [ restore ] })
		]);
	},

	render: function(r) {
		var head = C.header(_('系统设置'), _('认证门户开关、门户文字、运行参数、网络与证书，以及数据备份。'));
		if (r.error) return C.page([ head, C.errorBox(r.error, _('设置')) ]);
		var s = r.data || {};
		var daemonAvailable = s.daemon_available !== false;
		return C.page([
			head,
			this.renderStatus(s, daemonAvailable),
			daemonAvailable ? null : C.el('div', { 'class': 'alert-message warning odac-note' }, _('后端 odacd 当前不可用：门户开关、门户文字与运行参数暂不可修改；网络与证书仍可配置。')),
			C.tabs([
				{ id: 'portal', title: _('认证门户'), content: [ this.renderPortal(s, daemonAvailable), this.renderTexts(s, daemonAvailable) ] },
				{ id: 'runtime', title: _('运行参数'), content: [ this.renderRuntime(s, daemonAvailable) ] },
				{ id: 'network', title: _('网络与证书'), content: [ this.renderNetwork(s), this.renderCert(s) ] },
				{ id: 'backup', title: _('备份与恢复'), content: [ this.renderBackup(daemonAvailable) ] }
			])
		]);
	},
	handleSave: null, handleSaveApply: null, handleReset: null
});
