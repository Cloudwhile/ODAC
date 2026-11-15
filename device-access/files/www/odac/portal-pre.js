/* Synchronous theme restoration and render-blocking status prefetch.
 * Keeps the first painted frame free of default-template copy or wrong auth cards. */
(function () {
  var root = document.documentElement;
  try {
    var m = localStorage.getItem('odac-theme');
    if (m === 'light' || m === 'dark') root.setAttribute('data-theme', m);
  } catch (e) {}
})();

var statusPromise = (function () {
  var ctrl = typeof AbortController === 'function' ? new AbortController() : null;
  var timer = ctrl ? setTimeout(function () { ctrl.abort(); }, 4500) : 0;
  var opt = {
    method: 'GET',
    credentials: 'same-origin',
    cache: 'no-store',
    headers: { Accept: 'application/json' }
  };
  if (ctrl) opt.signal = ctrl.signal;
  return fetch('/cgi-bin/odac?action=status', opt)
    .then(function (r) { return r.json(); })
    .then(function (j) {
      if (timer) clearTimeout(timer);
      if (j && j.ok === true) return { ok: true, data: j.data || {} };
      return { ok: false, error: (j && j.error) || { code: 'BAD_RESPONSE' } };
    }, function (err) {
      if (timer) clearTimeout(timer);
      return { ok: false, error: (err && err.name === 'AbortError') ? { code: 'TIMEOUT' } : { code: 'NETWORK' } };
    });
})();

window.__odacPreStatus = statusPromise;
await Promise.race([
  statusPromise.then(function (res) { window.__odacInitialStatus = res; }),
  new Promise(function (resolve) { setTimeout(resolve, 600); })
]);
