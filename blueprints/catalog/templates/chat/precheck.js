// Office Unbound: browser check that runs before Element Web (inserted in front of Element's bundle by the chat front, front.conf
// sub_filter). Owner 2026-12-01: in Edge the chat bubble and the chat window showed Element's "does not support this browser" page, which
// names no reason. This runs the same checks as Element 1.12.35 (src/vector/index.ts checkBrowserFeatures, the non-CSS ones), and when one
// fails it (1) reports the missing feature names, nothing else, to /ou/browser-check so the failure can be read in the gateway's access log,
// (2) stops Element from starting, and (3) says in plain words what is missing and what to do. It blocks only what Element itself would
// refuse; `wasm-run` (can a tiny WebAssembly module actually be compiled and started) is reported for diagnosis but never blocks.
// "Open chat anyway" reloads with ?ou_skip_check=1: Element then runs its own check and offers its own "Continue anyway".
// When every blocking feature is present, the acceptance Element's "Continue anyway" stores is recorded (mx_accepts_unsupported_browser),
// because Element's remaining tests are CSS/layout results that are false whenever the frame is not laid out (chat config revision 8).
// Not laid out yet (the portal's chat bubble loads chat inside a closed <details>, which browsers do not lay out): Element's own layout
// test (Modernizr displaytable) then fails and it says "does not support this browser" (owner's Edge 158 console, 2026-12-01; reproduced in
// Chromium). So when the page has no layout yet, Element is held back and started once the bubble is opened and the page is laid out.
(function () {
  'use strict'
  if (/[?&]ou_skip_check=1(&|$)/.test(location.search)) return
  function laidOut () {
    var d = document.createElement('div')
    d.style.cssText = 'display:table;position:absolute;width:10px;height:10px'
    document.body.appendChild(d)
    var ok = d.offsetHeight > 0
    document.body.removeChild(d)
    return ok
  }
  if (document.body && !laidOut()) {
    // hold Element back: the rest of the page (its bundle tag) becomes inert text; start it once the page is laid out
    document.write('<plaintext style="display:none">')
    document.addEventListener('DOMContentLoaded', function () {
      var pt = document.querySelector('plaintext')
      var m = pt && /<script src="(bundles\/[A-Za-z0-9]+\/bundle\.js)"><\/script>/.exec(pt.textContent)
      var timer = setInterval(function () {
        if (!laidOut()) return
        clearInterval(timer)
        if (check(true) && m) { var sc = document.createElement('script'); sc.src = m[1]; document.body.appendChild(sc) }
      }, 300)
    })
    return
  }
  check(false)
  function check (held) {
  var missing = []
  var info = []
  function t (name, fn, blocking) {
    var ok = false
    try { ok = !!fn() } catch (e) { ok = false }
    if (!ok) (blocking === false ? info : missing).push(name)
  }
  t('wasm', function () { return typeof WebAssembly === 'object' && typeof WebAssembly.Module === 'function' })
  t('wasm-run', function () {
    var m = new WebAssembly.Module(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]))
    return !!new WebAssembly.Instance(m)
  }, false)
  t('intlsegmenter', function () { return typeof Intl === 'object' && typeof Intl.Segmenter === 'function' })
  t('promisewithresolvers', function () { return typeof Promise.withResolvers === 'function' })
  t('promiseallsettled', function () { return typeof Promise.allSettled === 'function' })
  t('promiseprototypefinally', function () { return typeof Promise.prototype.finally === 'function' })
  t('regexpdotall', function () { var d = Object.getOwnPropertyDescriptor(RegExp.prototype, 'dotAll'); return !!(d && d.get) })
  t('objectfromentries', function () { return typeof Object.fromEntries === 'function' })
  t('securecontext', function () { return window.isSecureContext })
  t('crypto', function () { return window.crypto && window.crypto.subtle && typeof window.crypto.getRandomValues === 'function' })
  t('localstorage', function () { var k = 'ou-check'; localStorage.setItem(k, k); localStorage.removeItem(k); return true })
  t('fetch', function () { return typeof window.fetch === 'function' })
  t('resizeobserver', function () { return typeof window.ResizeObserver === 'function' })
  t('urlsearchparams', function () { return typeof window.URLSearchParams === 'function' })
  t('webaudio', function () { return typeof (window.AudioContext || window.webkitAudioContext) === 'function' })
  t('supports', function () { return window.CSS && typeof window.CSS.supports === 'function' })
  // Element also fails a browser on its Modernizr CSS results (cssanimations, flexbox, displaytable, ...). displaytable depends on layout
  // and is false whenever the chat frame is not laid out at that moment (owner, Edge, 2026-12-03: Element's "does not support this
  // browser" page while every feature above passed). Those results are only reported here; they never decide on their own.
  function css (name, prop, val) { try { if (!(window.CSS && CSS.supports(prop, val))) info.push(name) } catch (e) { info.push(name) } }
  css('css-flexbox', 'display', 'flex')
  css('css-displaytable', 'display', 'table')
  css('css-animations', 'animation-name', 'a')
  css('css-objectfit', 'object-fit', 'cover')
  if (!missing.length) {
    // every feature Element needs to keep messages and keys safe is present: record the same acceptance Element's own
    // "Continue anyway" stores, so a layout-only test result cannot show its "unsupported browser" page
    try { localStorage.setItem('mx_accepts_unsupported_browser', 'true') } catch (e) { info.push('accept-not-stored') }
    if (info.length || held) new Image().src = '/ou/browser-check?ok=1&info=' + encodeURIComponent(info.concat(held ? ['held-until-shown'] : []).join(','))
    return true
  }
  var embedded = false
  try { embedded = window.top !== window.self } catch (e) { embedded = true }
  var edge = /\bEdg\//.test(navigator.userAgent)
  new Image().src = '/ou/browser-check?missing=' + encodeURIComponent(missing.join(',')) + '&info=' + encodeURIComponent(info.join(',')) +
    '&edge=' + (edge ? 1 : 0) + '&embedded=' + (embedded ? 1 : 0)
  // stop Element: the rest of the page (its bundle tag) becomes inert text (already done when it was held back)
  if (!held) document.write('<plaintext style="display:none">')
  var host = location.hostname.replace(/^chat\./, '')
  var wasm = missing.indexOf('wasm') >= 0
  var box = document.createElement('div')
  box.setAttribute('role', 'alert')
  box.style.cssText = 'font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;max-width:34em;margin:2em auto;padding:1.5em;' +
    'border:1px solid #c9ced6;border-radius:12px;background:#fff;color:#1b1f24'
  function el (tag, text, css) { var e = document.createElement(tag); if (text) e.textContent = text; if (css) e.style.cssText = css; box.appendChild(e); return e }
  el('h1', 'Chat cannot start in this browser window', 'font-size:1.25em;margin:0 0 .5em')
  if (edge && wasm) {
    el('p', 'Microsoft Edge\'s "enhanced security" is switched on for this site, and it turns off a browser feature chat needs ' +
      '(WebAssembly, used for the end-to-end encryption of your messages).')
    el('p', 'To fix it once for all Office Unbound apps:', 'margin-bottom:.25em')
    var ol = el('ol', '', 'margin-top:0')
    ;['Open Edge Settings, then "Privacy, search, and services", then "Security".',
      'Under "Enhance your security on the web", choose "Exceptions", then "Add a site".',
      'Enter ' + host + ' and add it. Then reload this page.'].forEach(function (s) { var li = document.createElement('li'); li.textContent = s; ol.appendChild(li) })
    el('p', 'Your administrator can also do this for everyone with the Edge policy "EnhanceSecurityModeBypassListDomains" (' + host + ').',
      'color:#4a525c;font-size:.9em')
  } else {
    el('p', 'This browser is missing features that chat needs: ' + missing.join(', ') + '.')
    el('p', 'Please update the browser, or use a current version of Edge, Chrome, Firefox or Safari.')
  }
  var a = el('a', 'Open chat anyway')
  a.href = location.pathname + (location.search ? location.search + '&' : '?') + 'ou_skip_check=1' + location.hash
  a.style.cssText = 'display:inline-block;margin-top:.5em;color:#0b5cad'
  if (embedded) a.target = '_self'
  function show () {   // first in the page: Element's empty #matrixchat fills the window (height 100%) and would push the message out of view
    var mc = document.getElementById('matrixchat')
    if (mc) mc.style.display = 'none'
    document.body.insertBefore(box, document.body.firstChild)
  }
  if (document.body) show(); else document.addEventListener('DOMContentLoaded', show)
  return false
  }
})()
