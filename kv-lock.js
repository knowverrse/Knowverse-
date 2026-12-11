/* Knowverse lock: the pages and films are encrypted and open only with the access code. */
(function () {
  'use strict';
  if (window.KVLock) return;
  var SALT = 'X7urxfThnzz+ilTUTta6vw==', ITER = 300000, CHECK = 'AuxGyYjE3mxBHu9GzK8Fb5x1JToL/DtnRoJCj7VZEGIqsfaK4w==', STORE = 'kv-site-key', TTL = 12 * 3600 * 1000;
  var KEY = null, RAW = null, cache = {};

  function b64(s) { var b = atob(s), u = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
  function ub64(u) { var s = ''; for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s); }
  // the same rules as the game's code screen: capitals, spaces and Arabic digits from a phone keyboard still count
  function norm(s) {
    return String(s || '').trim().toLowerCase()
      .replace(/[٠-٩]/g, function (d) { return String(d.charCodeAt(0) - 0x660); })
      .replace(/[۰-۹]/g, function (d) { return String(d.charCodeAt(0) - 0x6f0); });
  }
  function supported() { return !!(window.crypto && crypto.subtle && window.TextEncoder && window.fetch); }

  async function derive(code) {
    var base = await crypto.subtle.importKey('raw', new TextEncoder().encode(norm(code)), 'PBKDF2', false, ['deriveBits']);
    var bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: b64(SALT), iterations: ITER, hash: 'SHA-256' }, base, 256);
    return new Uint8Array(bits);
  }
  async function useRaw(raw) {
    var key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    var c = b64(CHECK);
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: c.slice(0, 12) }, key, c.slice(12)); // throws if the code is wrong
    KEY = key; RAW = raw; return key;
  }
  function remember(raw) { try { localStorage.setItem(STORE, JSON.stringify({ k: ub64(raw), exp: Date.now() + TTL })); } catch (e) {} }
  function forget() { try { localStorage.removeItem(STORE); } catch (e) {} }

  async function unlock(code) {
    var raw = await derive(code);
    try { await useRaw(raw); } catch (e) { var err = new Error('code'); err.code = true; throw err; }
    remember(raw); return KEY;
  }
  async function fromStore() {
    if (KEY) return KEY;
    var o = null; try { o = JSON.parse(localStorage.getItem(STORE) || 'null'); } catch (e) {}
    if (!o || !o.k || !(o.exp > Date.now())) return null;
    try { return await useRaw(b64(o.k)); } catch (e) { forget(); return null; }
  }
  // a link can carry the code: #code=xxxx (with #en or #de beside it)
  function codeFromHash() {
    var m = /(?:^#|[#&?])code=([^&#?]+)/i.exec(location.hash || '');
    return m ? decodeURIComponent(m[1]) : '';
  }
  async function needKey() { if (KEY) return KEY; var k = await fromStore(); if (!k) throw new Error('locked'); return k; }

  async function getBytes(url) {
    var r = await fetch(url, { cache: 'no-cache' });
    if (!r.ok) { var e = new Error('fetch'); e.fetch = true; throw e; }
    return new Uint8Array(await r.arrayBuffer());
  }
  // a small file: 12-byte IV, then the AES-GCM ciphertext and tag
  async function bytes(url) {
    var key = await needKey(), d = await getBytes(url);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: d.slice(0, 12) }, key, d.slice(12)));
  }
  async function gunzip(u8) {
    var s = new Blob([u8]).stream().pipeThrough(new DecompressionStream('gzip'));
    return new Uint8Array(await new Response(s).arrayBuffer());
  }
  // a page: the packed copy where the browser can unpack it, the plain copy otherwise
  async function page(url, packedUrl) {
    var u8 = (packedUrl && typeof DecompressionStream === 'function') ? await gunzip(await bytes(packedUrl)) : await bytes(url);
    return new TextDecoder().decode(u8);
  }
  async function blobURL(url, type) {
    if (cache[url]) return cache[url];
    var u8 = await bytes(url);
    return (cache[url] = URL.createObjectURL(new Blob([u8], { type: type || 'application/octet-stream' })));
  }

  // a film: encrypted in chunks, decrypted as it downloads, then played from memory
  function Queue() { this.parts = []; this.len = 0; }
  Queue.prototype.push = function (u) { if (u && u.length) { this.parts.push(u); this.len += u.length; } };
  Queue.prototype.take = function (n) {
    var out = new Uint8Array(n), o = 0;
    while (o < n) {
      var p = this.parts[0], k = Math.min(p.length, n - o);
      out.set(p.subarray(0, k), o); o += k;
      if (k === p.length) this.parts.shift(); else this.parts[0] = p.subarray(k);
    }
    this.len -= n; return out;
  };
  var loading = {};
  function media(url, type, onProgress) {
    if (cache[url]) { if (onProgress) onProgress(1); return Promise.resolve(cache[url]); }
    if (loading[url]) { if (onProgress) loading[url].listeners.push(onProgress); return loading[url].promise; }
    var job = { listeners: onProgress ? [onProgress] : [] };
    var tell = function (p) { job.listeners.forEach(function (f) { try { f(p); } catch (e) {} }); };
    job.promise = (async function () {
      var key = await needKey();
      var r = await fetch(url, { cache: 'no-cache' });
      if (!r.ok) { var e = new Error('fetch'); e.fetch = true; throw e; }
      var q = new Queue(), out = [], done = false, reader = r.body && r.body.getReader ? r.body.getReader() : null;
      var whole = reader ? null : new Uint8Array(await r.arrayBuffer());
      if (whole) { q.push(whole); done = true; }
      var fill = async function (n) {
        while (q.len < n && !done) { var x = await reader.read(); if (x.done) done = true; else q.push(x.value); }
        if (q.len < n) throw new Error('short');
      };
      await fill(28);
      var h = q.take(28), dv = new DataView(h.buffer);
      if (h[0] !== 75 || h[1] !== 86 || h[2] !== 69 || h[3] !== 50) throw new Error('format'); // "KVE2"
      var cs = dv.getUint32(4), iv0 = h.slice(8, 20), plain = dv.getUint32(20) * 4294967296 + dv.getUint32(24);
      var n = Math.max(1, Math.ceil(plain / cs)), tail = new DataView(iv0.buffer, 8, 4).getUint32(0);
      for (var i = 0; i < n; i++) {
        var last = i === n - 1, len = (last ? plain - i * cs : cs) + 16;
        await fill(len);
        var iv = iv0.slice(0); new DataView(iv.buffer).setUint32(8, (tail ^ i) >>> 0);
        var aad = new Uint8Array(5); new DataView(aad.buffer).setUint32(0, i); aad[4] = last ? 1 : 0;
        out.push(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv, additionalData: aad }, key, q.take(len)));
        tell((i + 1) / n);
      }
      if (reader) { try { reader.cancel(); } catch (e) {} }
      return (cache[url] = URL.createObjectURL(new Blob(out, { type: type || 'application/octet-stream' })));
    })();
    loading[url] = job;
    job.promise.then(function () { delete loading[url]; }, function () { delete loading[url]; });
    return job.promise;
  }

  function write(html) { document.open(); document.write(html); document.close(); }

  window.KVLock = { supported: supported, norm: norm, unlock: unlock, fromStore: fromStore, forget: forget, codeFromHash: codeFromHash,
    bytes: bytes, page: page, blobURL: blobURL, media: media, write: write, raw: function () { return RAW; } };
})();
