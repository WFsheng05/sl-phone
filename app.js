'use strict';
/* SilentLauncher phone client v2.
   - Pulls the launchable-app list from apps.json (published by the PC agent).
   - Sends signed probe/start commands.
   Pure-JS HMAC-SHA256 (no Web Crypto): works on file://, http:// LAN and https://. */
(function () {
  const $ = (id) => document.getElementById(id);
  const LS = 'silentlauncher.cfg.v1';
  const enc = new TextEncoder();

  const els = {
    guser: $('guser'), repo: $('repo'), branch: $('branch'),
    token: $('token'), secret: $('secret'), path: $('path'),
    log: $('log'), dot: $('dot'), cfgDetails: $('cfgDetails'), cfgSummary: $('cfgSummary'),
    applist: $('applist'), btnRefresh: $('btnRefresh'), btnScan: $('btnScan'),
    btnProbe: $('btnProbe'), btnStart: $('btnStart')
  };

  /* ---------- SHA-256 / HMAC (byte based) ---------- */
  const K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ];
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  function sha256(bytes) {
    const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const bitLen = bytes.length * 8;
    const withOne = bytes.length + 1;
    const pad = withOne % 64 <= 56 ? (56 - withOne % 64) : (120 - withOne % 64);
    const msg = new Uint8Array(withOne + pad + 8);
    msg.set(bytes); msg[bytes.length] = 0x80;
    const dv = new DataView(msg.buffer);
    dv.setUint32(msg.length - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(msg.length - 4, bitLen >>> 0, false);
    const w = new Uint32Array(64);
    for (let off = 0; off < msg.length; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >>> 3);
        const s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >>> 10);
        w[i] = (w[i-16] + s0 + w[i-7] + s1) | 0;
      }
      let a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e,6)^rotr(e,11)^rotr(e,25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + w[i]) | 0;
        const S0 = rotr(a,2)^rotr(a,13)^rotr(a,22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        h=g; g=f; f=e; e=(d+t1)|0; d=c; c=b; b=a; a=(t1+t2)|0;
      }
      H[0]=(H[0]+a)|0; H[1]=(H[1]+b)|0; H[2]=(H[2]+c)|0; H[3]=(H[3]+d)|0;
      H[4]=(H[4]+e)|0; H[5]=(H[5]+f)|0; H[6]=(H[6]+g)|0; H[7]=(H[7]+h)|0;
    }
    const out = new Uint8Array(32), odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) odv.setUint32(i * 4, H[i], false);
    return out;
  }

  function hmacSha256(dataBytes, keyBytes) {
    let k = keyBytes; if (k.length > 64) k = sha256(k);
    const kp = new Uint8Array(64); kp.set(k);
    const ipad = new Uint8Array(64), opad = new Uint8Array(64);
    for (let i = 0; i < 64; i++) { ipad[i] = kp[i] ^ 0x36; opad[i] = kp[i] ^ 0x5c; }
    const inner = new Uint8Array(64 + dataBytes.length);
    inner.set(ipad); inner.set(dataBytes, 64);
    const ih = sha256(inner);
    const outer = new Uint8Array(96); outer.set(opad); outer.set(ih, 64);
    return sha256(outer);
  }

  const b64url = (bytes) => {
    let s = ''; for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  };
  const decodeB64 = (str) => {
    str = (str || '').replace(/\s/g,'').replace(/-/g,'+').replace(/_/g,'/');
    while (str.length % 4) str += '=';
    const s = atob(str), out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  };
  const utf8Bytes = (s) => enc.encode(s);
  async function hmac(data, secret) { return b64url(hmacSha256(utf8Bytes(data), utf8Bytes(secret))); }
  /* ---------- end crypto ---------- */

  function getCfg() {
    return {
      guser: els.guser.value.trim(), repo: els.repo.value.trim(),
      branch: els.branch.value.trim() || 'master', token: els.token.value.trim(),
      secret: els.secret.value.trim(), path: els.path.value.trim()
    };
  }
  function configured(c) { return c.guser && c.repo && c.token && c.secret; }

  function loadCfg() {
    try {
      const c = JSON.parse(localStorage.getItem(LS) || '{}');
      els.guser.value = c.guser || ''; els.repo.value = c.repo || '';
      els.branch.value = c.branch || 'master'; els.token.value = c.token || '';
      els.secret.value = c.secret || ''; els.path.value = c.path || '';
      updateSummary();
    } catch (e) {}
  }
  function saveCfg() {
    localStorage.setItem(LS, JSON.stringify(getCfg()));
    updateSummary(); logln('配置已保存到本机。');
  }
  function clearCfg() {
    localStorage.removeItem(LS);
    [els.guser,els.repo,els.token,els.secret,els.path].forEach(e => e.value = '');
    els.branch.value = 'master'; updateSummary();
    els.applist.innerHTML = '<div class="empty">配置已清除。</div>';
    logln('本机配置已清除。');
  }
  function updateSummary() {
    const ok = configured(getCfg());
    els.cfgSummary.textContent = ok ? '✅ 配置已完成（点击修改）' : '⚙️ 配置（点击展开）';
    els.dot.classList.toggle('on', !!ok);
  }
  function logln(s) {
    const t = new Date().toLocaleTimeString('zh-CN', { hour12: false });
    els.log.textContent = `[${t}] ${s}\n` + els.log.textContent;
  }
  function esc(s) {
    return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }

  function apiBase(c) {
    return `https://gitee.com/api/v5/repos/${encodeURIComponent(c.guser)}/${encodeURIComponent(c.repo)}/contents`;
  }
  async function getFile(c, name) {
    const u = `${apiBase(c)}/${name}?access_token=${encodeURIComponent(c.token)}&ref=${encodeURIComponent(c.branch)}`;
    const r = await fetch(u, { cache: 'no-store' });
    if (r.status === 404) return null;
    if (!r.ok) throw new Error('读取 ' + name + ' 失败 HTTP ' + r.status);
    return r.json();
  }
  async function putFile(c, name, text, sha) {
    const bytes = utf8Bytes(text);
    let bin = ''; for (const b of bytes) bin += String.fromCharCode(b);
    const body = { access_token: c.token, content: btoa(bin), message: 'cmd', sha: sha, branch: c.branch };
    // Gitee updates an existing file with PUT (POST is create-only -> HTTP 400).
    const r = await fetch(`${apiBase(c)}/${name}`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    });
    if (!r.ok) throw new Error('写入 ' + name + ' 失败 HTTP ' + r.status);
    return r.json();
  }
  function nextId() {
    let n = Date.now();
    const prev = Number(sessionStorage.getItem('silentlauncher.lastid') || 0);
    if (n <= prev) n = prev + 1;
    sessionStorage.setItem('silentlauncher.lastid', String(n));
    return n;
  }

  // Render a list file (scan.json = installed software, apps.json = whitelist).
  async function loadList(file, label, emptyMsg) {
    const c = getCfg();
    if (!configured(c)) { logln('请先展开“配置”填全信息并保存。'); return; }
    const busyBtn = file === 'scan.json' ? els.btnScan : els.btnRefresh;
    busyBtn.disabled = true;
    try {
      logln(`正在读取${label}…`);
      const f = await getFile(c, file);
      if (!f) {
        els.applist.innerHTML = '<div class="empty">' + esc(emptyMsg) + '</div>';
        logln(file + ' 不存在。'); return;
      }
      let obj;
      try { obj = JSON.parse(new TextDecoder().decode(decodeB64(f.content))); } catch (e) { throw new Error('列表格式错误'); }
      const apps = obj.apps || [];
      if (!apps.length) {
        els.applist.innerHTML = '<div class="empty">' + esc(emptyMsg) + '</div>';
        logln('列表为空。'); return;
      }
      els.applist.innerHTML = '';
      apps.forEach((a) => {
        const path = String(a.path || '');
        const name = String(a.name || path.split('\\').pop());
        const div = document.createElement('div');
        div.className = 'app' + (path === els.path.value ? ' sel' : '');
        div.innerHTML =
          '<div class="ico">▶</div>' +
          '<div class="meta"><b>' + esc(name) + '</b><span>' + esc(path) + '</span></div>' +
          '<button class="go">启动</button>';
        div.addEventListener('click', (e) => {
          if (e.target && e.target.classList.contains('go')) return;
          els.path.value = path;
          document.querySelectorAll('.app').forEach(x => x.classList.remove('sel'));
          div.classList.add('sel');
          logln('已选中：' + name);
        });
        const go = div.querySelector('.go');
        go.addEventListener('click', (e) => { e.stopPropagation(); els.path.value = path; send('start'); });
        els.applist.appendChild(div);
      });
      logln(`已获取 ${apps.length} 个${label}（更新于 ${obj.at || '未知时间'}）。`);
    } catch (e) {
      logln('读取失败：' + (e && e.message ? e.message : String(e)));
    } finally {
      busyBtn.disabled = false;
    }
  }

  function refreshList() { return loadList('apps.json', '白名单程序', '白名单为空。请在电脑 config.json 的 allowlist 里添加。'); }

  // Ask the PC to scan installed software, wait for receipt, then load scan.json.
  async function scanNow() {
    const c = getCfg();
    const path = els.path.value.trim();
    if (!configured(c)) { logln('请先展开“配置”填全信息并保存。'); return; }
    els.btnScan.disabled = true;
    try {
      const id = nextId();
      const canonical = `${id}|scan|`;
      const sig = await hmac(canonical, c.secret);
      const cur = await getFile(c, 'cmd.json');
      await putFile(c, 'cmd.json', JSON.stringify({ id, action:'scan', path:'', sig }), cur.sha);
      logln(`已发送扫描指令（id=${id}），电脑正在扫描已安装软件…`);
      const deadline = Date.now() + 90000;
      let done = false;
      while (Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 3000));
        let st;
        try { st = await getFile(c, 'status.json'); } catch (e) { continue; }
        if (!st) continue;
        let obj;
        try { obj = JSON.parse(new TextDecoder().decode(decodeB64(st.content))); } catch (e) { continue; }
        if (obj.id === id) { logln('扫描结果：' + obj.result); done = true; break; }
      }
      if (!done) { logln('扫描等待超时（电脑可能离线）。'); }
      await loadList('scan.json', '已安装软件', '尚无可扫描结果，请重试。');
    } catch (e) {
      logln('扫描失败：' + (e && e.message ? e.message : String(e)));
    } finally {
      els.btnScan.disabled = false;
    }
  }

  async function send(action) {
    const c = getCfg();
    const path = els.path.value.trim();
    if (!configured(c)) { logln('请先展开“配置”填全信息并保存。'); return; }
    if (!path) { logln('请先选择一个程序或填写路径。'); return; }

    const btn = action === 'start' ? els.btnStart : els.btnProbe;
    btn.disabled = true;
    try {
      const id = nextId();
      const canonical = `${id}|${action}|${path}`;
      const sig = await hmac(canonical, c.secret);
      const cur = await getFile(c, 'cmd.json');
      await putFile(c, 'cmd.json', JSON.stringify({ id, action, path, sig }), cur.sha);
      logln(`已发送 ${action}（id=${id}），等待回执…`);

      const deadline = Date.now() + 75000;
      while (Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 3000));
        let st;
        try { st = await getFile(c, 'status.json'); } catch (e) { continue; }
        if (!st) continue;
        let obj;
        try { obj = JSON.parse(new TextDecoder().decode(decodeB64(st.content))); } catch (e) { continue; }
        if (obj.id === id) { logln('结果：' + obj.result); return; }
      }
      logln('等待回执超时（电脑可能离线或轮询较慢）。');
    } catch (e) {
      logln('错误：' + (e && e.message ? e.message : String(e)));
    } finally {
      els.btnStart.disabled = false; els.btnProbe.disabled = false;
    }
  }

  $('saveCfg').addEventListener('click', saveCfg);
  $('clearCfg').addEventListener('click', clearCfg);
  els.btnRefresh.addEventListener('click', refreshList);
  els.btnScan.addEventListener('click', scanNow);
  els.btnProbe.addEventListener('click', () => send('probe'));
  els.btnStart.addEventListener('click', () => send('start'));
  [els.guser,els.repo,els.branch,els.token,els.secret,els.path].forEach(e => e.addEventListener('change', updateSummary));

  loadCfg();
  // auto-load the list on open if configured
  if (configured(getCfg())) { refreshList(); }

  window.__sl = { sha256, hmacSha256, b64url, utf8Bytes, hmac }; // self-test hook
})();
