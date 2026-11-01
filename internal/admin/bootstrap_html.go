package admin

// bootstrapHTML is the first-run wizard.
//
// Plain HTML with inline CSS and no build step on purpose: it is served before any
// settings exist, so it cannot depend on the SPA bundle being embedded, and a broken
// front-end build must never be able to make a fresh install unusable.
const bootstrapHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>IPProxy 首次设置</title>
<style>
  :root{--bg:#f6f8fc;--panel:#fff;--border:#e2e8f0;--text:#0f172a;--muted:#64748b;--primary:#2563eb;
        --primary-soft:#eff4ff;--danger:#dc2626;--ok:#16a34a}
  @media (prefers-color-scheme: dark){
    :root{--bg:#0b1220;--panel:#111c31;--border:#22304a;--text:#e6edf7;--muted:#8ba0bd;
          --primary:#4d8dff;--primary-soft:#16233c;--danger:#f87171;--ok:#4ade80}
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);
       font:15px/1.6 -apple-system,"Segoe UI",system-ui,"Microsoft YaHei",sans-serif}
  .wrap{max-width:640px;margin:0 auto;padding:48px 20px 80px}
  h1{font-size:22px;margin:0 0 6px}
  .sub{color:var(--muted);margin:0 0 28px;font-size:14px}
  .card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:22px;margin-bottom:16px}
  .card h2{font-size:14px;margin:0 0 14px;color:var(--muted);font-weight:600;
           text-transform:uppercase;letter-spacing:.04em}
  label{display:block;font-size:13px;margin-bottom:6px;color:var(--muted)}
  input{width:100%;padding:10px 12px;border:1px solid var(--border);border-radius:8px;
        background:var(--bg);color:var(--text);font:inherit;font-size:14px}
  input:focus{outline:2px solid var(--primary-soft);border-color:var(--primary)}
  .row{display:grid;grid-template-columns:1fr 1fr;gap:14px}
  .field{margin-bottom:14px}
  .hint{font-size:12px;color:var(--muted);margin-top:6px}
  button{width:100%;padding:11px;border:0;border-radius:8px;background:var(--primary);
         color:#fff;font:inherit;font-weight:600;cursor:pointer}
  button:disabled{opacity:.55;cursor:default}
  .err{background:#fef2f2;color:var(--danger);border:1px solid #fecaca;border-radius:8px;
       padding:10px 12px;font-size:13px;margin-bottom:14px;display:none}
  @media (prefers-color-scheme: dark){.err{background:#2a1315;border-color:#59232a}}
  .ok{background:#f0fdf4;color:var(--ok);border:1px solid #bbf7d0;border-radius:8px;
      padding:12px;font-size:13px;display:none;margin-top:14px}
  @media (prefers-color-scheme: dark){.ok{background:#0f2417;border-color:#1f5133}}
  code{background:var(--primary-soft);padding:2px 6px;border-radius:4px;font-size:13px}
  @media (max-width:520px){.row{grid-template-columns:1fr}}
</style>
</head>
<body>
<div class="wrap">
  <h1>首次运行设置</h1>
  <p class="sub">填完这一页就能开始使用。提取源和固定代理池稍后在面板里配置。</p>

  <div class="err" id="err"></div>

  <form id="f">
    <div class="card">
      <h2>监听地址</h2>
      <div class="field">
        <label for="http">HTTP 代理</label>
        <input id="http" name="http_listen" autocomplete="off">
        <div class="hint">客户端连这个端口上网，例如浏览器代理填 <code>127.0.0.1:8899</code></div>
      </div>
      <div class="field">
        <label for="socks5">SOCKS5 代理</label>
        <input id="socks5" name="socks5_listen" autocomplete="off">
      </div>
      <div class="field" style="margin-bottom:0">
        <label for="admin">管理面板</label>
        <input id="admin" name="admin_listen" autocomplete="off">
        <div class="hint">默认只监听本机。改成 <code>0.0.0.0:9000</code> 可从局域网访问，但必须设置密码。</div>
      </div>
    </div>

    <div class="card">
      <h2>面板密码</h2>
      <div class="field">
        <label for="pw">密码</label>
        <input id="pw" name="password" type="password" autocomplete="new-password">
        <div class="hint">面板能读到上游代理的账号，所以只要面板不在本机就必须有密码。留空表示不设密码，仅限本机使用。</div>
      </div>
    </div>

    <div class="card">
      <h2>提取源（可选，但强烈建议填）</h2>
      <div class="field">
        <label for="src_url">提取接口地址</label>
        <input id="src_url" name="source_url" autocomplete="off" placeholder="https://provider.example/api?num={num}&key=...">
        <div class="hint">
          短效代理的提取地址。<code>{num}</code> 会替换成要取的数量。
          不填也可以完成设置，但动态池会一直是空的——那就得自己准备固定代理，
          或者之后到「设置 → 提取源」再补。
        </div>
      </div>
      <div class="field">
        <label for="src_scheme">这些 IP 是哪种代理</label>
        <select id="src_scheme" name="source_scheme">
          <option value="http">HTTP</option>
          <option value="socks5">SOCKS5</option>
        </select>
      </div>
      <label class="field" style="margin-bottom:0;display:flex;gap:8px;align-items:center">
        <input id="src_skip" type="checkbox" style="width:auto;margin:0">
        <span>我稍后再配置（我知道这样代理暂时不可用）</span>
      </label>
    </div>

    <div class="card">
      <h2>数据位置</h2>
      <div class="hint" style="margin:0">
        数据库、日志和固定代理池文件都放在 <code id="dir">…</code>。
        要换位置请用 <code>--data &lt;目录&gt;</code> 启动。
      </div>
    </div>

    <button type="submit" id="go">保存并启动</button>
    <div class="ok" id="ok"></div>
  </form>
</div>

<script>
(function(){
  var $ = function(id){ return document.getElementById(id) };
  function show(el, msg){ el.textContent = msg; el.style.display = 'block' };
  function hide(el){ el.style.display = 'none' };

  fetch('/api/setup/state').then(function(r){ return r.json() }).then(function(s){
    $('http').value = s.default_http || '';
    $('socks5').value = s.default_socks5 || '';
    $('admin').value = s.default_admin || '';
    $('dir').textContent = s.data_dir || '';
    if (s.listen) { $('admin').placeholder = s.listen };
  }).catch(function(e){
    show($('err'), '无法读取初始状态: ' + e);
  });

  document.getElementById('f').addEventListener('submit', function(ev){
    ev.preventDefault();
    hide($('err')); hide($('ok'));
    // Confirm before letting the wizard finish with an empty pool.
    //
    // The server would accept it (a fixed-pool-only setup is legitimate), so this is the
    // only place the choice can be made explicit. Without it "完成设置" followed by a
    // proxy that fails every request looks like a broken install.
    if (!$('src_url').value.trim() && !$('src_skip').checked) {
      show($('err'), '还没有填提取源。如果确实要稍后配置，请勾选下面的「我稍后再配置」。');
      return;
    }
    var btn = $('go');
    btn.disabled = true; btn.textContent = '正在保存…';
    fetch('/api/setup/apply', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        http_listen: $('http').value,
        socks5_listen: $('socks5').value,
        admin_listen: $('admin').value,
        skip_source: $('src_skip').checked,
        source: $('src_url').value.trim() ? {
          url: $('src_url').value.trim(),
          scheme: $('src_scheme').value,
        } : null,
        password: $('pw').value
      })
    }).then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j} }) })
      .then(function(res){
        if (!res.body.ok) {
          show($('err'), res.body.err || '保存失败');
          btn.disabled = false; btn.textContent = '保存并启动';
          return;
        }
        var l = res.body.listen || {};
        show($('ok'), '设置已保存，服务正在启动。管理面板：http://' + l.admin + '/');
        btn.textContent = '已完成';
      }).catch(function(e){
        show($('err'), '请求失败: ' + e);
        btn.disabled = false; btn.textContent = '保存并启动';
      });
  });
})();
</script>
</body>
</html>`
