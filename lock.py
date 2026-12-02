#!/usr/bin/env python3
"""Passcode-lock the PUMO Outreach Tracker page.

Usage:
    PUMO_TRACKER_PASSCODE=<code> python3 lock.py "<plain tracker.html>" index.html

The whole page (data, names, emails, scripts) is encrypted with AES-256-GCM.
The key comes from the passcode via PBKDF2-SHA256 (310,000 rounds, random salt).
index.html only holds the ciphertext plus a small unlock screen; the browser
decrypts it locally with Web Crypto once the right passcode is typed.
"""
import base64, json, os, sys

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
except ImportError:
    sys.exit("Missing 'cryptography' (pip install --break-system-packages cryptography)")

ITER = 310000

LOCK_PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="theme-color" content="#04081A">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black">
<meta name="apple-mobile-web-app-title" content="PUMO Tracker">
<link rel="apple-touch-icon" href="apple-touch-icon.png">
<link rel="icon" type="image/png" sizes="32x32" href="favicon-32.png">
<link rel="manifest" href="manifest.webmanifest">
<title>PUMO Outreach Tracker</title>
<style>
  html,body{margin:0;height:100%;background:#04081A;color:#EEF2FA;font:15px/1.45 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;-webkit-font-smoothing:antialiased}
  .wrap{min-height:100dvh;display:grid;place-items:center;padding:24px;box-sizing:border-box}
  form{width:100%;max-width:340px;background:#060C20;border:1px solid #1F2C52;border-radius:14px;padding:28px 24px;box-sizing:border-box;text-align:center}
  img{width:56px;height:56px;border-radius:12px}
  h1{font-size:19px;margin:14px 0 4px;font-weight:600}
  p{margin:0 0 20px;color:#7D8AA8;font-size:13.5px}
  input[type=password]{width:100%;box-sizing:border-box;padding:12px 14px;border-radius:9px;border:1px solid #2E3F6E;background:#0C1530;color:#EEF2FA;font-size:17px;letter-spacing:.12em;text-align:center;outline:none}
  input[type=password]:focus{border-color:#FFC20E}
  label{display:flex;gap:8px;align-items:center;justify-content:center;margin:14px 0 0;color:#B9C4DC;font-size:13px}
  button{margin-top:18px;width:100%;padding:12px;border:0;border-radius:9px;background:#FFC20E;color:#0B1530;font-weight:700;font-size:15px;cursor:pointer}
  button:disabled{opacity:.6;cursor:wait}
  .err{color:#F87171;min-height:18px;margin:12px 0 0;font-size:13px}
</style>
</head>
<body>
<div class="wrap">
  <form id="f" autocomplete="off">
    <img src="icon-192.png" alt="">
    <h1>PUMO Outreach Tracker</h1>
    <p>Enter the passcode to open the dashboard.</p>
    <input id="pw" type="password" inputmode="text" autocomplete="current-password" placeholder="Passcode" aria-label="Passcode" autofocus>
    <label><input id="rem" type="checkbox"> Remember on this device</label>
    <button id="go" type="submit">Unlock</button>
    <div class="err" id="err" role="alert"></div>
  </form>
</div>
<script id="pt-locked" type="application/json">__PAYLOAD__</script>
<script>
(function(){
  var P = JSON.parse(document.getElementById('pt-locked').textContent);
  var KEY = 'pumoTrackerPass';
  function b64(s){var b=atob(s),u=new Uint8Array(b.length);for(var i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;}
  async function open(pass){
    var enc = new TextEncoder();
    var base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
    var key = await crypto.subtle.deriveKey({name:'PBKDF2', salt:b64(P.salt), iterations:P.iter, hash:'SHA-256'}, base, {name:'AES-GCM', length:256}, false, ['decrypt']);
    var plain = await crypto.subtle.decrypt({name:'AES-GCM', iv:b64(P.iv)}, key, b64(P.ct));
    return new TextDecoder().decode(plain);
  }
  function show(html){ document.open(); document.write(html); document.close(); }
  var f=document.getElementById('f'), pw=document.getElementById('pw'), rem=document.getElementById('rem'), go=document.getElementById('go'), err=document.getElementById('err');
  if(!window.crypto || !crypto.subtle){ err.textContent='This browser cannot unlock the page (it needs HTTPS and Web Crypto).'; go.disabled=true; return; }
  var saved=null; try{ saved=localStorage.getItem(KEY); }catch(e){}
  if(saved){ rem.checked=true; go.disabled=true; open(saved).then(show).catch(function(){ try{localStorage.removeItem(KEY);}catch(e){} go.disabled=false; err.textContent='Saved passcode no longer works. Enter it again.'; }); }
  f.addEventListener('submit', function(ev){
    ev.preventDefault(); var v=pw.value; if(!v) return;
    go.disabled=true; err.textContent='';
    open(v).then(function(html){
      try{ if(rem.checked) localStorage.setItem(KEY, v); else localStorage.removeItem(KEY); }catch(e){}
      show(html);
    }).catch(function(){ go.disabled=false; err.textContent='Wrong passcode.'; pw.select(); });
  });
})();
</script>
</body>
</html>
"""


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    src, out = sys.argv[1], sys.argv[2]
    passcode = os.environ.get("PUMO_TRACKER_PASSCODE", "")
    if not passcode:
        sys.exit("Set PUMO_TRACKER_PASSCODE")
    html = open(src, "rb").read()
    if b'id="pt-locked"' in html:
        sys.exit("Input is already a locked page; pass the plain tracker HTML")
    salt, iv = os.urandom(16), os.urandom(12)
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(passcode.encode())
    ct = AESGCM(key).encrypt(iv, html, None)
    e = lambda b: base64.b64encode(b).decode()
    payload = json.dumps({"v": 1, "iter": ITER, "salt": e(salt), "iv": e(iv), "ct": e(ct)})
    open(out, "w", encoding="utf-8").write(LOCK_PAGE.replace("__PAYLOAD__", payload))
    # self-check: decrypt again
    assert AESGCM(key).decrypt(iv, ct, None) == html
    print(f"Locked {src} -> {out} ({len(html)} bytes encrypted)")


if __name__ == "__main__":
    main()
