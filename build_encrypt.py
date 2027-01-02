#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把站点所有 html 加密为「密文壳页面」：仓库与网页源码只含 AES-GCM 密文，密码不落盘。
用法：GATE_PASS=xxxx python3 build_encrypt.py [站点目录]
密码位数 = len(GATE_PASS)，页面会自动显示对应数量的输入格。
"""
import base64
import glob
import hashlib
import os
import re
import secrets
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ITER = 250000
TTL_MIN = 30
MAX_H = 12
MARK = "<!--AHJC-ENC v1-->"


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def watchdog_js() -> str:
    return (
        "<script>\n"
        "(function(){var K='ahjc_v3',TTL=" + str(TTL_MIN * 60 * 1000) + ";\n"
        "function load(){try{return JSON.parse(sessionStorage.getItem(K)||'null')}catch(e){return null}}\n"
        "function expire(){try{sessionStorage.removeItem(K)}catch(e){}location.reload()}\n"
        "function touch(f){var s=load();if(!s||!s.k)return;var n=Date.now();if(!f&&n-(touch.t||0)<15000)return;touch.t=n;if(n>=s.a){expire();return}s.e=Math.min(n+TTL,s.a);try{sessionStorage.setItem(K,JSON.stringify(s))}catch(e){}}\n"
        "setInterval(function(){var s=load();if(!s||!s.k||Date.now()>=s.e||Date.now()>=s.a)expire()},20000);\n"
        "['pointerdown','keydown','touchstart','scroll'].forEach(function(e){window.addEventListener(e,function(){touch(false)},{passive:true})});\n"
        "document.addEventListener('visibilitychange',function(){if(document.visibilityState==='hidden'){touch(true)}else{var s=load();if(!s||Date.now()>=s.e)expire()}});\n"
        "window.addEventListener('pagehide',function(){touch(true)});\n"
        "window.addEventListener('pageshow',function(ev){if(ev.persisted){var s=load();if(!s||Date.now()>=s.e)expire()}});\n"
        "})();\n"
        "</script>\n"
    )


SHELL_CSS = (
    "html,body{margin:0;height:100%}"
    "body{overflow:hidden;background:radial-gradient(120% 90% at 15% 0%,#1b4a7a 0%,#0e2a4a 55%,#081d33 100%);"
    "font-family:-apple-system,BlinkMacSystemFont,\"PingFang SC\",\"Microsoft YaHei\",sans-serif;-webkit-tap-highlight-color:transparent}"
    "#gate{position:fixed;inset:0;z-index:999999;display:flex;align-items:center;justify-content:center;padding:20px;color:#123}"
    "#gate .gcard{width:100%;max-width:350px;background:#fff;border-radius:20px;padding:28px 22px 22px;text-align:center;"
    "box-shadow:0 24px 60px rgba(0,0,0,.45);animation:gin .28s ease both}"
    "@keyframes gin{from{opacity:0;transform:translateY(10px) scale(.98)}to{opacity:1;transform:none}}"
    "#gate .glogo{width:54px;height:54px;margin:0 auto 12px;border-radius:16px;background:linear-gradient(145deg,#2f6fc4,#1b4a7a);"
    "display:flex;align-items:center;justify-content:center;color:#fff;font-size:26px;box-shadow:0 8px 18px rgba(47,111,196,.35)}"
    "#gate h2{margin:0 0 6px;font-size:1.12rem;line-height:1.4;color:#123;font-weight:700}"
    "#gate .gsub{margin:0 0 18px;font-size:.86rem;color:#5b6b82}"
    "#gate .gboxes{display:flex;justify-content:center;gap:10px;margin:0 0 14px;flex-wrap:wrap}"
    "#gate .gd{width:52px;height:60px;border:1.5px solid #ccd6e4;border-radius:12px;text-align:center;font-size:1.7rem;font-weight:700;"
    "color:#123;outline:none;background:#f7f9fc;caret-color:#2f6fc4;transition:border-color .15s,box-shadow .15s;padding:0}"
    "#gate .gd:focus{border-color:#2f6fc4;box-shadow:0 0 0 3px rgba(47,111,196,.18);background:#fff}"
    "#gate .gd:disabled{opacity:.55}"
    "#gate .gmsg{min-height:20px;font-size:.82rem;color:#c0392b;margin-bottom:12px}"
    "#gate .gbtn{width:100%;height:46px;border:0;border-radius:12px;background:linear-gradient(135deg,#2f6fc4,#1e4f92);color:#fff;"
    "font-size:1rem;font-weight:600;letter-spacing:.06em;cursor:pointer;box-shadow:0 8px 16px rgba(47,111,196,.28)}"
    "#gate .gbtn:disabled{opacity:.5;cursor:not-allowed;box-shadow:none}"
    "#gate .ghint{margin:12px 0 0;font-size:.74rem;color:#93a2b6}"
    "#gate.shake .gcard{animation:gshake .36s}"
    "@keyframes gshake{0%,100%{transform:translateX(0)}20%{transform:translateX(-8px)}40%{transform:translateX(8px)}60%{transform:translateX(-5px)}80%{transform:translateX(5px)}}"
    "@media (max-width:360px){#gate .gd{width:46px;height:54px;font-size:1.5rem}#gate .gboxes{gap:8px}}"
)

SHELL_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<title>学习资料站 · 访问验证</title>
__MARK__
<style>__CSS__</style>
</head>
<body>
<div id="gate">
  <div class="gcard">
    <div class="glogo">✈</div>
    <h2>学习资料站 · 访问验证</h2>
    <p class="gsub">请输入 __LEN__ 位访问密码</p>
    <div class="gboxes">__BOXES__</div>
    <div class="gmsg" id="gateMsg"></div>
    <button class="gbtn" id="gateBtn" type="button">进 入</button>
    <p class="ghint">验证后本页 __TTL__ 分钟内免输，关闭标签页或超时需重新验证</p>
  </div>
</div>
<script>
(function(){
  var P={s:'__SALT__',v:'__IV__',c:'__CT__',n:__N__,len:__LEN__};
  var K='ahjc_v3', TTL=__TTLMS__, MAX=__MAXMS__, MAXTRY=5, LOCK=30000;
  function $(id){return document.getElementById(id)}
  function b64s(s){var b=atob(s),u=new Uint8Array(b.length);for(var i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u}
  function b64e(u){var s='';for(var i=0;i<u.length;i++)s+=String.fromCharCode(u[i]);return btoa(s)}
  function now(){return Date.now()}
  function loadS(){try{return JSON.parse(sessionStorage.getItem(K)||'null')}catch(e){return null}}
  function validS(){var s=loadS();var n=now();return (s&&s.k&&n<s.e&&n<s.a)?s:null}
  var subtle=window.crypto&&window.crypto.subtle, enc=new TextEncoder(), dec=new TextDecoder();
  function derive(pass){
    return subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']).then(function(base){
      return subtle.deriveKey({name:'PBKDF2',salt:b64s(P.s),iterations:P.n,hash:'SHA-256'},base,{name:'AES-GCM',length:256},true,['decrypt']);
    });
  }
  function render(key, storeIt){
    return subtle.decrypt({name:'AES-GCM',iv:b64s(P.v)},key,b64s(P.c)).then(function(buf){
      var html=dec.decode(buf);
      if(storeIt){
        return subtle.exportKey('raw',key).then(function(raw){
          var n=now();
          try{sessionStorage.setItem(K,JSON.stringify({k:b64e(new Uint8Array(raw)),e:n+TTL,a:n+MAX}))}catch(e){}
          document.open();document.write(html);document.close();
        });
      }
      document.open();document.write(html);document.close();
    });
  }
  function whenReady(fn){if(document.readyState==='complete'){setTimeout(fn,0)}else{window.addEventListener('load',function(){setTimeout(fn,0)},{once:true})}}
  var s=validS();
  if(s){
    whenReady(function(){
      subtle.importKey('raw',b64s(s.k),{name:'AES-GCM'},false,['decrypt']).then(function(key){return render(key,false)})
        .catch(function(){try{sessionStorage.removeItem(K)}catch(e){}location.reload()});
    });
    return;
  }
  try{sessionStorage.removeItem(K)}catch(e){}
  if(!subtle){ $('gateMsg').textContent='当前浏览器不支持加密页面，请换用新版浏览器'; return; }

  var ins=Array.prototype.slice.call(document.querySelectorAll('.gd'));
  var btn=$('gateBtn'), msg=$('gateMsg'), locked=false, busy=false, timer=null;
  function fails(){return parseInt(localStorage.getItem(K+'_f')||'0',10)||0}
  function lockLeft(){var u=parseInt(localStorage.getItem(K+'_l')||'0',10)||0;return Math.max(0,u-now())}
  function dis(d){ins.forEach(function(i){i.disabled=d});btn.disabled=d}
  function tick(){
    var left=lockLeft();
    if(left>0){locked=true;dis(true);msg.textContent='尝试次数过多，请 '+Math.ceil(left/1000)+' 秒后再试';clearTimeout(timer);timer=setTimeout(tick,400)}
    else if(locked){locked=false;dis(false);msg.textContent='';try{localStorage.removeItem(K+'_f');localStorage.removeItem(K+'_l')}catch(e){}ins[0].focus()}
  }
  function fail(){
    var n=fails()+1;try{localStorage.setItem(K+'_f',String(n))}catch(e){}
    var g=$('gate');g.classList.remove('shake');void g.offsetWidth;g.classList.add('shake');
    ins.forEach(function(i){i.value=''});
    if(n>=MAXTRY){try{localStorage.setItem(K+'_l',String(now()+LOCK));localStorage.removeItem(K+'_f')}catch(e){}tick()}
    else{msg.textContent='密码错误，还可尝试 '+(MAXTRY-n)+' 次';ins[0].focus()}
  }
  function submit(){
    if(locked||busy)return;
    var v=ins.map(function(i){return (i.value||'').trim()}).join('');
    if(v.length<P.len){msg.textContent='请把 '+P.len+' 位数字填完整';var k=-1;for(var j=0;j<P.len;j++){if(!ins[j].value){k=j;break}}(ins[k<0?P.len-1:k]).focus();return}
    busy=true;msg.textContent='验证中…';
    whenReady(function(){
      derive(v).then(function(key){return render(key,true)}).catch(function(){busy=false;fail()});
    });
  }
  ins.forEach(function(inp,idx){
    inp.addEventListener('input',function(){
      inp.value=inp.value.replace(/\\D/g,'').slice(0,1);
      if(inp.value&&idx<P.len-1)ins[idx+1].focus();
      var full=true;for(var j=0;j<P.len;j++){if(ins[j].value.length!==1)full=false}
      if(full)setTimeout(submit,40);
    });
    inp.addEventListener('keydown',function(e){
      if(e.key==='Backspace'&&!inp.value&&idx>0){ins[idx-1].focus();ins[idx-1].value='';e.preventDefault()}
      if(e.key==='ArrowLeft'&&idx>0)ins[idx-1].focus();
      if(e.key==='ArrowRight'&&idx<P.len-1)ins[idx+1].focus();
      if(e.key==='Enter'){e.preventDefault();submit()}
    });
    inp.addEventListener('paste',function(e){
      var t=(e.clipboardData||window.clipboardData).getData('text')||'';
      var d=t.replace(/\\D/g,'').slice(0,P.len);
      if(!d)return;e.preventDefault();
      d.split('').forEach(function(ch,i){if(idx+i<P.len)ins[idx+i].value=ch});
      var nx=Math.min(P.len-1,idx+d.length);ins[nx].focus();
      if(d.length>=P.len)setTimeout(submit,40);
    });
    inp.addEventListener('focus',function(){try{inp.select()}catch(e){}});
  });
  btn.addEventListener('click',submit);
  document.addEventListener('keydown',function(e){if(e.key==='Enter')submit()});
  if(lockLeft()>0)tick();else setTimeout(function(){try{ins[0].focus()}catch(e){}},60);
})();
</script>
</body>
</html>
"""


def make_shell(html: str, password: str, salt: bytes) -> str:
    iv = secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITER, 32)
    ct = AESGCM(key).encrypt(iv, html.encode("utf-8"), None)
    n = len(password)
    boxes = "".join(
        '<input class="gd" type="password" inputmode="numeric" pattern="[0-9]*" maxlength="1" autocomplete="off" aria-label="第%d位密码">' % (i + 1)
        for i in range(n)
    )
    out = SHELL_HTML
    out = out.replace("__MARK__", MARK).replace("__CSS__", SHELL_CSS)
    out = out.replace("__LEN__", str(n)).replace("__BOXES__", boxes)
    out = out.replace("__TTL__", str(TTL_MIN))
    out = out.replace("__TTLMS__", str(TTL_MIN * 60 * 1000)).replace("__MAXMS__", str(MAX_H * 3600 * 1000))
    out = out.replace("__SALT__", b64(salt)).replace("__IV__", b64(iv)).replace("__CT__", b64(ct)).replace("__N__", str(ITER))
    return out


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    password = os.environ.get("GATE_PASS", "").strip()
    if not password or not password.isdigit():
        print("GATE_PASS missing or not digits"); sys.exit(1)

    salt = secrets.token_bytes(16)  # 全站统一盐值：同一密码在所有页面派生同一把密钥
    all_html = sorted(glob.glob(os.path.join(root, "*.html")))
    changed = 0
    for path in all_html:
        s = open(path, encoding="utf-8").read()
        if MARK in s[:800]:
            print("already encrypted:", os.path.basename(path)); continue
        # 去掉旧的明文密码门脚本
        s2 = re.sub(r'\s*<script src="\./gate\.js"></script>', "", s)
        # 追加限时会话脚本（解密后生效）
        if "</body>" in s2:
            s2 = s2.replace("</body>", watchdog_js() + "</body>", 1)
        else:
            s2 = s2 + watchdog_js()
        shell = make_shell(s2, password, salt)
        open(path, "w", encoding="utf-8").write(shell)
        print("encrypted:", os.path.basename(path), len(s), "->", len(shell))
        changed += 1
    print("changed:", changed)


if __name__ == "__main__":
    main()
