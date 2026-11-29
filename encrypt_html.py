#!/usr/bin/env python3
"""
把一个 HTML 文件加密成"需要输入密码才能查看"的 HTML 文件。

加密方式：PBKDF2-SHA256 派生密钥 + AES-256-GCM。
浏览器端用 Web Crypto API 解密，无需任何第三方库。

用法：
    pip install cryptography
    python encrypt_html.py input.html                 # 交互式输入密码
    python encrypt_html.py input.html -o out.html -p 你的密码
"""
import argparse
import base64
import getpass
import os
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERATIONS = 600_000  # 迭代次数越大越抗暴力破解（解密也会稍慢）

TEMPLATE = """<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>受保护的页面</title>
<style>
  body{font-family:system-ui,sans-serif;background:#f3f4f6;display:flex;
       align-items:center;justify-content:center;height:100vh;margin:0}
  .box{background:#fff;padding:32px;border-radius:12px;
       box-shadow:0 4px 16px rgba(0,0,0,.1);text-align:center;width:300px}
  input{width:100%;padding:10px;margin:16px 0 8px;box-sizing:border-box;
        border:1px solid #ccc;border-radius:6px;font-size:16px}
  button{width:100%;padding:10px;border:0;border-radius:6px;
         background:#2563eb;color:#fff;font-size:16px;cursor:pointer}
  #msg{color:#dc2626;min-height:20px;font-size:14px;margin-top:8px}
</style>
</head>
<body>
<div class="box">
  <h3>🔒 请输入密码</h3>
  <input id="pw" type="password" placeholder="密码" autofocus>
  <button id="btn">解锁</button>
  <div id="msg"></div>
</div>
<script>
const PAYLOAD = "__PAYLOAD__";
const ITER = __ITER__;

const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function unlock() {
  const msg = document.getElementById('msg');
  msg.textContent = '解密中…';
  try {
    const data = b64(PAYLOAD);
    const salt = data.slice(0, 16), iv = data.slice(16, 28), ct = data.slice(28);
    const pw = document.getElementById('pw').value;
    const km = await crypto.subtle.importKey(
      'raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      {name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256'},
      km, {name: 'AES-GCM', length: 256}, false, ['decrypt']);
    const pt = await crypto.subtle.decrypt({name: 'AES-GCM', iv}, key, ct);
    const html = new TextDecoder().decode(pt);
    document.open(); document.write(html); document.close();
  } catch (e) {
    msg.textContent = '密码错误';
  }
}
document.getElementById('btn').onclick = unlock;
document.getElementById('pw').addEventListener('keydown', e => {
  if (e.key === 'Enter') unlock();
});
</script>
</body>
</html>
"""


def encrypt(plaintext: bytes, password: str) -> str:
    salt = os.urandom(16)
    iv = os.urandom(12)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                     salt=salt, iterations=ITERATIONS)
    key = kdf.derive(password.encode("utf-8"))
    ct = AESGCM(key).encrypt(iv, plaintext, None)  # 密文 + 16 字节 tag
    return base64.b64encode(salt + iv + ct).decode("ascii")


def main():
    ap = argparse.ArgumentParser(description="加密 HTML 文件")
    ap.add_argument("input", help="要加密的 HTML 文件")
    ap.add_argument("-o", "--output", help="输出文件（默认 xxx.encrypted.html）")
    ap.add_argument("-p", "--password", help="解密密码（不填则交互输入）")
    args = ap.parse_args()

    password = args.password
    if not password:
        password = getpass.getpass("设置解密密码: ")
        if password != getpass.getpass("再次输入确认: "):
            sys.exit("两次输入不一致")
    if len(password) < 8:
        print("⚠️  密码较短，建议使用 12 位以上的强密码", file=sys.stderr)

    with open(args.input, "rb") as f:
        data = f.read()

    payload = encrypt(data, password)
    out = TEMPLATE.replace("__PAYLOAD__", payload).replace("__ITER__", str(ITERATIONS))

    output = args.output or os.path.splitext(args.input)[0] + ".encrypted.html"
    with open(output, "w", encoding="utf-8") as f:
        f.write(out)
    print(f"✅ 已生成: {output}")


if __name__ == "__main__":
    main()
