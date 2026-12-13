"""无头 Chrome 实测（单栏「智能工作」页）：界面是不是还在一直重建。

要回答两个问题：
1. **确定性**：只改「思考中…」那行字（带秒数）时，消息区会不会被整块重建？
   这就是「一直在刷新」的真凶——那行字带秒数、每秒都在变，
   一旦被算进内容指纹，界面就每秒把整个消息区清空重建一次。
2. **真实场景**：真发一条任务，跑 60 秒，看重建次数与消息条数的关系。

用法: python tests/headless_chat_refresh_probe.py <url> <cookie>
"""
import json
import subprocess
import sys
import time
import urllib.request

import websocket

CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PORT = 9336

url = sys.argv[1]
cookie = sys.argv[2] if len(sys.argv) > 2 else ""

INJECT = """
(() => {
  window.__calls = [];
  const of = window.fetch;
  window.fetch = function(input, init) {
    try {
      const u = typeof input === 'string' ? input : (input && input.url) || '';
      window.__calls.push({u: String(u), t: Date.now()});
    } catch (e) {}
    return of.apply(this, arguments);
  };
  window.__errs = [];
  window.addEventListener('error', e => window.__errs.push(String(e.message)));
  window.addEventListener('unhandledrejection', e => window.__errs.push('rej:' + String(e.reason)));
  // 统计 DOM 重建次数：innerHTML 被赋值 = 整块重画，界面会跟着闪
  window.__rebuilds = 0;
  window.__rebuildKeys = {};
  window.__rebuildStack = [];
  const desc = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
  if (desc && desc.set && desc.get) {
    Object.defineProperty(Element.prototype, 'innerHTML', {
      configurable: true,
      enumerable: desc.enumerable,
      get: desc.get,
      set: function(v) {
        try {
          const id = this.id || '';
          if (id && id.includes('messages')) {
            window.__rebuilds++;
            window.__rebuildKeys[id] = (window.__rebuildKeys[id]||0)+1;
            window.__rebuildStack.push({
              t: Math.round(performance.now()),
              stack: (new Error().stack || '').split('\\n').slice(1, 6).join(' | ').slice(0, 400),
            });
          }
        } catch (e) {}
        return desc.set.call(this, v);
      },
    });
  }
  // 「思考中…」那行文字的变化次数：这一行本来就该每秒变一次，
  // 变的是它、而不是整块重建——所以单看它变多少不能说明有问题，
  // 要看它变的时候消息区有没有跟着被重建。
  window.__typingChanges = 0;
  const ob = new MutationObserver(() => { window.__typingChanges++; });
  ob.observe(document.documentElement, {
    subtree: true, childList: true, characterData: true,
  });
  try { sessionStorage.setItem('mono_disclaimer_ack', '1'); } catch (e) {}
  return 'ok';
})()
"""


def main():
    proc = subprocess.Popen(
        [
            CHROME, "--headless=new", f"--remote-debugging-port={PORT}",
            "--disable-gpu", "--no-first-run", "--no-default-browser-check",
            "--user-data-dir=C:/Users/Administrator/AppData/Local/Temp/k7so_probe4_profile",
            "--window-size=1600,1000", "about:blank",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        ws_url = ""
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json", timeout=2) as r:
                    pages = [t for t in json.loads(r.read().decode()) if t.get("type") == "page"]
                    if pages:
                        ws_url = pages[0]["webSocketDebuggerUrl"]
                        break
            except Exception:
                time.sleep(0.5)
        if not ws_url:
            print("FAIL 拿不到 DevTools 地址")
            return 1

        ws = websocket.create_connection(ws_url, timeout=30)
        counter = {"id": 0}

        def send(method, params=None):
            counter["id"] += 1
            mid = counter["id"]
            ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
            deadline = time.time() + 30
            while time.time() < deadline:
                ws.settimeout(max(0.5, deadline - time.time()))
                try:
                    msg = json.loads(ws.recv())
                except Exception:
                    break
                if msg.get("id") == mid:
                    return msg.get("result")
            return None

        def ev(expr):
            res = send("Runtime.evaluate", {"expression": expr, "returnByValue": True})
            return (res or {}).get("result", {}).get("value")

        send("Page.enable")
        send("Runtime.enable")
        send("Network.enable")
        send("Page.addScriptToEvaluateOnNewDocument", {"source": INJECT})
        if cookie:
            send("Network.setCookie", {
                "name": "mono_session", "value": cookie,
                "domain": "127.0.0.1", "path": "/",
            })

        send("Page.navigate", {"url": url})
        time.sleep(4)

        # 进「智能工作」页
        print("进页面:", ev("""
        (() => {
          if (typeof navigate === 'function') { try { navigate('chat'); return 'ok'; } catch(e) { return 'err:'+e.message; } }
          return 'no-func';
        })()"""))
        time.sleep(5)

        print("界面:", ev(
            "JSON.stringify({hash: location.hash,"
            "providers: (typeof state!=='undefined' ? (state.chatProviders||[]).length : -1),"
            "provider: (typeof state!=='undefined' ? state.chatProvider : ''),"
            "msgs: (typeof state!=='undefined' ? (state.chatMessages||[]).length : -1)})"
        ))

        # ── 第一问：确定性验证 ──────────────────────────────────
        # 只改「思考中…」那行字，消息区会不会被整块重建？
        print("\n=== 确定性验证：只改「思考中…」那行字 ===")
        det = ev("""
        (() => {
          if (typeof renderChatMessages !== 'function') return 'no-func';
          const t0 = window.__rebuilds || 0;
          state.chatTyping = '思考中…';
          state.chatTypingAt = Date.now();
          renderChatMessages('');
          const t1 = window.__rebuilds || 0;
          // 换文案（模拟进度推进 / 秒数刷新）
          state.chatTyping = '执行下一步…';
          renderChatMessages('');
          const t2 = window.__rebuilds || 0;
          state.chatTyping = '思考中…';
          renderChatMessages('');
          const t3 = window.__rebuilds || 0;
          return JSON.stringify({
            first: t1 - t0,        // 建立骨架，允许重建一次
            afterTypingChanged: t3 - t1,  // ★ 关键：改那行字不该重建整块
            typingNode: !!document.querySelector('#chat-messages .chat-typing'),
            typingBase: (document.querySelector('#chat-messages .typing-base')||{}).textContent || '',
          });
        })()""")
        print(det)

        # 恢复原状
        ev("""
        (() => {
          state.chatTyping = '';
          state.chatTypingAt = 0;
          const n = document.querySelector('#chat-messages .chat-typing');
          if (n) n.remove();
          state.chatMsgSigs = null;
          renderChatMessages('');
        })()""")

        # 清零计数，进入真实场景
        ev("window.__calls = []; window.__errs = []; window.__rebuilds = 0; "
           "window.__rebuildKeys = {}; window.__rebuildStack = []; window.__typingChanges = 0;")

        # ── 第二问：真实场景 ────────────────────────────────────
        print("\n=== 真实场景：发一条任务 ===")
        print("下发:", ev("""
        (() => {
          const input = document.querySelector('#chat-input');
          const form = document.querySelector('#chat-form');
          if (!input || !form) return 'no-input';
          input.value = '用 run_shell 跑一条 echo hello 并告诉我结果';
          input.dispatchEvent(new Event('input', {bubbles: true}));
          form.requestSubmit ? form.requestSubmit() : form.dispatchEvent(new Event('submit', {bubbles:true, cancelable:true}));
          return 'submitted';
        })()"""))
        time.sleep(2)

        for i in range(6):
            time.sleep(10)
            snap = ev("""
            (() => JSON.stringify({
              rebuilds: window.__rebuilds || 0,
              msgs: (typeof state!=='undefined' ? (state.chatMessages||[]).length : -1),
              typing: (typeof state!=='undefined' ? String(state.chatTyping||'') : ''),
              busy: (typeof state!=='undefined' ? !!state.chatBusy : false),
            }))()""")
            print(f"  t+{(i+1)*10}s {snap}")

        raw = ev("""
        (() => {
          const byUrl = {};
          for (const c of (window.__calls||[])) {
            const key = c.u.replace(/\\?.*$/, '');
            byUrl[key] = (byUrl[key]||0)+1;
          }
          return JSON.stringify({
            totalCalls: (window.__calls||[]).length,
            topUrls: Object.entries(byUrl).sort((a,b)=>b[1]-a[1]).slice(0,12),
            errs: (window.__errs||[]).slice(0,10),
            rebuilds: window.__rebuilds || 0,
            rebuildKeys: window.__rebuildKeys || {},
            rebuildStack: (window.__rebuildStack || []).slice(0, 20),
            msgs: (typeof state!=='undefined' ? (state.chatMessages||[]).length : -1),
            typing: (typeof state!=='undefined' ? String(state.chatTyping||'') : ''),
          });
        })()""") or "{}"
        data = json.loads(raw)

        print("\n=== 请求统计（60 秒）===")
        print("总次数:", data.get("totalCalls"))
        for u, c in data.get("topUrls", []):
            print(f"  {c:4d}x  {u[:110]}")
        print("\n=== DOM 重建次数（界面闪烁的直接原因）===")
        print("总重建:", data.get("rebuilds"))
        print("按容器:", json.dumps(data.get("rebuildKeys"), ensure_ascii=False))
        print("\n=== 重建调用栈 ===")
        for item in (data.get("rebuildStack") or [])[:15]:
            print(f"  t+{item.get('t')}ms  {item.get('stack')}")
        print("\n=== JS 报错 ===")
        errs = data.get("errs") or []
        print("无" if not errs else "")
        for e in errs:
            print("  -", e[:200])
        print("\n=== 结束状态 ===")
        print(json.dumps({"msgs": data.get("msgs"), "typing": data.get("typing")}, ensure_ascii=False))
        ws.close()
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
