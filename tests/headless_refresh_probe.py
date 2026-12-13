"""无头 Chrome 实测：两栏页「一直刷新、卡住不工作」的真实原因。

关键点：
- 免责声明用 sessionStorage 记，直接写入再刷新，跳过点按钮的不确定性；
- 用页面内注入的 fetch 计数器统计各接口调用次数（不受 CDP 事件竞态影响）；
- 抓 DUO 各字段实时值，看是「流被反复掐断」还是「轮询在刷但拿不到数据」。

用法: python tests/headless_refresh_probe.py <url> <cookie> <pair_id>
"""
import json
import subprocess
import sys
import time
import urllib.request

import websocket

CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PORT = 9334

url = sys.argv[1]
cookie = sys.argv[2] if len(sys.argv) > 2 else ""
pair_id = sys.argv[3] if len(sys.argv) > 3 else "0"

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
  const oe = console.error;
  console.error = function(){ window.__errs.push('console:' + Array.from(arguments).map(String).join(' ')); return oe.apply(this, arguments); };
  try { sessionStorage.setItem('mono_disclaimer_ack', '1'); } catch (e) {}
  return 'ok';
})()
"""


def main():
    proc = subprocess.Popen(
        [
            CHROME, "--headless=new", f"--remote-debugging-port={PORT}",
            "--disable-gpu", "--no-first-run", "--no-default-browser-check",
            "--user-data-dir=C:/Users/Administrator/AppData/Local/Temp/k7so_probe2_profile",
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

        def evaluate(expr):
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
        time.sleep(3)

        # 确认进了主界面
        print("当前界面:", evaluate(
            "JSON.stringify({login: !document.querySelector('#login-screen').classList.contains('hidden'),"
            "disc: !document.querySelector('#disclaimer-screen').classList.contains('hidden'),"
            "app: !document.querySelector('#app').classList.contains('hidden')})"
        ))

        # 直接切到两栏页
        if pair_id and pair_id != "0":
            evaluate(f"""
            (() => {{
              const hash = '#duo';
              if (location.hash !== hash) {{ location.hash = hash; }}
              if (typeof duoOpenPair === 'function') {{ try {{ duoOpenPair({pair_id}); }} catch(e) {{}} }}
              return 'navigated';
            }})()""")
            time.sleep(3)

        # 清零计数，开始观察
        evaluate("window.__calls = []; window.__errs = [];")
        print("\n观察 40 秒……")
        time.sleep(40)

        raw = evaluate("""
        (() => {
          const byUrl = {};
          for (const c of (window.__calls||[])) {
            const key = c.u.replace(/\\?.*$/, '');
            byUrl[key] = (byUrl[key]||0)+1;
          }
          const top = Object.entries(byUrl).sort((a,b)=>b[1]-a[1]).slice(0,14);
          const duo = (typeof DUO !== 'undefined') ? {
            hasPair: !!DUO.pair, pairId: DUO.pair && DUO.pair.id,
            timer: !!DUO.timer, polling: !!DUO.polling,
            openSeq: DUO.openSeq, lastNote: DUO.lastNote, tab: DUO.tab,
            lanes: Object.fromEntries(Object.entries(DUO.lanes||{}).map(([k,v]) => [k, {
              ctrl: !!v.ctrl, running: !!v.running, stale: v.stale||0,
              dispatchedAt: v.dispatchedAt||0, typing: (v.typing||'').slice(0,40),
              messages: (v.messages||[]).length,
            }])),
            notes: (DUO.notes||[]).length,
          } : null;
          return JSON.stringify({
            totalCalls: (window.__calls||[]).length,
            topUrls: top,
            errs: (window.__errs||[]).slice(0,12),
            duo,
            hash: location.hash,
            bodyText: (document.body.innerText||'').slice(0, 1800),
          });
        })()""") or "{}"

        data = json.loads(raw)
        print("\n=== 40 秒内页面发出的请求 ===")
        print("总次数:", data.get("totalCalls"))
        for u, c in data.get("topUrls", []):
            print(f"  {c:4d}x  {u[:120]}")
        print("\n=== JS 报错 ===")
        errs = data.get("errs") or []
        if not errs:
            print("无")
        for e in errs:
            print("  -", e[:200])
        print("\n=== DUO 状态 ===")
        print(json.dumps(data.get("duo"), ensure_ascii=False, indent=2)[:2500])
        print("\n=== 页面文字 ===")
        print(data.get("bodyText", "")[:1500])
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
