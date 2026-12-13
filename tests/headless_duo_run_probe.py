"""无头 Chrome 实测（完整场景）：进两栏页 → 下发任务 → 观察页面行为。

要回答的问题：
1. 页面在刷什么接口？刷了多少次？
2. 下发后这一栏显示什么？流挂上没？
3. 服务端到底跑没跑？（/notes 的 running 字段）
4. 是不是「流反复被掐断重挂」导致的界面跳动？

用法: python tests/headless_duo_run_probe.py <url> <cookie> <pair_id>
"""
import json
import subprocess
import sys
import time
import urllib.request

import websocket

CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PORT = 9335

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
  // 统计 DOM 重建次数：innerHTML 被赋值 = 整块重画，界面会跟着闪
  // 直接包 innerHTML 的 setter：能抓到真正的调用栈（MutationObserver 的回调栈抓不到）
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
              stack: (new Error().stack || '').split('\\n').slice(1, 7).join(' | ').slice(0, 500),
            });
          }
        } catch (e) {}
        return desc.set.call(this, v);
      },
    });
  }
  const startObs = () => {
    document.querySelectorAll('.chat-messages').forEach(el => {
      try { obs.observe(el, {childList: true}); } catch (e) {}
    });
  };
  window.__startObs = startObs;
  const _setInterval = window.setInterval;
  try { sessionStorage.setItem('mono_disclaimer_ack', '1'); } catch (e) {}
  return 'ok';
})()
"""


def main():
    proc = subprocess.Popen(
        [
            CHROME, "--headless=new", f"--remote-debugging-port={PORT}",
            "--disable-gpu", "--no-first-run", "--no-default-browser-check",
            "--user-data-dir=C:/Users/Administrator/AppData/Local/Temp/k7so_probe3_profile",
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
        time.sleep(3)

        # 打开指定配对组：先切视图，再加载这一组的数据
        print("打开配对组:", ev(f"""
        (() => {{
          if (typeof duoShowDuo === 'function') duoShowDuo();
          if (typeof duoOpenPair === 'function') {{ try {{ duoOpenPair({pair_id}); return 'ok'; }} catch(e) {{ return 'err:'+e.message; }} }}
          return 'no-func';
        }})()"""))
        time.sleep(4)

        print("界面:", ev(
            "JSON.stringify({hash: location.hash,"
            "app: !document.querySelector('#app').classList.contains('hidden'),"
            "duoPanel: (document.querySelector('#duo-view')||{}).className || 'n/a'})"
        ))

        # 清零计数
        ev("window.__calls = []; window.__errs = []; window.__rebuilds = 0; window.__rebuildKeys = {};")
        ev("window.__startObs && window.__startObs();")

        # 下发任务
        print("\n下发任务:", ev("""
        (() => {
          const input = document.querySelector('#duo-a-input');
          const form = document.querySelector('#duo-a-form');
          if (!input || !form) return 'no-input:' + !!input + '/' + !!form;
          input.value = '用 run_shell 跑一条 echo hello 并告诉我结果';
          input.dispatchEvent(new Event('input', {bubbles: true}));
          form.requestSubmit ? form.requestSubmit() : form.dispatchEvent(new Event('submit', {bubbles:true, cancelable:true}));
          return 'submitted';
        })()"""))
        time.sleep(2)

        # 观察 60 秒，每 10 秒采样一次
        for i in range(6):
            time.sleep(10)
            snap = ev("""
            (() => {
              const duo = (typeof DUO !== 'undefined') ? {
                lanes: Object.fromEntries(Object.entries(DUO.lanes||{}).map(([k,v]) => [k, {
                  ctrl: !!v.ctrl, running: !!v.running, stale: v.stale||0,
                  typing: (v.typing||'').slice(0,50), msgs: (v.messages||[]).length,
                  seq: v.seq, sid: v.sessionId,
                }])),
                calls: (window.__calls||[]).length,
                notes: (DUO.notes||[]).length,
                lastNote: DUO.lastNote,
              } : {calls: (window.__calls||[]).length};
              return JSON.stringify(duo);
            })()""")
            print(f"  t+{(i+1)*10}s {snap}")

        raw = ev("""
        (() => {
          const byUrl = {};
          const streams = [];
          for (const c of (window.__calls||[])) {
            const key = c.u.replace(/\\?.*$/, '');
            byUrl[key] = (byUrl[key]||0)+1;
            if (key.includes('/stream')) streams.push(Math.round(c.t));
          }
          const top = Object.entries(byUrl).sort((a,b)=>b[1]-a[1]).slice(0,12);
          const lane = (typeof DUO!=='undefined' && DUO.lanes && DUO.lanes.a) ? DUO.lanes.a : null;
          return JSON.stringify({
            totalCalls: (window.__calls||[]).length,
            topUrls: top,
            streamTimes: streams,
            errs: (window.__errs||[]).slice(0,10),
            rebuilds: window.__rebuilds || 0,
            rebuildKeys: window.__rebuildKeys || {},
            rebuildStack: (window.__rebuildStack || []).slice(0, 20),
            laneA: lane ? {ctrl: !!lane.ctrl, running: !!lane.running, typing: lane.typing,
                           msgs: (lane.messages||[]).length, seq: lane.seq, sid: lane.sessionId} : null,
            bodyText: (document.body.innerText||'').slice(0, 1200),
          });
        })()""") or "{}"
        data = json.loads(raw)

        print("\n=== 请求统计（60 秒）===")
        print("总次数:", data.get("totalCalls"))
        for u, c in data.get("topUrls", []):
            print(f"  {c:4d}x  {u[:110]}")
        st = data.get("streamTimes") or []
        if st:
            print(f"\n=== /stream 请求 {len(st)} 次，时间(秒): ===")
            base = st[0]
            print("  ", [round((t - base) / 1000, 2) for t in st])
        print("\n=== DOM 重建次数（界面闪烁的直接原因）===")
        print("总重建:", data.get("rebuilds"))
        print("按容器:", json.dumps(data.get("rebuildKeys"), ensure_ascii=False))
        print("\n=== 重建调用栈（定位触发点）===")
        for item in (data.get("rebuildStack") or [])[:15]:
            print(f"  t+{item.get('t')}ms  {item.get('stack')}")
        print("\n=== JS 报错 ===")
        errs = data.get("errs") or []
        if not errs:
            print("无")
        for e in errs:
            print("  -", e[:200])
        print("\n=== A 栏状态 ===")
        print(json.dumps(data.get("laneA"), ensure_ascii=False))
        print("\n=== 页面文字 ===")
        print(data.get("bodyText", "")[:1200])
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
