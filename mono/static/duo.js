/* 双模型协同：左右两栏各跑一个模型，中间是它们之间的对话。
 *
 * 这一层不碰单会话那套逻辑（#chat-messages 那套原样留在 #chat-layout 里），
 * 所有状态按栏分开：两栏同时流式输出也不会互相踩。
 */
const DUO = {
  pair: null,
  // 当前组里的栏：a~f。点哪个组的模型就切到哪个组，一次只看一个人干活
  lanes: {},
  keys: [],
  labels: { a: "", b: "" },
  names: { a: "", b: "" },
  groups: [],
  group: "P",
  notes: [],
  lastNote: 0,
  timer: 0,
  // 轮询空闲计数：连续两拍没有任何一栏在跑、也没有新记录，就把定时器停掉
  idlePolls: 0,
  polling: false,
  // 协同记录面板用户是不是贴在底部看：往上翻过就别每来一条新记录把他拽回去
  notesPinned: true,
  tab: "a",
};

// 组里有哪些栏：以服务端返回的 lane_list 为准，没有就退回 a/b
function duoLaneKeys() {
  const keys = (DUO.keys || []).filter((key) => DUO.lanes[key]);
  return keys.length ? keys : ["a", "b"];
}

function duoLabel(key) {
  return (DUO.labels && DUO.labels[key]) || `模型${String(key || "").toUpperCase()}`;
}

/* 当前打开的是哪一组（没有组就是 0） */
function duoPairId() {
  return Number(DUO.pair ? DUO.pair.id : 0);
}

/* 左轨里同一个栏位（a/b…）在每个组都有一份，查 tab 必须连组一起认。
   以前只按 data-lane-tab 取第一个，命中的永远是排在最前的 P 组：
   L 组里的 a 跑起来，亮的是 P 组的 a；P 组的 a 停下，亮着的却是别人。 */
function duoTabEl(key, pairId) {
  const want = pairId === undefined ? duoPairId() : Number(pairId || 0);
  const tabs = document.querySelectorAll(`[data-lane-tab="${key}"]`);
  for (const tab of tabs) {
    if (Number(tab.dataset.pair || 0) === want) return tab;
  }
  return null;
}

/* 高亮框画在整行上（含「···」）：按钮自己只管状态，行跟着按钮一起亮/闪/变暗 */
function duoSyncTabRow(tab) {
  const row = tab && tab.closest(".duo-tab-row");
  if (!row) return;
  row.classList.toggle("active", tab.classList.contains("active"));
  row.classList.toggle("run", tab.classList.contains("run"));
  row.classList.toggle("off", tab.classList.contains("off"));
}

/* 舞台里的栏是克隆出来的：a 那一节当模板，c~f 用它的结构生成，
   id / data-lane 全部换成自己的，事件再绑一次 */
function duoEnsureLaneDom(slot) {
  const exists = document.querySelector(`#duo-stage .duo-lane[data-lane="${slot}"]`);
  if (exists) return exists;
  const tpl = document.querySelector('#duo-stage .duo-lane[data-lane="a"]');
  if (!tpl) return null;
  const node = tpl.cloneNode(true);
  node.dataset.lane = slot;
  node.classList.remove("active");
  node.querySelectorAll("[id]").forEach((el) => {
    el.id = el.id.replace(/^duo-a-/, `duo-${slot}-`);
  });
  node.querySelectorAll("[data-lane]").forEach((el) => {
    if (el !== node) el.dataset.lane = slot;
  });
  const name = node.querySelector(".duo-lane-name");
  if (name) name.textContent = `模型${slot.toUpperCase()}`;
  // 克隆是深拷贝：模板里如果正摆着别人的对话，会原样复制到新栏。
  // 内容一律由 duoRender 按这一栏自己的消息重画，这里先清空，避免一两帧里露出别人的话
  const stream = node.querySelector(".chat-messages");
  if (stream) stream.innerHTML = "";
  node.querySelectorAll(".duo-lane-menu").forEach((menu) => menu.classList.add("hidden"));
  const placeholder = node.querySelector("textarea");
  if (placeholder) placeholder.placeholder = `只交代模型${slot.toUpperCase()}，例如：你负责跑接口清单`;
  document.getElementById("duo-stage").appendChild(node);
  return node;
}

function duoEl(key) {
  return document.getElementById(`duo-${key}-messages`);
}

function duoLaneNew(key) {
  return {
    key,
    // 这一栏属于哪个组：所有写入都先核对它，换组后旧对象再也画不进新组的 DOM
    pairId: duoPairId(),
    sessionId: 0,
    provider: "",
    modelName: "",
    modelId: "",
    messages: [],
    // 这一栏自己在测的域名：按栏存，不跟组、不跟别的模型共用
    domain: "",
    domains: [],
    typing: "",
    typingAt: 0,
    seq: 0,
    running: false,
    // 这一栏参不参与：关掉就只剩另一栏单模型干活
    active: true,
    ctrl: null,
    pinned: true,
    paint: 0,
    dirty: false,
    // 当前画出来的消息指纹：内容没变就不重建 DOM（见 duoRender）
    msgSigs: null,
  };
}

function duoBudget(count) {
  const chip = document.getElementById("duo-budget");
  if (!chip) return;
  const left = Number(count || 0);
  chip.classList.remove("hidden");
  // 负数 = 不限次：不给「还剩几次」的数字，免得看起来像快用完了
  chip.textContent = left < 0 ? "互相唤醒 不限次" : `互相唤醒 ${left} 次`;
  chip.classList.toggle("low", left === 0);
  chip.title = left < 0
    ? "情报与交接会一直送，不按次数掐断"
    : "两个模型互相叫醒的次数，用完只记账不再打断对方";
}

// 没配模型时把发送口封掉，别让人点了才弹一句「没有可用模型」
function duoGateSends(ready) {
  const has = ready === undefined ? duoReadyProviders().length > 0 : !!ready;
  duoLaneKeys().forEach((key) => {
    const lane = DUO.lanes[key];
    const off = !!lane && lane.active === false;
    const form = document.getElementById(`duo-${key}-form`);
    if (form) {
      form.querySelectorAll("button").forEach((btn) => {
        btn.disabled = !has || off;
        btn.title = off ? "这一栏已关闭，打开后才能下发" : (has ? "" : "没有可用模型");
      });
    }
    const input = document.getElementById(`duo-${key}-input`);
    if (input) input.disabled = off;
  });
  const both = document.querySelector("#duo-both-form button");
  if (both) {
    both.disabled = !has;
    both.title = has ? "" : "没有可用模型";
  }
}

/* 单栏开关：关掉就整栏变暗、输入口锁住，只剩另一栏干活 */
function duoApplyActive(key) {
  const lane = DUO.lanes[key];
  if (!lane) return;
  const off = lane.active === false;
  const box = document.querySelector(`.duo-lane[data-lane="${key}"]`);
  if (box) box.classList.toggle("off", off);
  const input = document.getElementById(`duo-${key}-input`);
  if (input) input.disabled = off;
  const toggle = document.getElementById(`duo-${key}-on`);
  if (toggle) toggle.checked = !off;
  duoSetState(key);
}

async function duoSetLaneActive(key, on) {
  const lane = DUO.lanes[key];
  if (!lane) return;
  lane.active = !!on;
  if (!on && lane.running) await duoStopLane(key).catch(() => {});
  duoApplyActive(key);
  if (!DUO.pair) {
    duoGateSends();
    return;
  }
  try {
    await api(`/api/chat/pairs/${DUO.pair.id}/lanes/${key}`, {
      method: "PATCH",
      body: { active: !!on },
    });
    toast(on ? `${duoLabel(key)} 已开启` : `${duoLabel(key)} 已关闭，这一栏不再接活`);
    duoRefreshGroups().catch(() => {});
  } catch (error) {
    lane.active = !on;
    duoApplyActive(key);
    toast(error.message, "error");
  }
}

/* 一个页面只摆一个会话：点谁看谁，中间换成谁的工作过程 */
function duoShowLane(key, focus) {
  const want = DUO.lanes[key] ? key : duoLaneKeys()[0];
  // 同一时刻只留一条流：切走的那一栏先摘掉，否则来回点几次就把浏览器
  // 同站的 6 条连接占满，之后的切组/下发全卡住
  Object.entries(DUO.lanes || {}).forEach(([k, lane]) => {
    if (k === want || !lane || !lane.ctrl) return;
    try { lane.ctrl.abort(); } catch (error) { /* 已经关了就算了 */ }
    lane.ctrl = null;
  });
  DUO.tab = want;
  document.querySelectorAll("#duo-stage .duo-lane").forEach((box) => {
    box.classList.toggle("active", box.dataset.lane === want);
  });
  // 只亮当前这一组的 tab：别的组也有同名的 a/b，不能跟着一起高亮
  const pairId = duoPairId();
  document.querySelectorAll("[data-lane-tab]").forEach((tab) => {
    const on = tab.dataset.laneTab === want && Number(tab.dataset.pair || 0) === pairId;
    tab.classList.toggle("active", on);
    tab.setAttribute("aria-selected", String(on));
    duoSyncTabRow(tab);
  });
  try { localStorage.setItem("duo.tab", want); } catch (error) { /* 隐身模式忽略 */ }
  // 藏起来的时候量不到高度，切回来要重新贴到底
  const lane = DUO.lanes[want];
  if (lane && lane.sessionId) {
    duoRender(want, "bottom");
    // 这一栏在跑但没挂流（刚从别处切过来）：先按库补一次落后的事件，再接上
    if (lane.running && !lane.ctrl) {
      duoReload(want, true)
        .catch(() => {})
        .then(() => {
          if (DUO.lanes[want] === lane && lane.running && !lane.ctrl) {
            duoAttach(want).catch(() => {});
          }
        });
    }
  }
  // 切到在跑的那一栏：轮询要开着（闲着的时候定时器是停掉的）
  if (typeof duoPollBusy === "function" && duoPollBusy()) duoEnsurePolling();
  if (focus) document.getElementById(`duo-${want}-input`)?.focus();
}

function duoStoredTab() {
  try {
    const saved = localStorage.getItem("duo.tab") || "";
    return DUO.lanes[saved] ? saved : duoLaneKeys()[0];
  } catch (error) {
    return duoLaneKeys()[0];
  }
}

/* 上次看的是哪一组：刷新回原处，不让人从 L 组被弹回 P 组 */
function duoSavedPair() {
  try { return Number(localStorage.getItem("duo.pair") || 0) || 0; } catch (error) { return 0; }
}

function duoSavePair(pairId) {
  try {
    if (pairId) localStorage.setItem("duo.pair", String(Number(pairId)));
    else localStorage.removeItem("duo.pair");
  } catch (error) { /* 隐身模式忽略 */ }
}

/* 清空一栏的对话记录：会话、记忆、工作目录都保留，只是把这一栏翻篇 */
async function duoClearLane(key) {
  const lane = DUO.lanes[key];
  if (!lane) return;
  if (lane.running) {
    toast("这一栏还在跑，先点「停这一栏」再清空", "error");
    return;
  }
  if (!confirm(`清空这栏的对话记录？会话、记忆和共享目录都留着，只把消息清掉。`)) return;
  if (DUO.pair && lane.sessionId) {
    await api(`/api/chat/sessions/${lane.sessionId}/messages`, { method: "DELETE" });
  }
  lane.messages = [];
  lane.seq = 0;
  lane.typing = "";
  lane.pinned = true;
  lane.msgSigs = null;
  duoRender(key, "");
  duoSetState(key);
  toast("这一栏已清空");
}

/* 栏头的齿轮：模型以外的配置都收进它展开的面板，点别处或按 Esc 收起 */
function duoCloseMenus(except) {
  duoLaneKeys().forEach((key) => {
    if (key === except) return;
    const menu = document.getElementById(`duo-${key}-menu`);
    const gear = document.getElementById(`duo-${key}-gear`);
    if (menu) menu.classList.add("hidden");
    if (gear) {
      gear.classList.remove("on");
      gear.setAttribute("aria-expanded", "false");
    }
  });
}

function duoToggleMenu(key, on) {
  const menu = document.getElementById(`duo-${key}-menu`);
  const gear = document.getElementById(`duo-${key}-gear`);
  if (!menu) return;
  const show = on === undefined ? menu.classList.contains("hidden") : !!on;
  duoCloseMenus(show ? key : "");
  menu.classList.toggle("hidden", !show);
  if (gear) {
    gear.classList.toggle("on", show);
    gear.setAttribute("aria-expanded", String(show));
  }
}

/* 清空中间的协同记录：两栏各自的对话不动 */
async function duoClearNotes() {
  if (DUO.pair) {
    if (!confirm("清空中间的协同记录？两栏各自的对话不受影响。")) return;
    await api(`/api/chat/pairs/${DUO.pair.id}/notes`, { method: "DELETE" });
  }
  DUO.notes = [];
  DUO.lastNote = 0;
  duoRenderNotes([]);
  toast("协同记录已清空");
}

/* 只停这一栏：另一栏继续跑，不影响它的会话 */
async function duoStopLane(key) {
  const lane = DUO.lanes[key];
  if (!DUO.pair || !lane || !lane.sessionId) return;
  await api(`/api/chat/pairs/${DUO.pair.id}/stop?lane=${key}`, { method: "POST" });
  if (lane.ctrl) { lane.ctrl.abort(); lane.ctrl = null; }
  lane.running = false;
  lane.typing = "";
  lane.waiting = false;
  lane.dispatchedAt = 0;
  duoSetState(key);
  duoRender(key, "");
  toast(`${duoLabel(key)} 已停止`);
}

function duoSetState(key) {
  const lane = DUO.lanes[key];
  const chip = document.getElementById(`duo-${key}-state`);
  if (!chip || !lane) return;
  const ready = duoReadyProviders().length > 0;
  duoGateSends(ready);
  const running = !!(lane.sessionId && lane.running);
  const off = lane.active === false;
  chip.textContent = off
    ? "已关闭"
    : lane.sessionId
      ? (running ? "运行中" : "空闲")
      : (DUO.pair ? "待开工" : "选好就能开始");
  // 单栏停止按钮只在真跑着的时候露出来
  const stop = document.getElementById(`duo-${key}-stop`);
  if (stop) stop.classList.toggle("hidden", !(running && !off));
  // hidden 要跟着 className 一起写：整串覆盖会把隐藏状态冲掉
  chip.className = `duo-state${running ? " on" : ""}${ready ? "" : " hidden"}`;
  duoRenderDomain(key);
  // 左轨跟着栏头一起变：谁知道谁在跑、谁被关掉，不用切过去看
  const tab = duoTabEl(key);
  if (tab) {
    tab.classList.toggle("run", running);
    tab.classList.toggle("off", off);
    duoSyncTabRow(tab);
  }
  if (tab) {
    const tabState = tab.querySelector(".duo-tab-state");
    // 左轨只写状态（运行中 / 空闲），「在看哪一栏」交给整行高亮表达
    if (tabState) tabState.textContent = chip.textContent;
    const tabModel = tab.querySelector(".duo-tab-model");
    // 写具体模型（gpt-4o-mini / deepseek-chat），厂商名在 title 里
    if (tabModel) tabModel.textContent = lane.modelId || lane.modelName || "未选模型";
    const tabName = tab.querySelector(".duo-tab-name");
    if (tabName) tabName.textContent = duoLabel(key);
  }
}

/* 模型下拉：选项来自 API 中心已经配好并检测通过的那些 */
function duoReadyProviders() {
  return state.chatProviders || [];
}

function duoStoredModel(key) {
  try { return localStorage.getItem(`duo.model.${key}`) || ""; } catch (error) { return ""; }
}

function duoStoreModel(key, value) {
  try { localStorage.setItem(`duo.model.${key}`, value || ""); } catch (error) { /* 隐身模式存不了，不影响用 */ }
}

function duoStoredDir() {
  try { return localStorage.getItem("duo.workdir") || ""; } catch (error) { return ""; }
}

function duoStoreDir(value) {
  try { localStorage.setItem("duo.workdir", value || ""); } catch (error) { /* 同上 */ }
}

function duoFillModels() {
  const providers = duoReadyProviders();
  const keys = providers.map((item) => item.key);
  duoLaneKeys().forEach((key, index) => {
    const select = document.getElementById(`duo-${key}-model`);
    if (!select) return;
    const stored = duoStoredModel(key);
    // 组里第 3 个模型没有「默认的第 3 个接口」：没有存过就用第一个
    const fallback = keys[index] || keys[0] || "";
    const want = keys.includes(stored) ? stored : fallback;
    select.innerHTML = providers.length
      ? providers.map((item) => `<option value="${esc(item.key)}">${esc(item.name)}${item.model ? ` · ${esc(item.model)}` : ""}</option>`).join("")
      : `<option value="">没有可用模型</option>`;
    select.disabled = !providers.length;
    if (want) select.value = want;
    select.title = select.selectedOptions[0]?.textContent || select.value;
    const lane = DUO.lanes[key];
    if (lane) {
      lane.provider = select.value;
      lane.modelName = select.selectedOptions[0]?.textContent || select.value;
      lane.modelId = providers.find((item) => item.key === select.value)?.model || "";
    }
  });
}

/* ---------------- 记忆空间：两栏各读各的 ---------------- */

function duoMemorySpaces() {
  return DUO.memories || [];
}

function duoStoredMemory(key) {
  try {
    return Number(localStorage.getItem(`mono_duo_memory_${key}`) || 0) || 0;
  } catch (error) {
    return 0;
  }
}

function duoStoreMemory(key, value) {
  try { localStorage.setItem(`mono_duo_memory_${key}`, String(Number(value || 0))); } catch (error) { /* 隐私模式下写不进去，忽略 */ }
}

// 下拉里只放短名：「客户A · 白盒记忆」显示成「客户A」，全名放 title，栏头才放得下
function duoMemoryShort(name) {
  const text = String(name || "").trim();
  if (!text) return "默认记忆";
  const head = text.split("·")[0].trim();
  return head.length >= 2 ? head : text.slice(0, 10);
}

function duoMemoryFull(select) {
  const spaces = duoMemorySpaces();
  const id = Number(select.value || 0);
  const hit = spaces.find((item) => Number(item.id || 0) === id);
  return String((hit && hit.name) || "默认记忆");
}

function duoMemoryOptions(selected) {
  const spaces = duoMemorySpaces();
  if (!spaces.length) return `<option value="0">默认记忆</option>`;
  const want = Number(selected || 0);
  return spaces.map((item) => (
    `<option value="${Number(item.id || 0)}" title="${esc(item.name || "默认记忆")}" ${Number(item.id || 0) === want ? "selected" : ""}>${esc(duoMemoryShort(item.name))}</option>`
  )).join("");
}

async function duoFillMemories() {
  const seqAt = DUO.openSeq || 0;
  const pairAt = duoPairId();
  const data = await api("/api/memory/spaces").catch(() => ({ spaces: [] }));
  // 取列表这段时间里又换了组：这份结果只对上一组有意义，别往新组的 DOM 上写
  if ((DUO.openSeq || 0) !== seqAt || duoPairId() !== pairAt) return;
  DUO.memories = data.spaces || [];
  duoLaneKeys().forEach((key) => {
    const select = document.getElementById(`duo-${key}-memory`);
    if (!select) return;
    const lane = DUO.lanes[key] || {};
    const current = DUO.pair
      ? Number(lane.memory || (DUO.pair[`memory_${key}`] || 0))
      : duoStoredMemory(key);
    select.innerHTML = duoMemoryOptions(current);
    select.value = String(current);
    select.title = `这一栏读哪份记忆：${duoMemoryFull(select)}`;
  });
}

function duoBindMemorySelect(key, select) {
  select.addEventListener("change", () => {
    const value = Number(select.value || 0);
    duoStoreMemory(key, value);
    select.title = `这一栏读哪份记忆：${duoMemoryFull(select)}`;
    if (!DUO.pair) return;  // 草稿态：先记着，建组时按这个来
    const body = { memory: value };
    api(`/api/chat/pairs/${DUO.pair.id}/lanes/${key}`, { method: "PATCH", body })
      .then((pair) => {
        if (pair) DUO.pair = pair;
        toast(`这一栏的记忆已切到「${duoMemoryFull(select)}」，下一轮生效`);
      })
      .catch((error) => {
        toast(error.message, "error");
        duoOpenPair(DUO.pair.id).catch(() => {});
      });
  });
}

function duoFromDetail(detail) {
  const messages = (detail.messages || [])
    .filter((item) => item.role !== "tool")
    .map((item) => {
      if (item.role === "finding") {
        let card = {};
        try { card = JSON.parse(item.content || "{}"); } catch (error) { card = { title: item.content || "" }; }
        return { role: "finding", finding: card || {} };
      }
      if (item.role === "user" && item.level === "auto") return { ...item, auto: true };
      return item;
    });
  (detail.choices || []).forEach((item) => {
    messages.push({
      role: "choice",
      choice_id: item.id,
      question: item.question,
      options: item.options || [],
      allow_custom: !!item.allow_custom,
      decision: "pending",
    });
  });
  (detail.pending || []).forEach((item) => {
    messages.push({
      role: "confirm",
      action_id: item.id,
      tool: item.tool,
      label: item.label,
      summary: item.summary,
      args: item.args || {},
      decision: "pending",
    });
  });
  return messages;
}

/* 正在跑就一定有提示：后端有些阶段只发工具事件、不发 status，此前会出现
   「还在干活但界面一片安静」。这里兜一层，只要 running 就至少写「思考中…」，
   等它自己发了更具体的状态再覆盖。等用户点确认/选项卡时不算思考。

   另一头的问题：没挂流的栏（浏览器同站只给 6 条连接，只能给当前栏挂流）
   收到的事件有限，lane.typing 会一直停在「已下发，等它接话」那句旧话上，
   而且它把下面的「思考中…」兜底挡住了——界面看着像卡住。
   所以这里加一条：typing 超过 STALE 毫秒没更新，就当它是陈旧文案，
   回落成「思考中…」，至少让用户看得出这一栏还在跑。 */
const DUO_TYPING_STALE_MS = 4000;
/* 下发后的宽限期：任务刚发出去时，服务端的后台表里还没有这一条，
   头几拍的 running 一定是 false。这段时间里以本地状态为准，
   别让「思考中…」闪一下就没了。 */
const DUO_RUN_GRACE_MS = 12000;

function duoTypingText(lane) {
  const text = String(lane.typing || "");
  const stale = lane.typingAt && (Date.now() - Number(lane.typingAt)) > DUO_TYPING_STALE_MS;
  if (text && !stale) return text;
  if (lane.running && !lane.waiting) return "思考中…";
  return text;
}

function duoTypingHtml(lane) {
  const text = duoTypingText(lane);
  if (!text) return "";
  return `<div class="chat-typing duo-typing"><span class="dot"></span><span class="typing-text">${esc(text)}</span></div>`;
}

/* 这一栏当前画出来的消息指纹：一样就说明界面不需要重画。
   逐条记「身份 + 正文长度 + 卡片状态」，返回数组，方便逐条比出到底哪条变了。

   ★ 「思考中…」那行**不进**指纹。那行带秒数、每秒都在变（stale 判定还会让它在
   「执行下一步…」和「思考中…」之间来回跳），进了指纹等于每隔一秒就把整个消息区
   重建一次——界面看起来就是「一直在闪、一直没进展」，用户以为程序卡死了。
   它自己走 duoRefreshTyping 单独更新，一行的事，不牵动别的消息。 */
function duoMessageSigs(messages, firstShown) {
  const shown = messages.slice(firstShown);
  const out = [];
  for (let i = 0; i < shown.length; i += 1) {
    const m = shown[i];
    let sig = `${m.role}:${String(m.content || "").length}:${m.error ? 1 : 0}:${m.streaming ? 1 : 0}`;
    if (m.role === "choice" || m.role === "confirm") {
      sig += `:${m.choice_id || m.action_id || ""}:${m.decision || ""}`;
    }
    if (m.role === "finding") sig += `:${m.id || m.finding_id || ""}:${m.status || ""}`;
    out.push(sig);
  }
  return out;
}

/* 比一比新旧指纹：一条都没变返回 null；变了返回变了的下标；
   条数都对不上返回 "all"（说明结构变了，只能整块重画）。 */
function duoDiffSigs(oldSigs, newSigs) {
  if (!oldSigs || oldSigs.length !== newSigs.length) return "all";
  const changed = [];
  for (let i = 0; i < newSigs.length; i += 1) {
    if (oldSigs[i] !== newSigs[i]) changed.push(i);
  }
  return changed.length ? changed : null;
}

/* 内容没变、只是「思考中…」那行要动的时候，只改那一行，
   不去重建整个消息区——重建一次，滚动位置和选区就没了。 */
function duoRefreshTyping(key, lane, box) {
  const text = duoTypingText(lane);
  const node = box.querySelector(".duo-typing");
  if (!text) {
    if (node) node.remove();
    return;
  }
  if (!node) {
    box.insertAdjacentHTML("beforeend", duoTypingHtml(lane));
    return;
  }
  const label = node.querySelector(".typing-text");
  if (label && label.textContent !== text) label.textContent = text;
}

function duoBubble(message, index, role) {
  const text = String(message.content || "");
  const streaming = !!message.streaming;
  // 走同一份缓存：一条长结论不因为每次重画就重新解析一遍 Markdown
  const body = streaming ? esc(text) : (typeof bubbleBody === "function" ? bubbleBody(message, text) : mdLite(text));
  const autoTag = message.auto ? `<span class="chat-auto-tag">自动</span>` : "";
  const copyBtn = streaming
    ? ""
    : `<div class="chat-actions"><button class="chat-copy" data-duo-copy="${index}" title="复制这条">复制</button></div>`;
  return `<div class="chat-msg ${message.role}" data-idx="${index}">
    <div class="chat-role">${message.role === "user" ? "你" : esc(role || "助手")}${autoTag}</div>
    <div class="chat-bubble${message.error ? " error" : ""}${streaming ? " streaming" : ""}">${body}</div>
    ${copyBtn}
  </div>`;
}

function duoRender(key, anchor) {
  const lane = DUO.lanes[key];
  const box = duoEl(key);
  // 栏对象还带着上一组的组号：这一笔不属于当前组，一个像素都不许画
  if (lane && lane.pairId && lane.pairId !== duoPairId()) return;
  if (!lane || !box) return;
  if (!lane.sessionId) {
    box.innerHTML = duoReadyProviders().length
      ? `<div class="chat-empty duo-empty"><p>${esc(lane.modelName || "这一栏")} 已就位。写一句话就开始；点左边的人切过去看他的过程，右边是两边互相交代的记录。</p></div>`
      : `<div class="chat-empty duo-empty"><p>没有可用模型</p></div>`;
    return;
  }
  const messages = lane.messages || [];
  // 划词期间别整页重建，松手后由 flush 补画（和单会话里一样的处理）
  const cardSig = messages
    .filter((item) => item.role === "choice" || item.role === "confirm")
    .map((item) => String(item.choice_id || item.action_id || ""))
    .join(",");
  if (chatDragging() && box.childElementCount && cardSig === (box.dataset.cards || "")) {
    lane.dirty = true;
    return;
  }
  box.dataset.cards = cardSig;
  const lastMsg = messages[messages.length - 1];
  const mode = anchor || (lastMsg && (lastMsg.role === "choice" || lastMsg.role === "confirm") ? "answer" : "");
  const prevTop = box.scrollTop;
  const wasPinned = lane.pinned === undefined || lane.pinned === null ? true : lane.pinned || chatPinned(box);
  if (!messages.length && !duoTypingText(lane)) {
    box.innerHTML = `<div class="chat-empty duo-empty"><p>等一句话就开始。${esc(lane.modelName || "")} 的每一步都会留在这里。</p></div>`;
    lane.pinned = true;
    lane.msgSigs = null;
    return;
  }
  // 同样只铺最近这些条：一栏跑一天下来能有上千条，全塞进 DOM 会卡到打不动字
  const windowSize = Math.max(240, Number(lane.window) || 240);
  const firstShown = Math.max(0, messages.length - windowSize);
  const shown = firstShown ? messages.slice(firstShown) : messages;

  // ★ 内容没变就别碰 DOM（v3.7.33）
  // 这一栏每 1.5 秒被轮询重画一次，每次都是 innerHTML 整块替换：
  // 消息区被清空重建 → 滚动位置、选区、焦点全丢 → 界面看起来「一直在闪、一直没进展」。
  // 实测一栏跑一分钟被重建 10 次，其中大半是「思考中…」那行的秒数把指纹改掉了——
  // 指纹里不该有它，那行自己单独更新就行。
  const msgSigs = duoMessageSigs(messages, firstShown);
  const changed = duoDiffSigs(lane.msgSigs, msgSigs);
  if (changed === null && box.childElementCount) {
    // 一条都没变：只是「思考中…」那行要动，只改那一行
    duoRefreshTyping(key, lane, box);
    lane.dirty = false;
    return;
  }
  // 只有最后一条在长（模型正在流式输出）：只补那一条气泡，不重建整块
  if (changed !== "all" && changed.length === 1 && box.childElementCount
      && changed[0] === msgSigs.length - 1) {
    const tail = messages[messages.length - 1];
    if (tail && tail.role === "assistant" && tail.streaming && duoPaint(key)) {
      lane.msgSigs = msgSigs;
      duoRefreshTyping(key, lane, box);
      lane.dirty = false;
      return;
    }
  }

  const earlier = firstShown
    ? `<button class="chat-earlier" data-duo-earlier="${key}" type="button">更早的 ${firstShown} 条已折叠 · 点开</button>`
    : "";
  const parts = shown.map((message, offset) => {
    const index = offset + firstShown;
    if (message.role === "tool" || message.role === "activity") return "";
    if (message.role === "progress") return chatProgress(message);
    if (message.role === "finding") return chatFindingCard(message);
    if (message.role === "confirm") return chatConfirmCard(message);
    if (message.role === "choice") return chatChoiceCard(message);
    return duoBubble(message, index, lane.modelName);
  }).join("");
  const keep = chatHasSelection(box) ? captureChatSelection(box) : null;
  box.innerHTML = earlier + parts + duoTypingHtml(lane);
  if (keep) restoreChatSelection(box, keep);
  lane.msgSigs = msgSigs;
  lane.dirty = false;
  if (!box.clientHeight) return;
  if (mode === "answer") {
    scrollToLastCard(box);
    lane.pinned = chatPinned(box);
    return;
  }
  if (mode === "bottom" || wasPinned) {
    pinChatBottom(box);
    lane.pinned = true;
  } else {
    box.scrollTop = prevTop;
    lane.pinned = chatPinned(box);
  }
}

/* 流式增量只改最后一条气泡，不整页重排：两栏同时输出时这是唯一不卡的办法。
   返回值：true = 已经就地补好了；false = 补不了（气泡还没建起来），交给调用方整块重画。 */
function duoPaint(key) {
  const lane = DUO.lanes[key];
  const box = duoEl(key);
  if (!lane || !box) return false;
  const last = lane.messages[lane.messages.length - 1];
  if (!last || last.role !== "assistant" || !last.streaming) return false;
  const nodes = box.querySelectorAll(".chat-msg.assistant");
  const node = nodes[nodes.length - 1];
  const bubble = node && node.querySelector(".chat-bubble");
  if (!bubble) return false;
  bubble.classList.add("streaming");
  bubble.textContent = String(last.content || "");
  if (lane.pinned !== false) pinChatBottom(box);
  return true;
}

function duoSchedulePaint(key) {
  const lane = DUO.lanes[key];
  if (!lane || lane.paint) return;
  lane.paint = requestAnimationFrame(() => {
    lane.paint = 0;
    // 气泡还没建起来就补不了（第一条增量刚到）：那时才整块重画一次
    if (!duoPaint(key)) duoRender(key, "bottom");
  });
}

function duoFinalize(key) {
  const lane = DUO.lanes[key];
  if (!lane) return;
  const last = lane.messages[lane.messages.length - 1];
  if (last && last.role === "assistant" && last.streaming) last.streaming = false;
}

function duoTrim(key) {
  const lane = DUO.lanes[key];
  if (!lane) return;
  const last = lane.messages[lane.messages.length - 1];
  if (last && last.role === "assistant" && !String(last.content || "").trim()) {
    lane.messages.pop();
  }
}

function duoEvent(key, event, owner) {
  // 这条流属于哪一栏，就只写哪一栏：换组之后 DUO.lanes[key] 已经是别的组的同名栏，
  // 旧流再来一条就会把 P 组的对话写进 L 组。owner 不在编上就直接丢掉。
  if (owner && DUO.lanes[key] !== owner) return;
  if (owner && owner.pairId && owner.pairId !== duoPairId()) return;
  const lane = owner || DUO.lanes[key];
  if (!lane || !event || !event.type) return;
  const messages = lane.messages;
  let anchor = "";
  if (event.type === "status") {
    lane.typing = event.message || "思考中…";
    lane.typingAt = Date.now();
    lane.waiting = false;
  } else if (event.type === "delta") {
    const last = messages[messages.length - 1];
    if (last && last.role === "assistant" && last.streaming) {
      last.content += event.content || "";
    } else {
      messages.push({ role: "assistant", content: event.content || "", streaming: true });
    }
    lane.typing = "";
    lane.waiting = false;
    duoSchedulePaint(key);
    return;
  } else if (event.type === "progress") {
    duoFinalize(key);
    const text = String(event.content || "").trim();
    const level = event.level || "";
    if (text) {
      const last = messages[messages.length - 1];
      const replacing = last && last.role === "progress" && last.level === "loading";
      const same = last && last.role === "progress" && String(last.content || "") === text;
      if (replacing) messages[messages.length - 1] = { role: "progress", content: text, level };
      else if (!same && !recentProgressDup(messages, text)) messages.push({ role: "progress", content: text, level });
    }
    lane.typing = "继续下一步";
    lane.typingAt = Date.now();
    lane.waiting = false;
    if (text && progressIsKey(level, text) && lane.pinned !== false) {
      anchor = "bottom";
      lane.pinned = true;
    }
  } else if (event.type === "finding") {
    // 对话里只记一笔「已归档」，连续的合成一条；漏洞本身只在漏洞结果页展示
    duoFinalize(key);
    const prevFinding = messages[messages.length - 1];
    if (prevFinding && prevFinding.role === "finding") {
      prevFinding.count = Number(prevFinding.count || 1) + 1;
      prevFinding.finding = findingMerge(prevFinding.finding, event.finding);
    } else {
      messages.push({ role: "finding", finding: event.finding || {}, count: 1 });
    }
    lane.typing = "继续下一步";
    lane.typingAt = Date.now();
    if (lane.pinned !== false) {
      anchor = "bottom";
      lane.pinned = true;
    }
    if (state.page === "findings") { startFindingsWatch(); loadFindings({ quiet: true }).catch(() => {}); }
    if (state.page === "dashboard") loadDashboard().catch(() => {});
  } else if (event.type === "activity" || event.type === "tool") {
    duoFinalize(key);
    lane.waiting = false;
    if (!lane.typing) {
      lane.typing = "执行下一步…";
      lane.typingAt = Date.now();
    }
  } else if (event.type === "message") {
    const text = event.content || "";
    const last = messages[messages.length - 1];
    if (last && last.role === "assistant" && last.streaming) {
      if (text) last.content = text;
      last.streaming = false;
    } else {
      messages.push({ role: "assistant", content: text });
    }
    lane.typing = "";
  } else if (event.type === "confirm") {
    duoTrim(key);
    duoFinalize(key);
    messages.push({
      role: "confirm",
      action_id: event.action_id,
      tool: event.tool,
      label: event.label,
      args: event.args,
      summary: event.summary,
      decision: "pending",
    });
    lane.typing = "";
    lane.waiting = true;
    anchor = "answer";
  } else if (event.type === "choice") {
    duoTrim(key);
    duoFinalize(key);
    messages.push({
      role: "choice",
      choice_id: event.choice_id,
      question: event.question,
      options: event.options || [],
      allow_custom: !!event.allow_custom,
      decision: "pending",
    });
    lane.typing = "";
    lane.waiting = true;
    anchor = "answer";
  } else if (event.type === "cancelled") {
    duoFinalize(key);
    lane.typing = "";
    lane.running = false;
    messages.push({ role: "progress", content: event.message || "已按你的要求停止这一轮", level: "step" });
    duoSetState(key);
  } else if (event.type === "error") {
    duoFinalize(key);
    const friendly = friendlyChatError(event.message);
    messages.push({ role: "assistant", content: friendly, error: true });
    lane.typing = "";
    toast(`${DUO.names[key] || key.toUpperCase()}：${friendly}`, "error");
  } else if (event.type === "auto_continue") {
    duoFinalize(key);
    const text = String(event.text || "继续");
    messages.push({ role: "user", content: text, auto: true });
    messages.push({ role: "progress", content: `自动继续（第 ${event.round || 2} 轮）：已替你发出「${text}」`, level: "step" });
    const cov = event.coverage || {};
    if (cov.selected) {
      messages.push({
        role: "progress",
        content: `能力台账：已验 ${cov.done}/${cov.selected} 项（${cov.percent}%），还剩 ${cov.pending} 项`,
        level: "step",
      });
    }
    lane.typing = `自动继续中 · 第 ${event.round || 2} 轮已开始`;
    lane.typingAt = Date.now();
    if (lane.pinned !== false) {
      anchor = "bottom";
      lane.pinned = true;
    }
  } else if (event.type === "auto_end") {
    duoFinalize(key);
    lane.typing = "";
    messages.push({ role: "progress", content: `自动继续结束：${event.reason || "已完成"}（共 ${event.rounds || 1} 轮）`, level: "step" });
    if (lane.pinned !== false) anchor = "bottom";
  } else if (event.type === "done") {
    duoFinalize(key);
    lane.typing = "";
    let lastUser = -1;
    messages.forEach((item, index) => { if (item.role === "user") lastUser = index; });
    const answered = messages.slice(lastUser + 1).some((item) => {
      if (item.role === "choice" || item.role === "confirm") return true;
      return item.role === "assistant" && String(item.content || "").trim() !== "";
    });
    if (!answered) {
      messages.push({ role: "assistant", content: "这一轮没有产生结论。换一种说法，或在「API 中心」换一个模型再试一次。", error: true });
    }
  }
  duoRender(key, anchor);
}

async function duoConsume(key, response, signal, startSeq, owner) {
  let lastSeq = Number(startSeq) || 0;
  let ended = false;
  if (response.status === 401) { showLogin(); throw new Error("登录状态已失效"); }
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const data = await response.json();
      if (data && data.detail) {
        detail = typeof data.detail === "string"
          ? data.detail
          : Array.isArray(data.detail) ? data.detail.map((item) => item.msg || JSON.stringify(item)).join("；") : JSON.stringify(data.detail);
      }
    } catch (error) { /* 保留默认提示 */ }
    throw new Error(typeof humanizeApiError === "function" ? humanizeApiError(detail) : detail);
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";
  while (true) {
    if (signal?.aborted) {
      try { await reader.cancel(); } catch (error) { /* 已取消 */ }
      return { ended, lastSeq };
    }
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let splitIndex;
    while ((splitIndex = buffer.indexOf("\n\n")) >= 0) {
      const chunk = buffer.slice(0, splitIndex);
      buffer = buffer.slice(splitIndex + 2);
      chunk.split("\n").forEach((line) => {
        if (!line.startsWith("data:")) return;
        let event;
        try { event = JSON.parse(line.slice(5).trim()); } catch (error) { return; }
        if (!event || !event.type) return;
        if (Number(event.seq) > lastSeq) lastSeq = Number(event.seq);
        if (event.type === "stream_end") { ended = true; return; }
        duoEvent(key, event, owner);
        if (event.type === "auto_end" || event.type === "cancelled") ended = true;
      });
    }
  }
  return { ended, lastSeq };
}

/* 跟一条栏的执行流：断了带 seq 续上，收口后把会话重新拉一遍对齐 */
async function duoAttach(key) {
  const lane = DUO.lanes[key];
  if (!lane || !lane.sessionId) return;
  if (lane.ctrl) lane.ctrl.abort();
  const ctrl = new AbortController();
  lane.ctrl = ctrl;
  lane.running = true;
  duoSetState(key);
  let attempt = 0;
  while (attempt <= 6) {
    if (ctrl.signal.aborted) break;
    try {
      const response = await fetch(
        `/api/chat/sessions/${lane.sessionId}/stream?after=${lane.seq}`,
        { credentials: "same-origin", signal: ctrl.signal },
      );
      const out = await duoConsume(key, response, ctrl.signal, lane.seq, lane);
      if (DUO.lanes[key] !== lane) break;   // 换组了：这条流结果只留在它自己的会话里
      lane.seq = out.lastSeq;
      attempt = 0;
      if (out.ended) break;
    } catch (error) {
      if (ctrl.signal.aborted) break;
      if (DUO.lanes[key] !== lane) break;
      lane.typing = `连接断了，正在重连（第 ${attempt + 1} 次）`;
      duoRender(key, "");
      attempt += 1;
      await new Promise((resolve) => setTimeout(resolve, Math.min(6000, 700 * attempt)));
      continue;
    }
    if (ctrl.signal.aborted) break;
    // 流关了但没收到收口标记：后台可能还在跑，再连一次；连三次没动静就当结束
    attempt += 1;
    if (attempt > 3) break;
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  // 这条流已经被新一次挂流接替，或者是因为切走被主动断掉的：
  // 它的收尾不再算数——后台还在跑，别把「运行中」改成空闲
  if (lane.ctrl !== ctrl) return;
  lane.ctrl = null;
  lane.running = false;
  lane.typing = "";
  // 换组之后别再动当前这一栏：收尾只写回它自己的对象
  if (DUO.lanes[key] !== lane || (lane.pairId && lane.pairId !== duoPairId())) return;
  duoSetState(key);
  duoRender(key, "");
  duoReload(key, true).catch(() => {});
}

/* 以库里的内容为准重画一栏：卡片状态、待确认、刷新后的对齐都靠它 */
async function duoReload(key, quiet) {
  const lane = DUO.lanes[key];
  if (!lane || !lane.sessionId) return;
  const detail = await api(`/api/chat/sessions/${lane.sessionId}`);
  if (DUO.lanes[key] !== lane) return;
  if (lane.pairId && lane.pairId !== duoPairId()) return;
  lane.messages = duoFromDetail(detail);
  lane.seq = Math.max(lane.seq, Number(detail.seq || 0));
  lane.msgSigs = null;
  if (!quiet) duoRender(key, "bottom");
  else duoRender(key, "");
}

/* 草稿态：还没建配对，但界面照样是两栏，选好模型写一句话就自动建 */
function duoDraft() {
  DUO.pair = null;
  duoSavePair(0);
  DUO.notes = [];
  DUO.lastNote = 0;
  DUO.notesPinned = true;
  const title = document.getElementById("duo-title");
  if (title) title.textContent = `${DUO.group || "P"} 组协同`;
  document.getElementById("duo-budget")?.classList.add("hidden");
  // 只有一个可用模型时草稿态只摆一栏：默认两栏都是同一个模型，
  // 「全组下发」会把同一件事派给同一模型同时跑两遍（重复扫描、额度翻倍）
  const providers = duoReadyProviders();
  const one = providers.length <= 1;
  DUO.keys = one ? ["a"] : ["a", "b"];
  DUO.labels = { a: "模型A", b: "模型B" };
  DUO.lanes = {};
  DUO.keys.forEach((key) => duoEnsureLaneDom(key));
  const boxB = document.querySelector('#duo-stage .duo-lane[data-lane="b"]');
  if (boxB) boxB.classList.toggle("hidden", one);
  duoFillModels();
  duoFillMemories().catch(() => {});
  DUO.keys.forEach((key) => {
    const lane = duoLaneNew(key);
    const select = document.getElementById(`duo-${key}-model`);
    lane.provider = select ? select.value : "";
    lane.modelName = select?.selectedOptions[0]?.textContent || "";
    // 新开一组默认两栏都开；上一组关掉的，这里不继承
    lane.active = true;
    DUO.lanes[key] = lane;
    const nameBtn = document.getElementById(`duo-${key}-name`);
    if (nameBtn) nameBtn.textContent = duoLabel(key);
    const labelInput = document.getElementById(`duo-${key}-label`);
    if (labelInput) labelInput.value = duoLabel(key);
    const groupSelect = document.getElementById(`duo-${key}-group`);
    if (groupSelect) groupSelect.value = DUO.group;
    duoApplyActive(key);
    duoSetState(key);
    duoRender(key, "");
  });
  duoRenderRail();
  const dir = document.getElementById("duo-workdir");
  if (dir) dir.value = duoStoredDir();
  duoShowLane(duoStoredTab());
  duoRenderNotes([]);
}

/* 第一次下发时把配对建出来：左右模型就按界面上选的来，不用先进弹窗 */
async function duoEnsurePair(text) {
  if (DUO.pair) return DUO.pair;
  if (!duoReadyProviders().length) {
    throw new Error("没有可用模型");
  }
  const keys = duoLaneKeys();
  const a = document.getElementById("duo-a-model")?.value || "";
  let b = keys.includes("b") ? (document.getElementById("duo-b-model")?.value || "") : "";
  if (!a) throw new Error("先选一个模型");
  // 只有一个可用模型时别把同一个模型塞进两栏：同一件事会被同一模型同时跑两遍
  if (b && b === a && duoReadyProviders().length <= 1) b = "";
  const dir = document.getElementById("duo-workdir")?.value.trim() || "";
  const pair = await api("/api/chat/pairs", {
    method: "POST",
    timeout: 15000,
    body: {
      title: String(text || "").slice(0, 24),
      provider_a: a,
      provider_b: b,
      group_key: DUO.group || "P",
      label_a: duoLabel("a"),
      label_b: duoLabel("b"),
      workdir: dir,
      memory_a: Number(document.getElementById("duo-a-memory")?.value || 0),
      memory_b: Number(document.getElementById("duo-b-memory")?.value || 0),
      active_a: DUO.lanes.a ? DUO.lanes.a.active !== false : true,
      active_b: DUO.lanes.b ? DUO.lanes.b.active !== false : true,
    },
  });
  await duoOpenPair(pair.id);
  return DUO.pair;
}

async function duoSay(keys, text) {
  const content = String(text || "").trim();
  if (!content) return;
  const shut = keys.filter((key) => DUO.lanes[key] && DUO.lanes[key].active === false);
  if (shut.length === keys.length) {
    toast("这一栏已关闭，先打开再下发", "error");
    return;
  }
  // 混合下发时自动跳过关掉的那一栏，别把话丢进一个不干活的模型
  keys = keys.filter((key) => !shut.includes(key));
  try {
    await duoEnsurePair(content);
  } catch (error) {
    toast(error.message, "error");
    return;
  }
  const pair = DUO.pair;
  if (!pair) return;
  // 组切换是异步的：key 可能还在旧组里（例如刚点了别的组、页面的 key 还没换）。
  // 不属于当前组的栏一律不发，免得把这句话悄悄落进上一组。
  const liveKeys = duoLaneKeys();
  keys = keys.filter((key) => liveKeys.includes(key));
  if (!keys.length) {
    toast("这一栏不属于当前打开的组，先切到它所在的组再发", "error");
    return;
  }
  // 「全组下发」的判据是「覆盖了所有开着的栏」，不是「覆盖了所有栏」：
  // 组里有一栏关着时，后者永远不成立，话就只发给了第一栏，界面上却每一栏都显示了这句。
  const activeKeys = liveKeys.filter((key) => DUO.lanes[key] && DUO.lanes[key].active !== false);
  const lane = activeKeys.length && keys.length >= activeKeys.length ? "both" : keys[0];
  // 连接被占满时这一发会一直挂在队列里：给个上限，至少能告诉用户「卡住了、刷新一下」
  const res = await api(`/api/chat/pairs/${pair.id}/say`, {
    method: "POST",
    timeout: 20000,
    body: { lane, content },
  });
  keys.forEach((key) => {
    const item = DUO.lanes[key];
    if (!item) return;
    item.messages.push({ role: "user", content });
    item.typing = "已下发，等它接话";
    item.typingAt = Date.now();
    item.pinned = true;
    // 宽限期从这一刻算起：这段时间里服务端还没登记这一轮，
    // 不能因为对不上 running 就把「思考中…」掐掉
    item.dispatchedAt = Date.now();
    item.running = true;
    // 新一轮的事件序号是从 1 重新数的，不重置就会把重连游标停在上一轮末尾
    item.seq = 0;
    duoRender(key, "bottom");
    // 全部下发到 6 个模型时，别给每一栏都开一条 SSE：浏览器同站只给 6 条连接，
    // 一开满，切组和下发就全卡在队列里了。其它栏的状态走轮询，切过去再补历史挂流。
    if (key === DUO.tab) duoAttach(key).catch(() => {});
  });
  // 下发后恢复轮询：任务跑着的时候每 1.5 秒对一次状态/协同记录
  duoEnsurePolling();
  duoPollNotes().catch(() => {});
  auditHint(res);
}

function auditHint(res) {
  if (res && res.pair) {
    DUO.pair = res.pair;
    duoBudget(res.pair.peer_budget);
  }
}

async function duoDecide(key, actionId, approve, button) {
  const lane = DUO.lanes[key];
  if (!lane || !lane.sessionId) return;
  if (button) button.disabled = true;
  lane.messages.forEach((item) => {
    if (item.role === "confirm" && Number(item.action_id) === Number(actionId)) {
      item.decision = approve ? "approved" : "rejected";
    }
  });
  duoRender(key, "");
  if (lane.ctrl) lane.ctrl.abort();
  const ctrl = new AbortController();
  lane.ctrl = ctrl;
  lane.running = true;
  lane.seq = 0;
  duoSetState(key);
  try {
    const response = await fetch(`/api/chat/actions/${actionId}/decide`, {
      method: "POST",
      credentials: "same-origin",
      signal: ctrl.signal,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approve, provider: lane.provider || "" }),
    });
    const out = await duoConsume(key, response, ctrl.signal, 0, lane);
    if (DUO.lanes[key] === lane) lane.seq = out.lastSeq;
  } catch (error) {
    if (!ctrl.signal.aborted) toast(error.message, "error");
  } finally {
    if (lane.ctrl === ctrl) lane.ctrl = null;
    lane.running = false;
    lane.typing = "";
    if (DUO.lanes[key] === lane) {
      duoSetState(key);
      duoRender(key, "");
      duoReload(key, true).catch(() => {});
    }
  }
}

async function duoStopAll() {
  // 「全部停止」= 所有组、所有栏，不只是当前这一组：以前只停当前组，
  // 另一个组还在后台跑，点完看着它继续动，就会觉得这个按钮没用
  await api("/api/chat/stop-all", { method: "POST" });
  duoLaneKeys().forEach((key) => {
    const lane = DUO.lanes[key];
    if (!lane) return;
    if (lane.ctrl) { lane.ctrl.abort(); lane.ctrl = null; }
    lane.running = false;
    lane.typing = "";
    lane.waiting = false;
    lane.dispatchedAt = 0;
    duoSetState(key);
    duoRender(key, "");
  });
  // 别的组的状态在左轨上是服务端快照，重新取一次才会从「运行中」变成「空闲」
  await duoRefreshGroups().catch(() => {});
  toast("所有模型都已停止");
}

/* 栏头的「当前测试」：只认这一栏自己的域名，别的组、别的栏一概不碰 */
function duoRenderDomain(key, host) {
  const lane = DUO.lanes[key];
  const box = document.getElementById(`duo-${key}-domain`);
  if (!lane || !box) return;
  if (host !== undefined) lane.domain = String(host || "");
  const value = String(lane.domain || "");
  const chip = box.querySelector(".duo-domain-v");
  if (chip) chip.textContent = value || "—";
  const running = !!(lane.sessionId && lane.running);
  box.classList.toggle("on", running && !!value);
  const all = Array.isArray(lane.domains) ? lane.domains : [];
  box.title = value
    ? `这一栏正在测：${value}${all.length > 1 ? `\n这次会话碰过：${all.join("、")}` : ""}`
    : "这一栏还没开始：任务里点名一个域名，或等它第一次发包后自动显示";
}

function duoRenderNotes() {  const list = document.getElementById("duo-peer-list");
  const count = document.getElementById("duo-peer-count");
  if (!list) return;
  const items = DUO.notes || [];
  if (count) count.textContent = `${items.length} 条`;
  if (!items.length) {
    // 空的时候什么都不写：这句说明性文案用户明确不要，面板空着比塞一句解释干净
    list.innerHTML = "";
    DUO.notesPinned = true;
    return;
  }
  list.innerHTML = items.map((note) => {
    const from = duoLabel(note.from_lane);
    const to = duoLabel(note.to_lane);
    const status = note.status === "read" ? "已读" : note.status === "delivered" ? "已送达" : "待接收";
    // 情报单独标一下：协同记录里一眼能看出「这条是能直接拿去用的东西」，不是普通进展
    const intel = String(note.content || "").startsWith("[情报]");
    return `<div class="duo-note from-${esc(note.from_lane || "a")}${intel ? " intel" : ""}">
      <div class="duo-note-head">
        <span class="duo-note-from">${esc(from)}</span>
        <span class="duo-note-arrow">→</span>
        <span class="duo-note-to">${esc(to)}</span>
        ${intel ? '<span class="duo-note-intel">情报</span>' : ""}
        <span class="duo-note-st ${esc(note.status || "")}">${status}</span>
      </div>
      <div class="duo-note-body">${esc(note.content || "")}</div>
      <div class="duo-note-time">${esc(fmtTime(note.created_at))}</div>
    </div>`;
  }).join("");
  // 用户自己往上翻着看协同记录时，新来的那条别把他拽回底部；贴着底部看才跟着滚
  if (DUO.notesPinned !== false) list.scrollTop = list.scrollHeight;
}

/* ---------------- 轮询控制：有活才快查，没活就停 ----------------
   以前任务跑完以后每 1.5 秒还在拉 /notes（每 3 拍再拉一次 /groups），
   页面闲着也一直发请求、一直在重画。现在：有任何一栏在跑 → 1.5 秒一拍；
   连续两拍确认都没在跑、也没新记录 → 停掉定时器，等下次下发/切回页面再开始。 */
const DUO_POLL_MS = 1500;
const DUO_POLL_IDLE_LIMIT = 2;

function duoStopPolling() {
  if (DUO.timer) clearInterval(DUO.timer);
  DUO.timer = 0;
  DUO.idlePolls = 0;
}

function duoEnsurePolling() {
  if (!DUO.timer) DUO.timer = setInterval(duoPollNotes, DUO_POLL_MS);
}

function duoPollBusy() {
  const now = Date.now();
  return duoLaneKeys().some((key) => {
    const lane = DUO.lanes[key];
    if (!lane) return false;
    if (lane.running || lane.ctrl) return true;
    return !!(lane.dispatchedAt && now - Number(lane.dispatchedAt) < DUO_RUN_GRACE_MS);
  });
}

async function duoPollNotes() {
  if (!DUO.pair) { duoStopPolling(); return; }
  // 标签页在后台就先不拉：切回来时 visibilitychange 会立刻补一次
  if (document.hidden) return;
  // 上一拍还没回来就跳过这一拍：连接一堵，1.5 秒一次会越堆越多，反而更打不开
  if (DUO.polling) return;
  DUO.polling = true;
  let gotNew = false;
  let staleGroup = false;
  // 这一拍问的是哪一组、哪一次打开：请求飞在路上时用户可能已经切走了，
  // 回来直接往「当前组」写，就会把 P 组的运行状态/域名糊到 L 组头上
  const pairId = Number(DUO.pair.id);
  const seqAt = DUO.openSeq || 0;
  try {
    // 8 秒还没回来就放弃这一拍：连接被占满时不能让轮询永远挂着，
    // 否则 DUO.polling 一直为 true，之后再也不轮询，界面就「死」在那了
    const data = await api(`/api/chat/pairs/${pairId}/notes?after=${DUO.lastNote}`, { timeout: 8000 });
    if (seqAt !== (DUO.openSeq || 0) || duoPairId() !== pairId) { staleGroup = true; return; }
    if (data.notes && data.notes.length) {
      DUO.notes = DUO.notes.concat(data.notes);
      DUO.lastNote = Number(data.last || DUO.lastNote);
      gotNew = true;
      duoRenderNotes();
    }
    if (typeof data.budget === "number") duoBudget(data.budget);
    // 每一栏各自的测试域名：只写回同名的这一栏，绝不整组广播
    duoLaneKeys().forEach((key) => {
      if (!DUO.lanes[key]) return;
      const list = (data.domain_list || {})[key];
      if (Array.isArray(list)) DUO.lanes[key].domains = list;
      if (data.domains && data.domains[key] !== undefined) duoRenderDomain(key, data.domains[key]);
    });
    duoLaneKeys().forEach((key) => {
      const lane = DUO.lanes[key];
      if (!lane) return;
      const running = !!(data.running && data.running[key]);
      // 刚下发的任务还没进服务端的后台表（_RUN_TOKENS），这几拍里 running 一定是 false。
      // 这时候要是按「服务端说没在跑」去摘流，界面上的「思考中…」会闪一下就没了——
      // 看着就是「话发出去了，模型没反应」。所以下发后有一段宽限期，期内一律以本地为准。
      let graceLeft = lane.dispatchedAt
        ? (Number(lane.dispatchedAt) + DUO_RUN_GRACE_MS) - Date.now()
        : 0;
      if (graceLeft <= 0 && lane.dispatchedAt) {
        // 宽限期过了：清掉这个标记，之后回到「以服务端为准」
        lane.dispatchedAt = 0;
      }
      // 流还连着但服务端说没在跑：多半是服务重启/被杀之后留下的死连接，
      // 连拍几拍都对不上就把这条流丢掉，不然界面会一直挂着「运行中」。
      if (lane.ctrl) {
        if (running) {
          lane.stale = 0;
        } else if (graceLeft > 0) {
          lane.stale = 0;
        } else {
          lane.stale = (lane.stale || 0) + 1;
          if (lane.stale >= 3) {
            lane.ctrl.abort();
            lane.ctrl = null;
            lane.stale = 0;
            lane.running = false;
            lane.typing = "";
            duoSetState(key);
            duoRender(key, "");
          }
        }
        return;
      }
      if (graceLeft > 0) {
        // 宽限期内：本地认为它在跑，就别被服务端的旧状态拉回「空闲」
        if (!lane.running) {
          lane.running = true;
          duoSetState(key);
          duoRender(key, "");
        }
        return;
      }
      if (running !== lane.running) {
        lane.running = running;
        if (!running) lane.typing = "";
        duoSetState(key);
        duoRender(key, "");
      }
      // 只给正在看的这一栏挂流：别组的栏挂流只会白占连接，切过去时再挂也一样。
      // 关键是要判断「当前有没有流」——duoAttach 开头会把旧流 abort 掉重开，
      // 这里若无条件调用，轮询每 1.5 秒就会掐断一次正在跑的流：
      // 表现就是界面一直在跳、连接不断重连，而后台其实一件活都没干。
      if (running && key === DUO.tab && !lane.ctrl) duoAttach(key).catch(() => {});
    });
    // 别的组的状态在左轨上只是「打开时拍的一张照」，它们跑完不会自己变回来；
    // 每几秒跟服务端对一次账，P 组的「运行中」才不会一直挂到天荒地老
    DUO.pollTick = (DUO.pollTick || 0) + 1;
    if (DUO.pollTick % 3 === 0) duoRefreshRailStatus().catch(() => {});
  } catch (error) { /* 轮询失败不打扰 */ }
  finally {
    DUO.polling = false;
    if (!staleGroup) {
      if (duoPollBusy() || gotNew) {
        DUO.idlePolls = 0;
        duoEnsurePolling();
      } else {
        DUO.idlePolls = (DUO.idlePolls || 0) + 1;
        if (DUO.idlePolls >= DUO_POLL_IDLE_LIMIT) duoStopPolling();
      }
    }
  }
}

function duoShowDuo() {
  document.getElementById("duo-view")?.classList.remove("hidden");
  document.getElementById("chat-layout")?.classList.add("hidden");
  // 回到双栏：补一拍看有没有新记录；有栏在跑会自动恢复成 1.5 秒轮询
  if (DUO.pair) duoPollNotes().catch(() => {});
}

function duoShowSingle() {
  document.getElementById("duo-view")?.classList.add("hidden");
  // 单会话页用不着协同记录轮询：停掉，别让它跟着一路发请求
  if (typeof duoStopPolling === "function") duoStopPolling();
  const layout = document.getElementById("chat-layout");
  if (!layout) return;
  layout.classList.remove("hidden");
  // 单会话页要用到模型下拉和会话列表：进这一页时补一次，别让发送按钮是灰的
  if (typeof renderChatProviders === "function") renderChatProviders(state.chatStatus || {});
  if (typeof renderChatSessions === "function") renderChatSessions();
  const send = document.getElementById("chat-send");
  if (send) send.disabled = !!state.chatBusy || !((state.chatProviders || []).length);
}

function duoOpenHistory(open) {
  const drawer = document.getElementById("history-drawer");
  if (!drawer) return;
  const show = open === undefined ? drawer.classList.contains("hidden") : !!open;
  drawer.classList.toggle("hidden", !show);
}

async function duoRefreshHistory() {
  const [pairs, sessions] = await Promise.all([
    api("/api/chat/pairs").catch(() => []),
    api("/api/chat/sessions").catch(() => []),
  ]);
  if (state) state.chatSessions = sessions || [];
  renderChatSessions();
  const list = document.getElementById("history-list");
  if (!list) return;
  const pairRows = (pairs || []).map((item) => `
    <div class="history-row">
      <button class="history-item ${DUO.pair && DUO.pair.id === item.id ? "active" : ""}" data-pair="${item.id}">
        <span class="history-kind duo">协同</span>
        <span class="history-main">
          <strong>${esc(item.title || "双模型协同")}</strong>
          <small>${esc(fmtTime(item.updated_at).slice(5))} · ${item.note_count || 0} 条协同 · ${item.message_count || 0} 条对话</small>
        </span>
      </button>
      <button class="history-del" data-del-pair="${item.id}" title="删除这条协同记录">×</button>
    </div>`).join("");
  const singleRows = (sessions || []).map((item) => `
    <button class="history-item" data-single="${item.id}">
      <span class="history-kind">单模型</span>
      <span class="history-main">
        <strong>${esc(item.title || "新会话")}</strong>
        <small>${esc(fmtTime(item.updated_at).slice(5))} · ${item.message_count || 0} 条</small>
      </span>
    </button>`).join("");
  if (!pairRows && !singleRows) {
    list.innerHTML = `<p class="hint" style="padding:14px">还没有记录</p>`;
    return;
  }
  list.innerHTML =
    (pairRows ? `<div class="history-group">协同会话</div>${pairRows}` : "") +
    (singleRows ? `<div class="history-group">单模型会话</div>${singleRows}` : "");
}

async function duoOpenPair(pairId) {
  // 编号必须是正整数：localStorage 里残留的旧值 / 空值 / 误填的文字先在本地拦住，
  // 否则 GET /api/chat/pairs/<非数字> 会被后端 422 挡回来（「有效的整数」报错）
  pairId = requireId(pairId, "协同会话编号");
  // 每打开一次就发一个号：连点两个组时，先发的那次可能后回来，
  // 不拦就会把界面糊成上一次点的那组（刷新时 boot 与点击并发更容易撞上）
  const seq = (DUO.openSeq || 0) + 1;
  DUO.openSeq = seq;
  // 先把旧流摘掉再请求新组：浏览器同站最多 6 条连接，旧流占满时这一发请求
  // 自己就会卡在队列里。后端不会因为没人订阅就停（半小时起，能力没验完 6 小时），
  // 事件也留在缓冲区，切回来按 after 补齐，不会丢。
  Object.values(DUO.lanes || {}).forEach((old) => {
    if (!old || !old.ctrl) return;
    try { old.ctrl.abort(); } catch (error) { /* 已经关了就算了 */ }
    old.ctrl = null;
    old.background = false;
  });
  // 卡在浏览器连接队列里时不要一直干等：超时由 api() 统一报「刷新一下再试」
  const data = await api(`/api/chat/pairs/${pairId}`, { timeout: 12000 });
  if (seq !== DUO.openSeq) return;
  // 换组前把上一组的栏丢掉：DUO.lanes 是按 slot 存的，留着旧对象
  // 会让 L 组的 a 读到 P 组 a 的 session / 运行状态，两边就串了。
  // 但**正在跑的那一栏不能掐流**——切过去看一眼别的组，不等于这一组下班：
  // 流一断，后端就当成「页面没人看」，两分钟后就自己把任务停了（用户看到的「它自己停止」）。
  // 流继续挂着，事件按组号认领，认不上就丢，切回来再按库里的内容重画。
  DUO.lanes = {};
  DUO.pair = data.pair;
  duoSavePair(data.pair.id);
  DUO.group = String(data.group || data.pair.group_key || "P").toUpperCase();
  DUO.labels = data.names ? { ...data.names } : {};
  DUO.names = { a: duoLabel("a"), b: duoLabel("b") };
  DUO.notes = data.notes || [];
  DUO.lastNote = DUO.notes.length ? Number(DUO.notes[DUO.notes.length - 1].id) : 0;
  DUO.keys = [];
  // 换组先把舞台擦干净：新组里没有的栏也不能留着上一组的对话 / 域名 / 状态，
  // 否则切过去看到的还是 P 组的聊天（「L 组任务变成跟 P 组一样」就是这么来的）
  document.querySelectorAll("#duo-stage .duo-lane").forEach((box) => {
    // 上一组多出来的栏（比如 P 有 c、L 只有 a/b）直接摘掉，别只靠 display:none：
    // 样式没跟上时隐藏不生效，几个栏会一起露出来，看着就是「全亮」「全是上一个人」
    if (box.dataset.lane !== "a") {
      box.remove();
      return;
    }
    const stream = box.querySelector(".chat-messages");
    if (stream) stream.innerHTML = "";
    const host = box.querySelector(".duo-domain-v");
    if (host) host.textContent = "—";
    const chip = box.querySelector(".duo-domain");
    if (chip) chip.classList.remove("on");
    const state = box.querySelector(".duo-state");
    if (state) state.textContent = "选模型";
    box.querySelectorAll(".duo-lane-menu").forEach((menu) => menu.classList.add("hidden"));
  });
  duoShowDuo();
  document.getElementById("duo-title").textContent = data.pair.title || `${DUO.group} 组协同`;
  document.getElementById("duo-workdir").value = data.pair.workdir || "";
  duoFillModels();
  duoFillMemories().catch(() => {});
  duoBudget(data.budget);

  const laneList = Array.isArray(data.lane_list) && data.lane_list.length
    ? data.lane_list
    : Object.keys(data.lanes || {}).map((slot) => ({ slot }));
  laneList.forEach((item) => {
    const slot = String(item.slot || "");
    if (!slot) return;
    DUO.keys.push(slot);
    if (item.label) DUO.labels[slot] = item.label;
    duoEnsureLaneDom(slot);
  });

  laneList.forEach((item) => {
    const key = String(item.slot || "");
    if (!key) return;
    const lane = duoLaneNew(key);
    const detail = (data.lanes && data.lanes[key]) || {};
    lane.sessionId = Number(item.session_id || detail.id || 0);
    lane.active = item.active !== false && !(detail.active === false);
    // 这一栏用哪个模型、叫什么、读哪份记忆，都以组里的配置为准
    lane.provider = String(item.provider || detail.provider || "");
    lane.modelName = String(item.model_name || lane.provider || key.toUpperCase());
    lane.modelId = String(item.model_id || "");
    lane.messages = duoFromDetail(detail);
    lane.seq = Number(detail.seq || 0);
    lane.msgSigs = null;
    lane.running = !!detail.running;
    DUO.lanes[key] = lane;

    const select = document.getElementById(`duo-${key}-model`);
    if (select && lane.provider) select.value = lane.provider;
    // 悬停要给出「provider · 具体模型」，别只写厂商名——两个同厂商的栏会看不出差别
    if (select) select.title = select.selectedOptions[0]?.textContent || lane.modelName || lane.provider || "";
    // 输入框是所有组共用的一个 DOM：换组时把上一组没发出去的草稿清掉，
    // 不然切到别的组一按发送，这句话就进了另一组
    const draft = document.getElementById(`duo-${key}-input`);
    if (draft) draft.value = "";
    const nameBtn = document.getElementById(`duo-${key}-name`);
    if (nameBtn) nameBtn.textContent = duoLabel(key);
    const labelInput = document.getElementById(`duo-${key}-label`);
    if (labelInput) labelInput.value = duoLabel(key);
    const groupSelect = document.getElementById(`duo-${key}-group`);
    if (groupSelect) groupSelect.value = DUO.group;
    const memorySelect = document.getElementById(`duo-${key}-memory`);
    if (memorySelect) {
      const spaceId = Number(item.memory || 0);
      memorySelect.innerHTML = duoMemoryOptions(spaceId);
      memorySelect.value = String(spaceId);
      memorySelect.title = `这一栏读哪份记忆：${item.memory_name || "默认记忆"}`;
    }
    duoStoreModel(key, lane.provider);
    duoBindLane(key);
    duoRender(key, "bottom");
    duoApplyActive(key);
    duoSetState(key);
  });

  duoRenderRail();
  duoRenderNotes();
  const bothDraft = document.getElementById("duo-both-input");
  if (bothDraft) bothDraft.value = "";
  // 只给正在看的那一栏挂流（duoShowLane 里做）：一栏一条，连接数才不会被吃光
  duoShowLane(duoStoredTab());
  duoOpenHistory(false);
  // 换组/重开：协同记录回到「贴底看」，有栏在跑才每 1.5 秒轮询，闲着会自己停
  DUO.notesPinned = true;
  duoEnsurePolling();
  duoPollNotes().catch(() => {});
  duoRefreshHistory().catch(() => {});
}

/* 新建会话：当前这一组连对话带协同记录一起删掉，不进历史——就是「永久清空」 */
async function duoNewSession() {
  const pair = DUO.pair;
  if (!pair) {
    duoDraft();
    await duoRefreshHistory().catch(() => {});
    document.getElementById("duo-a-input")?.focus();
    return;
  }
  const sure = window.confirm("新建会话会把当前这一组的对话、协同记录一起删掉，永久清空，不进历史。继续？");
  if (!sure) return;
  if (pair.workdir) duoStoreDir(pair.workdir);
  if (duoLaneKeys().some((key) => DUO.lanes[key] && DUO.lanes[key].running)) {
    await duoStopAll().catch(() => {});
  }
  await api(`/api/chat/pairs/${pair.id}`, { method: "DELETE" });
  DUO.pair = null;
  if (typeof duoStopPolling === "function") duoStopPolling();
  DUO.notes = [];
  DUO.lastNote = 0;
  DUO.labels = {};
  await duoRefreshGroups();
  const next = DUO.groups.find((group) => group.pair_id && group.lanes && group.lanes.length);
  if (next) {
    await duoOpenPair(next.pair_id);
  } else {
    duoDraft();
    duoShowLane("a", true);
    document.getElementById("duo-a-input")?.focus();
  }
  await duoRefreshHistory().catch(() => {});
  toast("已新建会话，这一组的内容已永久清空");
}

async function duoSaveWorkdir() {
  const value = document.getElementById("duo-workdir").value.trim();
  duoStoreDir(value);
  if (!DUO.pair) {
    toast(value ? "目录已记下，第一次下发时就落在那里" : "已记下用平台默认目录");
    return;
  }
  try {
    const pair = await api(`/api/chat/pairs/${DUO.pair.id}`, { method: "PATCH", body: { workdir: value } });
    DUO.pair = pair;
    document.getElementById("duo-workdir").value = pair.workdir || "";
    toast(pair.workdir ? "共享目录已保存，下一轮就落在新目录" : "已改为使用平台默认目录");
  } catch (error) {
    toast(error.message, "error");
  }
}

/* 进对话页：默认就是两栏，接着上次那组；没有就停在草稿态，写一句就自动建 */
async function duoBoot() {
  const status = await api("/api/chat/status");
  state.chatProviders = status.providers || [];
  state.chatStatus = status;
  duoShowDuo();
  duoFillModels();
  await duoFillMemories();
  // 三组一起取回来：左轨要按组排，不是只显示当前这一对
  const groups = await duoRefreshGroups();
  const alive = groups.filter((group) => group.pair_id && group.lanes && group.lanes.length);
  // 刷新要回到「刚才在看的那一组」，不能永远跳回第一个组：
  // 在 L 组里刷新一下就被拽回 P 组，看着就像 L 组变成了 P 组的内容
  const saved = duoSavedPair();
  const target = Number(DUO.pair ? DUO.pair.id : 0)
    || (saved && alive.some((group) => Number(group.pair_id) === saved) ? saved : 0)
    || (alive.length ? alive[0].pair_id : 0);
  if (target) {
    await duoOpenPair(target);
  } else {
    duoDraft();
  }
  await duoRefreshHistory();
}

/* ---------------- 按栏绑定 ---------------- */
/* 克隆出来的栏要自己绑一遍：表单、齿轮、开关、模型、名字、组、移出 */
function duoBindLane(key) {
  const form = document.getElementById(`duo-${key}-form`);
  const input = document.getElementById(`duo-${key}-input`);
  // 记住用户是不是贴着底部看这一栏：手动往上翻过就别每来一条进展把他拽回底部
  // （单会话页有 scroll 监听，双栏页以前没有，lane.pinned 永远是 true → 翻不上去）
  const msgBox = duoEl(key);
  if (msgBox && !msgBox.dataset.pinBound) {
    msgBox.dataset.pinBound = "1";
    msgBox.addEventListener("scroll", () => {
      const lane = DUO.lanes[key];
      if (!lane || !msgBox.clientHeight) return;
      lane.pinned = chatPinned(msgBox);
    }, { passive: true });
  }
  if (form && input && !form.dataset.bound) {
    form.dataset.bound = "1";
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      duoSay([key], input.value).then(() => { input.value = ""; }).catch((error) => toast(error.message, "error"));
    });
    input.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        form.requestSubmit();
      }
    });
  }
  // 名字改过之后，输入框的提示也跟着叫新名字，别还写着「只交代模型A」
  if (input) input.placeholder = `只交代${duoLabel(key)}，例如：你负责跑接口清单`;
  // 名字改过之后，输入框的提示也跟着叫新名字，别还写着「只交代模型A」
  if (input) input.placeholder = `只交代${duoLabel(key)}，例如：你负责跑接口清单`;

  const click = (id, handler, stop) => {
    const el = document.getElementById(id);
    if (!el || el.dataset.bound) return;
    el.dataset.bound = "1";
    el.addEventListener("click", (event) => {
      if (stop) event.stopPropagation();
      handler(event);
    });
  };

  click(`duo-${key}-gear`, () => duoToggleMenu(key), true);
  click(`duo-${key}-stop`, () => duoStopLane(key).catch((error) => toast(error.message, "error")));
  click(`duo-${key}-clear`, () => duoClearLane(key).catch((error) => toast(error.message, "error")));
  click(`duo-${key}-leave`, () => duoLeaveLane(key).catch((error) => toast(error.message, "error")));
  click(`duo-${key}-name`, () => duoRenameLane(key).catch((error) => toast(error.message, "error")));
  // 「完整设置…」：一个弹窗里把这一栏的事一次改完（换模型 / 改名 / 换组 / 选记忆），
  // 还能停这一栏或删掉它。齿轮下拉里那几项是快捷入口，这里是完整的一页。
  click(`duo-${key}-more`, () => {
    const pair = DUO.pair;
    if (!pair) { toast("先建一组，再改这一栏的设置", "error"); return; }
    duoToggleMenu(key, false);
    duoLaneMenu(DUO.group || "P", pair.id, key).catch((error) => toast(error.message, "error"));
  }, true);

  const toggle = document.getElementById(`duo-${key}-on`);
  if (toggle && !toggle.dataset.bound) {
    toggle.dataset.bound = "1";
    toggle.addEventListener("change", () => {
      duoSetLaneActive(key, toggle.checked).catch((error) => toast(error.message, "error"));
    });
  }

  const labelInput = document.getElementById(`duo-${key}-label`);
  if (labelInput && !labelInput.dataset.bound) {
    labelInput.dataset.bound = "1";
    labelInput.addEventListener("change", () => {
      duoRenameLane(key, labelInput.value).catch((error) => toast(error.message, "error"));
    });
  }

  const groupSelect = document.getElementById(`duo-${key}-group`);
  if (groupSelect && !groupSelect.dataset.bound) {
    groupSelect.dataset.bound = "1";
    groupSelect.addEventListener("change", () => {
      duoMoveLane(key, groupSelect.value).catch((error) => toast(error.message, "error"));
    });
  }

  const select = document.getElementById(`duo-${key}-model`);
  if (select && !select.dataset.bound) {
    select.dataset.bound = "1";
    select.addEventListener("change", () => {
      const lane = DUO.lanes[key];
      const label = select.selectedOptions[0]?.textContent || select.value;
      select.title = label;
      if (lane) {
        lane.provider = select.value;
        lane.modelName = label;
        lane.modelId = (state.chatProviders || []).find((item) => item.key === select.value)?.model || "";
      }
      duoStoreModel(key, select.value);
      duoRender(key, "");
      duoSetState(key);
      if (!DUO.pair) return;   // 草稿态：选好就记着，建组时按这个来
      api(`/api/chat/pairs/${DUO.pair.id}/lanes/${key}`, {
        method: "PATCH",
        body: { provider: select.value },
      })
        .then(() => duoRefreshGroups().catch(() => {}))
        .catch((error) => {
          toast(error.message, "error");
          duoOpenPair(DUO.pair.id).catch(() => {});
        });
    });
  }

  const memorySelect = document.getElementById(`duo-${key}-memory`);
  if (memorySelect) duoBindMemorySelect(key, memorySelect);
}

function duoBindRail() {
  const rail = document.getElementById("duo-rail");
  if (!rail || rail.dataset.bound) return;
  rail.dataset.bound = "1";
  rail.addEventListener("click", (event) => {
    const add = event.target.closest("[data-add-group]");
    if (add) {
      duoAddLaneDialog(add.dataset.addGroup, Number(add.dataset.pair || 0))
        .catch((error) => toast(error.message, "error"));
      return;
    }
    const tab = event.target.closest("[data-lane-tab]");
    if (!tab) return;
    const pairId = Number(tab.dataset.pair || 0);
    // 空组没有会话可看：以前这里只把高亮挪过去、组还停在原来那个，
    // 接着发的任务就落到上一组了。现在直接说清，不发假信号。
    if (!pairId) {
      toast(`${tab.dataset.group || ""} 组还没有模型，先点「+ 加入模型」`, "error");
      return;
    }
    if (!DUO.pair || Number(DUO.pair.id) !== pairId) {
      duoOpenPair(pairId)
        .then(() => duoShowLane(tab.dataset.laneTab, true))
        .catch((error) => toast(error.message, "error"));
      return;
    }
    duoShowLane(tab.dataset.laneTab, true);
  });
}

// 左轨：三个组竖着排，每组下面是这个组的模型
function duoRenderRail() {
  const rail = document.getElementById("duo-rail");
  if (!rail) return;
  const groups = Array.isArray(DUO.groups) && DUO.groups.length
    ? DUO.groups
    : [{
        key: DUO.group || "P",
        pair_id: DUO.pair ? DUO.pair.id : 0,
        lanes: duoLaneKeys().map((slot) => ({
          slot,
          label: duoLabel(slot),
          model_name: (DUO.lanes[slot] || {}).modelName || "",
          active: (DUO.lanes[slot] || {}).active !== false,
          running: !!(DUO.lanes[slot] || {}).running,
        })),
      }];
  rail.innerHTML = groups.map((group) => {
    const lanes = group.lanes || [];
    const current = !!DUO.pair && Number(group.pair_id) === Number(DUO.pair.id);
    const items = lanes.map((item) => {
      // 不是当前打开的组，就没有 DUO.lanes 这一份数据：只能信服务端给的快照，
      // 否则会拿当前组的同名字段去判断别人，界面上「L 组的 1 也跟着跑」就是这么来的
      const lane = current ? (DUO.lanes[item.slot] || {}) : {};
      const running = current ? !!lane.running : !!item.running;
      const off = current ? lane.active === false : item.active === false;
      const active = current && DUO.tab === item.slot;
      const base = off ? "已关闭" : running ? "运行中" : (item.session_id ? "空闲" : "待开工");
      const state = base;
      // 亮的框画在整行上：整块（含右边的「···」）一起亮，不是只亮中间那一段
      return `<div class="duo-tab-row${active ? " active" : ""}${running ? " run" : ""}${off ? " off" : ""}">
        <button class="duo-tab${active ? " active" : ""}${running ? " run" : ""}${off ? " off" : ""}"
          type="button" role="tab" aria-selected="${active}"
          data-lane-tab="${esc(item.slot)}" data-pair="${group.pair_id || ""}" data-group="${esc(group.key)}"
          title="看${esc(item.label || item.slot)}的工作过程">
          <span class="duo-tab-top"><span class="duo-tab-name">${esc(item.label || String(item.slot).toUpperCase())}</span><span class="duo-tab-dot"></span></span>
          <span class="duo-tab-model" title="${esc(`${item.model_name || ""}${item.model_id ? ` · ${item.model_id}` : ""}`)}">${esc(item.model_id || item.model_name || "未选模型")}</span>
          <span class="duo-tab-state">${esc(state)}</span>
        </button>
      </div>`;
    }).join("");
    return `<div class="duo-group" data-group-box="${esc(group.key)}">
      <div class="duo-group-head"><b>${esc(group.key)} 组</b><em>${lanes.length ? lanes.length + " 个模型" : "空"}</em></div>
      ${lanes.length ? items : `<p class="duo-group-empty">这个组还没有模型</p>`}
      <button class="duo-add" type="button" data-add-group="${esc(group.key)}" data-pair="${group.pair_id || ""}">+ 加入模型</button>
    </div>`;
  }).join("");
}

/* 只对账、不重建：别的组跑完/自己停了，左轨的「运行中」要跟着落回「空闲」。
   重建整条左轨会打断悬停和滚动，所以这里只改状态文字和 run/off 类。 */
async function duoRefreshRailStatus() {
  const groups = await api("/api/chat/groups", { timeout: 8000 }).catch(() => null);
  if (!Array.isArray(groups) || !groups.length) return;
  DUO.groups = groups;
  const pairId = duoPairId();
  document.querySelectorAll("#duo-rail .duo-tab-row").forEach((row) => {
    const tab = row.querySelector("[data-lane-tab]");
    if (!tab) return;
    const pair = Number(tab.dataset.pair || 0);
    if (pair && pair === pairId) return;   // 当前组以这一栏自己的 running 为准
    const group = groups.find((item) => Number(item.pair_id) === pair);
    const lane = group && (group.lanes || []).find((item) => item.slot === tab.dataset.laneTab);
    if (!lane) return;
    const running = !!lane.running;
    const off = lane.active === false;
    const base = off ? "已关闭" : running ? "运行中" : (lane.session_id ? "空闲" : "待开工");
    row.classList.toggle("run", running);
    row.classList.toggle("off", off);
    tab.classList.toggle("run", running);
    tab.classList.toggle("off", off);
    const state = tab.querySelector(".duo-tab-state");
    if (state) state.textContent = base;
  });
}

async function duoRefreshGroups() {
  const groups = await api("/api/chat/groups").catch(() => []);
  DUO.groups = Array.isArray(groups) ? groups : [];
  duoRenderRail();
  return DUO.groups;
}

/* 加入模型：选接口 + 起个名字。组里还没有模型时顺手把这个组建出来 */
async function duoAddLaneDialog(groupKey, pairId) {
  const providers = duoReadyProviders();
  if (!providers.length) {
    toast("先去「API 中心」配一个模型", "error");
    return;
  }
  const options = providers
    .map((item) => `<option value="${esc(item.key)}">${esc(item.name)}${item.model ? ` · ${esc(item.model)}` : ""}</option>`)
    .join("");
  const overlay = openModal({
    title: `加入 ${groupKey} 组`,
    body: `<div class="detail-section"><label>用哪个模型</label>
        <select class="input" id="duo-add-model">${options}</select></div>
      <div class="detail-section"><label>这一栏叫什么（协同记录里用它区分谁发给谁）</label>
        <input class="input" id="duo-add-label" maxlength="20" placeholder="模型C"></div>
      <p class="hint" style="margin-top:12px">同组的模型才会互相交代；不同组各干各的，互不影响。</p>`,
    footer: `<button class="btn ghost" id="duo-add-cancel">取消</button>
             <button class="btn primary" id="duo-add-ok">加入 ${groupKey} 组</button>`,
  });
  const close = () => overlay.remove();
  overlay.querySelector("#duo-add-cancel").addEventListener("click", close);
  overlay.querySelector("#duo-add-ok").addEventListener("click", async (event) => {
    const btn = event.currentTarget;
    const provider = overlay.querySelector("#duo-add-model").value;
    const label = (overlay.querySelector("#duo-add-label").value || "").trim();
    if (!provider) { toast("先选一个模型", "error"); return; }
    btn.disabled = true;
    try {
      let target = pairId;
      if (!target) {
        const dir = document.getElementById("duo-workdir")?.value.trim() || "";
        const pair = await api("/api/chat/pairs", {
          method: "POST",
          body: {
            title: `${groupKey} 组协同`,
            provider_a: provider,
            label_a: label || "模型A",
            group_key: groupKey,
            workdir: dir,
          },
        });
        target = pair.id;
      } else {
        await api(`/api/chat/pairs/${target}/lanes`, {
          method: "POST",
          body: { provider, label },
        });
      }
      close();
      await duoRefreshGroups();
      await duoOpenPair(target);
      toast(`已加入 ${groupKey} 组`);
    } catch (error) {
      btn.disabled = false;
      toast(error.message, "error");
    }
  });
}

/* 改名：点栏头那个名字，或者设置面板里改。改完协同记录里就按新名字叫 */
async function duoRenameLane(key, value) {
  const current = duoLabel(key);
  const next = value === undefined
    ? window.prompt("这一栏叫什么？（协同记录里用这个名字区分谁发给谁）", current)
    : value;
  if (next === null || next === undefined) return;
  const name = String(next).trim().slice(0, 20);
  if (!name) { toast("名字不能为空", "error"); return; }
  if (name === current) return;
  DUO.labels = { ...DUO.labels, [key]: name };
  const btn = document.getElementById(`duo-${key}-name`);
  if (btn) btn.textContent = name;
  const input = document.getElementById(`duo-${key}-label`);
  if (input) input.value = name;
  DUO.names = { a: duoLabel("a"), b: duoLabel("b") };
  duoRenderNotes();
  duoRenderRail();
  if (DUO.pair) {
    await api(`/api/chat/pairs/${DUO.pair.id}/lanes/${key}`, {
      method: "PATCH",
      body: { label: name },
    });
    await duoRefreshGroups();
  }
}

/* 换组：这一栏连同聊天记录搬到目标组，原来那组少一个人 */
async function duoMoveLane(key, groupKey) {
  const target = String(groupKey || "").toUpperCase();
  if (!target || target === DUO.group) return;
  if (!DUO.pair) {
    DUO.group = target;
    duoRenderRail();
    return;
  }
  const data = await api(`/api/chat/pairs/${DUO.pair.id}/lanes/${key}`, {
    method: "PATCH",
    body: { group: target },
  });
  toast(`已把 ${duoLabel(key)} 移到 ${target} 组`);
  DUO.pair = null;
  await duoRefreshGroups();
  const next = DUO.groups.find((group) => group.key === target && group.pair_id);
  if (next && Number(next.pair_id) === Number(data.pair_id)) await duoOpenPair(next.pair_id);
  else {
    const stay = DUO.groups.find((group) => group.key !== target && group.lanes && group.lanes.length);
    if (stay) await duoOpenPair(stay.pair_id);
    else duoDraft();
  }
}

/* 移出这一组：它的对话一起删掉，组里其它模型不受影响 */
async function duoLeaveLane(key) {
  if (!DUO.pair) return;
  if (!window.confirm(`把 ${duoLabel(key)} 移出这一组？它的对话会一起删掉，不能恢复。`)) return;
  await api(`/api/chat/pairs/${DUO.pair.id}/lanes/${key}`, { method: "DELETE" });
  delete DUO.lanes[key];
  DUO.pair = null;
  await duoRefreshGroups();
  const stay = DUO.groups.find((group) => group.lanes && group.lanes.length);
  if (stay) await duoOpenPair(stay.pair_id);
  else duoDraft();
  toast("已移出这一组");
}

/* 刷新之后把镜头放回原来的组；那一组空了就退到第一个还有模型的组 */
async function duoReopen(preferPairId) {
  const groups = await duoRefreshGroups();
  const want = Number(preferPairId || duoPairId());
  const alive = groups.filter((group) => Number(group.pair_id || 0) && (group.lanes || []).length);
  const hit = alive.find((group) => Number(group.pair_id) === want);
  if (hit) {
    await duoOpenPair(hit.pair_id);
    return;
  }
  if (alive.length) {
    await duoOpenPair(alive[0].pair_id);
    return;
  }
  DUO.keys = ["a", "b"];
  duoDraft();
}

/* 左轨每个模型后面的「···」：不切组也能改这一栏、停这一栏、删这一栏。
   以前这些操作只在当前打开那一组的齿轮菜单里，想动别的组的模型得先切过去，
   切的过程又容易把任务下发到上一组——所以这里直接按 group + pair + slot 下操作。 */
async function duoLaneMenu(groupKey, pairId, slot) {
  if (!pairId) {
    toast(`${groupKey || "这个"} 组还没有模型，先点「+ 加入模型」`, "error");
    return;
  }
  const key = String(slot || "").toLowerCase();
  const group = (DUO.groups || []).find((item) => Number(item.pair_id) === Number(pairId)) || {};
  const item = (group.lanes || []).find((row) => String(row.slot) === key) || {};
  const isCurrent = duoPairId() === Number(pairId);
  const lane = isCurrent ? (DUO.lanes[key] || {}) : {};
  const label = String(item.label || duoLabel(key));
  const provider = String(item.provider || lane.provider || "");
  const memory = Number(item.memory || 0);
  const active = !(item.active === false) && !(lane.active === false);
  const running = isCurrent ? !!lane.running : !!item.running;
  const groupOfPair = String(group.key || groupKey || "P").toUpperCase();
  if (!(DUO.memories || []).length) await duoFillMemories().catch(() => {});

  const providerOptions = duoReadyProviders().map((one) => (
    `<option value="${esc(one.key)}" ${one.key === provider ? "selected" : ""}>${esc(one.name)}${one.model ? ` · ${esc(one.model)}` : ""}</option>`
  )).join("") || `<option value="">没有可用模型</option>`;
  const groupOptions = ["P", "L", "M"].map((key2) => (
    `<option value="${key2}" ${key2 === groupOfPair ? "selected" : ""}>${key2} 组</option>`
  )).join("");
  const memoryOptions = duoMemoryOptions(memory);

  const overlay = openModal({
    title: `${groupOfPair} 组 · ${label}`,
    body: `<div class="detail-section"><label>这一栏的名字</label>
        <input class="input" id="duo-menu-label" maxlength="20" value="${esc(label)}"></div>
      <div class="detail-section"><label>换成哪个模型（会话内容保留，下一轮就用新的）</label>
        <select class="input" id="duo-menu-model">${providerOptions}</select></div>
      <div class="detail-section"><label>所在组（换了就连聊天记录一起搬）</label>
        <select class="input" id="duo-menu-group">${groupOptions}</select></div>
      <div class="detail-section"><label>模型记忆</label>
        <select class="input" id="duo-menu-memory">${memoryOptions}</select></div>
      <div class="detail-section" style="display:flex;align-items:center;justify-content:space-between;gap:12px">
        <label style="margin:0">参与协同（关掉只剩组里其它模型干活）</label>
        <label class="duo-switch"><input type="checkbox" id="duo-menu-active" ${active ? "checked" : ""}><span></span></label>
      </div>
      <p class="hint" style="margin-top:10px">${running ? "这一栏正在跑：可以先停它，再改模型或删掉。" : "改完立刻生效，不用等这一轮结束。"}</p>`,
    footer: `<button class="btn ghost" id="duo-menu-cancel">取消</button>
             ${running ? `<button class="btn ghost" id="duo-menu-stop">停止这一栏</button>` : ""}
             <button class="btn ghost danger-text" id="duo-menu-del">删除这个模型</button>
             <button class="btn primary" id="duo-menu-save">保存</button>`,
  });
  const close = () => overlay.remove();
  const q = (id) => overlay.querySelector(`#${id}`);
  q("duo-menu-cancel").addEventListener("click", close);

  if (q("duo-menu-stop")) {
    q("duo-menu-stop").addEventListener("click", async (event) => {
      event.currentTarget.disabled = true;
      try {
        if (isCurrent) await duoStopLane(key);
        else await api(`/api/chat/pairs/${pairId}/stop?lane=${encodeURIComponent(key)}`, { method: "POST" });
        toast(`${label} 已停止`);
        close();
        await duoRefreshGroups();
      } catch (error) {
        toast(error.message, "error");
        event.currentTarget.disabled = false;
      }
    });
  }

  q("duo-menu-del").addEventListener("click", async (event) => {
    event.currentTarget.disabled = true;
    if (!window.confirm(`删除 ${groupOfPair} 组的 ${label}？它的对话会一起删掉，不能恢复。`)) {
      event.currentTarget.disabled = false;
      return;
    }
    try {
      await api(`/api/chat/pairs/${pairId}/lanes/${key}`, { method: "DELETE" });
      close();
      toast(`${label} 已删除`);
      await duoReopen(isCurrent ? pairId : duoPairId());
    } catch (error) {
      toast(error.message, "error");
      event.currentTarget.disabled = false;
    }
  });

  q("duo-menu-save").addEventListener("click", async (event) => {
    const btn = event.currentTarget;
    const name = String(q("duo-menu-label").value || "").trim().slice(0, 20);
    if (!name) { toast("名字不能为空", "error"); return; }
    const body = {
      label: name,
      provider: q("duo-menu-model").value,
      memory: Number(q("duo-menu-memory").value || 0),
      active: !!q("duo-menu-active").checked,
      group: String(q("duo-menu-group").value || groupOfPair).toUpperCase(),
    };
    btn.disabled = true;
    try {
      const res = await api(`/api/chat/pairs/${pairId}/lanes/${key}`, { method: "PATCH", body });
      close();
      const moved = !!res.moved;
      const target = Number(res.pair_id || pairId);
      toast(moved
        ? `${name} 已移到 ${body.group} 组`
        : `${name} 的设置已保存，下一轮生效`);
      // 镜头留在原来打开的那一组；只有它被搬空了，duoReopen 才会退到还有模型的组
      await duoReopen(isCurrent ? pairId : (duoPairId() || target));
    } catch (error) {
      toast(error.message, "error");
      btn.disabled = false;
    }
  });
}

/* ---------------- 事件接线 ---------------- */
document.addEventListener("DOMContentLoaded", () => {
  // 双栏里的按钮：卡片、选择题、复制都在这里处理，走各自那一栏的会话
  const body = document.getElementById("duo-body");
  if (!body) return;
  body.addEventListener("click", (event) => {
    const laneEl = event.target.closest("[data-lane]");
    const key = laneEl ? laneEl.dataset.lane : "";
    const lane = DUO.lanes[key];
    if (!lane) return;
    const more = event.target.closest("[data-duo-earlier]");
    if (more) {
      const key = more.dataset.duoEarlier;
      const laneNow = DUO.lanes[key];
      const boxNow = duoEl(key);
      const beforeHeight = boxNow ? boxNow.scrollHeight : 0;
      const beforeTop = boxNow ? boxNow.scrollTop : 0;
      if (laneNow) laneNow.window = (Number(laneNow.window) || 240) + 240;
      duoRender(key, "");
      if (boxNow) boxNow.scrollTop = beforeTop + (boxNow.scrollHeight - beforeHeight);
      return;
    }
    const copy = event.target.closest("[data-duo-copy]");
    if (copy) {
      const message = lane.messages[Number(copy.dataset.duoCopy)];
      const text = String(message?.content || "");
      if (!text) { toast("这条没有可复制的内容", "error"); event.stopPropagation(); return; }
      copyText(text).then((ok) => toast(ok ? "已复制" : "复制失败，请手动选中", ok ? "" : "error"));
      event.stopPropagation();
      return;
    }
    const decide = event.target.closest("[data-decide]");
    if (decide) {
      duoDecide(key, Number(decide.dataset.action), decide.dataset.decide === "approve", decide);
      event.stopPropagation();
      return;
    }
    const choice = event.target.closest("[data-choice]");
    if (choice) {
      duoSay([key], choice.dataset.value).catch((error) => toast(error.message, "error"));
      event.stopPropagation();
      return;
    }
    const custom = event.target.closest("[data-choice-custom]");
    if (custom) {
      const input = document.getElementById(`choice-input-${custom.dataset.choiceCustom}`);
      const value = (input?.value || "").trim();
      if (!value) { toast("请先输入内容", "error"); input?.focus(); event.stopPropagation(); return; }
      duoSay([key], value).catch((error) => toast(error.message, "error"));
      event.stopPropagation();
      return;
    }
    const focus = event.target.closest("[data-choice-custom-focus]");
    if (focus) {
      document.getElementById(`choice-input-${focus.dataset.choiceCustomFocus}`)?.focus();
      event.stopPropagation();
    }
  });

  duoLaneKeys().forEach(duoBindLane);
  duoBindRail();

  // 协同记录面板：记住用户是不是贴着底部看，往上翻过就不跟着新记录往下跳
  const peerList = document.getElementById("duo-peer-list");
  if (peerList) {
    peerList.addEventListener("scroll", () => {
      DUO.notesPinned = (peerList.scrollHeight - peerList.scrollTop - peerList.clientHeight) < 40;
    }, { passive: true });
  }
  // 切回标签页：把双栏状态补一拍；有栏在跑会自动把轮询开起来
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) return;
    if (state.page !== "chat" || !DUO.pair) return;
    if (document.getElementById("duo-view")?.classList.contains("hidden")) return;
    duoPollNotes().catch(() => {});
  });

  // 点面板外面 / 按 Esc 收起设置面板
  document.addEventListener("click", (event) => {
    if (event.target.closest(".duo-lane-head")) return;
    duoCloseMenus();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") duoCloseMenus();
  });

  const clearNotes = document.getElementById("duo-notes-clear");
  if (clearNotes) {
    clearNotes.addEventListener("click", () => {
      duoClearNotes().catch((error) => toast(error.message, "error"));
    });
  }

  const bothForm = document.getElementById("duo-both-form");
  const bothInput = document.getElementById("duo-both-input");
  if (bothForm && bothInput) {
    bothForm.addEventListener("submit", (event) => {
      event.preventDefault();
      const live = duoLaneKeys().filter((key) => DUO.lanes[key] && DUO.lanes[key].active !== false);
      if (!live.length) { toast("组里没有开着的栏，先打开一栏", "error"); return; }
      duoSay(live, bothInput.value).then(() => { bothInput.value = ""; }).catch((error) => toast(error.message, "error"));
    });
    bothInput.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        bothForm.requestSubmit();
      }
    });
  }

  document.getElementById("duo-new").addEventListener("click", () => {
    duoNewSession().catch((error) => toast(error.message, "error"));
  });
  document.getElementById("duo-stop").addEventListener("click", () => {
    duoStopAll().catch((error) => toast(error.message, "error"));
  });
  document.getElementById("duo-save-dir").addEventListener("click", duoSaveWorkdir);
  document.getElementById("duo-history").addEventListener("click", () => {
    duoRefreshHistory().then(() => duoOpenHistory()).catch(() => duoOpenHistory());
  });
  document.getElementById("history-close").addEventListener("click", () => duoOpenHistory(false));
  document.getElementById("history-list").addEventListener("click", (event) => {
    const del = event.target.closest("[data-del-pair]");
    if (del) {
      event.stopPropagation();
      const id = Number(del.dataset.delPair);
      if (!window.confirm("删除这条协同记录？两栏的对话和协同记录都会一起删除。")) return;
      api(`/api/chat/pairs/${id}`, { method: "DELETE" })
        .then(async () => {
          if (DUO.pair && DUO.pair.id === id) DUO.pair = null;
          const pairs = await api("/api/chat/pairs").catch(() => []);
          if (pairs && pairs.length) await duoOpenPair(pairs[0].id);
          else {
            duoDraft();
            await duoRefreshHistory();
          }
          toast("已删除");
        })
        .catch((error) => toast(error.message, "error"));
      return;
    }
    const pair = event.target.closest("[data-pair]");
    if (pair) {
      duoOpenPair(Number(pair.dataset.pair)).catch((error) => toast(error.message, "error"));
      return;
    }
    const single = event.target.closest("[data-single]");
    if (single) {
      duoOpenHistory(false);
      duoShowSingle();
      openChatSession(Number(single.dataset.single)).catch((error) => toast(error.message, "error"));
    }
  });
  const back = document.getElementById("chat-back-duo");
  if (back) back.addEventListener("click", () => { duoShowDuo(); duoRefreshHistory().catch(() => {}); });
});
