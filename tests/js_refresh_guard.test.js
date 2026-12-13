/* 前端刷新守卫的行为测试：直接跑 duo.js / app.js 里那几个真函数。
 *
 * 要守住的不变量：
 *   ① 「思考中…」那行字（带秒数、每秒都在变）**不能**进内容指纹；
 *      它一变就重建整块消息区，界面就是「一直在闪、一直没进展」。
 *   ② 消息一条都没变时，判定结果必须是「没变」，前端据此整段跳过。
 *   ③ 只有最后一条在长（流式输出）时，判定结果必须精确指向那一条，
 *      前端据此只补那一条气泡，不重建。
 *   ④ 结构变了（条数对不上）必须如实报「全变了」，前端才会整块重画。
 *
 * 用法: node tests/js_refresh_guard.test.js
 */
const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "..");

let failed = 0;
let passed = 0;

function check(name, ok, detail) {
  if (ok) {
    passed += 1;
    console.log("PASS  " + name);
  } else {
    failed += 1;
    console.log("FAIL  " + name + (detail ? "  [" + detail + "]" : ""));
  }
}

/* 从源码里抠出一段连续区间（这几个函数是纯函数，只有声明，没有外部依赖） */
function extractRange(src, fromName, toName) {
  const start = src.indexOf("function " + fromName + "(");
  const end = src.indexOf("function " + toName + "(");
  if (start < 0) throw new Error("源码里找不到函数：" + fromName);
  if (end < 0 || end <= start) throw new Error("源码里找不到函数：" + toName);
  return src.slice(start, end);
}

const duoSrc = fs.readFileSync(path.join(ROOT, "mono", "static", "duo.js"), "utf8");
const appSrc = fs.readFileSync(path.join(ROOT, "mono", "static", "app.js"), "utf8");

/* 直接 eval 会把函数声明提升到当前作用域，和模块级的 const 同名会撞车。
   放进一个独立函数里 eval，声明就落在那个函数自己的作用域里，两边互不干扰。 */
function evalFns(code, names) {
  // eval 的返回值就是最后一个表达式的值：这里用对象字面量把要用的函数取出来
  // eslint-disable-next-line no-eval
  return eval(code + "\n({" + names.join(", ") + "})");
}

const duoFns = evalFns(
  extractRange(duoSrc, "duoMessageSigs", "duoRefreshTyping"),
  ["duoMessageSigs", "duoDiffSigs"]
);
const appFns = evalFns(
  extractRange(appSrc, "chatMessageSigs", "renderChatMessages"),
  ["chatMessageSigs", "chatDiffSigs"]
);

const { duoMessageSigs, duoDiffSigs } = duoFns;
const { chatMessageSigs, chatDiffSigs } = appFns;

// ── ① 指纹不能被「思考中…」那行字影响 ────────────────────────
{
  const msgs = [{ role: "user", content: "跑个 hello" }];
  const a = duoMessageSigs(msgs, 0);
  const b = duoMessageSigs(msgs, 0);
  check("duo：同样内容算出同样指纹", JSON.stringify(a) === JSON.stringify(b), JSON.stringify(a));
  check("duo：指纹里没有「思考中」字样",
    !JSON.stringify(a).includes("思考中") && !JSON.stringify(a).includes("执行下一步"),
    JSON.stringify(a));

  const pending = new Set();
  const c = chatMessageSigs(msgs, 0, pending);
  check("chat：指纹里没有「思考中」字样",
    !JSON.stringify(c).includes("思考中") && !JSON.stringify(c).includes("执行下一步"),
    JSON.stringify(c));
}

// ── ② 一条都没变 → 判定为「没变」 ──────────────────────────────
{
  const msgs = [
    { role: "user", content: "跑个 hello" },
    { role: "assistant", content: "好的，我在跑。" },
  ];
  const first = duoMessageSigs(msgs, 0);
  const second = duoMessageSigs(msgs, 0);
  check("duo：内容没变 → 没变", duoDiffSigs(first, second) === null,
    JSON.stringify(duoDiffSigs(first, second)));

  const p = new Set();
  const c1 = chatMessageSigs(msgs, 0, p);
  const c2 = chatMessageSigs(msgs, 0, p);
  check("chat：内容没变 → 没变", chatDiffSigs(c1, c2) === null,
    JSON.stringify(chatDiffSigs(c1, c2)));
}

// ── ③ 只有最后一条在长 → 精确指向那一条 ────────────────────────
{
  const before = [
    { role: "user", content: "跑个 hello" },
    { role: "assistant", content: "我在", streaming: true },
  ];
  const after = [
    { role: "user", content: "跑个 hello" },
    { role: "assistant", content: "我在跑了", streaming: true },
  ];
  const changed = duoDiffSigs(duoMessageSigs(before, 0), duoMessageSigs(after, 0));
  check("duo：流式尾巴变了 → 只报最后一条",
    Array.isArray(changed) && changed.length === 1 && changed[0] === 1,
    JSON.stringify(changed));

  const p = new Set();
  const cchanged = chatDiffSigs(
    chatMessageSigs(before, 0, p), chatMessageSigs(after, 0, p)
  );
  check("chat：流式尾巴变了 → 只报最后一条",
    Array.isArray(cchanged) && cchanged.length === 1 && cchanged[0] === 1,
    JSON.stringify(cchanged));
}

// ── ④ 结构变了 → 如实报「全变了」 ──────────────────────────────
{
  const before = [{ role: "user", content: "a" }];
  const after = [
    { role: "user", content: "a" },
    { role: "assistant", content: "b" },
  ];
  check("duo：条数变了 → 全变", duoDiffSigs(duoMessageSigs(before, 0), duoMessageSigs(after, 0)) === "all");
  check("duo：没有旧指纹 → 全变", duoDiffSigs(null, duoMessageSigs(after, 0)) === "all");

  const p = new Set();
  check("chat：条数变了 → 全变",
    chatDiffSigs(chatMessageSigs(before, 0, p), chatMessageSigs(after, 0, p)) === "all");
  check("chat：没有旧指纹 → 全变", chatDiffSigs(null, chatMessageSigs(after, 0, p)) === "all");
}

// ── ⑤ 卡片状态变化要能被看出来 ─────────────────────────────────
{
  const before = [{ role: "choice", choice_id: "c1", question: "?", content: "", decision: "pending" }];
  const after = [{ role: "choice", choice_id: "c1", question: "?", content: "", decision: "chosen" }];
  const changed = duoDiffSigs(duoMessageSigs(before, 0), duoMessageSigs(after, 0));
  check("duo：卡片状态变了 → 报出来",
    Array.isArray(changed) && changed.length === 1, JSON.stringify(changed));
}

// ── ⑥ 不上屏的消息（工具过程）变了，不该惊动界面 ───────────────
{
  const before = [{ role: "tool", content: "1" }];
  const after = [{ role: "tool", content: "2" }];
  const p = new Set();
  check("chat：工具消息变了 → 不算变化（它不上屏）",
    chatDiffSigs(chatMessageSigs(before, 0, p), chatMessageSigs(after, 0, p)) === null);
}

console.log("");
console.log("通过 " + passed + " 项，失败 " + failed + " 项");
process.exit(failed ? 1 : 0);
