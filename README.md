# K7so

**Agent 自动化渗透测试平台**

给它一个域名，它自己抓页面、读前端脚本、理接口，按你勾选的能力逐项验证，最后交出带请求包和响应包的漏洞清单。整个过程用对话完成，不选模块、不配策略。

FastAPI + 原生 HTML/CSS/JS + SQLite。运行时只依赖 4 个 Python 包，前端没有第三方库，数据只落在本机 `data/`。

> **免责声明**：本工具仅供已获得授权的安全测试使用。使用者的全部行为及其后果由使用者本人承担，作者仅提供工具，不对任何使用后果负责。

## 截图

| 仪表盘 | 智能工作（运行中） |
| --- | --- |
| ![](docs/screenshots/01-dashboard.png) | ![](docs/screenshots/02-chat-running.png) |
| **自动继续** | **模型能力** |
| ![](docs/screenshots/03-chat-autocontinue.png) | ![](docs/screenshots/04-capabilities.png) |
| **漏洞结果** | **资产监管** |
| ![](docs/screenshots/05-findings.png) | ![](docs/screenshots/06-assets.png) |
| **API 中心** | **审计日志** |
| ![](docs/screenshots/07-connectors.png) | ![](docs/screenshots/08-audit.png) |

双模型协同：左边列出测试者A、测试者B，点谁就看谁的工作过程，右边是它们之间的对话。

![](docs/screenshots/09-duo-collab.png)

| **历史配对** | **新建会话（清空重来）** |
| --- | --- |
| ![](docs/screenshots/10-duo-history.png) | ![](docs/screenshots/11-duo-new.png) |

模型记忆：一个模型一份，单独建、单独选；两栏各读各的，互不串味。目录与工作目录也收在这一页底部。

![](docs/screenshots/12-memory.png)

## 功能

- **智能工作**　一句「把 example.com 测一遍」就开始。模型自己决定发包顺序，能跑命令、跑脚本、发原始 HTTP 请求，每步留一条进展。
- **双模型协同**　一个页面一个会话：左边一列是 `测试者A` / `测试者B`，点谁就把谁的工作过程摆到中间，右边一条窄栏放它们之间的对话。各栏顶部选一个 API 中心里配好的模型，同一个任务可以同时下发。两个模型互相看得见对方做了什么、拿到了什么进展，共享一个工作目录；谁也不能给谁下指令。
- **模型记忆**　一个模型一份长期记忆，单独建、单独选。两栏各读各的，左边的偏好与历史结论不会串到右边。原「目录配置」已并入这一页，默认记忆目录、工作目录和预览都在页面底部。
- **栏头只留模型 + 一个齿轮**　点模型下拉右边那个齿轮才展开这一栏的设置：`参与协同` 开关（关掉就只剩另一栏单模型干活，输入口锁住、对话区变暗）、`模型记忆` 选择、`停这一栏`（只停自己，不影响另一边）、`清空对话`。点面板外面或按 Esc 收起，不占对话空间。测试者A、测试者B、右边协同记录各有一个 `清空`：清哪一块只动哪一块，会话本身、配对关系、记忆和共享目录都保留。
- **漏洞卡更干净**　对话里命中漏洞时就地出卡片（等级 + 标题 + 域名 + URL），不再挂「看证据」的跳转，取证去 `漏洞结果` 页看。
- **模型能力**　64 项能力分 7 组，可设 1–5 权重和用户提示。勾了就一定验完，台账没清空这一轮不算结束。
- **资产监管**　xlsx/docx/pdf/txt/md 直接解析出域名和 IP；子域收集走前缀枚举、DNS 记录、证书日志三条路；模块按月对比新增与消失。
- **漏洞结果**　按主机名归组，一个站点一行，点开看 URL、说明、请求包、响应包。归档那一刻就推到对话里。
- **K7so 工具**　自己的 py/exe/jar/bin 放进来，用同一套界面运行，输出实时滚动。
- **API 中心 · 只增不覆盖**　填 Key、模型名、Base URL，点一次 `添加` 就多一条 API；同一家可以加多条（同名自动带 `#2`、`#3`），旧的绝不会被覆盖，只有点 `删除` 才会消失。密钥 Fernet 加密、页面只显掩码，每条单独 `检测` / `停用` / `删除`。目录共 28 个连接器：15 家大模型、6 家测绘、2 家情报、2 家漏洞平台，外加 Nmap/Nuclei/HTTPX 本地检测。
- **智能工作里挑一条**　模型下拉按「每一条 API」列，不是按厂商列：`DeepSeek 大模型 · deepseek-chat`、`备用 DeepSeek · deepseek-reasoner` 各占一项。双模型的 A / B 两栏各选一条，单会话页的模型下拉也一样；换一条下一轮就用新模型跑。
- **批量作业**　不对话也能跑：可用性 → 测绘 → 存活与配置 → 端口 → 模板检测 → AI 研判，进度可取消。
- **审计日志**　操作人、时间、来源、动作、目标、结果全留痕，界面上删不掉。

## 双模型协同

一个任务交给两个模型同时做。进这一页默认摆着 `测试者A` 的会话，左边一列是 A 与 B，点一下换人，右边一条窄栏放它们之间的对话，不用先建什么。

- **先选模型，再说话**　`测试者A` / `测试者B` 各一个下拉，选项是 API 中心里加好的每一条 API（同一个厂商加了几条就出现几项）；A、B 可以不同厂商，也可以先用同一个 key。换了下拉，下一轮就用新模型跑，之前的内容、共享目录、协同记录都留着，新模型接着干。
- **一块页面一个人**　A、B 住在同一个舞台里，切换只换中间这一块的内容，不在页面上并排放两份；谁在跑在左轨上看得到，不用切过去。
- **三块贴边铺满**　对话页不留外边距，左轨、会话、协同记录紧挨着排到窗口边，相邻边框叠成一条线，横向纵向都不浪费。
- **左窄中宽右定宽**　左轨 158px、右边协同记录 320px（窄屏 150 / 260），剩下的全给中间那一栏；左侧导航 132px，尽量把横向空间让给对话。
- **两条真会话**　配对表把两个会话绑在一起，各自独立跑工具循环、独立流式输出，不共用上下文窗口。
- **共享工作目录**　顶栏填一个目录（`保存目录` 记住），两边读写文件、跑命令都落在同一处。谁写了什么，下一轮对方就能看到。
- **只报进展，不下指令**　`talk_to_peer` 同步的是「我做了什么、在哪、拿到什么结果、产物在哪个文件」，**不允许**给对方派活、要求它做某事或规定步骤。收到的一端把这条当成情报而不是命令：自己判断对当前任务有没有用，有用就接着用，用不上就忽略，不会为了配合对方停下手上的事。
- **发现互通**　每查实一条结论（漏洞、可利用面、明确排除项），这条发现会自动贴进协同对话，对方下一轮读得到。同伴报的发现只当线索，自己复现过才写进结论。
- **两份记忆**　每一栏在齿轮面板里各选一份记忆，选的是「模型记忆」页里建好的记忆空间；左栏读客户A、右栏读客户B，互不串味，也不会互相预载。
- **隐式进度**　两边每产出一条进展或发现，自动追加到共享目录下的 `a.md` / `b.md`。对方下一轮收到的是「同伴最新动作 + 目录自上一轮以来的变动」，不需要另外问、也不用心存期待对方照做。
- **右边协同记录**　上半是协同记录（附共享目录的实时文件清单），两个模型互发的消息按时间排开，标注谁发给谁、读没读；下半是输入框，`同时下发` 一句话给两边。
- **收口与历史**　`全部停止` 一次停掉两边，栏头的 `停这一栏` 只停自己这一边；`新建会话` 会把当前这一组连对话带协同记录一起删掉——永久清空、不进历史，然后回到草稿态重新选模型。想留档就先别点它，`历史记录` 抽屉里仍能翻到更早的组。单会话还能切回原来的单栏视图。
- **不叫不动**　没在这一栏下发过任务，它就不开工：同伴同步过来的进展只记账、当情报，不会让一栏自己找个目标干起来；被同伴叫醒也只听一条、不接龙。
- **先听懂再动手**　每轮开工头一件事是把用户原话交上去，平台先判这句是「整体过一遍」还是「点名要某一件东西」，并把判定结果摆在界面上（进度里那条 `按你说的做：…`）：定向的不许拐去铺清单，整体的才按能力清单推进。判错了改那句话就行，不用去翻设置。
- **定向任务不跑死流程**　点名「给我 /web/orders/findFileUrl 的完整漏洞链」「这个参数能不能注入」时，平台只围着这一条走：不摆能力台账、不按「还剩几项」算工具预算、不拿清单卡收尾、自动继续最多 6 轮就停；那条链要的那一项哪怕没在「模型能力」页勾选，测出来的结论也照样收进漏洞结果。只有「整体测一遍」才按台账逐项推。
- **问得着就答得对**　每轮开工前平台会把「这一场到底碰过哪些目标」单独攒一份（整场累计，不受最近几十条进度限制）；用户问「某某站点你测过没」时按这份答，不会把测过的东西说成没测过。提问的轮次还会带上能力台账实算结果，不用凭印象。

## 快速开始

需要 Python 3.10+。nmap、nuclei、java 可选，不装也能用其余功能。

```bash
python -m venv .venv
.venv\Scripts\activate            # macOS / Linux: source .venv/bin/activate
pip install -r requirements.txt
python run.py                     # http://127.0.0.1:8000
```

Windows 也可以直接双击 `start.bat`。改端口用 `python run.py --port 9000`。

账号 `admin`，口令是首次启动随机生成的。随机口令写在 `data/初始口令.txt`，启动日志也会打一行，仓库里没有固定口令。想固定口令启动：

```bash
K7so_ADMIN_PASSWORD='你的口令' python run.py
```

进去后三步：API 中心填模型 Key 点 `添加`（可加多条，按需 `检测`）→ 模型能力里勾要测的类型 → 智能工作里选一条 API、输入目标。

想让两个模型一起干：进智能工作页，点左边的 `测试者A` / `测试者B` 切换看谁的过程；顶端各选一条 API 中心里加好的 API，写一句话（或右边 `同时下发`），两边就开始各干各的。

## 内置工具

| 工具 | 说明 |
| --- | --- |
| `http_request` | 内置 HTTP 客户端，返回状态码、头、体，以及可归档的请求包与响应包 |
| `run_shell` | 跑外部命令，Windows 走 `cmd /d /c`，类 Unix 走 `/bin/sh -c` |
| `run_python` | 跑 Python 脚本，返回输出和 traceback |
| `record_finding` | 归档漏洞：标题、等级、URL、影响、修复建议、报文、分步过程 |
| `report_capability` | 登记能力结论：found / clean / blocked / weak |
| `list_capabilities` | 重读能力快照 |
| `ask_choice` | 需要拍板时给 2–4 个可点选项 |
| `platform_overview` | 一次拿全资产、作业、漏洞、能力、连接器状态 |
| `list_assets` / `create_asset` | 资产台账查询与登记 |
| `start_scan` / `list_scans` / `get_scan` / `cancel_scan` | 批量作业的发起、查询、终止 |
| `list_findings` / `update_finding_status` | 查漏洞、流转状态 |
| `list_connectors` / `test_connector` / `test_all_connectors` | 连接器查询与检测 |
| `list_dir` / `read_file` / `write_file` | 记忆目录只读、工作目录可写，其余路径拒绝 |
| `read_memory` / `search_memory` | 分页读记忆、按关键词检索 |
| `talk_to_peer` | 双模型协同专用：给另一栏的模型留话，排队进对方下一轮上下文 |

共 25 个。破坏性操作在工具层就拦下：格式化、删根目录、关机、改引导、写业务数据、上传可执行文件、压测、爆破、落地后门、内网横向一律拒绝；读凭据和删文件各有一个询问开关。

## 测试能力

64 项，7 组。同类漏洞合并，勾一项覆盖该类全部常规手法。

| 分组 | 项数 | 内容 |
| --- | --- | --- |
| 注入攻击 | 16 | XSS（反射/存储/DOM）、SQL、NoSQL、ORM/HQL、SSTI、表达式、命令注入、反序列化、SSRF、XXE、LDAP、XPath、CRLF、GraphQL |
| 执行与文件 | 10 | RCE、动态执行、文件上传/读取/写入、LFI/RFI、压缩包穿越、源码与备份泄露、目录爆破、目录索引 |
| 认证与访问控制 | 15 | 未授权、IDOR、越权提升、批量赋值、弱口令、默认凭据、登录防爆破、密码重置、任意用户接管、注册、JWT 弱密钥、会话固定、OAuth/SSO、CSRF、开放重定向 |
| 业务逻辑 | 5 | 逻辑缺陷、支付篡改、并发竞态、限流缺失、批量导出 |
| 云与组件 | 7 | 云配置与元数据、对象存储、组件已知漏洞、中间件管理端、容器 API、K8s API、CI/CD 泄露 |
| 客户端与传输 | 4 | 原型链污染、postMessage、点击劫持、缓存欺骗 |
| 信息泄露 | 7 | 敏感信息、接口文档、详细报错、个人数据、日志文件、版本库、调试端点 |

「自动渗透」开关默认关闭：关着只测勾选项，开着则勾选项变底线，还会按暴露面找清单外的类型。CORS 宽松、缺安全头、版本指纹、Source Map 这类只进报告附录，不占漏洞条目。

## 大模型接入

15 个连接器，Claude 与 Gemini 走原生协议，其余 OpenAI 兼容。

| 连接器 | 默认地址 | 默认模型 |
| --- | --- | --- |
| NCC 大模型 | `https://ai.nccsec.cn/v1` | `cyber-model-1` |
| DeepSeek | `https://api.deepseek.com` | `deepseek-chat` |
| OpenAI 兼容 | `https://api.openai.com/v1` | `gpt-4o-mini` |
| Anthropic Claude | `https://api.anthropic.com` | `claude-sonnet-4-5-20250929` |
| Google Gemini | `https://generativelanguage.googleapis.com` | `gemini-2.0-flash` |
| 通义千问 | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `qwen-plus` |
| Moonshot Kimi | `https://api.moonshot.cn/v1` | `kimi-k2` |
| 智谱 GLM | `https://open.bigmodel.cn/api/paas/v4` | `glm-4.5` |
| 豆包 / 火山方舟 | `https://ark.cn-beijing.volces.com/api/v3` | 填自己的 `ep-…` |
| 腾讯混元 | `https://api.hunyuan.cloud.tencent.com/v1` | `hunyuan-turbos-latest` |
| 百度文心 | `https://qianfan.baidubce.com/v2` | `ernie-4.0-turbo-8k` |
| MiniMax | `https://api.minimax.chat/v1` | `MiniMax-M2` |
| 硅基流动 | `https://api.siliconflow.cn/v1` | `deepseek-ai/DeepSeek-V3` |
| Ollama | `http://127.0.0.1:11434/v1` | `qwen2.5:7b` |
| 自定义模型 | 自己填 | 自己填 |

「保存并检测」会真发一次 `max_tokens=16` 的补全，拿到回包才算接入。密钥用 Fernet 加密存在服务端，页面只显示 `sk-abc…7890`。目录里没有的模型走「自定义模型」，内网网关可以免 Key。

## 配置

环境变量统一 `K7so_` 前缀，旧 `MONO_` 前缀仍兼容，都有默认值。

| 变量 | 默认 | 作用 |
| --- | --- | --- |
| `K7so_DATA_DIR` | `./data` | 数据目录 |
| `K7so_ADMIN_USER` / `K7so_ADMIN_PASSWORD` | `admin` / 空 | 初始账号；口令留空则随机生成 |
| `K7so_MAX_OUTPUT_TOKENS` | `16000` | 单次输出上限 |
| `K7so_TURN_MAX_SECONDS` | `900` | 单轮时限 |
| `K7so_LEDGER_HARD_STEPS` | `1200` | 单轮步数硬上限 |
| `K7so_CONTEXT_CHAR_BUDGET` | `80000` | 上下文预算 |
| `K7so_HISTORY_CHAR_BUDGET` | `24000` | 历史对话预算 |
| `K7so_CMD_TIMEOUT` | `300` | 命令默认超时 |
| `K7so_STEP_STALL_SECONDS` | `300` | 看门狗静默阈值 |
| `K7so_MEMORY_PRELOAD` / `K7so_MEMORY_CHUNK` | `12000` / `16000` | 记忆预载与翻页字数 |
| `K7so_SHELL` | 自动 | 覆盖 shell |

其余截断与账本类阈值见 `mono/config.py`。界面里还有安全模式、并发、超时、UA、记忆与工作目录。

## 目录结构

```text
mono/
├── api/            接口层：auth / chat / capabilities / assets / kits / findings /
│                   scans / connectors / reports / dashboard / settings / memory
├── engine/         agent（工具循环、提示词、收尾自检）、capabilities、coverage、
│                   watchdog、shell、scanner、asset_registry、kits、workspace、
│                   pairs（双会话配对与进展同步）、shared（共享目录进度落盘）、
│                   memory_spaces（模型记忆空间）
├── connectors/     连接器适配：llm / recon / platforms / tools
├── static/         index.html + style.css + app.js + duo.js
├── db.py           SQLite 持久层与审计
├── security.py     口令哈希、Fernet、会话签名
└── main.py         FastAPI 装配
data/               运行时数据，不进仓库
tests/              1403 项回归测试
```

## 测试

```bash
python tests/run_all.py     # 1403 项，用临时数据目录，不动 data/
```

覆盖 agent 主循环、双模型协同、接口边界、设置项是否真生效、文件解析、看门狗、首次启动口令等十二个文件。

## 使用边界

只对你拥有或已获书面授权的目标使用。压测、拒绝服务、密码爆破不在能力清单里，也会被工具层拒绝。默认监听 `127.0.0.1`，给别人用请先改口令；单用户模型，不要暴露到公网。报告里的漏洞信息属于敏感数据。

## 许可

运行依赖 FastAPI、Uvicorn、HTTPX、cryptography，均为宽松许可。前端全部手写，不含第三方库与字体文件。文中提到的第三方名称与接口地址只用于说明可接入哪些服务，商标归各自权利人所有。

MIT，见 [LICENSE](LICENSE)。
