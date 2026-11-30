# Heya 中转协议 v1

Heya（Mac / iPhone）和各台 Mac 上的 pal 都主动连中转；中转只按账号和主机把两端配起来、转发字节。Heya 和 pal 之间先做一次密钥交换，之后的内容都加密，中转看不到。

隧道里跑的就是现有的 Heya 接口：同样的路径、请求头、设备签名、SSE。中转只是换了一条路，pal 的接口、设备配对和吊销都不变；Cloudflare 隧道和中转可以并行，Heya 随时切回原路。

## 角色与标识

| 名字 | 是什么 | 谁生成 | 谁知道 |
|---|---|---|---|
| 账号 `account` | 22 字符 base64url（16 随机字节） | pal（`heya app relay`） | pal、中转、Heya |
| 主机令牌 `hostToken` | 32 随机字节 base64url | pal | pal；中转只存 SHA-256 |
| 客户端令牌 `clientToken` | 32 随机字节 base64url | pal | pal、配对过的 Heya；中转只存 SHA-256 |
| 主机密钥 `S` | X25519 密钥对 | pal | 私钥只在 pal；公钥在配对串里给 Heya |
| 主机 ID `host` | 主机公钥 SHA-256 前 16 字节，base64url（22 字符） | 由公钥算出 | 都知道 |

- 一个账号下可以挂多台主机（不同的 pal，各自一把主机密钥），Heya 能列出它们。
- 冷备：备用机同步 pal 数据目录时一并带走主机密钥，两台的主机 ID 相同；同一时刻只有在跑 pal 的那台连着中转，手机不用改设置。万一两台同时连上，后连的顶掉先连的。
- v0 账号由中转的账号文件登记（见「中转端」），以后做产品再换成注册。

## 第一层：连中转（WebSocket）

地址：`wss://<中转>/v1/host`（pal）和 `wss://<中转>/v1/client`（Heya）。官方中转由 heya.hiyinni.com 提供。自建示例使用 `wss://relay.example.com`。

连上后第一帧必须是文本帧（JSON），10 秒内不发就断开。令牌放在帧里，不放查询串，免得进反代的访问日志。

### 主机

```json
{"t":"hello","v":1,"account":"<账号>","token":"<hostToken>","host":"<主机 ID>","name":"mac-a"}
```

`name` 1–40 字，给 Heya 显示用。成功回 `{"t":"ready"}`；失败回 `{"t":"error","code":"<代码>"}` 后关闭。之后：

- 中转 → 主机，文本帧：`{"t":"open","sid":<n>}` 来了一个客户端会话；`{"t":"close","sid":<n>}` 客户端走了。
- 主机 → 中转，文本帧：`{"t":"close","sid":<n>}` 主机要断开这个会话；`{"t":"ping"}`，中转回 `{"t":"pong"}`（浏览器式 WebSocket API 看不到协议层 ping，pal 靠它发现断线：30 秒一次，60 秒没收到任何东西就重连）。
- 两个方向的二进制帧：前 4 字节是大端 `sid`，后面是这个会话的负载（第二层），中转原样转发。
- 同一主机 ID 又连上一条时，中转给旧连接发 `{"t":"error","code":"replaced"}` 并关闭它，旧连接上的会话都关闭。

### 客户端

```json
{"t":"hello","v":1,"account":"<账号>","token":"<clientToken>","host":"<主机 ID>"}
```

`host` 可省略：省略时只列主机不建会话。成功回

```json
{"t":"ready","hosts":[{"id":"<主机 ID>","name":"mac-a"}]}
```

`hosts` 是这个账号下现在在线的主机。指定的主机不在线回 `{"t":"error","code":"host-offline","hosts":[…]}` 后关闭。省略 `host` 时回完 `ready` 就关闭。

建了会话之后，客户端发的每个二进制帧原样交给主机（加上 `sid`），主机发来的原样交给客户端。主机断开时中转关闭客户端连接（关闭码 4001），客户端重连即可，冷备接管后连上的就是另一台。

### 错误代码

| 代码 | 含义 |
|---|---|
| `invalid` | 第一帧不是规定的 JSON |
| `unauthorized` | 账号不存在或令牌不对 |
| `host-offline` | 指定的主机不在线 |
| `replaced` | 同一主机 ID 有新连接 |
| `limit` | 超过账号的会话或主机上限 |

### 保活与限制

- 中转每 25 秒发 WebSocket ping，60 秒内没有 pong 就断开；两端也可以自己发 ping。
- 单帧最大 1 MiB；每个账号最多 8 台主机、64 个客户端会话；同一 IP 一分钟内认证失败超过 10 次，之后一分钟直接拒绝。
- 中转日志只记连接事件：时间、角色、账号前 6 位、主机 ID 前 6 位、sid、结果和收发字节数；不记令牌、不记负载。

### 电脑对电脑（/v3/peer）

同一账号的一台 pal 打开到另一台 pal 的会话，用来分配任务。握手和 `/v2/client` 一样：中转发 challenge，发起方用**自己的 host 设备密钥**签 `ChallengeMessage(node, challenge, "peer")`，hello 里必须写 `host`（另一台的设备 ID）。

- 发起方必须是同账号、未吊销的 host 设备；目标也必须是同账号、未吊销的 host，且不能是自己（自己回 `invalid`）。
- 签名角色是 `peer`，为 `client` 或 `host` 签的 hello 在这里不算数，反过来也一样。
- 之后和客户端会话完全一样：目标 pal 看到的是一个普通会话（`open`/`close`、二进制帧），第二、三层不变。目标 pal 在自己的 HTTP 层按 `X-Pal-Device` 判断来的是哪台电脑，只对 `/api/computer/*` 放行 host 设备；Heya 客户端的接口照旧只认客户端设备。
- 会话数和客户端一起算进每个设备的上限。

## 第二层：端到端加密会话

客户端会话的负载分三种，第一个字节是类型：

| 类型 | 方向 | 内容 |
|---|---|---|
| `0x01` | 客户端 → 主机 | `e_pub`（32 字节，客户端临时 X25519 公钥） |
| `0x02` | 主机 → 客户端 | `f_pub`（32 字节，主机临时公钥）‖ 确认密文 |
| `0x03` | 双向 | 密文 |

握手（类似 Noise NK：客户端事先知道主机公钥 `S_pub`）：

1. 客户端生成临时密钥 `e`，发 `0x01 ‖ e_pub`。
2. 主机生成临时密钥 `f`，双方算出：
   - `dh1 = X25519(e, S)`，`dh2 = X25519(e, f)`（主机那边是 `X25519(S, e)`、`X25519(f, e)`）
   - `th = SHA-256("heya-relay-v1" ‖ S_pub ‖ e_pub ‖ f_pub)`
   - `okm = HKDF-SHA256(ikm = dh1 ‖ dh2, salt = th, info = "heya-relay-v1 keys", 64 字节)`
   - `k_c2h = okm[0..32]`，`k_h2c = okm[32..64]`
3. 主机发 `0x02 ‖ f_pub ‖ AEAD(k_h2c, 计数 0, "heya-relay-v1 ok")`。客户端解开、比对明文，对不上就断开：只有握着主机私钥的一方才算得出 `dh1`，中转冒充不了主机。

AEAD 用 AES-256-GCM，没有附加数据，12 字节 nonce = 4 字节 0 ‖ 8 字节大端计数。每个方向各自计数：客户端到主机从 0 开始；主机到客户端的 0 已被确认用掉，之后从 1 开始。WebSocket 有序不丢，计数不随帧传；解密失败、计数用尽都直接断开会话。

性质：

- 中转只看到账号、主机 ID、sid、帧长度和时间，看不到请求路径、请求头和内容。
- 前向保密来自 `dh2`：主机私钥日后泄露，也解不开以前录下的会话。
- 中转重放客户端的帧没用：主机每个会话换新的 `f`，密钥不同。
- 客户端是谁不靠这一层认证：隧道里每个请求照旧带 pal 的设备签名（P-256），没配对或被吊销的设备照样被 pal 拒绝。`clientToken` 只防外人占用中转。

## 第三层：隧道里的 HTTP

密文解开后的明文帧：`类型（1 字节）‖ 流 ID（4 字节大端）‖ 内容`。一个会话里可以同时跑多个流（请求），流 ID 由客户端从 1 起递增分配，不复用。

| 类型 | 方向 | 内容 |
|---|---|---|
| `0x10` 请求头 | 客户端 → 主机 | JSON `{"method":"GET","path":"/api/me","headers":[["X-Pal-Device","…"],…]}` |
| `0x11` 请求体 | 客户端 → 主机 | 原始字节，每帧最多 64 KiB |
| `0x12` 请求结束 | 客户端 → 主机 | 空 |
| `0x13` 取消 | 客户端 → 主机 | 空；主机停掉这个请求，不再回帧 |
| `0x20` 响应头 | 主机 → 客户端 | JSON `{"status":200,"headers":[["Content-Type","application/json"],…]}` |
| `0x21` 响应体 | 主机 → 客户端 | 原始字节，每帧最多 64 KiB |
| `0x22` 响应结束 | 主机 → 客户端 | 空 |
| `0x23` 出错 | 主机 → 客户端 | JSON `{"error":"<代码>"}`：`upstream`（连不上本机 pal）、`invalid`（请求头不合规定） |

- 请求头之后必须有请求结束（没有请求体也要发）；主机收到请求结束才把请求交给 pal，请求体最大 32 MiB。
- 响应体一边从 pal 读一边发，SSE 就这样流过来；客户端关掉流时发取消。
- `path` 必须以 `/` 开头，原样带查询串；签名串里的路径就是它。
- 主机把请求转给本机 `http://127.0.0.1:<port>`：去掉 `Host`、`Connection`、`Content-Length`、`Transfer-Encoding`、`Keep-Alive`、`Upgrade`、`Proxy-*`、`TE`、`Trailer` 和 `CF-*`、`X-Forwarded-*`，再加 `X-Forwarded-For: heya-relay`。这样 pal 把它当外来请求，「只限本机」的接口经中转用不了，和走 Cloudflare 时一样。
- 响应头同样去掉逐跳头；客户端按 `Content-Length`/响应结束自己拼。

## 配对串

pal 配了中转时，`palapp:1:` 配对串的 JSON 多一个可选字段：

```json
"relay": {"url":"wss://relay.example.com","account":"<账号>","host":"<主机 ID>","key":"<S_pub，标准 base64>","token":"<clientToken>"}
```

已经配对过的设备不用重配：签名请求 `GET /api/relay` 返回同样的对象（没配中转返回 404）。Heya 存进钥匙串，设置里多一个「连接方式」：原路（配对串里的 `url`）或中转。

## 推送（预留）

主机 → 中转的文本帧 `{"t":"push","to":"<设备推送 token>","kind":"approval|question|task","title":"…","body":"…"}` 预留给中转发 APNs。v0 中转回 `{"t":"error","code":"unsupported"}` 并忽略；pal 照旧经 NotifyHub/Bark 推送。以后实现时 `title`/`body` 只放不含内容的提示（例如「有一个审批」），正文还是 Heya 打开后经隧道取。

## 中转端

- 程序：`heya-relay`（Go，单个静态二进制）。可由反向代理提供 HTTPS/WSS。
- 账号文件（`HEYA_RELAY_ACCOUNTS`，JSON，改了自动重读）：

```json
{"accounts":{"<账号>":{"hostTokenSha256":"<十六进制>","clientTokenSha256":"<十六进制>","note":"主人自己"}}}
```

  `heya app relay` 打印要加进来的那一行，里面只有哈希。
- 抓包核对开关：`HEYA_RELAY_DUMP=<文件>` 时把经过的每个二进制帧前 64 字节的十六进制写进文件，用来核对看不到明文；平时不开。

## 云账号设备平台

登录和 `POST /v1/auth/device/start` 的 `device.platform` 为可选字段：
`kind=client` 时允许 `ios`、`mac`、`android`、`windows`；省略或空字符串兼容旧客户端。
`kind=host` 时只能省略或为空。未知平台（如 `linux`）返回 `400 invalid`。
平台仅用于展示，存入设备记录并由 `/v1/devices` 返回，不参与授权判断。

## 通用同伴 circle

以下接口沿用云端设备签名（`api.signed`），所有响应均为
`Cache-Control: no-store`。app 为 `[a-z0-9-]{1,32}`；服务不收课程内容，
JSON 未知字段会拒绝。

- `POST /v1/circle/activity`：`{app, active, day, today, streak, seq}` → 204。
  active 为布尔值；day 为有效日期 YYYYMMDD 整数；today/streak 为 0..100000
  整数，越界整条 400。每账号每 app 仅接受更大的 seq。at 由接收节点填写，
  转发时保留。活动仅存内存，重启清空；active 超过 3 分钟变 false。
  发布者时区未知，today 仅在 day 早于服务器 UTC 日期减一天时归零，
  因而不是精确的发布者午夜切换。
- `GET /v1/circle?app=X&here=1` →
  `{me:{key,name,hidden,named,throws,gifts?}, peers:[{key,name,online,active,today,streak,gifts?}]}`。
  here=1 更新该账号在该 app 的在场时间，90 秒内在线；不带 here 不更新，
  不使用设备连接或 lastseen。peers 排除自己、隐身和停用账号，在线优先、
  再按名字排序。响应不包含账号 ID、邮箱或设备名。
  gifts 为当前 app 最近 24 小时收件箱中的 flower/coffee 数量之和（按 n，0 当 1），
  例如 `{flower:2,coffee:1}`；已播放的也计入，没有就省略。沿用收件箱的隐身、停用、关接收过滤。
- `POST /v1/circle/profile`：`{name?, hidden?, throws?}` → 204。throws=false 不接收别人扔的东西（Profile.noThrows），同时清掉本节点收件箱。
  名字 1..20 个 Unicode 字符，拒绝控制字符及换行（含 Unicode 行/段分隔符）。
  未设资料默认为 named=false、hidden=true；首次命名不自动解除隐身，
  可同时提交 hidden=false。未命名时不能解除隐身。
  资料写入 `profile.set` ops，以 HLC 最后写入胜出，沿现有 peer ops 同步。
  隐身立即删除本节点活动和 here，并异步转发清除；隐身期间上报返回 204，
  但直接丢弃。远端隐身 op 应用时也立即清除内存。

- `POST /v1/circle/throw`：`{app, to, item, id, n?}` → 204。to 为收件人公开 key，
  item 为 egg/leaf/tomato/flower/coffee 之一，id 为 16 位小写十六进制（发件方生成，同 id 重发仍 204、只算一条）。
  n 接受 0..10 的整数，省略或 0 当 1；一次批量占一条收件箱记录，同一发件人对同一收件人连续投掷无时间间隔限制。
  单件 n=1 在服务端存为 0，节点转发省略 n，与旧版单件格式一致。
  400 invalid；404 no-peer（key 不存在或是自己）；403 closed（任一方隐身/停用/未命名，或收件人 throws=false）。
  只存内存，每收件人最多 50 件，24 小时过期，重启清空。
- `POST /v1/circle/seen`：`{app, ids:[…]}` → 204，ids 最多 50 个，每个须为 16 位小写十六进制，否则整条 400 invalid；只标自己在该 app 的可见收件箱中
  尚未播放的记录，seen 为服务端毫秒时间。不认识的 id 忽略，重复标记保留第一次时间，标记后不删除。
  重试命中已有记录也转发回执，逐件保留已有 seen 时间，以补偿先前转发丢失。
- `GET /v1/circle/inbox?app=X` → `{items:[{id, from:{key,name}, item, n, at}], sent:[{id, to:{key,name}, item, n, at, seen?}]}`，
  两个数组都按 at 升序、只含最近 24 小时当前 app 的记录，n 恒 ≥1。
  读取不删除，已 seen 的 items 仍返回，收件方按 id 去重；发件人隐身后其件不再出现。
  sent 扫描所有收件箱里自己发出的记录，对方隐身、停用或关接收的不回；没播放时省略 seen。

节点间沿用 peer 的共享密钥 HMAC 请求鉴权，由设置 `HEYA_PEER_PUSH=1` 的节点发起同步。
该节点收到 activity、here、clear、throw、seen 时，异步向对端发送 `POST /v1/peer/circle`，失败只记日志。
它还每 5 秒通过 `GET /v1/peer/circle` 拉取对端的活动、here 和收件箱。
合并活动时按 seq，合并 here 时取较新的值。收件箱按 id 去重，同 id 的 seen 取较早的非零值。
独立回执遵循同一规则，旧快照的 0 不清空已有值。因资料尚未同步而被丢弃的记录可在下一轮拉取时合并。
公开 key 为 HMAC-SHA256(peer Secret, accountID) 的前 12 个十六进制字符，
两节点一致；未配置 peer 的独立节点使用稳定的 ClusterKey，切换密钥会改变 key。
资料 ops 和活动分开到达，短暂不一致以及丢失一次活动更新均为已知限制。
混合版本运行时，旧版节点可能拒绝含批量数量、coffee 或 seen 的转发。

## 登录后课程下载

- `GET /v1/courses/index.json` 与 `GET /v1/courses/{课程}/{文件}.json` 经 `api.signed`，使用现有 X-Heya 设备签名，吊销设备和停用账号拒绝；失败沿用 api.fail 固定 JSON 错误，不回文件名或内容。
- `HEYA_RELAY_COURSES` 为只读课程目录。节点自身的问题（未配置目录、index.json 或清单内文件读不到或不是合法 JSON、下载日志写不进）回 503 courses-unavailable，让 Heya 换另一个节点；请求的文件不在清单里回 404。课程和文件 ID 严格为 `[a-z][a-z0-9-]{1,39}`，课程文件必须在版本 1 的 index.json 对应课程 files.name 中。拒绝编码路径、越目录和逃出目录的符号链接。响应为文件原 JSON、Cache-Control: no-store。
- 每节点每账号滚动一小时最多 300 次合法下载尝试（清单计一次，整套 62 次未超限）；超限 429 rate-limited。进程重启清零，节点之间不合并额度。
- 成功读取后、响应前追加 `$HEYA_CLOUD_DIR/course-downloads/YYYY-MM-DD.jsonl`，UTC 日期，每行仅 `time`（UTC RFC3339Nano）、`account`（账号 ID）、`file`（相对文件名）；无邮箱、IP、设备名。日志目录 0700、新文件 0600，日志写失败不下载（503）。日志不自动清理，每次下载约 100 字节。成功响应前落日志，连接中断也可能保留该行。
