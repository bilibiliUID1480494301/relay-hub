# 一键配置深链

把站点地址、令牌、模型编码成各客户端认的 URI，用户点一下就完成配置，
不用手抄 base_url 和 key。

## 支持的客户端

| 客户端 | 协议 | 说明 |
|---|---|---|
| CC Switch | `ccswitch://import?...` | 按 `app` 决定协议格式：`claude` 用 Anthropic，其余用 OpenAI |
| DeepChat | `deepchat://provider/install?v=1&data=<base64>` | 载荷是 urlsafe-base64 的 JSON |
| AionUI | `aionui://provider/install?...` | v1.8.20 起支持 |
| AMA 问天 | `ama://set-api-key?server=&key=` | 只有地址与 key |
| Lobe Chat | `https://…?settings=<base64>` | 网页应用，没有自定义协议 |
| AI as Workspace | `https://aiaw.app/set-provider?...` | 同上 |

「流畅阅读」等浏览器扩展的格式未公开，**不生成**——编一个打不开的链接比不给更糟。

## 用法

```
GET /api/user/deeplinks                       # 全部
GET /api/user/deeplinks?client=ccswitch&app=codex
```

返回：

```json
{"ok": true, "links": [
  {"client": "ccswitch", "label": "CC Switch（Claude Code / Codex / Gemini CLI 等）",
   "uri": "ccswitch://import?resource=provider&app=claude&name=relay-hub&..."}
]}
```

- 用**当前账号第一枚启用中的令牌**，没有令牌时返回 409（先建令牌再生成）；
- `app` 只影响 CC Switch：`claude`（Anthropic 格式）、`codex` / `gemini` 等（OpenAI 格式）；
- `model` 可选，会写进载荷，客户端直接选中该模型。

## 三条实现约束

1. **不落盘、不写日志**。深链里是真实 key，落盘等于把密钥抄了一份到磁盘；
2. **地址从请求头推导**（`X-Forwarded-Proto` / `X-Forwarded-Host` / `Host`），
   不写死配置——反代后写死会拼出 `http://` 的内网地址；
3. **参数逐个转义**。key 里出现 `&`、`?`、`#` 时不做转义会截断整条链接，
   测试专门覆盖了这个用例。

## 已验证与未验证

| 项 | 状态 |
|---|---|
| URI 前缀、参数名、base64 载荷可还原 | ✅ 单元测试覆盖（8 个用例） |
| 真机上被客户端接受 | ❌ 未验证——没有装这些客户端 |

格式依据各客户端公开的深链说明；如果某个客户端改了协议，改 `deeplink.py` 里
对应的一个函数即可，不用动调用方。

## 「流畅阅读」为什么没有深链

查过官方文档与插件源码：**FluentRead 没有注册 URL scheme**，也没有 `fluentread://` 这类协议。
NewAPI 那边的"一键填充"是另一套机制：

```
装了扩展的浏览器打开站点控制台 → 扩展的 content script 检测页面
→ 自己弹一个"添加到流畅阅读"的浮层 → 用户确认 → 写进扩展存储
```

也就是说，**是扩展来找页面，不是链接来唤扩展**。本站能做的只有两件事：

1. 提供正确的字段，让用户手填不至于填错；
2. 如果该扩展将来接入，需要按其要求提供页面结构。

接口返回里对这类客户端给的是 `manual` 字段而不是 `uri`：

```json
{"client": "fluentread", "label": "流畅阅读（FluentRead）", "uri": "",
 "manual": {"service": "New API", "endpoint": "https://hub.example.com",
            "api_key": "rht_...", "model": "glm-5.2"},
 "note": "该客户端没有 URL scheme…"}
```

**接口地址不带 `/v1`**——流畅阅读的"NewAPI 地址"要的是站点根，带 `/v1` 会拼出
`…/v1/v1/chat/completions`。

编一个打不开的 `fluentread://` 比不给更糟：用户会以为站点坏了，而不是客户端没这功能。

### 它是怎么"发现"扩展的

两侧各有一层，别混在一起：

| 层 | 谁做 | 做法 |
|---|---|---|
| 扩展识别"New API" | FluentRead 自己 | 服务注册表里 `newapi` 是独立条目（`entrypoints/utils/newApi.ts`），密钥存 `config.token[services.newapi]`，`isNewApi()` 控制专属 UI |
| 控制台发现"扩展" | 站点前端 | 轮询页面全局信标 `__FLUENTREAD_ICON_DATA__` / `__fluentReadUserscriptBootstrapped`，有则渲染"一键填充"入口 |

本站实现了第二层的**检测**：面板登录后最多轮询 20 秒，信标命中就在右下角提示
"已检测到流畅阅读"，并告诉你该填哪三项。信标名单**从接口取**
（`manual` 行里的 `beacons`），前端不硬编变量名。

判定顺序：`__fluentReadUserscriptBootstrapped` 是权威标志（防重复注入的 guard，
只有真跑过注入脚本才置位）；`__FLUENTREAD_ICON_DATA__` 只是数据变量，作辅助。
两者任一存在即认为扩展在——但见下一节的安全边界。

### 信标不是安全凭据

`__fluentReadUserscriptBootstrapped` 与 `__FLUENTREAD_ICON_DATA__` 都是**页面全局变量**，
任何脚本都能写。它只能用来决定"要不要显示那个入口"，**不能当作鉴权依据**，
也不能用来确认"用户真的装了扩展"。真要确认，得由扩展自己发起带签名的握手。

**没有实现的是"写进扩展"**——扩展侧目前没有公开稳定的写入协议（接口或事件），
所以这里给的是"检测 + 字段"，用户仍要在扩展里粘贴一次。
伪造一次"已导入"的假象比不做更糟。

前端兜底用 `row.beacons ?? []`：非 FluentRead 的行没有这个键，
Python 侧也不该给空数组冒充"该客户端有信标"。

`beacons` 是**每个 manual 行里的字段**（不是顶层字段），形如：

```json
{"client": "fluentread", "beacons": ["__fluentReadUserscriptBootstrapped",
                                     "__FLUENTREAD_ICON_DATA__"]}
```
