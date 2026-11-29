# 工具调用（function calling）转发

网关要把 `tools` / `tool_choice` / `tool_use` 在 OpenAI 与 Anthropic 两种方言间互译。  
这层最常见的故障是**静默失效**：字段被丢掉、id 对不上、  
流式索引错位——不报错，只是 Agent 突然不干活了。

## 字段映射

| Anthropic                               | OpenAI                                      | 说明      |
| --------------------------------------- | ------------------------------------------- | ------- |
| `tools[].name` / `input_schema`         | `tools[].function.name` / `parameters`      | 双向      |
| `tool_choice: {"type":"auto"}`          | `"auto"`                                    |         |
| `tool_choice: {"type":"any"}`           | `"required"`                                | 强制至少调一个 |
| `tool_choice: {"type":"tool","name":X}` | `{"type":"function","function":{"name":X}}` | 指定工具    |
| `tool_choice: {"type":"none"}`          | `"none"`                                    |         |
| `content[].type = "tool_use"`           | `message.tool_calls[]`                      | id 原样保留 |
| `content[].type = "tool_result"`        | `role:"tool"` + `tool_call_id`              | 结果回传    |

**没有 `tools` 时不发 `tool_choice`**：部分上游（含 DeepSeek）见到孤立的  
`tool_choice` 会直接 400。

## 流式

OpenAI 把一次工具调用切成多片 `delta.tool_calls[]`，每片带 `index`。  
网关按 `index` 聚合，每个工具对应一个 Anthropic content 块，块索引 = `index + 1`  
（文本占 0）。参数是**增量 JSON 串**，用 `input_json_delta` 逐片下发，  
客户端自己拼完再解析——这里不能攒齐再发，否则前端会卡住不显示调用。

## DeepSeek 的既有行为（据其官方文档与实测）

| 项                                           | 行为                                     | 对本项目的影响                           |
| ------------------------------------------- | -------------------------------------- | --------------------------------- |
| 思考模式 + `tool_choice: "required"`            | **返回 400**                             | 客户端强制工具调用 + 上游思考模式 = 直接失败，需要降级或提示 |
| 思考模式 + 指定函数（`{"type":"function",...}`）      | **返回 400**                             | 同上                                |
| Anthropic 兼容层 `tool_choice: {"type":"any"}` | 按 `auto` 处理，**不强制**                    | 客户端以为强制了，实际模型可回文本                 |
| Anthropic 兼容层 `disable_parallel_tool_use`   | 忽略                                     | 并行调用无法关闭                          |
| Anthropic 兼容层 `tools[].type = "custom"`     | **422**                                | 客户端工具不要带 `type`                   |
| Anthropic 兼容层 `cache_control`               | 忽略                                     | 不影响功能，但提示缓存不生效                    |
| OpenAI 方言 `tool_choice`                     | 支持 `auto` / `none` / `required` / 指定函数 | 非思考模式正常                           |

结论：**OpenAI 方言是安全路径**；走 Anthropic 兼容层时，`any` 与  
`disable_parallel_tool_use` 都不保证生效。若业务依赖"必须调用工具"，  
应在网关侧显式发 OpenAI 方言，或在客户端做一次校验重试。

## 未做的事（明确的 TODO）

- **思考模式下的自动降级**：检测到"上游是 DeepSeek 系 + 请求带 thinking +  
  tool_choice 为 required/指定函数"时，自动降为 `auto` 并把这一事实写进响应的  
  扩展字段。现在不做，是因为降级会改变语义——用户以为强制了，实际没有；  
  宁可让它 400 暴露出来，也不要悄悄改行为。
- **并行调用的顺序保证**：Anthropic 的 content 块顺序即调用顺序，OpenAI 的  
  `index` 是分片序号；目前按 `index` 升序输出，若上游乱序下发不做重排。

## 思维链（reasoning_content）必须原样搬运

DeepSeek 思考模式下，思维链放在与 `content` 同级的 `reasoning_content` 里。
两条硬规则：

1. **携带 `tools` 的请求**：后续每一轮都必须回传历史里的 `reasoning_content`，
   **漏了直接 400**（官方文档明写）；
2. 未携带 `tools`：`reasoning_content` 不会被拼接进上下文，传了也会被忽略。

网关的处理：Anthropic 的 `thinking` 块 ⇄ OpenAI 的 `reasoning_content` 双向搬运，
非流式与流式都覆盖。

| 位置 | 行为 |
|---|---|
| OpenAI 响应 → Anthropic 客户端 | `reasoning_content` → `content[0]` 的 `thinking` 块 |
| Anthropic 请求 → OpenAI 上游 | `thinking` 块 → assistant 消息的 `reasoning_content` |
| OpenAI 请求 → Anthropic 上游 | assistant 的 `reasoning_content` → `thinking` 块（放正文之前） |
| 流式 | `delta.reasoning_content` → `thinking_delta` 事件 |

流式块索引动态分配：思维链占 0，正文顺延到 1，工具块从 2 起。
写死"正文=0、工具=idx+1"在有思维链时会撞索引，客户端会拼出乱序内容。

思考模式下 `temperature` / `presence_penalty` / `frequency_penalty` **不生效**
（不报错、被忽略）；`top_p` 在各模型上行为不同，见下表。

## OCR / TTS / ASR / Files：原生代理

这四个端点走**独立链路**，与对话转发不共用解析与 SSE：

| 本站路径 | 上游路径 | 传输 | 计价单位 |
|---|---|---|---|
| `POST /v1/tools/ocr` | `POST /v1/tools/ocr` | multipart 上传 → JSON | **页**（响应 `page_count`） |
| `POST /v1/tools/tts` | `POST /v1/tools/tts` | JSON → **二进制音频流** | **字符**（请求文本，汉字 2 / 其他 1） |
| `POST /v1/tools/asr` | `POST /v1/tools/asr` | multipart 上传 → JSON | **秒**（响应 `duration_ms`） |
| `POST /files` | `POST /files` | multipart 上传 → JSON | 不计费 |

### 为什么保留原生单位

把页/字符/秒折算成 token，会得到一个既不能解释、也无法对账的数字：
用户问"这 3 页为什么扣了 1200"，没人答得出来。所以额度按原生单位折算，
日志里原样记三个字段：

```json
{"unit_kind": "page", "units": 3,
 "unit_price": 0.0015, "unit_price_str": "0.001500000",
 "cost_yuan": 0.0045, "cost_yuan_str": "0.004500000"}
```

**金额一律精确到 9 位小数**，用 `Decimal` 计算，不用 float：
单页成本 0.0015 元、单字符 0.0003 元，6 位小数不足以精确到"一个字"，
而浮点累加几千次会差出可观测的量。

日志同时给两种形态：`cost_yuan` 是数值（便于聚合），`cost_yuan_str` 是
固定 9 位的字符串（便于逐笔对账）——JSON 浮点会把 `0.004500000` 写成 `0.0045`，
尾零丢失后核对时容易怀疑少记了位。

成本 → 额度的换算由 `quota_per_yuan` 决定（默认 1 元 = 1000 额度单位），
改这一个数就能调整整体加价倍率。

### 配置

`<home>/tools.json`，或管理面 `GET/POST /api/tools`：

```json
{
  "enabled": true,
  "base_url": "https://api.deepseek.com",
  "api_key": "上游密钥",
  "timeout": 300,
  "kinds": ["ocr", "tts", "asr", "files"],
  "pricing": {
    "ocr_per_page": 0.0015,
    "tts_per_1k_chars": 0.3,
    "asr_per_second": 0.00022,
    "quota_per_yuan": 1000
  }
}
```

未配置时这四个路径与不存在等价（404）。

### 边界

- **上传上限 100 MiB**：超过直接 413，不先读进内存；
- **计费取不到就记 0**：OCR 缺 `page_count`、ASR 缺 `duration_ms` 时不按体积猜——
  猜错让账单对不上，比漏收一次更难查；
- **TTS 是二进制**：边收边发，代理层不解析音频，也不做转码；
- **鉴权、黑名单、配额、审计与对话链路一致**：令牌、IP 拉黑、额度扣减都照常，
  区别只在计费单位；
- **不支持 WebSocket 版 TTS**：整段合成够用；实时流式需要另一套传输，
  等有明确需求再做。

**注意客户端断开的语义**：上游在文件接收完成后会继续识别并照常计费。
本代理在断开时无法取消上游任务，这笔钱仍然会产生——需要按上游的限速
（每账号并发 15 个识别）自行控制提交节奏。

## 文件解析（Files API + document 块）

两段式：先 `POST /files` 拿 `file_id`，再在消息里引用 `document` 块。

| 场景 | 行为 |
|---|---|
| Anthropic 方言 → Anthropic 上游 | `document` 块原样透传，`file_id` 正常工作 |
| Anthropic 方言 → OpenAI 上游，`source.type = "text"` | 文本内联进正文（无损） |
| Anthropic 方言 → OpenAI 上游，`source.type = "file"` | **返回 400 并说明原因** |
| `file_id` 引用 | 本代理不缓存文件，也不做二次解析，直接交给上游 |

`file_id` 在 OpenAI 方言里没有对应概念，硬塞会变成"文档静默消失"——
用户以为传了，模型什么都没看到。所以这里选择明确报错，并提示两条出路：
改走 Anthropic 方言，或先用 `/v1/tools/ocr` 取文本再发。

## 另外三个对话侧的新特性

| 特性 | 用法 | 网关现状 |
|---|---|---|
| 会话标题 | 请求带 `"title": {"enabled": true}`，响应在顶层 `title` / 流式 `message_delta.delta.title` | **未透传**：字段会被入站白名单过滤掉。需要时按 `_extras` 机制加通道 |
| 文件解析 | 先 `POST /files`（`purpose` 要在 `file` 之前），再在消息里引用 `file_id` 的 `document` 块 | **未支持**：`document` 块在 Anthropic→OpenAI 翻译时被丢弃，等于文档静默消失 |
| 内容安全 | 官方 `guides/safety` 提供模型侧审核开关 | 本站有独立的 `docs/SECURITY.md`（正则 + 轻量模型），与上游审核互不替代 |

内容安全这条要注意：**上游审核不能当本站的策略**——它只决定上游收不收，
本站的黑名单、限流、审计仍然要自己做。

### 上游是 new-api（模型型 ASR / TTS）

国内中转站普遍把音频能力包装成**模型名**（`deepseek-asr`、`deepseek-tts`），
请求走 OpenAI 的音频端点，而不是 DeepSeek 的 `/v1/tools/*`。两者都支持，
用 `paths` 切换：

```json
{
  "enabled": true,
  "base_url": "https://hub.example.com",
  "api_key": "上游密钥",
  "kinds": ["asr", "tts"],
  "paths": {
    "asr": "/v1/audio/transcriptions",
    "tts": "/v1/audio/speech"
  }
}
```

本站同时接受两种入口，按同一份配置转发：

| 本站入口 | 说明 |
|---|---|
| `POST /v1/tools/asr` | DeepSeek 原生形态 |
| `POST /v1/audio/transcriptions` | OpenAI / new-api 形态 |
| `POST /v1/tools/tts` / `POST /v1/audio/speech` | 同上 |

模型名不用翻译：multipart 里的 `model=deepseek-asr` 原样转发给上游，
由上游按自己的渠道配置解析。

### 上游只回 token 时怎么计费

OpenAI 形态的转写响应可能只有 `{"text": "..."}`；new-api 会在 `usage` 里
给出 token 数（它把音频折成了 token）。这时按它的口径记账：

1. 优先用 `duration_ms` / `duration` → **按秒**；
2. 没有时长但有 `usage.total_tokens` → **1 token = 1 额度单位**，
   与对话账本可直接相加；
3. 两者都没有 → 记 0（不按体积猜）。

### 与 new-api 的额度精度对齐

new-api 的做法：内部账本是**整数 quota**，`QuotaPerUnit = 500000`（$1），
计算过程用十进制定点数，最后 `Round(0)` 取整；倍率非零而结果不大于 0 时记 1。

本站的对应关系：

| new-api | 本站 | 说明 |
|---|---|---|
| 整数 quota 账本 | 整数额度单位 | 扣减粒度一致 |
| `QuotaPerUnit = 500000`/USD | `quota_per_yuan` | 要完全对齐就设 `500000 / USDExchangeRate`（默认 7.3 → 约 68493） |
| `Round(0)` 取整 | `ROUND_HALF_UP` | 都是四舍五入，不用银行家舍入 |
| 结果 <=0 时记 1 | `max(1, ...)` | 不出现 0 元调用 |

差异只有一处：本站额外保留**9 位小数的金额原值**（`cost_yuan_str`），
new-api 只有整数 quota。要逐笔对账时这一列是必要的——整数 quota 取整后
无法还原真实成本。

## 中转站的三种形态（实测教程对过一遍）

国内中转站把 OCR / TTS / ASR 包装成**模型名**卖，三种形态的路径与字段都不完全一样。
下面是"对端怎么调"与"本站怎么接"的对照。

### TTS：`POST /v1/audio/speech`

```bash
curl http://127.0.0.1:8799/v1/audio/speech   -H "Authorization: Bearer <本站令牌>"   -H "Content-Type: application/json"   -d '{"model":"deepseek-tts","input":"要合成的文字","voice":"stella","format":"wav"}'
```

| 字段 | 说明 |
|---|---|
| `input` | **OpenAI 用这个**；DeepSeek 原生用 `text`。两个都认，否则计费字符数为 0 |
| `voice` | `stella`（默认）/ `tide` |
| `format` | `wav` / `pcm` |

响应是音频二进制本体，代理层边收边发，不解析、不转码。

### ASR：`POST /v1/audio/transcriptions`

```bash
curl http://127.0.0.1:8799/v1/audio/transcriptions   -H "Authorization: Bearer <本站令牌>"   -F file=@录音.wav -F model=deepseek-asr
```

响应 `{"text":"...","duration":2.4,...}`。计费按秒：优先 `duration_ms`，
其次 `duration`（秒），都没有再看 `usage.total_tokens`。

### OCR：走 `POST /v1/chat/completions`

```bash
B64=$(base64 -w0 文件.pdf)
curl http://127.0.0.1:8799/v1/chat/completions   -H "Authorization: Bearer <本站令牌>" -H "Content-Type: application/json"   -d '{"model":"deepseek-ocr","messages":[{"role":"user","content":[
        {"type":"image_url","image_url":{"url":"data:application/pdf;base64,'"$B64"'"}}]}]}'
```

文本在 `choices[0].message.content`，带 `<<<PAGE n>>>` 分页标记。

本站对这一形态**原样转发**（测试守住了 base64 与 MIME 前缀不被改写），
计费走上游返回的 token usage，与对话账本一致。

### 三条容易踩的坑

1. **`input` vs `text`**：TTS 只认 `text` 会让 OpenAI 形态的请求计费为 0，
   而且不报错——账单上只表现为"这一天 TTS 用量异常低"。
2. **base64 体积**：100 MB 的 PDF 经 base64 变成约 133 MB 的 JSON。
   本站对对话请求体设了 **64 MiB 上限**，超过直接 413 并提示改走 `/v1/tools/ocr`
   或 `/files`（那两条是流式转发，不整体入内存）。
3. **MIME 前缀必须写对**：`data:application/pdf;base64,` 与 `data:image/png;base64,`
   不能混用，否则上游可能按图片解码失败。
