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

## DeepSeek 新增的独立端点：不做代理

DeepSeek 现在提供三个与对话无关的独立接口：

| 端点 | 能力 | 计费 | 为什么不代理 |
|---|---|---|---|
| `POST /v1/tools/ocr` | 文档/图片识别，逐页返回文本与坐标 | 每 1000 页 1.5 元 | `multipart/form-data` + 100 MiB 上传 + 最长 180 秒；本站的计费单位是 token，没有页数计价模型 |
| `POST /v1/tools/tts` | 文字转语音，整段或 WebSocket 流式 | 每万字符 3 元（限时 1.5） | 响应是**二进制音频流**，与现有的 SSE/JSON 转发链路不兼容；WebSocket 更是一整套新传输 |
| `POST /v1/tools/asr` | 音频转文字，单次请求 | 每小时 0.78 元（限时 0.39） | `multipart` 上传 + 8 MiB / 120 秒上限；同样没有对应的计价口径 |

这三个都属于"另一类产品"，接进来需要：新增计价单位（页/字符/小时）、
二进制与 multipart 转发、以及各自的上传时长与断连语义。
**当前不做**：做进来之后计费与配额语义会与现有的 token 记账打架。

需要这些能力时，客户端直连 DeepSeek 的端点更清晰；网关只负责对话与工具转发。

## 另外三个对话侧的新特性

| 特性 | 用法 | 网关现状 |
|---|---|---|
| 会话标题 | 请求带 `"title": {"enabled": true}`，响应在顶层 `title` / 流式 `message_delta.delta.title` | **未透传**：字段会被入站白名单过滤掉。需要时按 `_extras` 机制加通道 |
| 文件解析 | 先 `POST /files`（`purpose` 要在 `file` 之前），再在消息里引用 `file_id` 的 `document` 块 | **未支持**：`document` 块在 Anthropic→OpenAI 翻译时被丢弃，等于文档静默消失 |
| 内容安全 | 官方 `guides/safety` 提供模型侧审核开关 | 本站有独立的 `docs/SECURITY.md`（正则 + 轻量模型），与上游审核互不替代 |

内容安全这条要注意：**上游审核不能当本站的策略**——它只决定上游收不收，
本站的黑名单、限流、审计仍然要自己做。
