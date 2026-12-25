# 计费规则（PRICING）

> 本文档描述 relay-hub 的完整计费链路：下游收入（用户扣点）与上游成本（渠道支出），以及利润报表。

## 术语

| 术语 | 含义 | 配置位置 |
|------|------|---------|
| 标价 | 每千 tokens 的点数价：`price_in_per_1k` / `price_out_per_1k` | users.json 顶层（管理面「计费规则」） |
| 分组倍率 | 用户分组（vip 等）的折扣/上浮系数 | users.json `groups`（管理面「分组倍率」） |
| 分时倍率 | 峰时小时集合内标价 × `peak_multiplier`，谷时恒 1.0 | users.json `peak_hours` + `peak_multiplier` |
| 上游成本倍率 | 该渠道的货币成本系数（免费渠道填 0） | pool.json 每个渠道 `cost_multiplier` |
| 上游单价 | 该渠道的真实货币价（每 1k tokens），未配 = 成本未知 | pool.json `price_in_per_1k` / `price_out_per_1k` |

## 下游收入（用户扣点）

```
扣点 = ceil( (tokens_in/1000 × price_in + tokens_out/1000 × price_out)
             × 分组倍率 × 分时倍率 )
```

- 预扣（pre-consume）：按输入体量先冻结预估点数，完工后按实际用量多退少补——堵「发大 prompt 中途断开白嫖上游」的洞。
- 流中断：按预扣额结清（上游已消费整段输入）。
- 额度 -1 = 不限量，不参与计费；0 = 禁用。

### 分时计费

管理面「用户」→「计费规则」配置：

- **峰时小时**：逗号分隔的 0-23 小时，如 `9,10,11,14,15,16,17,18,19,20,21`；留空 = 不启用。
- **峰时倍率**：≥1.0；峰时（本机时区小时 ∈ 峰时集合）扣点 = 标价 × 倍率，谷时 = 标价。

请求记账按**请求开始时刻**取倍率，写入请求日志（可审计每笔的峰谷归属）。

## 上游成本（渠道支出）

```
上游成本 = ceil( (tokens_in/1000 × 渠道price_in + tokens_out/1000 × 渠道price_out)
                 × 渠道cost_multiplier )
```

- **免费渠道**：`cost_multiplier = 0` → 成本恒 0。
- **未配单价**（两个价都 0）：成本记 0，语义是「没配价算不出」——不要在报表里当成免费利润。
- 成本按实际服务的渠道计入请求日志 `upstream_cost` 字段。

## 利润报表

管理面「用量」页顶部卡片：**收入（点）/ 上游成本（点）/ 利润（点）**，支持按日 / 令牌 / 模型 / 渠道分桶（每桶均含 cost 与 upstream_cost 列）。

```
利润 = Σ(用户扣点) − Σ(上游成本)
```

## 渠道分组与路由

- 每个渠道一个**组**（`free` / `paid` / `stable` … 自定义），管理面「渠道」编辑。
- 同一模型出现在多个组时各组**独立调度**；**组内 failover，绝不跨组自动切换**——免费挂了自动切付费是事故不是容错。
- 下游令牌可绑定 `channel_group`：该令牌的请求只路由到该组；组外模型一律 404「不在列表」。绑定空 = 全部组。
- 用户面板「可用模型」即按名下启用令牌的组并集过滤后的列表。

## 兑换码

- 管理面「用户」→「兑换码」：`POST /api/codes` 批量生成（数量 × 每张点数），**明文只回显一次**。
- 用户在 `/panel` 输入 `rhx-…` 兑换，一次性核销，点数即时入账。

## 按模型计价（model_prices）

站点价（`price_in_per_1k` / `price_out_per_1k`）是**一个价对所有模型**。贵模型和
便宜模型扣一样多显然不对，所以单模型可以单独定价——**绝对单价，点/千 token**：

```json
"model_prices": {
  "gpt-6.3-astra":   {"in": 8.0, "out": 40.0, "cache_in": 0.4},
  "deepseek-v4-pro": {"in": 2.0, "out": 8.0}
}
```

配置方式：`PUT /api/settings`（管理面登录后）带上 `model_prices`，dict 或 JSON
字符串都收；也可以直接改 `users.json`，指纹热加载生效，不用重启。

- **未命中的模型**回落站点价，不会因为漏配一个模型就扣 0。
- **缓存读**优先级：渠道绝对价 > 模型 `cache_in` > 站点 `cache_read_price_per_1k`
  > 按 `cache_read_ratio` 比例折算。
- 分组倍率与分时倍率照旧叠乘，与模型价正交。

### 和 new-api 的差别

new-api 用 `model_ratio`（相对基准价的倍率）+ `completion_ratio` + 分组倍率；
我们直接写绝对单价。倍率制的基准价一改，所有模型跟着变；绝对价改一个是一个，
对"只有几个贵模型"的站更好核对，也省一次除法。两者都支持分组与分时。

### 覆盖范围（都传 model，缺一处就等于该路径按统一价扣）

| 路径 | 位置 |
|---|---|
| 预扣（chat/messages） | `pre_consume` 前的 `cost_of(..., model=model)` |
| 普通流式结算 | `_emit_stream` 之后 |
| 普通非流式结算 | 响应写出前 |
| **原生 Responses 直连** | `_relay_responses_native`（`test_direct_relay.py` 钉死） |

> 反例提醒：如果某个新路径忘了传 `model=`，扣费会静默退回站点价——不报错、
> 日志里也看不出来。加新计费路径时先搜 `cost_of(`，确认 `model=` 跟着传。

## 上游成本也能按模型（渠道 model_prices）

渠道原本只有一个 `price_in_per_1k` / `price_out_per_1k`——**一个渠道一个价**。
但一条渠道常常同时供贵模型和便宜模型（同一个网关既有 glm 也有 gpt-6.3），
只配一个价，成本报表会把贵模型按便宜价算，利润虚高且没人看得出来。

```json
{
  "label": "upstream-a",
  "protocol": "openai-responses",
  "price_in_per_1k": 0.5,          // 兜底：未列出的模型用这个
  "price_out_per_1k": 2.0,
  "model_prices": {
    "gpt-6.3-astra":   {"in": 8.0, "out": 40.0, "cache_read": 0.4},
    "deepseek-v4-pro": {"in": 2.0, "out": 8.0}
  }
}
```

- 命中 `model_prices` 用模型价；未命中回落渠道价。
- 缓存读：模型 `cache_read` > 渠道 `price_cache_read_per_1k` > 输入价。
- 长上下文倍率、峰时倍率、`cost_multiplier` 照旧叠加在模型价上。
- 配置：渠道新增/更新的 API 带 `model_prices`（dict 或 JSON 字符串都收）。

## 两本账：别只填一边

| | 字段 | 位置 | 作用 |
|---|---|---|---|
| 下游收入 | `model_prices`（点/千） | users.json / `PUT /api/settings` | 向用户扣多少 |
| 上游成本 | `model_prices`（$/千） | pool.json / 渠道 API | 实际付给上游多少 |

两边都按模型填，利润报表才有意义：

```
单模型毛利 = Σ(用户扣点) − Σ(渠道 upstream_cost × cost_multiplier)
```

只填下游 → 报表里成本恒 0（利润全是假的）；只填上游 → 无法按模型定价，
贵模型等于被补贴。**新接一个渠道时，两处都要过一遍。**

## 模型级扩展：单位计价、长上下文阶梯、按次、模型文案

`users.json` 的 `model_prices`（及管理面模型报价）里每个模型可声明：

| 形态 | 字段 | 计费语义 |
|------|------|----------|
| token 计价 | `in` / `out` / `cache_in` / `per_call` | 每 1k token 单价（点/元）；`per_call` 按次 |
| 单位计价 | `unit` = `page` / `1k_chars` / `hour` / `second`，`unit_price`（元/单位），`unit_tokens`（1 单位折算 token 数，用于和 usage 对账） | 按页 / 千字符 / 小时计价，**默认不分时**（`no_time: false` 才叠加分时倍率）。`cost_of(..., units=N)` 可直接给单位数 |
| 长上下文阶梯 | `long_ctx: {threshold, in_mult, out_mult}` | 输入 token ≥ threshold 时**整条请求重算**：输入侧（含缓存读/写）乘 `in_mult`，输出侧乘 `out_mult`；阈值以下按短价 |
| 模型文案 | `users.json` 的 `model_meta: {model: {intro, vendor, tags}}` | 只做展示：用户模型广场卡片、管理面模型页、`/api/pricing` 的 `description` |

上游成本侧（`pool.json`）也支持模型级 `model_prices[model]`：`in/out/cache_read/cache_write/per_call/long_ctx`，以及
模型级峰谷 `peak: {hours, days, multiplier}`（配合渠道 `peak_timezone`），避免同渠道里只有部分模型分时却波及全渠道。

## 对外价目接口 `GET /api/pricing`

对标 new-api 的公开价目表，**默认关闭**（`features.json` 的 `pricing_enabled`，管理面「账单」页开关）：

- 返回 new-api 标准字段：`success` / `data[]`（`model_name` / `quota_type` / `model_ratio` / `model_price` /
  `completion_ratio` / `enable_groups` / `supported_endpoint_types`）/ `group_ratio` / `usable_group` / `vendors` /
  `supported_endpoint` / `model_order` / `pricing_version`。
- 本站扩展字段：`unit` / `unit_price` / `unit_tokens`（按页/千字符/小时计价的模型）、`long_context`
  （`threshold` / `input_multiplier` / `output_multiplier`）、`description`（模型介绍）、`group_prices`（逐组实际售价）、
  顶层 `time_rules`（分时规则）。
- 只包含对外售价与能力，不包含渠道/成本信息；关闭时返回 404。
