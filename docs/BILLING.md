# 账单与额度查询（BILLING）

relay-hub 的「账单」有两层，**权限与开关完全不同**，别混：

| 层 | 谁用 | 查什么 | 开关 |
|---|---|---|---|
| **本站 billing 接口** | 下游（任何持有效令牌的客户端） | **本站**给你的余额/已用 | `features.json` 的 `billing_enabled`，默认 **关** |
| **上游 new-api 查询** | **仅管理员**（管理面「账单」页） | **别人的 new-api 站**（上游站点）余额、分组倍率、单次成本 | 无（管理面本身要鉴权） |

---

## 一、本站 billing 接口（下游可查自己的账）

对标 new-api 的 OpenAI 兼容 Billing 接口。**默认关闭**——管理面「账单」页勾选「开放 billing 接口」后生效，改完下一请求即生效。

### `GET /v1/dashboard/billing/subscription`

```
Authorization: Bearer <你的下游令牌>
```

```json
{
  "object": "billing_subscription",
  "hard_limit_usd": 1000.0,     // 总额度；unlimited 时为 -1
  "soft_limit_usd": 1000.0,
  "access_until": 0,            // 令牌到期时间戳（0 = 不过期）
  "display_type": "points",     // 本站单位是「点」，不是美元
  "unlimited": false,
  "quota": 1000,
  "used": 123
}
```

### `GET /v1/dashboard/billing/usage?start_date=YYYY-MM-DD&end_date=YYYY-MM-DD`

```json
{
  "object": "list",
  "total_usage": 12300,         // 单位「分」= used × 100
  "display_type": "points",
  "used": 123,
  "quota": 1000,
  "unlimited": false
}
```

**口径**：
- 只返回**调用者自己**的账（按令牌绑定的用户；无绑定时按令牌名归集）。
- `total_usage` 沿用 new-api 的「分」约定（`amount × 100`），方便同一套客户端逻辑。
- 关闭时返回 `404 {"error":{"message":"billing API 未开放…"}}`；未带令牌返回 401。

---

## 二、上游 new-api 查询（仅管理员）

管理面「账单」页。密钥**只用于本次查询**：不落盘、不进审计（审计只记站点地址 / request_id）。

### `POST /api/newapi`

```json
{ "base_url": "https://example.com", "api_key": "sk-…",
  "start_date": "2026-10-01", "end_date": "2026-10-31" }
```

返回：

```json
{
  "ok": true,
  "base_url": "https://example.com",
  "unit": "CNY",                 // 站点 quota_display_type（USD / CNY / tokens）
  "hard_limit": 100.0,           // /v1/dashboard/billing/subscription 的 hard_limit_usd
  "used": 12.34,                 // total_usage / 100（分 → 金额）
  "remaining": 87.66,            // hard_limit - used
  "used_cents": 1234,
  "groups": {"default": 1, "vip": 0.15},   // /api/pricing 的分组倍率
  "model_count": 11,
  "subscription": { … }, "usage": { … }, "checked_at": 1790000000.0
}
```

- 自动兼容带 / 不带 `/v1` 的 billing 路径。
- 单位由站点 `quota_display_type` 决定（字段名仍叫 `*_usd`，别按美元硬算）。

### `POST /api/newapi/cost`

```json
{ "base_url": "https://example.com", "api_key": "sk-…", "request_id": "2026…" }
```

`request_id` 取自上游响应头 `X-Oneapi-Request-Id`；查询 `GET /api/cost/request/<id>` 拿单次精确消耗。返回 `{"ok": true, "result": { … }}`。

---

## 三、功能开关

`<RELAYHUB_HOME>/features.json`：

```json
{ "schemaVersion": 1, "billing_enabled": false }
```

- 默认关闭；数据面**每请求读取**该文件，改完下一请求生效，无需重启。
- 管理面：`GET /api/features` 读、`POST /api/features {"billing_enabled": true}` 写（写后记审计 `features.update`）。
- 新增开关时在 `relayhub/gateway/features.py` 的 `DEFAULTS` 登记即可（`load()` 自动补默认）。

## 应答缓存的口径

命中缓存时**不上游、不计费**（缓存是省钱机制，不该再收一次钱）。
因此"什么请求能进缓存"属于正确性问题：温度 1.2 的请求被缓存，
用户要的随机内容就永远一样了。

| 请求特征 | 是否缓存 | 理由 |
|---|---|---|
| `temperature <= 0.01` | 缓存 | 确定性采样，同输入同输出 |
| 给了 `seed` | 缓存 | 同 seed 结果可复现 |
| 未给 `temperature` | **不缓存** | 缺省由供应商决定，OpenAI 系默认 1.0 |
| `temperature > 0.01` | **不缓存** | 本来就期望每次不同 |
| 带 `tools` | **不缓存** | 工具调用可能有副作用（下单、发消息），命中缓存会让用户以为执行了 |
| `n > 1` | **不缓存** | 一次要多个候选，本就期望有差异 |
| 流式请求 | **不缓存** | 产出依赖逐事件透传，缓存收益为负 |

缓存键 = 调用者身份 + 请求指纹（模型、规范化 messages、tools、temperature、
top_p、max_tokens、stop、stream）。**不含** Authorization、IP、时间戳、
Request-ID——它们每跳都变，进键就永远不命中。

隔离：按 `user_id` / `master` / `anon` 分租户，**不跨用户共享**
（A 付费的答案不能白给 B）。

容量：进程内存态，TTL 300 秒、最多 512 条，重启清零。

模式用环境变量 `RELAYHUB_CACHE_MODE` 控制：

| 值 | 行为 |
|---|---|
| `auto`（默认） | 按上表判定 |
| `aggressive` | 一律缓存（旧行为，仅适合纯问答且能接受重复答案） |
| `off` | 关闭 |


## 金额精度

所有金额（工具调用的成本、上游成本原值）用 `Decimal` 计算，**精确到 9 位小数**。

- 不用 float：`0.1 + 0.2` 在二进制下不精确，累加几千次会差出可观测的量；
- 9 位而不是 6 位：最小单价是 TTS 的 0.0003 元/字符，6 位刚好卡在"一个字"的精度上，
  再往下的分档就抹平了；
- 日志同时写 `cost_yuan`（数值，便于聚合）与 `cost_yuan_str`（固定 9 位字符串，
  便于逐笔对账）。JSON 浮点会把 `0.004500000` 写成 `0.0045`。

扣额度仍是整数单位（向上取整，宁多勿少），但**钱的原始值单独留存**——
取整后就无法还原真实成本。

## 缓存计费：读与写分开定价

缓存命中（`cache_read`）与缓存写入（`cache_creation`）是两件事，
上游对它们的收费也不同（命中便宜、写入可能更贵），所以分开定价。

### 取价顺序

```
cache_read：  渠道 cache_read_price_per_1k
            → 站点 cache_read_price_per_1k
            → cache_read_ratio × 输入价            （默认比例 0.1）

cache_creation：渠道 cache_write_price_per_1k
              → 站点 cache_write_price_per_1k
              → 未配置 = 不额外收费（只按普通输入计价）
```

要点：

- **绝对价优先于比例**。配了每千 token 的价格就按它算；
  只有都没配时才退回 `ratio × 输入价`，默认 0.1。
- **写价没配就是不收**。这条容易写错成"按 0 元收费"或"按输入价收费"，
  两种都是错的：前者漏收，后者多收。
- **`cache_read_ratio` 上限 1.0**。比例超过 1 会算出"缓存比原价还贵"，
  代码里直接夹住。

### 算例

站点：输入 10 元/千 token，输出 0；命中价 0.3，写入价 3.75。

| 请求 | 计算 | 结果 |
|---|---|---|
| 1000 输入，不涉及缓存 | 1000 × 10/1000 | 10 |
| 1000 输入，全部命中 | 1000 × 0.3/1000 | 0.3 → 取整 1 |
| 1000 输入 + 1000 写入 | 10 + 1000 × 3.75/1000 | 13.75 → 14 |
| 2000 输入（1500 命中）+ 1000 写入 | 5 + 0.45 + 3.75 | 9.2 → 10 |

### 渠道级覆盖

渠道（`pool.json` 里的 key）可以单独给价，用于"这个上游的缓存特别便宜"的场景：

```json
{
  "label": "某上游",
  "cache_read_price_per_1k": 0.3,
  "cache_write_price_per_1k": 3.75
}
```

渠道价、站点价都不配时，读按 `ratio × 输入价`、写按 0——这就是默认行为。
