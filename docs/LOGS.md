# 日志聚合（RPM / TPM）

明细看 `/api/requests`，趋势看这里。

```
GET /api/logs/summary?minutes=60        # 站长权限
```

## 口径（写死，避免各处各算一套）

| 指标 | 定义 |
|---|---|
| `rpm` | **最近 60 秒**的请求数 |
| `tpm` | **最近 60 秒**的输入 + 输出 token |
| `rpm_5m` / `rpm_15m` | 5 / 15 分钟窗口的**均值**（每分钟多少），不是另一段时间的点数 |
| `fail_rate` | 窗口内 `ok=false` 的占比（含 4xx/5xx 与流中断） |

给均值而不是总和，是因为"5 分钟共 600 次"和"5 分钟共 3000 次"要除以窗口
才能比较；面板上并排放三个数字时，口径必须一致。

## 返回

```json
{
  "window_minutes": 60,
  "rpm": 42, "tpm": 18600,
  "rpm_5m": 31.4, "tpm_5m": 15200.0,
  "rpm_15m": 22.1, "tpm_15m": 11800.0,
  "requests": 1840, "ok": 1812, "failed": 28, "fail_rate": 0.0152,
  "tokens_in": 900000, "tokens_out": 210000, "cache_read": 120000, "cost": 8123,
  "by_model": [{"name": "glm-5.2", "requests": 1200, "tokens": 800000, "cost": 6000, "failed": 12}],
  "by_token": [{"name": "dev", "requests": 900, "tokens": 500000, "cost": 4000, "failed": 3}],
  "timeline": [{"ts": 1700000000, "requests": 30, "tokens": 12000}]
}
```

`by_model` / `by_token` 各取 token 数前 8；`timeline` 按分钟分桶，
**不补零**——没请求的分钟与"数据缺失"在前端应当能区分。

## 边界

- 数据源是 reqlog 文件，按行读尾部（最多 5 万行）。窗口越大、流量越高，
  越可能只覆盖到部分日志——这是"够用就好"的取舍，不是精确计费口径；
- 精确计费看 `/api/usage`（按令牌累计），两者不应互相印证到小数点；
- 聚合不落盘：每次请求现算，避免多一份可能过期的缓存。
