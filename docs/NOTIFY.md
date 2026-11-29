# 告警推送通道

余额与额度告警有两条送达路径：

| 通道                      | 前提     | 适合         |
| ----------------------- | ------ | ---------- |
| `/ws/notify`（WebSocket） | 客户端在线  | 面板、常驻客户端   |
| **本页四个推送通道**            | 都不需要在线 | 手机、群机器人、邮箱 |

WebSocket 要求连着，而额度耗尽往往发生在"没在看"的时候，所以离线通道不可省。

## 四个通道

| 通道        | 配置字段                                                                        | 说明                                                                 |
| --------- | --------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| `webhook` | `url` / `token`(可选)                                                         | POST JSON：`{type,text,data,ts}`；有 token 时带 `Authorization: Bearer` |
| `bark`    | `server`(默认 api.day.app) / `key` / `title` / `group`                        | 先走新版 `/push`，失败降级 GET `/<key>/<title>/<body>`                      |
| `gotify`  | `url` / `token` / `priority`                                                | POST `/message?token=`；`quota_critical` 默认优先级 8                    |
| `email`   | `smtp_host` / `smtp_port` / `username` / `password` / `from` / `to` / `ssl` | 465 走 SSL，其它端口自动 STARTTLS                                          |

配置 `<home>/notify.json`，或管理面 `GET/POST /api/notify`：

```json
{
  "enabled": true,
  "timeout": 8,
  "channels": [
    {"kind": "webhook", "name": "ops", "enabled": true,
     "cfg": {"url": "https://example.com/hook", "token": "xxx"}},
    {"kind": "bark", "name": "phone", "enabled": true,
     "cfg": {"key": "设备Key", "title": "中转站"}},
    {"kind": "gotify", "name": "self", "enabled": true,
     "cfg": {"url": "https://gotify.example.com", "token": "AppToken"}},
    {"kind": "email", "name": "mail", "enabled": true,
     "cfg": {"smtp_host": "smtp.qq.com", "smtp_port": 465,
             "username": "me@qq.com", "password": "授权码", "to": "me@qq.com"}}
  ]
}
```

## 三条硬规矩

1. **通道互不阻塞**。一个通道超时或 500，其它通道照发；结果逐条返回：


   ```json
   {"results": [
     {"channel": "ops", "kind": "webhook", "ok": true, "detail": "HTTP 200", "ms": 42.1},
     {"channel": "mail", "kind": "email", "ok": false, "detail": "SMTPAuthenticationError: ..."}
   ]}
   ```
2. **密钥不回显**。`GET /api/notify` 里 `token`/`password`/`url` 给的是  
   `abc123***` 这种打码值；`POST` 时这些字段**留空表示不改**，  
   否则界面每次保存都会把打码串写成真值。
3. **失败不重试到天荒地老**。单次请求超时即记失败，等下一轮告警再试——  
   告警系统自己变成重试风暴，比漏一条更糟。

## 触发点

在记账之后判定额度比例，跨阈值时先推 WS，再按同一节流窗口推离线通道：

```
记账 → 计算剩余比例 → 命中 low/critical
     → WS 推送（在线客户端）
     → 离线通道（webhook / Bark / Gotify / 邮件）
```

两处共用 `min_interval` 节流（默认 60 秒），避免额度打满时每个请求都发一条。

## 测试推送

```bash
curl -X POST http://127.0.0.1:8799/api/notify/test \
  -H "Authorization: Bearer <站长令牌>" -H "Content-Type: application/json" \
  -d '{"kind":"gotify"}'
```

`kind` 为空则向所有启用通道发一条。返回结构与上面一致，逐通道看结果。

## 边界

- 邮件用**明文密码或授权码**存本地：服务器权限就是安全边界，别把 `notify.json` 放进备份仓库；
- Bark 的 `level: timeSensitive` 需要手机端允许时效性通知，否则表现与普通通知一样；
- webhook 不回读响应体（只取状态码），需要对方确认收到请用对方的幂等键配合；
- 通道发送**异步执行**（记账后起一条线程），不占用请求线程；  
  但进程退出时未发出的告警会丢——这是刻意的取舍：告警不值得阻塞请求。
