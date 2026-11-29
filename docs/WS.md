# WebSocket

两条用途，依赖策略不同：

| 用途 | 方向 | 依赖 |
|---|---|---|
| 余额/额度预警 `/ws/notify` | 服务端 → 客户端推送 | **无**（自己实现 RFC 6455 子集） |
| TTS 流式合成 `/v1/tools/tts/ws` | 双向转发到上游 | **可选** `websockets` |

服务端推送属于基础功能，不该因为"要用 WS"就多一个必装包，所以帧编解码
（`relayhub/gateway/ws.py`）只依赖标准库：握手、文本/二进制帧、ping/pong、close。
不做分片重组，也不做 `permessage-deflate` 之类的扩展协商——用不到。

TTS 桥接需要 WS **客户端**，那部分用 `pip install "hubrelay[tts-ws]"`。

## 余额预警

```
ws://<host>/ws/notify?token=<下游令牌>
```

浏览器无法给 WS 请求加自定义头，所以令牌走查询串；`Authorization: Bearer`
也接受（脚本/CLI 用）。

连接建立后先收到一条快照：

```json
{"type": "hello", "token": "dev", "remaining": 800, "quota": 1000}
```

`quota` 为 0 表示令牌不限额度，`remaining` 给 `-1`。

之后只在额度跨过阈值时推：

```json
{"type": "quota_low", "token": "dev", "remaining": 180, "quota": 1000}
{"type": "quota_critical", "token": "dev", "remaining": 40, "quota": 1000}
```

### 三个刻意的设计

1. **离线不排队**。断线期间的事件不补发：重连时 `hello` 给的就是当前值，
   十分钟前的预警只会造成噪音。
2. **按令牌隔离**。一个订阅只能收到自己令牌的事件，看不到别人的余额。
3. **同级别节流**。默认 60 秒内同一令牌同一级别只推一次，避免打满额度时
   每个请求都推一条。

配置 `<home>/alerts.json`，或管理面 `GET/POST /api/alerts`：

```json
{"enabled": true, "low_ratio": 0.2, "critical_ratio": 0.05, "min_interval": 60}
```

`critical_ratio` 必须小于 `low_ratio`，否则低额度提醒永远触发不到（保存时会校验）。

## TTS 流式

```
ws://<host>/v1/tools/tts/ws
```

客户端发文本帧 `{"event":"text","text":"..."}`，服务端把上游的二进制音频帧原样回推。
上游地址取 `tools.json` 的 `base_url` 与 `paths.tts`（默认 `/v1/tools/tts`）。

没装可选依赖时返回 **501** 并直接说明装法：

```
HTTP/1.1 501 Not Implemented
{"error": {"message": "TTS 流式需要可选依赖：pip install hubrelay[tts-ws]（或 pip install websockets）"}}
```

HTTP 版整段合成（`POST /v1/tools/tts`）不依赖它，装了才多一条路。

## 端口与反代

- Cloudflare / Nginx 反代需要显式开启 Upgrade 转发，否则握手会退化成普通 GET，
  客户端看到的是 404 或 400，而不是"WS 连不上"；
- 与普通请求共用同一个端口，不需要额外开放。

## 已知限制

- 单帧上限 1 MiB，超过直接断开（音频帧远小于这个数）；
- 不发分片帧，收到分片会按普通帧处理（部分客户端会因此报错）；
- 服务端不主动 ping，连接空闲时靠客户端或中间设备保活；
- `/ws/notify` 不做历史回放，要历史请读请求日志或面板。
