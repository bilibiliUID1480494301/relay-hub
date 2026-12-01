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
