# 外部用户库对接（External Directory）

> 让对方**自己暴露一个 HTTP/JSON 接口**，relay-hub 只做出站请求。
> 不做 SQL / 文件 / LDAP 直连，也不接受数据库连接串——要接库，请对方在他们那边
> 包一层 API。密码只出不进：不落盘、不进日志、不进审计。

管理入口：站长面板 → 「外部用户库」页签（或直接调 `/api/extern`）。配置存
`RELAYHUB_HOME/extern.json`（`extern_users_path()`），0600 原子写，热加载。

---

## 1. 两种模式

| 模式 | 时机 | 行为 |
|---|---|---|
| `validate`（默认） | 每次登录 | 把用户名/密码发给对方接口做单点校验；通过则落一个本地「影子账号」并登录 |
| `sync` | 手动/定时 | 拉全量用户列表，对齐影子账号的启用状态 / 分组 / 额度，方便提前发令牌 |

登录判定顺序：**本地密码先验**（外部影子账号密码哈希为空，永远验不过）→
启用中的 `validate` 源逐个校验 → 全部不通过 = `401 用户名或密码错误`。
所有源都故障 / 超时 / 返回非 JSON 时 **fail-closed**：不放行，对外仍是统一 401，
源的故障明细只在面板「连通性测试」与状态里可见（不暴露给撞库者）。

`authoritative = true` 的源：关闭本站自助注册，影子账号禁止改本地密码/邮箱。
影子账号按「源 + 外部用户 ID」对齐，对方改名不会重复建号；本地手工停用的影子
账号不会被外部库的一次成功登录悄悄复活。

---

## 2. 对方接口契约

### validate 模式（POST 或 GET）

relay-hub 请求：

```
POST {endpoint}
Content-Type: application/json; charset=utf-8
[source.auth_header: source.auth_value]

{"username": "<本地登录输入>", "password": "<明文>"}
```

字段名可用 `username_field` / `password_field` 改（GET 时拼到 query string）。
出站鉴权走 `auth_header` + `auth_value`（如 `Authorization: Bearer xxx`），
配置面板只回尾 4 位提示，明文永不回显。

响应（字段路径可配，下表是默认值）：

```json
{
  "ok": true,
  "user": {"id": "u-1", "name": "zhang", "group": "vip", "quota": 500, "enabled": true}
}
```

| 映射字段 | 默认点路径 | 说明 |
|---|---|---|
| `ok_field` / `ok_value` | `ok` / 空 | `ok_field` 为空 = HTTP 2xx 即通过；`ok_value` 有值 = 字符串精确比（如 `code=0`），否则按布尔/真值解析 |
| `id_field` | `user.id` | 外部用户 ID（必填，缺了算源报错） |
| `name_field` | `user.name` | 显示名（空则用用户名） |
| `group_field` | `user.group` | 分组，空 = `default` |
| `quota_field` | `user.quota` | **剩余额度**（点），空 = 用本地默认额度；已用仍由本站记账 |
| `enabled_field` | `user.enabled` | 存在且为假 = 拒绝登录（停用） |

对方返回 401/403 视作「凭据不对」；5xx / 超时 / 非 JSON = 源不可用。

### sync 模式（GET 或 POST）

relay-hub 请求体为空（GET 带空 query，POST 发 `{}` 或按对方需要带鉴权头），
响应列表在 `list_path`（默认 `users`），逐行按同一套字段映射解析：

```json
{"code": 0, "users": [
  {"uid": "u-1", "uname": "zhang", "ugroup": "vip", "uquota": 500, "ustate": 1}
]}
```

- `id_field` 等路径既支持点路径也支持数组下标（如 `data.items`）。
- 一次最多收 `MAX_ROWS`（20000）行；**空列表会被拒绝**（防止对方接口/分页配错，
  把影子账号全停用）。
- 同步按外部状态明确覆盖影子账号的 `enabled`：外部停用 → 本地停用；外部在位
  → 本地恢复启用。源里消失的影子账号只停用、不删除（保留本地用量与令牌归属）。
- **登录路径不动本地启用状态**：站长在面板手工停用的影子账号，不会被外部库的
  一次成功登录悄悄复活（`ensure_extern_user(enabled=None)`）。

---

## 3. 管理面 API

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/extern` | 源列表（`auth_value` 已脱敏）+ 影子账号统计 + 运行状态 |
| POST/PUT | `/api/extern` | 新建/更新源（按 `source_id`）；未知协议字段直接拒绝 |
| DELETE | `/api/extern/<source_id>` | 删除源（影子账号保留，停用外部绑定语义） |
| POST | `/api/extern/test` | 单点连通性测试：`{"source_id": "...", "username": "...", "password": "..."}`；不回密码、只回判定与状态 |
| POST | `/api/extern/sync` | 全量同步：`{"source_id": "..."}`；源不可用 502、空列表 409 |

写操作受 `scopes` 控制（`extern` 归入 `config:write` 权限），
全部记审计（`extern.save` / `extern.delete` / `extern.sync`；不记密码）。

---

## 4. 安全边界（硬约定）

- **只出站 HTTP(S)**：`endpoint` 必须 `http://` 或 `https://`，超时 1–30s，响应体
  512KB 上限，缓存 TTL 最多 3600s（`cache_ttl=0` 关缓存）。
- **密码只流出**：只出现在对方请求体，不入配置、日志、审计与本地面板存储；
  影子账号 `password_hash` 恒为空串，本地验不过。
- **默认 fail-closed**：源配置损坏/读到半截保持上一份内存态；全源不可用拒登。
- **脱敏**：`to_public()` 把 `auth_value` 置空只给 `auth_hint`（尾 4 位）。
- **不对客户端泄露源状态**：登录失败一律「用户名或密码错误」，不区分源挂了还是
  密码错了。
