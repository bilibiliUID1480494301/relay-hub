# Passkey（WebAuthn）

**当前状态：验签核心与 HTTP 接口已就绪，界面未接。** 密码登录始终保留。

## 为什么是可选项

WebAuthn 的断言校验要验 ES256 签名，标准库只有 hash/HMAC，做不到。
所以：

```bash
pip install "hubrelay[passkey]"     # cryptography>=42
```

没装时 `passkey.available()` 为 False，调用方应把入口显示为**不可用**，
而不是抛异常——一个可选功能不该让密码登录整体不可用。

## 已实现

| 能力 | 位置 |
|---|---|
| 极简 CBOR 解码（COSE 公钥够用的子集） | `_cbor_read` |
| COSE EC2 → P-256 公钥 | `parse_cose_key` |
| 认证数据解析（RP 哈希 / 标志位 / 计数器 / 凭证 ID / 公钥） | `parse_auth_data` |
| 注册校验（`webauthn.create`） | `verify_registration` |
| 登录校验（`webauthn.get` + 签名） | `verify_assertion` |
| 凭证存储（`passkeys.json`） | `PasskeyStore` |

## 三条安全约束

1. **挑战一次性**：5 分钟过期，用后即删；
2. **来源与 RP ID 必校验**：`origin` 与 `rpId` 都要对上——否则任何站点都能
   拿用户凭证做断言；
3. **计数器只进不退**：`sign_count` 变小视为克隆凭证，直接拒绝登录。

第三条会造成"用户换了设备/重置了凭证就登不进"的观感，所以拒绝时要给
明确的兜底提示：“请改用密码登录并重新绑定 Passkey”。

## 没做的

| 项 | 说明 |
|---|---|
| 前端调用 | `navigator.credentials.create/get` 的页面逻辑未写（目前只能用接口） |
| 真机验证 | Touch ID / Windows Hello 未测——它们的 attestation 行为有差异 |

### 接口

| 入口 | 方法 | 说明 |
|---|---|---|
| `/api/user/passkey` | GET | 列出凭证 + `available`（依赖是否装好） |
| `/api/user/passkey/options` | POST | `{kind:"register"\|"login"}` → 挑战与参数 |
| `/api/user/passkey/verify` | POST | 注册校验或登录校验（登录成功返回 `session`） |
| `/api/user/passkey/remove` | POST | `{credential_id}` |

挑战一次性、5 分钟过期；未装 `cryptography` 时统一回 501 并给出装法。

**在真机验证之前，不建议把 Passkey 作为唯一登录方式。** 先做"可选的第二因子"，
密码登录始终保留，这样即使实现有瑕疵也不会把人锁在门外。
