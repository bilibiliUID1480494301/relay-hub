# 性能基线与对比方法

## 我们自己的基线（Windows 10 / i7 / Python 3.11，演示池，不走网络上游）

```
python scripts/bench.py --threads 16 --requests 40
16x40: 1152 req/s  p50=4.7ms  p95=16.4ms  max=34.0ms

python scripts/bench.py --threads 32 --requests 40
32x40: 1031 req/s  p50=7.2ms  p95=36.6ms  max=47.9ms
```

这是**网关自身开销**（解析、鉴权、协议翻译、记账），不含上游延迟。

## 与 new-api 对比的正确做法

我（AI）没有在本地跑过 new-api，所以不提供「我们 vs 它」的数字——
那是编的。要比就同机同条件跑：

1. 同一台机器、同一份请求体（`max_tokens=8`，单轮对话，非流式）
2. 同样并发（先 16 再 32），同样的 keep-alive 行为
3. 上游都指向同一个假上游（`scripts/fake_upstream.py`），避免真实上游抖动
4. 每档跑 3 次取中位数

## 已知的结构差异（不是调参能抹平的）

| 维度 | relay-hub | new-api |
|---|---|---|
| 运行时 | CPython + `ThreadingHTTPServer`（GIL） | Go（goroutine） |
| 并发模型 | 每连接一线程 | 每请求 goroutine |
| 序列化 | 标准库 `json` | 编译期结构体 |
| 优势 | 零依赖、可读、易审计 | 吞吐与内存占用 |

单机多核高并发下 new-api 大概率更快；relay-hub 的取舍是「单文件、无依赖、可审计」。
真要追吞吐，方向是换 WSGI/ASGI 服务器或改 Go，不是继续抠 Python 微优化。

## 已做的优化

- 令牌查找：O(n) 逐个 `compare_digest` → **哈希索引 O(1)**（保留一次恒定时间比较）
- SSE：每连接读盘 → **单例广播器**（N 客户端只读一次）
- 连接层：`request_queue_size=512`、`TCP_NODELAY`、keep-alive 连接池


## 0.12.10 的串行化点修复（第三方实测驱动的改动）

**现象**（第三方实测 0.12.5）：并发 8→128 涨 16 倍，RPS 卡在 ~1000 不动，p50 从 7.4ms
线性涨到 129.3ms，而 CPU 只用了 0.5 核——典型的「存在串行化点」。

**根因**：`router._persist()` 在**每个请求结束**都调用 `pool.save()`，而单次 `pool.save()`
实测 **3.25 ms**（全量序列化 + 密封 + fsync + `os.replace` + 全局锁）。1000 rps 意味着每秒
需要 3250 ms 的写盘时间，是单核的 3.25 倍，且全部串在同一把锁上。

**修法**：`persist.py` 延迟落盘——请求路径只置脏标记，后台线程每 150ms 合并写一次
（1000 rps 时写盘从 1000 次/秒降到 6~7 次/秒）。代价：最多丢 150ms 的**用量计数**；
计费凭证在 reqlog 追加日志里，不受影响；管理面读状态前会 `flush_all()`。

**默认参数调整**：`--ip-rpm` 默认 60 → **600**。60/分钟在局域网 NAT 下会把多设备正常流量
打成 429（第三方压测 c=8 时 17646/17647 全 429）。

## 建议参数档（4 vCPU）

```
--max-concurrency 64 --queue-size 512 --ip-rpm 0     # 压测/内网可信环境
--max-concurrency 32 --queue-size 256 --ip-rpm 600   # 公网生产
```

## 0.12.11：热路径三处（按审计优先级）

| 项 | 改动 | 影响 |
|---|---|---|
| **防自环误伤**（正确性） | `LoopGuard` 分两条阈值：带 `Via`/`X-Relay-Hub-Hops` 的请求仍按 3 拦，**直连客户端放宽到 32**（`RELAYHUB_LOOP_DIRECT_LIMIT`，0=只靠 Via 判环） | 8 个客户端并发同 prompt 不再被判环回 429；真环路仍被 Via 标记拦住 |
| 请求日志 | 常驻句柄 + 每 32 行 flush，chmod 只在打开时一次 | 去掉每请求 open/write/chmod 三条 syscall（审计实测关日志 +11%） |
| 号池热加载 | 指纹按时间窗缓存（`RELAYHUB_WATCH_INTERVAL`，默认 1s），窗口内不读盘 | 去掉每请求解封+解析号池（审计实测关 watch +27%） |

代价：热加载最多延迟 1s；请求日志崩溃最多丢 32 行明细（计费以号池/tokens 为准）。

## 0.12.11：热路径三处（按审计优先级）

| 项 | 改动 | 影响 |
|---|---|---|
| **防自环误伤**（正确性） | `LoopGuard` 分两条阈值：带 `Via`/`X-Relay-Hub-Hops` 的请求仍按 3 拦，**直连客户端放宽到 32**（`RELAYHUB_LOOP_DIRECT_LIMIT`，0=只靠 Via 判环） | 8 个客户端并发同 prompt 不再被判环回 429；真环路仍被 Via 标记拦住 |
| 请求日志 | 常驻句柄 + 每 32 行 flush，chmod 只在打开时一次 | 去掉每请求 open/write/chmod 三条 syscall（审计实测关日志 +11%） |
| 号池热加载 | 指纹按时间窗缓存（`RELAYHUB_WATCH_INTERVAL`，默认 1s），窗口内不读盘 | 去掉每请求解封+解析号池（审计实测关 watch +27%） |

代价：热加载最多延迟 1s；请求日志崩溃最多丢 32 行明细（计费以号池/tokens 为准）。

---

# 实测数据（2026-11-28，v0.12.62）

## 测试条件

**必须连条件一起看，否则数字没有意义。**

| 项 | 值 |
|---|---|
| 机器 | Windows 10 (10.0.22000) · Intel Core i7-12800H（20 逻辑核）· 15.7 GB RAM |
| Python | 3.11.9（CPython，官方 windows-amd64） |
| 版本 | relay-hub 0.12.62，commit 814940b |
| 压测工具 | `scripts/bench_full.py`（本仓库，http.client + 线程） |
| 上游 | 本机假上游 `tests/support/FakeUpstream`，**延迟≈0** |
| 客户端位置 | 与网关**同进程**（线程） |
| 请求体 | `{"model":"glm-5.2","max_tokens":256,"messages":[{"role":"user","content":"用一句话解释什么是缓存。"}]}` |
| 预热 | 每档 5 次（丢弃）后计时 |
| 统计 | 单次请求耗时（毫秒）的 p50/p95/p99；RPS = 完成数 / 总墙钟 |

两条解读前提：

1. **同进程压测**会让客户端线程与网关线程争 GIL，绝对吞吐低于"两机对压"。
   四组数据的条件完全一致，**横向对比有效**，绝对值只作参考。
2. 上游延迟≈0，所以量到的是**网关自身开销**，不是端到端 LLM 延迟。
   真实场景里上游 300–800ms，这些毫秒在分母里占比很小。

## 非流式吞吐与延迟

`POST /v1/messages`（演示路由，无上游），每线程 40 次。

| 并发 | RPS | p50 (ms) | p95 (ms) | p99 (ms) |
|---:|---:|---:|---:|---:|
| 1 | 422.3 | 1.20 | 16.77 | 17.68 |
| 8 | 1089.5 | 6.76 | 9.47 | 10.44 |
| 16 | 1172.6 | 12.52 | 20.27 | 22.84 |
| 32 | 1312.0 | 23.65 | 26.78 | 27.52 |

读法：单线程 1.2ms 是纯处理成本；并发上到 8 就接近平台（~1.1k RPS），
再加并发只增加排队时间（p50 随并发线性上涨），这是**请求级串行化点**的表现，
而不是 CPU 打满——32 线程时 CPU 利用率仍不到两核。

## 流式首字（TTFT）

`POST /v1/messages`（stream=true，假上游按事件推送），16 线程 × 40 次。

| 场景 | RPS | TTFT p50 | TTFT p95 |
|---|---:|---:|---:|
| 网关 → 假上游（一跳） | 1110.6 | 14.16 ms | 15.60 ms |

## 直通 vs 公开接口（同跳数对照）

两个站：入口站 → 出口站 → 假上游。两条路径都是**一跳**，唯一差别是
出口站那一段走公开接口（要翻译）还是走 `/v1/_peer/forward`（零翻译）。
16 线程 × 40 次。

| 路径 | RPS | TTFT p50 | TTFT p95 | p99 |
|---|---:|---:|---:|---:|
| 出口站**公开接口**（翻译） | 1048.2 | 14.97 ms | 16.59 ms | 20.98 ms |
| 出口站**直通端点**（零翻译） | 236.5 | 65.29 ms | 111.72 ms | 122.34 ms |

**结论与预期相反：当前实现下直通明显更慢，约 1/4 吞吐、TTFT 高 4 倍。**

单请求串行测试里两者最小值相同（7.3ms vs 6.7ms），说明链路本身没问题，
慢在并发下的额外成本。原因是两个，都可以修，但这一版没做：

1. **放弃连接复用**：公开接口路径走 `connpool`（thread-local keep-alive），
   直通路径每次新建 TCP 连接（入口→出口、出口→loopback 各一条）；
2. **多一层线程**：出口站的 forward 端点再起一条线程处理 loopback 请求，
   并发下线程数翻倍，调度成本随之上涨。

因此本版对直通的定位是：**字段保真工具，不是加速手段**。什么时候该用：

- 双跳翻译会丢字段（`reasoning_content`、`cache_control`、并行 tool_call），
  这些丢失会造成功能错误，比 50ms 更严重；
- 客户端方言语出口站上游方言一致，翻译本来就是恒等变换，直通只剩开销。

要把它变成"又快又准"，需要给直通加连接复用（复用 `connpool` 或按线程缓存
`HTTPConnection`）。这是明确的 TODO，不是"以后再说"。

## 压测中发现并修掉的两个真实性能缺陷

| 现象 | 根因 | 修法 |
|---|---|---|
| 直通 TTFT 70ms（修前更长） | 出口站把上游响应用 `read()` **整包读完**才回写，等于把 SSE 变成"生成完再吐" | 边收边发：检测 `text/event-stream` 或 chunked 即流式透传 |
| 小包延迟莫名多 15–40ms | SSE 每帧都是小包，Nagle + 延迟 ACK 相互作用 | 连接级 + 站间连接统一 `TCP_NODELAY` |

这两条都只有在压测里才暴露：功能测试全绿，单发请求也看不出 40ms 异常。

## 复现

```bash
python scripts/bench_full.py --mode nonstream --threads 1,8,16,32 --requests 40
python scripts/bench_full.py --mode stream --threads 16 --requests 40
python scripts/bench_full.py --mode compare --threads 16 --requests 40
```

结果 JSON 可用 `--json out.json` 保存，便于跨版本对比。

## 内存与 CPU（网关跑在独立进程）

压测端与网关**分进程**（`scripts/bench_mem.py`），因此 RSS 只归属网关本身。
16 线程 × 每线程 40 次请求。

| 场景 | RPS | p50 | RSS 基线 | RSS 峰值 | RSS 结束 | CPU |
|---|---:|---:|---:|---:|---:|---:|
| 非流式（`/v1/messages`） | 968.4 | 14.2 ms | 34.0 MB | 34.5 MB | 33.4 MB | 237% |
| 流式（SSE，假上游） | 811.1 | 18.0 ms | 33.7 MB | 34.2 MB | 33.8 MB | 262% |

读法：

- **内存基本不随并发增长**（峰值比基线多 0.5 MB），因为流式是边收边发、不缓存整包；
- CPU 237% ≈ 2.4 核跑满 968 RPS，单核上限约 400 RPS —— 这与单线程测试的 422 RPS 吻合，
  说明瓶颈在 **CPU+线程调度**，不在内存、不在连接数；
- 结束 RSS 略低于峰值，说明没有明显泄漏（每轮请求记录走的是延迟落盘）。

## 连接复用：加了，但没有想象中重要

直通路径一开始**每请求新建两条 TCP**（入口→出口、出口→loopback）。
加上线程内单连接复用后重测（16 并发 × 40 次）：

| 版本 | RPS | TTFT p50 | TTFT p95 |
|---|---:|---:|---:|
| 未复用 | 236.5 | 65.29 ms | 111.72 ms |
| 线程内复用（当前） | 270.2 | 56.53 ms | 102.20 ms |
| 参照：出口站公开接口（同跳数） | 1134.7 | 13.90 ms | 15.26 ms |

**结论：复用提升约 14%，但直通仍只有公开接口路径的 1/4。**
瓶颈不在握手，而在结构：直通每请求要

```
入口线程 → (HTTP) → 出口 forward 线程 → (HTTP loopback) → 出口业务线程 → 上游
```

**两层 HTTP 与两条线程**，而公开接口路径只有一层。所以：

- 复用**值得加**（成本低、长链路上收益更大、也避免 fd 抖动），但它不是答案；
- 真正的解法是把出口的 loopback HTTP 换成**进程内直调**（forward 直接走本站 dispatch，
  不再经过 socket）。这是明确的 TODO，改动集中在 `_peer_forward`，风险可控；
- 在改掉之前，直通的定位就是**字段保真工具**（不丢 `reasoning_content`、
  `cache_control`、并行 tool_call），不是加速手段。

## 与 new-api 的对比（2026-11-29 实测，上游不做 pacing）

**条件**：同机、同一个假上游（`--delay 0`，事件不 sleep）、同请求体、
16 并发 × 每线程 40 次、**客户端每线程复用一条 keep-alive 连接**、每个配置跑 3 次取中位。

| 项 | new-api | relay-hub |
|---|---|---|
| 版本 | v1.0.0-rc.52（官方 Windows 二进制，SHA256 已核对） | 0.12.63 |
| 存储 | SQLite（默认） | JSON + 延迟落盘 |
| 非流式 RPS | **279**（276–296） | **973**（902–981） |
| 非流式 p50 | **7.52 ms** | 16.56 ms |
| 流式 RPS | **252**（240–252） | **426**（420–430） |
| 流式 TTFT p50 | **10.25 ms** | 37.14 ms |
| 常驻内存（压测中） | 80–94 MB | 37 MB |
| 线程数 | 31 | 6 |

### 结论（两句话）

1. **吞吐 relay-hub 高 3.5 倍（非流式）/ 1.7 倍（流式），但单请求延迟 new-api 低 2.2–3.6 倍。**
   即：new-api 每个请求更快，但很快封顶（~280 RPS 不再涨）；relay-hub 单请求慢一些，
   却随并发继续线性增长（16 并发 973 RPS，此前 32 并发测到 1312 RPS）。
2. **内存 2–2.5 倍差距**（37MB vs 80–94MB），线程数 6 vs 31。

### 为什么两者曲线形状不同

- new-api 每请求要落库（SQLite 同步写）+ 额度预扣，单请求成本低但写路径串行化，
  并发一高就排队——所以 p50 好看、RPS 封顶。
- relay-hub 用「延迟合并落盘」（见本文前面 persist 那段），写盘不占请求路径，
  但每请求的 Python 解析/翻译成本更高——所以 p50 偏高、RPS 能继续涨。

这两种取舍没有绝对优劣：**延迟敏感选 new-api，吞吐/小机器选 relay-hub**。

### 这轮踩的两个压测坑（写下来省下一次）

1. **客户端必须复用连接**：每请求新建连接时，5 轮 16×40 就把 Windows 的
   16384 个临时端口耗尽（`WinError 10048`），要等 ~2 分钟 TIME_WAIT 才恢复。
   `scripts/bench_external.py` 已改为每线程一条连接。
2. **假上游默认 `--delay 0.03`**：不关掉的话流式测试量到的是上游 pacing 上限
   （两边都卡 ~110 RPS），会把结论带偏。对比流式必须 `--delay 0`。

### 怎么复现

```bash
# 1) 假上游（关键：--delay 0）
python scripts/fake_upstream.py --port 18080 --protocol openai-chat --delay 0

# 2) new-api：初始化 → 建渠道（指向 127.0.0.1:18080）→ 建令牌
#    注意它检查磁盘占用，C 盘接近满会拒绝服务；把 TMP/TEMP 指到大容量盘可绕开

# 3) relay-hub：同上游、同模型名，关掉 IP 限流
python -m relayhub.gateway serve --port 18799 --api-key benchkey     --pool pool.json --no-request-log --ip-rpm 0

# 4) 同一命令压两边，只换 base/key
python scripts/bench_external.py --base http://127.0.0.1:3000 --key sk-xxx     --model bench-model --threads 16 --requests 40 --stream --json newapi.json
python scripts/bench_external.py --base http://127.0.0.1:18799 --key benchkey     --model bench-model --threads 16 --requests 40 --stream --json relayhub.json
```

### 仍不确定的部分

- new-api 用 **SQLite**；换 MySQL 后它的写路径会变，RPS 与 p50 都可能翻转，没测；
- 两边都未开响应缓存（避免把缓存命中当吞吐）；
- 本机噪声仍大（同一配置在端口耗尽前测到过 774 vs 253），所以上表给的是"中位 + 区间"，
  不是单次快照。
