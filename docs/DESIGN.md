# RustSBC 架构设计规范

## 1. 设计目标与边界

`rustsbc` 是一个独立、单二进制、无内核模块依赖的软件定义会话边界控制器（SBC），专为 **云 ECS 单机一键部署 + Web 可视化运维** 设计。

### 核心能力范围
1. **多拓扑通信能力**：用统一的配置模型无缝支持 **外网↔内网**、**外网↔外网**、**纯内网** 三种网络边界。
2. **信令与 B2BUA**：替代 Kamailio + 传统 B2BUA，支持 UDP/TCP/TLS/WS/WSS、彻底拓扑隐藏、上游集群调度与故障转移、Header 规范化。
3. **媒体中继与 WebRTC 网关**：替代 RTPEngine，支持对称 RTP 防劫持转发、SDES-SRTP、WebRTC（ICE-Lite + DTLS-SRTP + RTCP-mux）↔ 明文 RTP 互转；**不做 CPU 密集型音频转码**。
4. **注册中心（Registrar）**：支持本地 SQLite / HTTP Webhook Digest 鉴权、多端 Location、NAT 穿透保活、注册事件 Webhook，以及后续 Mid-Registrar。
5. **内嵌 Web 管理台**：前端 SPA 通过 `rust-embed` 编译进同一个二进制，配合 SQLite（WAL）实现所见即所得的配置管理、热生效、活跃通话控制、内置 SIP 时序流程图排障与边界安全管理。

### 明确不做的事
- 不做 PBX 业务（IVR / ACD 排队 / 会议混音 / 语音识别）。
- 不做音频转码（依靠 SDP 编解码交集与优先级重排解决协商）。
- 不引入外部必选依赖（MySQL / Redis / Nginx / DKMS 内核模块均非必需）。

---

## 2. 核心领域模型：Realm + Peer + Route + B2BUA

为彻底摆脱云 ECS 1:1 NAT（网卡私网 IP 与公网 EIP 分离）带来的 Proxy 胶水复杂度，系统围绕 4 个核心对象建模：

### 2.1 Realm（网络域 / 接口视图）
每个 `Realm` 代表一个网络边界视图，在底层对应一个独立的 SIP Endpoint + RTP 端口池：

```toml
# 逻辑模型示例（实际存储在 SQLite，可导出为 TOML）
[[realms]]
name = "public"
description = "ECS 公网侧（EIP 1:1 NAT）"
sip_bind = "0.0.0.0:5060"
sip_advertise = "1.2.3.4:5060"       # Via / Contact 使用的公网地址
transports = ["udp", "tcp", "tls", "wss"]
tls_bind = "0.0.0.0:5061"
wss_bind = "0.0.0.0:8443"
rtp_bind_ip = "0.0.0.0"
rtp_advertise_ip = "1.2.3.4"         # SDP c=/o= 写入的公网媒体地址
rtp_port_min = 20000
rtp_port_max = 40000

[[realms]]
name = "private"
description = "ECS 内网侧（对接 FreeSWITCH / PBX）"
sip_bind = "172.16.0.10:5060"
# 不填 sip_advertise / rtp_advertise_ip 即直接使用 bind IP
transports = ["udp", "tcp"]
rtp_bind_ip = "172.16.0.10"
rtp_port_min = 40002
rtp_port_max = 50000
```

**三种拓扑自动统一**：
- **外网 ↔ 内网**：Leg A 落入 `public` Realm，Leg B 路由到 `private` Realm。
- **外网 ↔ 外网**：Leg A 与 Leg B 均使用 `public` Realm（双腿均对外宣告 EIP，天然解决 NAT 终端互通或 NAT↔外网 Trunk）。
- **纯内网**：仅启用 `private` Realm，支持 `media_mode = "anchor"`（中继隔离）或 `"bypass"`（受信任内网媒体直连）。

### 2.2 Peer / Trunk / Upstream Group（对端与线路组）
借鉴 FreeSBC 的 NAP 抽象，每个对端（运营商 Trunk、内网 FreeSWITCH 节点等）独立配置：
- `realm`：所属网络域
- `hosts` / `cidrs`：匹配来源 IP/网段与出局目标地址
- `media_profile`：`rtp` | `sdes_srtp` | `webrtc`
- `auth`：入局鉴权（IP 白名单 / Digest）与出局鉴权（响应 401/407 + 可选主动向上游 REGISTER）
- `health_check`：定时 `OPTIONS` 探活（周期、超时、失败摘除阈值、恢复阈值）
- `limits`：最大并发呼叫数、CPS 上限
- `groups`：支持将多个 Peer 编组，按 `round_robin` / `weighted` / `least_calls` 分发，遇到 `503/504/408`/超时自动 Failover

### 2.3 Route（声明式路由与头操作）
按优先级顺序匹配：
- **匹配条件**：`inbound_realm`、`source_peer`（或已注册用户）、主叫正则、被叫正则、指定 SIP Header
- **动作**：
  - 路由到 `peer_group`（含故障转移顺序）
  - 路由到 `registrar`（查本地 Location 表，支持同 AOR 多端并行/串行振铃）
  - 调用外部 `webhook` 获取动态路由结果
- **媒体策略**：`anchor`（默认强制中继）或 `bypass`（仅当两端均为普通 RTP 且网络互通时生效）
- **Header 操作**：改写主被叫显示名/号码、透传/增删 `P-Asserted-Identity` / `Diversion` / `X-*`

### 2.4 B2BUA Session（双腿独立状态机）
每通呼叫对应一个 `CallSession`：
- `leg_a`（入局 UAS Dialog）与 `leg_b`（出局 UAC Dialog）拥有完全独立的 `Call-ID`、`From/To tag`、`CSeq`、`Via`、`Contact` → **天然 100% 拓扑隐藏**。
- 关键流程覆盖：
  - `180 Ringing` / `183 Session Progress` 早媒体提前绑定 `MediaBridge`
  - `CANCEL` 与 `200 OK` 竞态处理（B 腿已 200 时自动发 `BYE` 清理）
  - `re-INVITE` / `UPDATE` 双向透传与 SDP 重协商（含重置 RTP Latch）
  - `Session Timers (RFC 4028)` + `RTP 静默看门狗`，单侧异常断网自动向对端发 `BYE` 并回收全部端口

---

## 3. 媒体面设计（MediaBridge）

- **单机性能策略**：
  - 全链路无转码，采用定长字节缓冲池避免每包堆分配。
  - 每个 Realm 维护独立 UDP 端口池（偶数 RTP、奇数 RTCP；WebRTC RTCP-mux 仅占单端口）。
- **对称 RTP 防劫持（Latching）**：
  - 默认以 SDP 声明地址为初始目标；收到合法源 RTP 包后锁定对端真实 NAT `ip:port`；锁定后丢弃伪造源包；静默超过阈值且新源连续命中 N 包或收到 `re-INVITE` 时允许重新锁定。
- **WebRTC 桥接（M3）**：
  - 基于 **`str0m`**（Sans-IO 纯 Rust WebRTC）+ **`dimpl`**（纯 Rust DTLS），服务端开启 **`ICE-Lite`**（仅被动回复 STUN Binding Request + `USE-CANDIDATE` 锁定），大幅降低复杂度并保持零 OpenSSL 依赖。
  - WebRTC 腿完成 ICE/DTLS-SRTP 解密与 RTCP-mux 拆分后，直接以明文 RTP/RTCP 交给对端腿转发。

---

## 4. 边界安全（Edge Guard）

在 SIP 解析与事务创建**之前**执行轻量拦截：
1. **IP 白名单 / 黑名单**（CIDR 前缀匹配）
2. **动态封禁表**（鉴权连续失败 / 洪泛触发，带 TTL 自动解封，Web 台可手动解封）
3. **Per-IP 令牌桶限流**（PPS / INVITE CPS / REGISTER 速率）
4. **扫描器指纹静默丢弃**（如 `friendly-scanner`、`sipvicious` 等直接 drop，不回响应避免暴露与放大）

---

## 5. 配置中心、Web 管理台与热加载机制

### 5.1 配置分层与无锁热生效
- **引导文件 `rustsbc.toml`**：仅包含 `[server]`（Web/Admin 监听地址与 HTTPS）、`[storage]`（SQLite 路径）、`[log]`、`[auth]`（初始管理员凭据/JWT 密钥）。
- **SQLite（WAL 模式）表设计**：
  - `admin_users`（预留 `role` 列：`admin` / `viewer`，首版启用单管理员账号，零迁移支持多角色）
  - `config_revisions`（JSON 完整业务配置快照 + 版本号 + 审计备注，支持一键回滚与导出 TOML）
  - `sip_accounts`（本地注册账号：username、realm、ha1/password、max_contacts、enabled）
  - `cdrs`（话单：call_id、leg_a/b、caller/callee、start/answer/end、hangup_cause、rtp_stats）
  - `security_bans`（动态与手动封禁 IP 记录）
  - `tls_certs`（证书名称、PEM 链与私钥，支持手动上传或自动生成自签兜底证书）
- **热加载原则**：
  - 任何配置变更经 `validate()` 校验后写入新 revision 并原子替换 `ArcSwap<RuntimeConfig>`。
  - 新呼叫立即生效；存量通话继续持有创建时的快照；仅当 Realm 的 `bind` 端口变化时提示平滑重绑/重启。

### 5.2 Web 管理台（内嵌 SPA）
前端位于 `web/`（React + TypeScript + Vite + Tailwind），构建产物通过 `rust-embed` 打进二进制：
- **Dashboard**：实时并发/CPS/注册数/端口池水位/防火墙拦截、排空（Drain）与热重载控制
- **拓扑向导 & Realms**：一键生成「外网↔内网 / 外网↔外网 / 纯内网」配置
- **Peers / Trunks**：线路与节点池管理、OPTIONS 实时探活状态、手动摘除/恢复
- **Routes**：拖拽优先级、在线路由模拟测试、Header 改写
- **Registrar**：本地账号管理、在线终端列表与踢下线、Webhook 鉴权配置
- **Calls / SIP Trace / CDR**：活跃通话监控与强拆、内置 SIP 流程图（Ladder Diagram）、CDR 查询导出
- **Security & System**：黑白名单、动态封禁管理、TLS 证书、配置导入导出与审计日志

---

## 6. 里程碑规划

- **M0（当前）**：独立仓库、CNB+GitHub 双同步与 CI/Release、Rust + SQLite + Axum + 内嵌 React 管理台骨架、ECS 一键脚本。
- **M1（MVP）**：多 Realm SIP 传输 + B2BUA 核心状态机 + Plain RTP 对称中继 + 上游 OPTIONS 探活 + 入口防火墙 + Web 拓扑向导与配置增删改热生效。
- **M2（注册与排障）**：SIP Registrar + Digest 鉴权（本地/Webhook）+ NAT 保活 + B 腿出局注册/407 + SIP TLS + 内置 SIP 流程图 + CDR。
- **M3（WebRTC + SRTP）**：WS/WSS 长连接绑定 + `str0m`（ICE-Lite / 纯 Rust DTLS-SRTP / RTCP-mux）+ SDES-SRTP。
- **M4（运营级打磨）**：Mid-Registrar、Header 改写 DSL、RFC 4028 Session Timers、PRACK、HEP v3 导出、Prometheus `/metrics`、ECS 高并发长稳压测。
