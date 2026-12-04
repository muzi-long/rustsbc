# RustSBC

单二进制、零内核依赖的开源 Rust 会话边界控制器（Session Border Controller），面向云 ECS 单机一键部署，内置 Web 管理台与 SQLite 配置中心。

目标是将传统 **Kamailio + RTPEngine + B2BUA + Registrar + 边缘防火墙** 收敛进单个静态二进制中，用统一的 `Realm + Peer + B2BUA + MediaBridge` 模型支持三种部署拓扑：

- **外网 ↔ 内网**：ECS 公网 EIP 接入运营商 / 软电话 / WebRTC ↔ 内网 FreeSWITCH / PBX 集群
- **外网 ↔ 外网**：ECS 作为公网锚点，打通 NAT 后终端 ↔ 远端线路或 NAT 终端互通
- **纯内网**：企业内网多集群隔离、拓扑隐藏、B2BUA 规范化（支持媒体锚定或直连 Bypass）

## 核心特性（规划与进度）

- [x] **M0 工程骨架**：Rust 单二进制内嵌 Web UI（`rust-embed`）、SQLite WAL 配置中心、`ArcSwap` 无锁配置快照、Admin API、CNB + GitHub 双平台 CI/Release、ECS 一键部署脚本
- [x] **M1 核心 MVP**：多 Realm（`bind` + `advertise`）、SIP B2BUA 状态机（早媒体/CANCEL 竞态/re-INVITE/503 Failover/CDR 落库）、Plain RTP/RTCP 对称防劫持中继、入口 Edge Guard（ACL/黑名单/限流/扫描器静默丢弃）、Web 活跃通话监控与一键强拆
- [x] **M2 注册中心与排障**：内置 SIP Registrar（本地 SQLite + 外部 HTTP Webhook 鉴权、暴力破解自动封禁、NAT 感知 LocationStore 与 UDP 保活、多端绑定与踢下线）、`RouteTarget::Registrar` 寻址呼入、B 腿 401/407 鉴权、上游 OPTIONS 定时探活、SIP over TLS（`rustls` + 自签兜底 + Web 证书热重载）、内置 SIP 信令追踪与 Web 排障视图
- [x] **M3 WebRTC 网关**：WS/WSS SIP 接入、`str0m`（`ICE-Lite` + `dimpl` DTLS-SRTP + RTCP-mux）↔ 明文 RTP 零转码双向桥接，支持浏览器 ↔ 内网 FreeSWITCH/Trunk 自动协商互转
- [x] **M4 运营级能力**：声明式 Header 改写规则、Webhook 动态路由、HOMER HEP v3 导出、Web 在线路由模拟器、TOML 配置导入导出、Prometheus `/metrics` 与配置版本一键回滚

详细架构设计见 [docs/DESIGN.md](docs/DESIGN.md)。

## 快速开始（本地开发）

前置要求：Rust `1.92+`、Node.js `20+`。

```bash
# 1. 构建内嵌前端
cd web && npm install && npm run build && cd ..

# 2. 复制引导配置并运行
cp rustsbc.example.toml rustsbc.toml
cargo run -- serve -c rustsbc.toml

# 3. 浏览器打开 Web 管理台（默认 http://127.0.0.1:8080）
```

## ECS 一键部署

```bash
# 国内 ECS（默认优先 CNB 源，失败回落 GitHub）
curl -fsSL https://cnb.cool/voicelen/rustsbc/-/git/raw/main/deploy/install.sh | sudo bash

# 或指定 GitHub 源
curl -fsSL https://raw.githubusercontent.com/muzi-long/rustsbc/main/deploy/install.sh | sudo bash -s -- --source=github
```

## 常用 CLI 命令

```bash
rustsbc serve -c /etc/rustsbc/rustsbc.toml   # 启动服务
rustsbc status                                # 查看本机运行状态与实时计数
rustsbc reload                                # 触发配置快照重载
rustsbc drain                                 # 进入排空模式（新呼叫回 503，等待存量挂断）
rustsbc stop                                  # 优雅停服
rustsbc reset-password                        # 重置 Web 管理员密码
```

## License

[MIT](LICENSE)
