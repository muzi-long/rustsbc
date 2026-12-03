# RustSBC — CLAUDE.md

> 单二进制 Rust Session Border Controller（SIP B2BUA + RTP/SRTP/WebRTC Relay + Registrar + 内嵌 Web 管理台）。
> 架构设计全文见 `docs/DESIGN.md`。

## 常用命令

```bash
# 前端构建（Rust 编译期由 rust-embed 打包 web/dist）
cd web && npm ci && npm run build && cd ..

# Rust 推送前检查（必须全过）
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test

# 本地运行
cargo run -- serve -c rustsbc.example.toml
```

## 工程硬规则

- **工具链**：Rust `1.92`，edition `2024`，`tokio`。
- **零 C 加密依赖**：TLS/WSS 统一 `rustls + ring`（`install_crypto_provider()`），WebRTC DTLS 优先走纯 Rust `dimpl`（`str0m`），**禁止引入 OpenSSL / aws-lc / native-tls**，保证 linux `x86_64` / `aarch64` 静态交叉编译丝滑。
- **配置分层**：
  - `rustsbc.toml` 只放引导配置（管理端口、数据目录/SQLite 路径、日志级别、初始管理员密码）。
  - 业务配置（Realms / Peers / Routes / Accounts / Security）统一存 SQLite（WAL 模式），保存时做全量校验后原子替换 `ArcSwap<RuntimeConfig>`；通话全程只读启动时拿到的配置快照，不在媒体/通话路径中读 live DB。
- **不做音频转码**：MediaBridge 只做零拷贝/低分配包转发与加密协议适配（Plain RTP / SDES-SRTP / WebRTC ICE-Lite + DTLS-SRTP）。
- **边界安全前置**：IP ACL、速率限流、扫描器 UA 拦截必须在完整 SIP 解析与创建事务前完成；鉴权与来源检查只信任传输层真实源 IP，绝不信任 `From`/`Contact` 等可伪造头。
- **双平台同步**：`origin` 同时配置 CNB（`https://cnb.cool/voicelen/rustsbc.git`）与 GitHub（`git@github.com:muzi-long/rustsbc.git`）双推送 URL；CI/Release 同时维护 `.cnb.yml` 与 `.github/workflows/{ci,release}.yml`。
- **Web 前端产物**：`/web/dist` 在 `.gitignore` 中不入库，但仓库根目录提供 `web/dist` 兜底机制（或 build 前先 `npm run build`）以保证 CI 和本地 `cargo test` 均可顺利编译。
