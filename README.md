# Chenova-Ornova · 辰转星协议

> 自研 P2P 协议：STUN / UDP 打洞、可控密钥分配、端到端加密隧道。
> [辰夕易达](https://github.com/chenming0v0/Chenova-Oreach)（客户端/被控端）与 [辰·枢纽](https://github.com/chenming0v0/Chenova-Onexus)（后端）共同依赖的地基。

本仓库是 [MoFo-Remote](https://github.com/chenming0v0/MoFo-Remote) 大仓库的子项目。

## 组成

```
spec/    # 协议文档：报文格式、握手流程、密钥分配、版本化
impl/    # Rust 参考实现（lib crate）
```

## 编译目标

- `x86_64-pc-windows-msvc`（Windows）
- `aarch64-linux-android`（Android）

## 状态

M1 骨架已落地（`v0.1.0-m1`）：

- `spec/`：v0 协议规格定稿（总览、线格式、信令 API、握手、加密、发现、错误码）；
- `impl/`：`ornova` crate——报文编解码、Ed25519 身份、X25519 + HKDF + ChaCha20-Poly1305 会话密钥、握手状态机、局域网发现；
- 29 个单元测试覆盖编解码 roundtrip、密钥协商、握手全流程与超时重试。

实现零 IO、零异步运行时：网络收发由上层（Oreach engine / Onexus server）注入。

## 被依赖方式

```toml
ornova = { git = "https://github.com/chenming0v0/Chenova-Ornova", branch = "dev" }
```

仓库根的虚拟 workspace 保证 Cargo 能解析到 `impl/` 下的 `ornova` 包。

## 本地验证

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## 许可

AGPL-3.0。不接受外部 PR；不接受捐赠与赞助；本项目不会被收购。
