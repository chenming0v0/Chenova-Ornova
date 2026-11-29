# 更新记录 / Changelog

遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 格式，版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [0.1.0-m1] - 2026-11-29

### Added
- `spec/` v0 协议规格七份文档：总览、线格式、信令 API、握手、加密、局域网发现、错误码。
- `impl/` `ornova` crate：12 字节报文头编解码、HELLO/HELLO_ACK/KX/KX_CONFIRM 握手状态机、Ed25519 身份与指纹、X25519 + HKDF-SHA256 + ChaCha20-Poly1305 会话加解密、0x08/0x09 发现报文、`.ornkey` 密钥文件。
- 29 个单元测试；`cargo fmt` / `clippy -D warnings` / `cargo test` 全绿。
- GitHub Actions：双平台 CI（ubuntu + windows）与 tag 触发的 Release（crate 源码包 + spec 快照 + SHA256SUMS）。
- 仓库立项与目录骨架：`spec`、`impl`。
- AGPL-3.0 许可证。

### Fixed
- 信令契约收敛：`spec/02`、`spec/06` 与 `ornova` 信令类型全面对齐 `Chenova-Onexus/api/openapi.yaml`（候选对象化、Bearer 鉴权、session 字段、错误码集、候选上限 16、票据 TTL 300s、限频数字）。
- 握手重传幂等：重复 HELLO / HELLO_ACK / KX 不再触发状态机错误，改为重发对应响应，覆盖 UDP 丢包场景。

### Notes
- 协议规范 v0 已定稿；待定项见 README。
