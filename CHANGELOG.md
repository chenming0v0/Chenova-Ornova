# 更新记录 / Changelog

## 标准传输迁移 — 源码已实现，云端验收待运行

- 迁移到 Quinn 0.11.12 / rustls 0.23.46 标准 QUIC/TLS1.3、设备根→叶证书和双向身份校验。
- 邀请 v1、TLS 内登记、mTLS 后一次授权，同 socket、取消与可靠诊断帧。
- 删除旧自制握手、密码派生、重放窗口和参考向量；替换真实连接测试与 CI。
- 协议标识为 ornova/0.2；旧 PKCS#8 和 device_id 保持兼容。

## [0.1.0-control2.1] — 历史自制协议实现（已被标准传输替代）

### Added

- 冻结 `ornova/0.1` 40字节报头、邀请、四报文签名握手、方向独立 AEAD、64包重放窗口与生命周期规范。
- `ornova` workspace/crate；Ed25519 PKCS#8/SPKI、X25519/HKDF/ChaCha20Poly1305，显式设备公钥 pin。
- DirectListener/DirectSession 同步接口、一次性邀请消费、握手重传缓存、后台接收与保活、有限超时、关闭资源。
- IPv4/IPv6 STUN Binding 编解码、FINGERPRINT、源地址/事务校验和原 socket 双向认证探测。
- 身份创建、邀请文件、监听 echo、连接诊断、STUN 查询 CLI。
- 真实双端 UDP、两进程 CLI、丢包/改包/重放与身份/过期测试，以及独立生成的公开密码向量。
- Linux/Windows 验收和 Windows/Android 平台构建工作流；云端锁文件、库/CLI、源码及依赖许可证归档、SHA256SUMS 和构建信息。

### Notes

- 当前交付为源码与工作流；本轮没有执行本地 Rust 编译或运行测试，没有发起云端构建。平台构建成功与运行结果需依据后续 CI 记录。
- 当前能力是手动直连加密诊断。媒体、远程输入、中继、Tailscale、mDNS、可靠传输及 HTTPS 协调客户端仍未实现。
- 同 socket 探测接口已实现，跨 NAT 的协调服务接入、受控 NAT 拓扑与真实异网设备验收仍待集成。

## 初始骨架

- 创建 `spec`、`impl` 目录与 AGPL-3.0 许可证。
