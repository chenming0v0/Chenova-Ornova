# Chenova-Ornova · 辰转星协议

Ornova 提供 `ornova/0.2` 的 QUIC v1 / TLS1.3 双向认证诊断通道，采用 Quinn、rustls/ring 与标准 X.509 根→叶链。包版本保持 `0.1.0-control2.1`。实现规范见 [spec/v0.2.md](spec/v0.2.md)；平台验收以本提交的 GitHub Actions 为准。

## 使用

```rust,no_run
use ornova::{DirectListener, Identity};
use std::time::Duration;
# fn example() -> ornova::Result<()> {
let identity = Identity::generate()?;
let mut listener = DirectListener::bind(identity, "127.0.0.1:0".parse().unwrap(), None)?;
let invitation = listener.invite()?;
// 经可信渠道分享 invitation，另一端使用 DirectSession::connect。
let mut session = listener.accept(Duration::from_secs(120))?;
drop(listener);
let message = session.recv(Duration::from_secs(10))?;
session.send(&message)?;
session.close()?;
# Ok(())
# }
```

首次邀请内部经历登记连接和正式 mTLS 连接，仅业务授权后返回 session。同一邀请只能消费一次。长期 Ed25519 PKCS#8 与 device_id 保持兼容；`Identity::clone` 共享证书材料。已有配对使用 `bind_pinned/connect_pinned` 或 cancellable 接口传入完整长期公钥；成功会话的 `peer_public_key` 是认证后的身份。

同步 API 的 accept/recv 超时不破坏后台握手与半帧。取消使用可克隆 `CancelHandle`；session 持有运行期，drop listener 不影响已接通会话。消息最大512字节，可靠有序传送，发送队列/接收队列均有界。

`Identity::transport_identity()` 输出 profile/root DER/hash/server_name。`PeerTrust::from_root` 接收已知长期公钥和根；JSON metadata 可通过 `DeviceTransportIdentity::peer_trust` 一并校验指纹。双方材料已知时使用 `bind_trusted/from_socket_trusted` 直接 mTLS。

STUN `discover` 只能在首次 accept/Endpoint 激活前使用。协调器可先在原 socket 上发现地址，再转交 from_socket/connect_socket；`set_punch_candidates` 和 `connect_candidates_cancellable` 支持有界标准 STUN indication 与候选比赛。候选不构成认证，跨 NAT 失败有明确超时。

## CLI

```text
ornova version
ornova identity host.pem
ornova transport-identity host.pem
ornova listen host.pem 192.168.1.20:39000 peer.ornova-invite
ornova identity client.pem
ornova connect client.pem peer.ornova-invite "hello"
ornova stun 0.0.0.0:0 STUN服务器IP:3478
```

文件只在新路径创建；私钥和邀请 bearer 不进入日志。旧邀请 v0 返回 unsupported_version，要求对端重新生成。

## 构建和验收

[protocol-control2.yml](.github/workflows/protocol-control2.yml) 保持 dev2/main2 隔离。云端生成并保存 Cargo.lock、metadata 和 features，执行 fmt/clippy、真实 QUIC/mTLS 测试、独立 CLI 双进程；Linux/Windows 原生运行，Android NDK28.2.13676358/API24 交叉构建。Android arm64 真机互通需另行留存证据。

网络测试覆盖合法与错误证书、旧 PKCS#8、同 socket、登记隔离、一次消费、半帧、队列回压、取消、双向初始丢包与数据包篡改/复制。旧自制握手与密码向量已删除。

分发包含 rlib、静态库、CLI、Cargo.lock、带依赖源码和许可证的归档及 SHA256SUMS。媒体、输入、TURN/中继和完整账号会话 UI 由产品层接入；Sunshine/Moonlight 保留上游协议。

## 许可

自有源码 AGPL-3.0-only，见 LICENSE 和 NOTICE。依赖保留各自许可证。不接受外部 PR、捐赠与赞助；本项目不会被收购。
