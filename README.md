# Chenova-Ornova · 辰转星协议

Ornova 提供 `ornova/0.2` 的 QUIC v1 / TLS1.3 双向认证诊断与显式授权的媒体传输通道，采用 Quinn、rustls/ring 与标准 X.509 根→叶链。包版本保持 `0.1.0-control2.1`。实现规范见 [spec/v0.2.md](spec/v0.2.md)；平台验收以本提交的 GitHub Actions 为准。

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

## 媒体传输接口

业务层核实同账号身份或对方账号与设备验证码后授予 `Grant::MediaSession`。默认诊断入口保持原权限；角色、generation、GameStream通道封套和loopback端口白名单由Oreach处理。

```rust,no_run
use ornova::{CancelHandle, DirectListener, DirectSession, Grant, Identity};
use std::time::Duration;
# fn media_example() -> ornova::Result<()> {
let wait = Duration::from_secs(30);
let mut listener = DirectListener::bind_with_grant(
    Identity::generate()?, "127.0.0.1:0".parse().unwrap(), None, None,
    Grant::MediaSession,
)?;
let invitation = listener.invite()?;
// 在另一端的工作线程调用：
// let direct = DirectSession::connect_with_grant_cancellable(
//     identity, &invitation, wait, expected_peer, CancelHandle::new(), Grant::MediaSession)?;
let direct = listener.accept(wait)?;
let authenticated_peer = direct.peer_public_key();
let media = direct.into_media()?;
let mut incoming = media.take_acceptor()?;
let mut datagrams = media.take_datagrams()?; // 每条连接仅领取一次，交给唯一dispatcher。
let mut stream = incoming.accept_bi(wait)?;
while let Some(bytes) = stream.read(wait)? { /* 校验封套后转发到固定loopback通道 */ }
stream.finish()?; // 本方向FIN；另一方向可独立读写。
let max = media.max_datagram_size()?; // 业务10字节封套计入此上限。
media.send_datagram(&[1, 3, 0, 0, 0, 0, 0, 0, 0, 7])?;
media.close()?;
# Ok(())
# }
```

`media.clone()`可跨线程发包/开流；`MediaStream::split()`得到独立Send/Recv半流，用于TCP全双工复制。完整接线函数见[impl/examples/media_route.rs](impl/examples/media_route.rs)。同步等待放在产品工作线程或spawn_blocking里；所有媒体流由原Quinn runtime持续驱动。stream最多16、读写块16KiB、队列有界；DATAGRAM保留整包边界，超MTU返回错误。全局cancel/close打断接收、发送回压和stream等待；drop最后一个会话/流/reader所有者也回收运行期。

当前Onexus OpenAPI的requested_grant仅含diagnostic_echo，控制面媒体批准需要对应owner增加media_session后接线。这里的手动显式媒体入口及传输源码已提供，真实网络/平台运行以云端测试结果为准。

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

[protocol-control.yml](.github/workflows/protocol-control.yml) 保持 dev/main 隔离。云端使用仓库提交的 Cargo.lock，保存锁文件、metadata 和 features，执行 fmt/clippy、真实 QUIC/mTLS 测试、独立 CLI 双进程；Linux/Windows 原生运行，Android NDK28.2.13676358/API24 交叉构建。Android arm64 真机互通需另行留存证据。

网络测试覆盖合法与错误证书、旧 PKCS#8、同 socket、登记隔离、一次消费、半帧、队列回压、取消、双向初始丢包与数据包篡改/复制。旧自制握手与密码向量已删除。

[构建协议库与诊断工具](.github/workflows/protocol-build.yml) 支持版本标签、手动运行和 dev 打包脚本变更。各平台分发包含 rlib、静态库、CLI、Cargo.lock、依赖源码、许可证与构建信息。媒体、输入、TURN/中继和完整账号会话 UI 由产品层接入；Sunshine/Moonlight 保留上游协议。

## 许可

自有源码 AGPL-3.0-only，见 LICENSE 和 NOTICE。依赖保留各自许可证。不接受外部 PR、捐赠与赞助；本项目不会被收购。
