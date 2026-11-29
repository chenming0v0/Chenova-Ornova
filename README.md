# Chenova-Ornova · 辰转星协议

`0.1.0-control2.1` 是手动直连诊断预览：通过用户交换的邀请建立认证 UDP 会话，收发加密诊断消息。协议为 `ornova/0.1`，实现规范见 [spec/v0.md](spec/v0.md)。此工作树已实现源码和云端验收工作流，构建、联网测试及平台产物的结果以对应提交的 GitHub Actions 记录为准。

本仓库是 [MoFo-Remote](https://github.com/chenming0v0/MoFo-Remote) 的协议子项目，供 [Oreach](https://github.com/chenming0v0/Chenova-Oreach) 引擎与 [Onexus](https://github.com/chenming0v0/Chenova-Onexus) 使用。

## 当前能力

- Ed25519 长期身份，PKCS#8 PEM/DER 导入导出，SPKI 公钥导入，完整设备 ID 与显式对端公钥 pin。
- 一次性短期邀请 URI / JSON 文件，默认10分钟；双方签名的 X25519 临时密钥握手和 FINISH 确认。
- HKDF-SHA256、双向 ChaCha20-Poly1305、64包重放窗口、握手缓存重传、后台保活、明确关闭。
- RFC8489 STUN Binding 子集，IPv4/IPv6 XOR 地址、FINGERPRINT、事务与源地址校验。
- 同一个 UDP socket 上收集地址、认证双向探测、握手与会话；协调模式由上层提供双方候选及准入上下文。
- `ornova` CLI 展示真实加密消息往返；诊断消息最多512字节。

媒体采集、解码、远程输入、可靠流、TURN/中继、mDNS、Tailscale 和 HTTPS 协调客户端尚未实现。当前不是远程桌面产品。手动邀请可用于局域网或可直达 UDP；跨 NAT 需要上层同步授权和候选，STUN 成功本身不表示打洞成功。

## Rust 接口

workspace 根目录为本仓库，crate 位于 `impl/`，package 名 `ornova`，edition2021。`Identity::generate() -> Result<Identity>`；`Identity` 支持显式 `Clone`，不实现泄露私钥的 Debug。

```rust,no_run
use ornova::{DirectListener, DirectSession, Identity};
use std::time::Duration;

# fn example() -> ornova::Result<()> {
let identity = Identity::generate()?;
let mut listener = DirectListener::bind(identity, "0.0.0.0:0".parse().unwrap(), None)?;
let invitation = listener.invite()?;
// 将邀请经可信渠道交给另一台设备；另一个线程或进程执行 connect。
let mut session = listener.accept(Duration::from_secs(120))?;
let message = session.recv(Duration::from_secs(10))?;
session.send(&message)?;
session.close()?;
# Ok(())
# }
```

未指定 advertise_ip 且绑定通配地址时，库通过本机默认路由选择地址；多网卡或没有默认路由时应显式传入可达地址。平台负责持久化身份、邀请交付和防火墙权限。所有权绑定使用 `connect_pinned` / `bind_pinned`；邀请分享授权一次诊断连接。

`DirectListener::discover` 在监听 socket 收集 STUN 映射。协调器也可持有 `UdpSocket`，调用 `stun::discover`、`punch::probe`，再交给 `DirectListener::from_socket` / `DirectSession::connect_socket`。`PunchContext::from_invitation` 和 `for_responder` 分别建立两端上下文。探测每端最多4个活跃目的地址；同一地址族的候选优先，跨地址族重试由上层创建新尝试。不要并发从同一个 socket 读取 STUN 和握手包。

listener 在 `accept` 短超时后保留 pending 握手；每个邀请最多256个已认证握手尝试、4个同时 pending。首次有效 FINISH 消费邀请并转移 socket，重新监听必须创建新邀请。session 接收线程独立处理 FINISH 重传、PING/PONG 和60秒存活期，应用 `recv` 可使用短超时响应取消。`close` 释放 socket 并清除会话密钥。

## CLI

从对应平台 Actions artifact 解压后使用（Windows 为 `ornova.exe`）：

```text
ornova version
ornova identity host.pem
ornova listen host.pem 192.168.1.20:39000 peer.ornova-invite

ornova identity client.pem
ornova connect client.pem peer.ornova-invite "hello"
ornova stun 0.0.0.0:0 你的STUN服务器IP:3478
```

身份和邀请文件仅在用户指定路径创建，已有文件不覆盖；CLI 输出身份 ID、连接状态和实际 echo，不打印私钥/邀请 bearer。把 `.ornova-invite` 经可信渠道交给连接端。CLI 的 PEM 文件用于开发诊断；产品平台应使用系统加密存储。

## GitHub Actions 与分发

工作流 [protocol-control2.yml](.github/workflows/protocol-control2.yml) 只触发 `dev2/main2` push、向 `main2` 的 PR 或手动执行，PR 必须为同仓 `dev2`。Rust 固定 `1.100.1`，Android NDK 固定 `28.2.13676358` / API24。

1. 云端生成缺失的 Cargo.lock；已有 lock 时用 `--locked` 验证。单独上传 `ornova-control2-cargo-lock`，由维护者下载并提交。
2. Linux 和 Windows 运行 Rust 测试、两个独立 CLI 进程回环和 Clippy；Android 运行目标 Clippy 与 release 交叉编译。
3. 三个平台产出 rlib、静态库、CLI、LICENSE/NOTICE、Cargo.lock、包含 vendor 依赖及许可证的源码归档、`build-info.json`、`SHA256SUMS`。

Artifact 名：`Chenova-Ornova-x86_64-unknown-linux-gnu`、`Chenova-Ornova-x86_64-pc-windows-msvc`、`Chenova-Ornova-aarch64-linux-android`。Android CLI 为 arm64 命令行诊断程序，不是 APK；静态库和 rlib 供 Rust 引擎链接，没有独立 C ABI。工作流只上传 artifacts，由主维护者发布 prerelease。

测试覆盖真实 UDP echo、双端同 socket STUN/探测/握手、H2/H4 丢包、改包、重放、过期邀请、身份不符、坏密钥、边界编码和独立 Python 密码向量。网络 namespace NAT 拓扑和真实异网设备穿透尚待集成验收。

## 许可

自有源码 AGPL-3.0-only，见 [LICENSE](LICENSE) 和 [NOTICE](NOTICE)。依赖保留各自许可证。不接受外部 PR、捐赠与赞助；本项目不会被收购。
