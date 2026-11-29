# 辰转星协议 v0 总览

> 状态：M1 定稿（2026-11-29）  
> 适用实现：`ornova` crate 0.1.0-m1

## 1. 定位

辰转星（Ornova）是 MoFo-Remote 的 P2P 会话层协议，负责：

- 设备身份与密钥协商（Ed25519 + X25519）；
- UDP 报文线格式（版本化、定长头、无分片）；
- 四步会话握手（HELLO / HELLO_ACK / KX / KX_CONFIRM）；
- 局域网发现（UDP 广播）。

本协议**不定义**媒体编码、渲染、输入注入等上层能力；这些由 Oreach engine 在会话建立后自行处理。

## 2. 两个平面

| 平面 | 传输 | 内容 | 服务器可见性 |
|---|---|---|---|
| 信令面 | HTTPS + JSON | 注册、寻址、候选交换、会话登记 | 可见元数据（设备 ID、公钥、地址），不可见会话内容 |
| 数据面 | UDP 二进制 | 打洞探测、握手、加密会话 | 不可见（端到端加密） |

信令 API 见 `02-signaling-api.md`；数据面报文见 `01-wire-format.md`。

## 3. 连接四步

```
发起方                          信令后端                        响应方
  |--- 1. register -------------->|                              |
  |<-- ticket + observed_addr ----|                              |
  |--- 2. address(peer) --------->|                              |
  |<-- peer 公钥 + 候选地址 -------|                              |
  |                    3. STUN 打洞（双方按候选对发探测）           |
  |================= 4. 会话握手（HELLO → KX）=================>|
  |<=================== 加密 DATA / HEARTBEAT =================>|
```

1. **注册**：双方各自注册，拿到短期票据与服务器观测到的公网地址；
2. **寻址**：发起方查询对端公钥与候选地址，双方上报自己的候选；
3. **打洞**：按候选列表对发 STUN Binding Request（RFC 8489），收到 Response 即通路可用；受限 NAT 直接判定失败（产品决策：公益后端不提供中继）；
4. **会话**：通路建立后按 `03-handshake.md` 完成加密握手，进入 DATA/HEARTBEAT。

局域网场景跳过 1–3，直接进入第 4 步（见 `05-discovery.md`）。

## 4. 设计原则

- **零 IO**：`ornova` crate 不打开 socket、不依赖异步运行时；网络 IO 由上层注入。
- **零分片**：单报文载荷上限 1416 字节；上层自行分块。
- **前向版本化**：报文头含版本字节；HELLO 携带版本区间做协商。
- **务实加密**：只用成熟原语（Ed25519 / X25519 / HKDF-SHA256 / ChaCha20-Poly1305），不自创密码学。
- **TOFU 信任**：首次连接记录对端指纹，后续不符即断连。

## 5. 版本策略

- 当前版本号 `0`（`PROTOCOL_VERSION = 0`）。
- 版本协商：HELLO 携带 `[min_version, max_version]`；响应方计算
  `agreed = min(peer.max_version, local.max_version)`，且必须满足
  `agreed >= max(peer.min_version, local.min_version)`（即双方区间的交集上界）；无交集回 `BYE(VersionMismatch)`。
- v0 内不做破坏性变更；新增可选字段通过新报文类型扩展。

## 6. 文档索引

| 文档 | 内容 |
|---|---|
| `01-wire-format.md` | UDP 报文头与各载荷字节布局 |
| `02-signaling-api.md` | HTTPS 信令 API 规范 |
| `03-handshake.md` | 握手状态机、transcript、超时重试 |
| `04-crypto.md` | 身份密钥、会话密钥、AEAD、`.ornkey` |
| `05-discovery.md` | 局域网发现（BEACON / BEACON_ACK） |
| `06-errors.md` | 错误码与处理约定 |

## 7. 许可

本规范与实现均以 AGPL-3.0-or-later 发布。
