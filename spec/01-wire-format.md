# 01 报文线格式

## 1. 报文头（12 字节，固定）

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| 0 | 4 | magic | 固定 `4F 52 4E 01`（`ORN\x01`） |
| 4 | 1 | version | 协议版本，v0 为 `0x00` |
| 5 | 1 | msg_type | 报文类型，见 §2 |
| 6 | 2 | payload_len | 载荷长度，大端 u16 |
| 8 | 4 | seq | 序列号，大端 u32，发送方自增 |
| 12 | N | payload | 载荷，长度必须等于 payload_len |

解码校验顺序：总长 ≥ 12 → 魔数 → 版本 → 类型已知 → `payload_len == 实际长度` → `payload_len ≤ 1416` → 载荷内部结构。

任一校验失败返回对应错误（见 `06-errors.md`），**不回复任何报文**（避免放大攻击）。

## 2. 报文类型

| 值 | 名称 | 方向 | 载荷 |
|---|---|---|---|
| 0x01 | HELLO | 发起方 → 响应方 | HelloPayload（38 B） |
| 0x02 | HELLO_ACK | 响应方 → 发起方 | HelloAckPayload（37 B） |
| 0x03 | KX | 发起方 → 响应方 | KxPayload（96 B） |
| 0x04 | KX_CONFIRM | 响应方 → 发起方 | KxPayload（96 B） |
| 0x05 | DATA | 双向 | AEAD 密文（头 12 B 为 AAD） |
| 0x06 | HEARTBEAT | 双向 | 空载荷 |
| 0x07 | BYE | 双向 | ByePayload（1 B） |
| 0x08 | BEACON | 广播 | UTF-8 JSON（见 05） |
| 0x09 | BEACON_ACK | 单播 | UTF-8 JSON（见 05） |

## 3. HELLO（38 字节）

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 1 | min_version |
| 1 | 1 | max_version |
| 2 | 32 | identity_pub（Ed25519 公钥） |
| 34 | 4 | ephemeral_id（大端 u32，会话内标识） |

设备指纹不单独传输，由接收方对 `identity_pub` 做 `SHA-256` 后取前 16 字节得到。

## 4. HELLO_ACK（37 字节）

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 1 | agreed_version |
| 1 | 32 | identity_pub |
| 33 | 4 | ephemeral_id |

## 5. KX / KX_CONFIRM（96 字节）

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 32 | ephemeral_pub（X25519 临时公钥） |
| 32 | 64 | signature（Ed25519 对 transcript 摘要的签名） |

## 6. BYE（1 字节）

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 1 | reason（见 `06-errors.md`） |

## 7. DATA / HEARTBEAT

- HEARTBEAT 载荷为空（`payload_len = 0`），仅用于保活。
- DATA 载荷为 ChaCha20-Poly1305 密文（含 16 字节 tag）；AAD 为对应报文头的 12 字节原始编码；nonce 规则见 `04-crypto.md`。

## 8. 序列号语义

- 每个方向独立自增，从 0 开始；
- 握手阶段用于报文去重与调试；
- 会话阶段 DATA 的 `seq` 与 AEAD 计数器保持一致（同一 u64 计数器的低 32 位）。

## 9. 大小限制

- 单报文载荷上限 `MAX_PAYLOAD = 1416` 字节（IPv6 最小 MTU 1280 的安全余量之外仍保守）；
- 超出上限的载荷在构造侧直接报错，不提供分片。
