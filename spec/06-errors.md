# 06 错误码

## 1. BYE 原因码（数据面，1 字节）

| 值 | 常量 | 含义 | 触发场景 |
|---|---|---|---|
| 0x01 | VersionMismatch | 版本不兼容 | HELLO 版本区间无交集 / ACK 版本非法 |
| 0x02 | Timeout | 握手超时 | 单步重试耗尽 |
| 0x03 | BadSignature | 签名校验失败 | KX / KX_CONFIRM 验签失败 |
| 0x04 | FingerprintMismatch | 对端指纹不符 | TOFU 已存指纹与本次不符 |
| 0x05 | FragmentUnsupported | 不支持分片 | 载荷超过 1416 字节 |
| 0x06 | Shutdown | 主动关闭 | 任一方正常退出 |

收到 BYE 后：状态转 `Failed(reason)`，不再发送任何报文。

## 2. 本地协议错误（Rust `Error` 枚举）

| 变体 | 含义 |
|---|---|
| TooShort | 报文短于报文头 |
| BadMagic | 魔数不匹配 |
| UnsupportedVersion | 版本字节不是 0 |
| UnknownMsgType | 类型字节未知 |
| LengthMismatch | payload_len 与实际长度不符 |
| PayloadTooLarge | 载荷超过 1416 字节 |
| BadPayload | 载荷内部结构非法 |
| BadSignature | Ed25519 验签失败 |
| State | 状态机不允许的操作/报文 |
| Crypto | AEAD 加解密失败 |
| Json | JSON 解析失败（发现/信令类型） |
| Base64 | 密钥文件 Base64 解码失败 |
| KeyFile | `.ornkey` 结构或版本非法 |

本地错误默认**不回复对端**；仅验签失败回 `BYE(BadSignature)`。

## 3. 信令 API 错误码

| HTTP | code | 含义 |
|---|---|---|
| 400 | BAD_REQUEST | JSON 结构或字段非法 |
| 401 | TICKET_INVALID | 票据不存在/格式错误 |
| 401 | TICKET_EXPIRED | 票据过期（默认 600s） |
| 404 | DEVICE_NOT_FOUND | 目标设备未注册 |
| 409 | DEVICE_EXISTS | 注册冲突（同 ID 不同公钥） |
| 413 | TOO_MANY_CANDIDATES | 候选地址超过 8 个 |
| 429 | RATE_LIMITED | 触发限频，`Retry-After` 给秒数 |
| 500 | INTERNAL | 服务端内部错误 |

错误体：

```json
{ "error": { "code": "TICKET_EXPIRED", "message": "票据已过期" } }
```

## 4. 客户端处理约定

- 4xx：不自动重试（除 429，按 `Retry-After` 退避一次）；
- 5xx：指数退避重试，最多 3 次；
- 网络层失败：按打洞/连接阶段分别处理，超时即判失败（无中继兜底）。
