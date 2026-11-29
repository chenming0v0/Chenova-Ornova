# 04 密钥与加密

## 1. 原语清单

| 用途 | 算法 | 参数 |
|---|---|---|
| 设备身份 | Ed25519 | 32B 种子 / 32B 公钥 / 64B 签名 |
| 临时密钥交换 | X25519 | 32B 私钥 / 32B 公钥 |
| 密钥派生 | HKDF-SHA256 | salt 64B，输出 64B |
| 会话加密 | ChaCha20-Poly1305 | 256-bit key，96-bit nonce，128-bit tag |

实现依赖：`ed25519-dalek 3`、`x25519-dalek 3`（`static_secrets`）、`hkdf 0.13`、`chacha20poly1305 0.11`、`sha2 0.11`。

## 2. 设备身份

- 每台设备首次启动生成 32 字节随机种子，保存为身份私钥；
- 公钥 32 字节，可公开（信令注册、HELLO 携带）；
- **指纹** = `SHA-256(identity_pub)` 的前 16 字节，展示为 32 位小写 hex；
- 指纹是 TOFU 信任的唯一锚点：显示、比对、持久化都以指纹为准。

## 3. 会话密钥派生

握手完成后双方各自计算：

```
shared = X25519(eph_secret_self, eph_pub_peer)
salt   = eph_pub_initiator || eph_pub_responder   // 固定顺序，64B
okm    = HKDF-SHA256(salt, shared, info="ornova-session-v0", L=64)
```

密钥分配：

| 角色 | 发送密钥 | 接收密钥 |
|---|---|---|
| Initiator | okm[0..32] | okm[32..64] |
| Responder | okm[32..64] | okm[0..32] |

## 4. AEAD 参数

- nonce：12 字节 = `00 00 00 00` || `counter.to_be_bytes()`（u64 大端）；
- counter：每方向独立，从 0 开始，每发一个 DATA 自增 1；
- AAD：对应 DATA 报文的 12 字节头原始编码（魔数、版本、类型、长度、seq）；
- tag：16 字节，附在密文末尾（`chacha20poly1305` 默认行为）；
- HEARTBEAT 不加密（空载荷），但攻击者可伪造心跳触发判死？——不会：会话层只接受来自已打洞通路的报文，且伪造心跳仅影响存活判断，不影响数据；v0 接受这一取舍。

计数器上限：`2^64 - 1`；实际运行中远达不到，溢出即上层重握手（v0 不实现 rekey）。

## 5. `.ornkey` 密钥文件

用于用户可控的密钥备份/导入，JSON 格式：

```json
{
  "v": 0,
  "kind": "identity",
  "ed25519_pub": "<base64 32B>",
  "ed25519_seed": "<base64 32B，可选>",
  "x25519_pub": "<base64 32B>",
  "created_at": "2026-11-29T03:00:00Z"
}
```

- `v` 目前只接受 `0`；`kind` 只接受 `"identity"`；
- `ed25519_seed` 缺省时只能用于「核对公钥」，不能恢复私钥；
- 导入时先校验长度再使用，任何字段解码失败拒绝整个文件；
- 文件权限由上层负责（Android Keystore / Windows DPAPI 包一层更佳）。

## 6. 安全边界

- 后端只见：设备 ID、公钥、地址、时间——**不见**会话密钥与内容；
- 打洞探测包（STUN）不加密，仅暴露地址；
- 首连 TOFU，后续指纹变化一律视为攻击并断连；
- 协议不自称抗量子；v0 不引入后量子算法。

## 7. 随机性

- 身份种子、临时私钥、ephemeral_id 均由系统 CSPRNG 生成（`rand` 默认源）；
- 测试使用固定种子仅为可复现，**不得**进入生产路径。
