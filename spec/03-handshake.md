# 03 会话握手

## 1. 角色与前提

- **发起方（Initiator）**：主动连接的一方；
- **响应方（Responder）**：收到 HELLO 的一方；
- 双方此前已通过信令或局域网发现拿到对端身份公钥与地址；
- 握手直接跑在 UDP 通路上（打洞成功后的 socket，或局域网直连 socket）。

## 2. 状态机

```
Idle ──start()──> HelloSent ──收 HELLO_ACK──> (直发 KX) KxSent
                     │                            │
                     │                       收 KX_CONFIRM
                     │                            ▼
                     │                       Established
Responder: Idle ──收 HELLO──> HelloAcked ──收 KX──> (发 KX_CONFIRM) Established

任意状态 ──收 BYE / 校验失败 / 超时耗尽──> Failed(reason)
```

状态转换表：

| 角色 | 当前状态 | 事件 | 次态 | 动作 |
|---|---|---|---|---|
| Initiator | Idle | `start()` | HelloSent | 发 HELLO，启动 3s 定时 |
| Responder | Idle | 收 HELLO | HelloAcked | 校验版本，发 HELLO_ACK |
| Initiator | HelloSent | 收 HELLO_ACK | KxSent | 生成临时密钥，签名，发 KX |
| Responder | HelloAcked | 收 KX | Established | 验签，生成临时密钥，发 KX_CONFIRM，派生会话密钥 |
| Initiator | KxSent | 收 KX_CONFIRM | Established | 验签，派生会话密钥 |
| 任意 | 等待态 | 超时 ×(3+1) | Failed(Timeout) | 停止重发 |
| 任意 | 任意 | 收 BYE | Failed(reason) | 终止 |
| Responder | HelloAcked | 收重传 HELLO | HelloAcked | 校验同一身份，重发上一条 HELLO_ACK |
| Initiator | KxSent | 收重传 HELLO_ACK | KxSent | 校验同一轮协商，重发上一条 KX |
| Responder | Established | 收重传 KX | Established | 重发上一条 KX_CONFIRM，不重复派生密钥 |

## 3. 握手流程（时序）

```
Initiator                                          Responder
  |-- HELLO(min,max,id_pub_i,eph_id_i) ------------>|
  |                                                | 版本交集校验
  |<-- HELLO_ACK(agreed,id_pub_r,eph_id_r) ---------|
  | 生成 eph_kx_i                                   |
  | sig_i = Ed25519(T0 || HELLO || ACK || eph_pub_i)|
  |-- KX(eph_pub_i, sig_i) ------------------------>|
  |                                                | 验 sig_i（id_pub_i）
  |                                                | 生成 eph_kx_r
  |                                                | sig_r = Ed25519(T0||HELLO||ACK||eph_i||eph_r)
  |<-- KX_CONFIRM(eph_pub_r, sig_r) ----------------|
  | 验 sig_r（id_pub_r）                            |
  | 双方各自 ECDH + HKDF 派生会话密钥                |
```

## 4. transcript 定义

```
T0 = ASCII "ornova-t0"

initiator 的签名摘要：
  H_i = SHA-256(T0 || HELLO_payload || HELLO_ACK_payload || eph_pub_i)

responder 的签名摘要：
  H_r = SHA-256(T0 || HELLO_payload || HELLO_ACK_payload || eph_pub_i || eph_pub_r)
```

- 载荷均指线格式原始字节（HELLO 38B、HELLO_ACK 37B）；
- 签名算法 Ed25519，64 字节；
- 任一方验签失败 → 发 `BYE(BadSignature)` 并进入 Failed。

## 5. TOFU 指纹绑定

- 收到 HELLO / HELLO_ACK 后立即计算对端指纹：`SHA-256(identity_pub)[0..16]`；
- 若本地已保存该设备的指纹且不一致 → `BYE(FingerprintMismatch)`；
- 首次连接成功后由上层持久化指纹（客户端侧），协议层不落盘。

## 6. 超时与重试

| 参数 | 值 |
|---|---|
| 单步超时 | 3 秒 |
| 最大重试 | 3 次（共 4 次发送） |
| 心跳间隔 | 10 秒 |
| 心跳判死 | 30 秒无任何报文 |

超时后重发**最近一次发送的报文**（字节级重发，seq 不变）；重试耗尽进入 `Failed(Timeout)`。

重传幂等：等待态/已建立态收到**上一阶段报文的重传**时，不得报错或重复推进状态机——校验内容与本轮一致后，重发对应的上一条响应（HELLO→HELLO_ACK、HELLO_ACK→KX、KX→KX_CONFIRM）。这是 UDP 丢包下握手可完成的前提。

## 7. 完成后

`into_session()` 返回 `(SessionKeys, peer_fingerprint)`；随后：

- 每 10 秒发送 HEARTBEAT；
- 业务数据走 DATA（AEAD，AAD=报文头）；
- 任一方关闭时发送 `BYE(Shutdown)`（尽力而为，不保证送达）。
