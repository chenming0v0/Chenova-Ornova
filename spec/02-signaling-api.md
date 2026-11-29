# 02 信令 API

> 实现无关规范：cf-edge（Cloudflare Workers）与 server（Rust all-in-one）必须实现同一套端点与 JSON 形状。
> 机读定义：`Chenova-Onexus/api/openapi.yaml`（OpenAPI 3.1）为唯一事实源；本文件与其逐字段对齐，冲突以 openapi 为准。

## 1. 通用约定

- 传输：HTTPS（强制 TLS；自签名服务器使用客户端指纹钉扎，见 MoFo-Remote PLAN.md）；
- 编码：`application/json; charset=utf-8`；
- 路径前缀：信令 `/v0`，账号 `/v1`；
- 认证：`Authorization: Bearer <ticket>`，票据由 `/v0/register` 签发，TTL **300 秒**；
- 设备标识：`device_id` = Ed25519 公钥 SHA-256 前 16 字节的小写 hex（32 字符）；
- 时间：RFC 3339 UTC 字符串；
- 错误：HTTP 4xx/5xx + 统一错误体（见 §7）。

## 2. POST /v0/register

注册设备（或续期），签发票据。无需鉴权。

请求：

```json
{
  "device_id": "9f2c0f3a5b7d1e4c8a6f2b9d3e5c7a1b",
  "ed25519_pub": "<base64 32B>",
  "name": "辰林的电脑",
  "udp_port": 47833
}
```

响应 `200`：

```json
{
  "ticket": "<base64url>",
  "expires_in": 300,
  "observed_addr": "203.0.113.7:47833",
  "server_time": "2026-11-29T03:00:00Z"
}
```

`name` 可省略（≤ 64 字符）；`observed_addr` 为服务器看到的源地址（用于日志与调试，不参与打洞决策）。

## 3. POST /v0/address

查询对端设备信息与候选地址。需 Bearer 票据。

请求：

```json
{ "target_device_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90" }
```

响应 `200`：

```json
{
  "target": {
    "device_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "ed25519_pub": "<base64 32B>",
    "name": "客厅主机",
    "online": true,
    "candidates": [
      { "type": "srflx", "ip": "198.51.100.9", "port": 47833 }
    ]
  }
}
```

对端未注册或离线时仍返回 `200`：`online=false`，`candidates` 为空数组（不返回 404）。

## 4. POST /v0/candidates

上报本机候选地址（STUN 探测结果），同时取回对端已就绪的候选。需 Bearer 票据。

请求：

```json
{
  "candidates": [
    { "type": "srflx", "ip": "198.51.100.9", "port": 47833 },
    { "type": "local", "ip": "192.168.1.5", "port": 47833 }
  ]
}
```

响应 `200`：

```json
{ "peer_candidates": [] }
```

限制：单设备候选数 **≤ 16**；超出返回 `400 INVALID_REQUEST`。客户端按固定间隔轮询本端点以获取对端候选。

## 5. POST /v0/session

会话登记（双方各调用一次，后端据此配对）。需 Bearer 票据。

请求：

```json
{
  "target_device_id": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
  "local_candidates": [
    { "type": "srflx", "ip": "198.51.100.9", "port": 47833 }
  ]
}
```

响应 `200`：

```json
{ "session_id": "5f1c2a3b-4d5e-6f70-8192-a3b4c5d6e7f8", "expires_in": 60 }
```

服务端不得记录会话内容，仅记录设备对与时间。

## 6. 候选对象 Candidate

| 字段 | 类型 | 说明 |
|---|---|---|
| type | `"srflx"` / `"local"` | 候选类型：STUN 反射 / 本地地址 |
| ip | string | IPv4/IPv6 字面量 |
| port | integer | 0–65535（仅在端口未知时允许 0） |

## 7. 错误体与错误码

```json
{ "error": { "code": "RATE_LIMITED", "message": "触发限频", "retry_after": 12 } }
```

| HTTP | code | 含义 |
|---|---|---|
| 400 | INVALID_REQUEST | JSON 结构/字段非法（含候选超 16 个） |
| 401 | UNAUTHORIZED | 票据缺失、格式错误或过期 |
| 403 | FORBIDDEN | 设备黑名单 / 无权限 |
| 404 | NOT_FOUND | 资源不存在（账号接口） |
| 409 | VERSION_MISMATCH | 协议版本不兼容 |
| 409 | USERNAME_TAKEN | 用户名已存在（账号接口） |
| 409 | DEVICE_ALREADY_BOUND | 设备已绑定其他账号（账号接口） |
| 429 | RATE_LIMITED | 触发限频，`retry_after` 给秒数 |
| 500 | INTERNAL | 服务端内部错误 |

## 8. 限频（每设备）

| 端点 | 限制（每分钟） |
|---|---|
| POST /v0/register | 6 |
| POST /v0/address | 30 |
| POST /v0/candidates | 60 |
| POST /v0/session | 12 |

超限返回 `429 RATE_LIMITED`，并通过 `retry_after`（响应体）/ `Retry-After`（响应头）给出秒数。

## 9. 客户端重试约定

- 4xx：不自动重试（429 按 `retry_after` 退避一次）；
- 5xx：指数退避重试，最多 3 次；
- 网络层失败：按连接阶段处理，超时即判失败（无中继兜底）。
