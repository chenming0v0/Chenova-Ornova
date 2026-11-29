# 02 信令 API

> 实现无关规范：cf-edge（Cloudflare Workers）与 server（Rust all-in-one）必须实现同一套端点与 JSON 形状。
> 机读定义：`Chenova-Onexus/api/openapi.yaml`（OpenAPI 3.1）为唯一事实源；本文件为说明性规范。

## 1. 通用约定

- 传输：HTTPS（强制 TLS；自签名服务器使用客户端指纹钉扎，见 MoFo-Remote PLAN.md）；
- 编码：`application/json; charset=utf-8`；
- 路径前缀：`/v0`；
- 认证：注册返回的短期票据（Bearer Token），默认 TTL 600 秒；
- 时间：RFC 3339 UTC 字符串；
- 错误：HTTP 4xx/5xx + 统一错误体（见 §6）。

## 2. POST /v0/register

注册设备，返回票据与服务器观测地址。

请求：

```json
{
  "device_id": "9f2c...",
  "ed25519_pub": "<base64 32B>",
  "name": "辰林的电脑",
  "udp_port": 47833
}
```

响应 `200`：

```json
{
  "ticket": "<opaque>",
  "expires_in": 600,
  "observed_addr": "203.0.113.7:47833",
  "server_time": "2026-11-29T03:00:00Z"
}
```

`name` 可省略；`observed_addr` 为服务器看到的源地址（用于日志与调试，不参与打洞决策）。

## 3. POST /v0/address

查询对端信息与候选地址。

请求：

```json
{ "ticket": "<opaque>", "target_device_id": "a1b2..." }
```

响应 `200`：

```json
{
  "target": {
    "device_id": "a1b2...",
    "ed25519_pub": "<base64 32B>",
    "candidates": ["198.51.100.9:47833"]
  }
}
```

对端未注册返回 `404 DEVICE_NOT_FOUND`。

## 4. POST /v0/candidates

上报本机候选地址（STUN 探测结果）。

请求：

```json
{ "ticket": "<opaque>", "candidates": ["198.51.100.9:47833", "192.168.1.5:47833"] }
```

响应 `200`：`{ "ok": true }`

限制：单设备候选数 ≤ 8；超出返回 `413 TOO_MANY_CANDIDATES`。

## 5. POST /v0/session

会话登记（用于风控统计与对端在线状态）。

请求：

```json
{ "ticket": "<opaque>", "peer_device_id": "a1b2...", "session_id": "uuid" }
```

响应 `200`：`{ "ok": true }`

服务端不得记录会话内容，仅记录设备对与时间。

## 6. 错误体

```json
{ "error": { "code": "TICKET_EXPIRED", "message": "票据已过期" } }
```

错误码表见 `06-errors.md` §3。

## 7. 限频

| 端点 | 限制（每设备） |
|---|---|
| register | 10 次/分钟 |
| address | 30 次/分钟 |
| candidates | 30 次/分钟 |
| session | 30 次/分钟 |

超限返回 `429 RATE_LIMITED`，`Retry-After` 头给出秒数。
