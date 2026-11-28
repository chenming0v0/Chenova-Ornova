# Chenova-Ornova · 辰转星协议

> 自研 P2P 协议：STUN / UDP 打洞、可控密钥分配、端到端加密隧道。
> [辰夕易达](https://github.com/chenming0v0/Chenova-Oreach)（客户端/被控端）与 [辰·枢纽](https://github.com/chenming0v0/Chenova-Onexus)（后端）共同依赖的地基。

本仓库是 [MoFo-Remote](https://github.com/chenming0v0/MoFo-Remote) 大仓库的子项目。

## 组成

```
spec/    # 协议文档：报文格式、握手流程、密钥分配、版本化
impl/    # Rust 参考实现（lib crate）
```

## 编译目标

- `x86_64-pc-windows-msvc`（Windows）
- `aarch64-linux-android`（Android）

## 状态

规范起草中。当前待定：报文格式与版本化、密钥分配粒度（按设备 / 按会话）。

## 许可

AGPL-3.0。不接受外部 PR；不接受捐赠与赞助；本项目不会被收购。
