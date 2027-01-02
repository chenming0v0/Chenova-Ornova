# 公开 PKCS#8 fixture

`legacy-ed25519.pem` 使用32个 `0x07` 的固定公开种子，由成熟 cryptography 库导出标准 Ed25519 PKCS#8 v1。仅用于验证旧导入格式、导出后身份稳定与真实 mTLS 连接；禁止用作产品身份。测试同时覆盖旧 dalek 导出的 PKCS#8 形式，不自行拼装 ASN.1。
