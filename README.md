# vault-crypto

宁夏腾云科技有限公司开源的 **零外部依赖浏览器 / 桌面端 WebCrypto 安全加密与密码学工具套件**。

## 核心模块

- **`keyring`**：本地零服务器密钥环（Personal / Team VaultKey）、记录级 `AES-256-GCM` AAD 绑定加解密与 ECDH 密钥协商封装。
- **`crypto`**：基于 Web Crypto API（`AES-256-GCM` + `PBKDF2-SHA256`）的本地秘密加密与 PIN 哈希校验。
- **`totp`**：纯 WebCrypto 实现的 RFC 6238 TOTP 动态口令生成器（支持 Base32 与 `otpauth://` URI）。
- **`passwordGenerator`**：基于 `crypto.getRandomValues` 的安全随机密码生成器。
- **`secureClipboard`**：敏感凭据剪贴板写入与 30 秒自动安全清理。
- **`backupEnvelope`**：基于 `PBKDF2-SHA256`（210,000 次迭代）+ `AES-256-GCM` 的离线加密备份信封。
- **`animatedQr`**：面向气隙（Air-Gapped）传输的 Gzip 压缩 + 多帧动态二维码分片编解码器。

## 快速开始

```bash
npm install
npm run build
npm test
```

## 开源协议

本项目基于 [Apache License 2.0](LICENSE) 协议开源。
