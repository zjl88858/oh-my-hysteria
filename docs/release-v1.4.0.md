# oh-my-hysteria v1.4.0

v1.4.0 使用 Go 1.27.4，新增混合后量子密钥交换策略、ML-DSA 服务端身份认证和两种 KMAC 混淆模式。从 v1.3.1 升级可沿用现有配置；默认仍使用 BBR，不开启额外混淆。

| 需要什么 | 如何开启 |
| --- | --- |
| 只接受混合后量子密钥交换 | 客户端或服务端设置 `quic.requirePQC: true`。可协商 `X25519MLKEM768` 或 `SecP384r1MLKEM1024`；也可用 `quic.pqcGroup` 固定其中一组。没有共同组时连接失败。 |
| 用自己的 CA 验证服务端身份 | 在签发机运行 `oh-my-hysteria cert mldsa "My CA" proxy.example.com 65`。服务端使用输出的证书和私钥；客户端通过可信渠道复制 `tls.mldsaCA` 和 `tls.sni`，即可验证证书链和域名，无须安装系统根证书。 |
| 使用 KMAC256-KDF 派生混淆密钥 | 两端同时选择 `prestokmac` 或 `prestolitekmac`，并在同名配置段填写相同的随机密码。两者分别保留 Presto 和 PrestoLite 的封包及调度；新旧模式不混用，也不自动回退。 |

密钥交换和身份签名可以独立或同时启用。已有 CA 文件时，客户端也可使用 `tls.ca` 配合 `tls.requireMLDSA: true` 强制验证 ML-DSA 服务端公钥。签发命令支持 `44`、`65`、`87`：同名 CA 复用原密钥，后续选择的参数集只决定新服务端密钥。续签后客户端可继续使用原来的 CA 信任值。

分享链接会携带所选策略。与本地固定组或 CA 冲突时，客户端会指出冲突字段。含完整 ML-DSA 根证书的链接请使用文本分享。部署示例见 [README](../README.md)，派生规则见 [Presto 协议说明](presto.md#编译与采样)。

## 下载与校验

| 平台 | 附件 |
| --- | --- |
| Windows x64 | `oh-my-hysteria-windows-amd64.exe` |
| Linux x86-64 | `oh-my-hysteria-linux-amd64` |
| Linux ARM64 | `oh-my-hysteria-linux-arm64` |

`SHA256SUMS` 包含三个程序及 `LICENSES.zip` 的 SHA-256 摘要。下载全部附件后，可在 Linux 运行 `sha256sum -c SHA256SUMS`；Windows 可用 `Get-FileHash -Algorithm SHA256` 对照所下载的文件。Linux 程序首次运行前需赋予执行权限。`version` 应显示 `Version: v1.4.0` 和 `BuildType: release`。再分发时请保留许可包。

## 致谢

感谢 **Amazon Ergo** 和 **GPT Daybreak Blue** 参与本次发布前的代码审查。
