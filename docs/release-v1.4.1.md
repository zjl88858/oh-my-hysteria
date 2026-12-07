# oh-my-hysteria v1.4.1

本版新增五种单端口混淆模式，并改进 ML-DSA 本地 CA 签发工具。从 v1.4.0 升级可沿用现有配置和 CA，无需重新签发证书。默认仍使用 BBR，不开启额外混淆。

## 如何选择新模式

| 场景 | 两端的 `obfs.type` | 变化 |
| --- | --- | --- |
| 丢包时希望握手少等一次重传 | `goanna` | 每个 QUIC 长首部数据报发送两个源片和一个 RaptorQ 修复片，任意两片可恢复。短首部数据报只做 AEGIS-128X2 封装，固定增加 32 字节。 |
| 沿用 Presto 的包长和节奏 | `prestoaegis` 或 `prestoaegiskmac` | 保留标准调度，逐片使用 AEGIS-128X2。前者用 HKDF-SHA256，后者用 KMAC256-KDF 派生密钥和流量参数。 |
| 持续大流量时希望少停顿 | `prestoliteaegis` 或 `prestoliteaegiskmac` | 保留 Lite 调度，派生方式与上行对应。四种 Presto 变体的每片固定封装均为 76 字节，另计填充，不发送修复片。 |

启用新模式前请升级两端，在同名配置段中填写相同密码；分享链接也会携带所选模式。五种模式均使用固定 UDP 端口，正式附件均启用 CGO，无需另装 libaegis。混淆、PQC 密钥交换策略和证书验证可以独立选择。参见[配置示例](../README.md#混淆配置)、[Goanna 的丢包模型和实测边界](goanna.md)及 [Presto 线格式](presto.md#aegis-变体)。

## 一张 ML-DSA 证书覆盖多个名称

```sh
oh-my-hysteria cert mldsa "Edge CA" proxy.example.com 65 --valid-for 90d --ca-valid-for 5y --san "api.example.net,*.edge.example.org" --san "192.0.2.10,2001:db8::10"
```

主域名自动写入 SAN。`--san` 可重复，支持 DNS 名、单层通配符和 IP。`--ca-valid-for` 只影响新建 CA；复用 CA 时，叶证书最晚与原 CA 同时到期。原三参数命令仍有效，默认叶证书 365 天、新 CA 10 年。详见 [ML-DSA 证书](../README.md#ml-dsa-证书)。

## 下载与校验

| 平台 | 附件 |
| --- | --- |
| Windows x64 | `oh-my-hysteria-windows-amd64.exe` |
| Linux x86-64 | `oh-my-hysteria-linux-amd64` |
| Linux ARM64 | `oh-my-hysteria-linux-arm64` |

`SHA256SUMS` 列出三个程序和 `LICENSES.zip` 的 SHA-256。下载全部附件后可在 Linux 运行 `sha256sum -c SHA256SUMS`；Windows 可用 `Get-FileHash -Algorithm SHA256` 对照清单。Linux 程序下载后需赋予执行权限。运行 `version` 应显示 `v1.4.1` 和 `BuildType: release`。再分发请保留许可包。
