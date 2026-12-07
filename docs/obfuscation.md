# 混淆选型与共同说明

混淆位于 UDP 与 QUIC 之间，改变外层报文形态；代理认证和应用数据保护仍由
Hysteria2 / QUIC / TLS 完成。功能状态见 [README](../README.md#混淆配置)。

## 如何选择

| 类型 | 主要作用 | 主要成本 |
| --- | --- | --- |
| Salamander | 数据报混淆 | 固定封装开销 |
| Gecko | Salamander 加握手分片与填充 | 握手阶段增加包数 |
| [Goanna](goanna.md) | AEGIS-128X2 封装，QUIC 长首部数据报使用 2+1 RaptorQ | 长首部每包变三包，短首部每包增加 32 字节；需要 CGO |
| [Blink](blink.md) | 认证封装、填充、可选分片 | 填充和分片开销 |
| [Presto / PrestoKMAC](presto.md) | 密码派生包长、转移和突发节奏；KMAC 版使用 KMAC256-KDF | 填充、分片及短暂发送间隔 |
| [NetFront](netfront.md) | 主端口使用 Presto，两三个副端口按各自节奏承载经验证的小帧 | 额外 UDP 端口、路径验证与小包封装 |
| [PrestoLite / PrestoLiteKMAC](prestolite.md) | 保留 Presto 的包长与分片规则，连续大包少等；KMAC 版使用 KMAC256-KDF | 大流时序混淆较弱；仍有分片与填充开销 |
| [PrestoAegis / PrestoLiteAegis](presto.md#aegis-变体) | AEGIS-128X2 逐片认证，分别使用标准 / Lite 节奏 | 每片 76 字节固定封装，另有填充；需要 CGO |
| [PrestoAegisKMAC / PrestoLiteAegisKMAC](presto.md#aegis-变体) | KMAC256-KDF 派生密钥和流量参数，AEGIS-128X2 逐片认证，分别使用标准 / Lite 节奏 | 固定封装同为 76 字节，另有填充；需要 CGO |
| [NetFrontLite](netfrontlite.md) | Lite 主路配两三个经验证的小包副端口 | 大流停顿减少，仍需额外端口和流量 |
| [Trident](trident.md) | 将认证密文编码为密码派生字节码 | 编码膨胀和分片 |
| [Carakan](carakan.md) | 可调低熵字节谱与纠删修复 | 降熵膨胀及修复冗余 |
| [Servo](servo.md) | 跨数据报装箱、密码派生容量 | 52B/容器、10B/记录及短暂聚合等待 |
| [Tasman](tasman.md) | 短块纠删、预算载波 | 符号零尾、有限修复/cover及tiny例外 |
| [Mariner](mariner.md) | 包内高阶非线性关系、交织 | 25%..31.25%结构冗余及每片封装 |

这些选项互斥，不会叠加。默认不启用额外混淆；选择混淆不改变默认 BBR、已有预设或
Brutal 带宽协商规则。

## 部署要求

- 两端选择相同类型和协议格式，并配置相同混淆密码。Carakan 的目标熵也必须相同。
- 混淆密码与代理登录的 `auth` 独立。Presto、NetFront、PrestoLite、NetFrontLite、Trident、Carakan、Servo、Tasman、Mariner 接受 32..1024 字节，
  建议使用至少 32 个随机字节生成的秘密；例如运行以下命令，将完整输出用作密码：

  ```sh
  python -c "import secrets; print(secrets.token_urlsafe(32))"
  ```

- Blink、Presto、NetFront、PrestoLite、NetFrontLite、Trident、Carakan、Servo、Tasman、Mariner 的新会话准入要求两端时钟差不超过 30 秒，
  且不支持端口跳跃。请保持系统时间同步。NetFront 和 NetFrontLite 使用一组同时开放的固定端口，其余模式使用单一固定端口。
- 这些认证封装将内层 QUIC 限制为 1200 字节并关闭其 PMTU 探测；Presto、NetFront、PrestoLite、NetFrontLite、Trident、
  Carakan、Servo、Tasman、Mariner 的外层 UDP payload 上限为 1232 字节，Blink 按自身配置限制。
- 保持正常 TLS 证书校验。更换协议或密码时同时更新两端；连接失败不会自动改用其他混淆。
- Servo/Tasman使用有限异步发送队列，错误消费和排队上限见协议页；Mariner同步发送。
- 分享链接包含连接凭证，应按密码管理。使用 `share -c client.yaml` 生成链接。

## 安全与观测边界

密码派生的形态不是独立的保密层：同密码服务器可能被关联，共同编码结构、字节谱、
包长和时序也可能形成家族指纹。Trident 的字节码只做编码、不执行；Carakan 的低熵
输出也不等于自然应用协议。

共享密码不是 PAKE，HKDF 不会增强弱口令；形态和认证标签可能辅助离线猜测。
外层没有独立的前向保密握手。接收器先认证再建立会话，限制验签、准入及重组资源，
未知密码报文不触发协议回复；重放状态不跨进程重启持久化。

分片增加包数，未收齐的数据报需要等待修复或 QUIC 重传。Carakan 的修复能力由冗余
片数决定；额外冗余也占用带宽。应结合线路容量和丢包情况选择，而非只追求更低目标熵。

## 如何阅读验证结果

各协议页只列当前实现的结果与复现入口。短连接、回环实验和微基准分别验证不同问题，
不作为长期吞吐排名。公网测试的构建类型、负载与样本量单独注明。

封装倍率为外层UDP payload / 已接受内层payload，QUIC再次提交的重传也算输入；
它不等于应用唯一有效字节的倍率。IP头成本和公网IPv4累计字节另报，不能直接混用。

[NetFront 公网应用验收](network-test-netfront-2026-11-20.md)考察网页、文件和 DNS 能否通过代理；
[标准与 Lite 的文件对照](network-test-lite-2026-11-20.md)考察同密码下的本机吞吐。两类结果不能互相替代。
