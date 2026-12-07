# 构建与验证历史

当前 Release 的功能、平台和校验方式见 [OMHY v1.4.0 发布说明](docs/release-v1.4.0.md)。历史版本中，NetFront 的公网代理验收与分发构建分别记在文末。v1.1.0 发布准备历史见
[v1.1.0 发布说明](docs/release-v1.1.0.md)。本文按时间保留开发、失败及
验证记录，旧版本号和“本轮未执行”的表述均属于对应阶段，不是当前功能说明。
v1.3.0 之后的两个独立开发模式见 [PrestoLite / NetFrontLite 吞吐与互通实测](docs/network-test-lite-2026-11-20.md)。
历史第一阶段的 99.1% 只属于 sampler，不是完整控制器覆盖率。

## 初始构建（2026-10-28）

日期：2026-10-28。平台：Windows amd64；实际 Go 工具链：go1.26.0。
上游基线：`HyNetworks/hysteria` master，
`fb25dc852ebbc70658e67889f411887a82b7c281`。

## 编译与命令行验证

以下 release 产物均已成功编译，保存在 `build/`：

- `oh-my-hysteria-windows-amd64.exe`
- `oh-my-hysteria-linux-amd64`
- `oh-my-hysteria-linux-arm64`

执行的构建命令：

```powershell
$env:GOPROXY = "https://proxy.golang.org,direct"
$env:OH_MY_HYSTERIA_PLATFORMS = "windows/amd64,linux/amd64,linux/arm64"
python hyperbole.py build -r
```

Windows 产物的 `version`、`--help`、`check-update` 均正常退出；输出名称为
`oh-my-hysteria`，版本为 `v1.0.0`，构建类型为 `release`。Linux 仅验证交叉
编译，未在 Linux 上运行。容器配置已调整，但本机没有 Docker，未验证镜像构建。

## 测试

- Python 构建工具测试：9/9 通过。
- 新增 Go Fork 标识、版本、环境变量兼容及更新状态测试：通过。
- `core` 全量测试：通过。
- `extras` 全量测试：重试通过。
- `app/cmd` 全量测试：通过，包括 ECH 客户端 / 服务端集成测试。
- 第一次执行三个模块全量测试时，4 个未修改的上游测试失败：
  - `extras/auth/TestHTTPAuthenticator`：认证结果不符合预期。测试仅固定等待
    1 秒启动 Python 服务；单独重试及整个 `extras` 模块重试均通过，初次失败
    原因未进一步确认。
  - `app/internal/utils/TestCertificateLoaderFullChain`
  - `app/internal/utils/TestCertificateLoaderNoSAN`
  - `app/internal/utils/TestCertificateLoaderReplaceCertificate`
- 上述 3 个证书测试的 Python TLS 客户端报 `WinError 10049`（地址无效）；
  测试使用固定地址 `127.82.39.147:12947`。未为使测试通过而跳过或修改这些用例。
- 修改过的 Go 文件均通过 `gofmt` 检查；`git diff --check` 通过。
- 上游 MIT 原文已与 Git 中的原文件逐字比较（忽略换行格式），完整保留。

因此，**编译成功不等于全部上游测试通过**。Linux 专属及需权限的测试也不在
本次 Windows 验证的覆盖范围内。

## 环境限制

本机原有 `goproxy.cn` 下载依赖连接失败；仅对子进程临时使用官方 Go 代理，
没有写入全局 Go 配置。尝试额外运行 `gofumpt` 时，工具下载受 checksum 服务
连接失败阻断，未完成该项；已完成标准 `gofmt` 检查。CI 保留 `gofumpt` 检查。

## MIT-0 与仓库路径迁移后的复验

- Fork 新增代码及修改已采用 MIT-0；上游 MIT 原文仍完整保留，构建目录中的
  两份许可文件与当前源码一致。
- 三个模块、内部导入、Mock 生成配置和构建脚本的链接器路径已迁移至
  `github.com/zjl88858/oh-my-hysteria`，保留模块的 `/v2` API 主版本后缀。
- 使用 `GOPROXY=off` 和本机已有依赖缓存重新构建，上述三个平台全部成功。
  构建没有下载未公开的 Fork 模块；`go list -m` 确认三个模块均引用本地目录。
- Windows `version` 命令通过，仍为 `v1.0.0` / `release`；二进制内的主模块
  信息已变为 `github.com/zjl88858/oh-my-hysteria/app/v2`。
- Python 构建工具测试现为 10/10 通过，包括新增模块路径检查；修改过的 Go
  文件通过 `gofmt` 检查。
- 迁移后重新执行了三个 Go 模块的全量测试：`core`、`extras` 和 `app/cmd`
  均通过；仍只有前述 3 个证书加载测试因 Windows `WinError 10049` 失败，
  未出现新的失败用例。
- 本地 `origin` 已指向新仓库，`upstream` 继续指向 Hysteria；未创建远程仓库，
  未执行 fetch、push 或发布操作。

## CUBIC / HyStart++ 增强验证

新增实现和研究说明见 [docs/congestion.md](docs/congestion.md)。验证环境仍为
Windows amd64 / Go 1.26.0，没有修改 quic-go 模块缓存。

- 最终源码重新构建 Windows amd64、Linux amd64、Linux arm64 release 产物
  均成功；Windows 版本命令通过，产物已更新至 `build/`。

- `go test -count=1 -timeout=5m ./core/...`：通过，包括新控制器、配置校验
  和原有核心回归测试。
- `go test ./app/cmd`：通过，覆盖客户端 / 服务端 YAML、默认值、CUBIC、
  Reno + HyStart++、legacy 回退和不支持的配置组合。
- `TestConfiguredCongestionTransfer`：5 个配置组合的真实 QUIC TCP / UDP
  回环测试连续运行 3 次通过；最后的小修正后再次运行也通过。
- `go test -count=1 -cover ./core/internal/congestion/cubic`：通过，新增包
  语句覆盖率 **93.7%**。覆盖 CSS 增长、5 round 退出、抖动回退、ACK 批次
  采样、重排 ACK、丢包 / ECN / 超时、PMTU、pacing 和 CUBIC 增长。
- `go vet ./core/... ./app/cmd`：通过；最后修改后相关包再次检查通过。
- Python 构建工具测试：10/10 通过。
- 全量三个模块测试仍不全绿：原有 HTTP 认证测试再次出现偶发失败，单独重试
  通过；3 个证书加载测试仍因 `WinError 10049` 失败。没有改动或跳过这些用例。
- 本机 `go test -race ./core/internal/congestion/...` 的测试程序在启动时
  统一报 `0xc0000139`，原有 BBR / Brutal 也同样失败，因此未完成 race 验证。
  已为 Linux CI 添加拥塞控制器 race 检查步骤，但本次未运行远程 CI。
- 扩大覆盖率统计到所有拥塞包时，无测试文件的 `common` 包触发工具链
  `no such tool "covdata"`；单独的新 CUBIC 包覆盖率统计正常完成。

上述为功能正确性与构建验证，不是受控瓶颈网络的吞吐 / 公平性性能评测。

## 专用 Linux VPS 复验（2026-10-29，北京时间）

Ubuntu 24.04.4 / Linux 6.8 / amd64，1 vCPU、约 2 GiB 内存；独立安装并校验
官方 Go 1.26.0 Linux 工具链。以下命令在上传的当前源码工作区执行，均通过：

```sh
go test -p 1 -count=1 -race -timeout=5m ./core/internal/congestion/...
go test -p 1 -count=1 -race -timeout=5m ./extras/obfs
go test -p 1 -count=1 -timeout=5m ./app/internal/utils
go test -p 1 -count=1 -timeout=5m ./app/cmd -run 'Test.*(Congestion|SlowStart|Config|Version|Root)'
```

首次证书回归因 VPS 没有 `python` 命令失败；安装 `python-is-python3` 后通过，
没有改动测试断言。此前 Windows 上的三个证书加载失败用例在 Linux 均通过。
Linux race 检查覆盖新增控制器及原有 BBR / Brutal、混淆包；不等于整个项目
或真实公网进程均已通过 race 检查。

公网进程严格使用 `oh-my-hysteria-windows-amd64.exe`，两端启用 Gecko，
使用域名签发的 Let's Encrypt 证书并正常校验，没有开启 `tls.insecure`。
测速均未填写 `bandwidth`，认证结果 `tx: 0`，服务端
`ignoreClientBandwidth: true`，避免误测 Brutal。

原始复验日志保存在本机 `build/vps-test/linux/`。网络实验工具和局限见
[tests/network/README.md](tests/network/README.md)；公网失败样本与最终网络
结果应单独记录，不能由这些单元 / race 测试推断性能或生产稳定性。

首轮受控网络与公网实测结果见
[docs/network-test-2026-10-29.md](docs/network-test-2026-10-29.md)。
受控 45/45 双向传输通过；公网 1 MiB 对照完成 12/15，保留初始化失败及超时，
没有把短测成功改写为长传输稳定。五种配置的真实 TCP echo SHA256 均通过，
小样本 UDP echo 匹配 18/20。本轮只新增测试工具 / 报告，未改动拥塞控制器。

## CUBIC / HyStart++ 正确性复核

按用户确认的验收口径，公网吞吐低于 BBR 不作为实现缺陷，不继续以追平 BBR
为目标排查或调参。对照固定版本 quic-go 的 CUBIC / legacy 实现、RFC 9406
及实际 ACK 批次调用顺序复核，本轮未发现新增控制器中需要修复的功能错误。
已知的公开接口 / 路径迁移限制仍见 `docs/congestion.md`。

补充两个确定性回归测试：

- 普通慢启动和 CSS 按新确认字节增长，拆分 ACK 不会额外膨胀窗口，CSS 分数
  字节不丢失。
- 两种报文大小下的 CUBIC / Reno 连续丢包退避不突破两个报文的窗口下限，
  恢复边界内的 ACK 不造成额外增长。

`go test -count=1 ./core/internal/congestion/...`、该范围的 `go vet` 和
`git diff --check` 均通过；CUBIC 包覆盖率仍为 93.7%。此次只补测试和验证说明，
没有改算法、重新测速或启动 VPS 服务；新增测试没有另行在 Linux 上跑 race，
此前 Linux race 结果对应未改动的生产实现。

## BBRv3 第一阶段：独立采样基础（2026-10-29）

已新增 `core/internal/congestion/bbr3/`，包含独立 delivery-rate 采样器、
确定性报文轨迹和 fuzz 测试。目标固定为 `draft-ietf-ccwg-bbr-06`；契约及尚未
完成的接口 / 状态机见 [docs/bbrv3-implementation.md](docs/bbrv3-implementation.md)。
**该阶段当时没有可安装控制器，也不能配置 `type: bbr3`**；没有修改旧 BBR sampler、
其他控制器、带宽协商、默认值或 Go 依赖，尚无 BBRv3 真实传输 / 性能结果。

采样层验证重点：发送后在途字节不重复加包、ACK 批次顺序不影响结果、重复
通知幂等、ACK 压缩限幅、空闲时钟重置、明确 app-limited 水位、普通与 PMTU
探测损失分账、迟到 ACK 与历史 loss、显式 discard / 退休、有限历史容量、
未知发送快照、零 / 负单调时钟原点、时间差和字节速率溢出，以及无效事件的
原子拒绝。迟到一个包的 ACK 不被当作整个恢复事件的 undo。

验证结果：

- Windows 拥塞包全部单元测试、相关客户端 / 服务端配置回归、`go vet` 通过。
- 新包语句覆盖率：Windows / Linux 均为 **99.1%**，不代表 BBRv3 整体覆盖率。
- 两项 Windows fuzz 各 15 秒通过；最终源码在 Linux 再各跑 20 秒通过。
- Linux `go test -p 1 -race -count=1 -timeout=5m ./core/internal/congestion/...`
  通过，包括新增采样包和本地 CUBIC 的新回归测试。
- Linux `go vet -p 1 ./core/internal/congestion/...` 通过。
- Python 构建 / 网络工具单元测试：17/17 通过；文档本地链接、`git diff --check`
  通过。CI 新增两项各 10 秒的有界 fuzz，未运行远程 GitHub CI。

最终 Linux 测试使用独立源码目录
`/opt/omhy-test/bbr3-stage1-20261029-final/`，不覆盖既有实测二进制或私有配置。
上传源码归档 SHA256：

```text
f115d0b418e45530c43e8640ade7642c33ff72615992b8b77df7fdbb67f9bc4e
```

原始测试日志、覆盖率和对应 Go 源码快照已收回本机 `build/bbr3-stage1/`。
最后测试的四个 BBRv3 Go 源文件均与当前工作区逐字节一致。VPS 只运行了单元、
race、fuzz 和 vet，没有启动公网 QUIC 测速服务，也没有将测试程序对外开放。

## 实验性 BBRv3 控制器与传输接入（2026-10-29）

本轮完成 `congestion.type: bbr3`、独立模型 / 状态机 / pacer、rich QUIC 事件、
生命周期、诊断快照、配置、Gecko 集成及 CI。旧 `bbr` 仍为默认，不以 BBRv3
替换旧控制器，不改变 Brutal 协商优先级。规范映射与实验限制见
[docs/bbrv3-implementation.md](docs/bbrv3-implementation.md)。

### 当前 Windows 验证

- 最终 `core`、`extras`、`app/cmd`、本地 QUIC 根包和 ackhandler 回归通过；
  核心真实 QUIC 矩阵包含新增 BBRv3 两个配置和全部旧配置。
- `TestGeckoBBR3AndBBRFallbackTransfer` 通过：两种控制器均使用 Gecko 和受信任
  TLS，随机 1 MiB TCP echo SHA256 及 32 次 UDP 回环，不用裸 QUIC 代替 Gecko。
- 完整 `bbr3` 包单元语句覆盖率 **96.0%**，包括 sampler / sender / pacer，
  不拿早期 sampler 的 99.1% 混充。原始 coverage 位于
  `build/bbr3-controller/coverage-windows.out`。
- 激活已有 `.venv/Scripts` 后，三应用模块全量测试仅剩原来的三个证书测试
  `WinError 10049`；其他包通过。第一次未激活 venv 的测试另有 requests / socks /
  cryptography / Flask 缺失，纠正测试环境后不再出现，未跳过测试断言。
- 全应用模块及本地 QUIC 的 vet 通过。修正了两个已有 sniff 测试的未命名外包
  PortRange 字面量，仅显式填写 Start / End，不改变生产行为。
- Python 工具单元测试 17/17、gofumpt v0.9.1 / gofmt 格式检查通过；CI 已固定
  相同 formatter 版本。`git diff --check` 通过（Git 提示 LF / CRLF 转换）。
- 本机 race 的既有启动问题仍不靠跳过掩盖；正式 race 验证在 Linux 执行。

### 最终 release 产物

`build/` 中 Windows amd64、Linux amd64、Linux arm64 均重新构建，应用版本仍为
`v1.0.0`，`release`；CommitHash 显式标注上游基线 `-dirty`，没有把未提交工作
伪装为上游原提交。Libraries 标注 `quic-go=...+omhy-advanced1`。
Windows 的 `version`、`--help`、`check-update` 均通过。产物 SHA256 / 大小、
对应 Go / module / 构建源码一致性及源码归档哈希见
`build/bbr3-controller/artifacts.json`，许可副本一并放在 `build/`。
Linux arm64 仅交叉编译，不声称已在 arm64 运行；Docker 未实建。

完整回归的源码归档包含 `third_party/quic-go/`，共 704 个 Go / go.mod / 构建
脚本文件。回归时逐字节一致；之后仅补两个 Linux 防火墙测试字面量的字段名，
生产实现未再改变。回归归档 SHA256（另有补丁及最终源码哈希归档）：

```text
e3ee82ee099c822e16ef649d9cb3e9dacf1455d85eddc47e96f974cf2fd9537d
```

本轮未 commit、push、打标签或公开发布，也未运行远程 GitHub CI。

### Linux 完整控制器验证

最终隔离目录 `/opt/omhy-test/bbr3-controller-20261029-final/`：

- 三个应用模块 `core` / `extras` / `app` 的完整默认测试通过，包括此前 Windows
  失败的三个证书测试。首次缺少 Flask / PySocks，补齐测试依赖后通过，未跳过断言。
- 本地 QUIC 根包、全部 `internal/...`、`http3` 测试通过，覆盖原有发送器路径。
- 全拥塞包 Linux race 通过；AdvancedContext / SamplingIdle / GeckoBBR3 集成
  的额外 race 通过。不是整个项目全部包均经过 race 的声明。
- 完整 bbr3 包覆盖率 **96.0%**。三项 fuzz：Sender 30 秒、sampler lifecycle 20 秒、
  速率算术 20 秒均通过，分别执行约 12965 / 13795 / 283601 个 fuzz 输入；有限
  时间结果不是形式证明。种子及临时覆盖语料可能来自此前运行的 Go fuzz 缓存。
- 诊断中发现原有 Linux 防火墙测试也有外包 PortRange 未命名字面量的 vet 告警；
  与 sniff 测试一样仅显式填写 Start / End，生产代码不变。补丁后重新执行相关
  防火墙测试和全模块 / 本地 QUIC vet；原始失败日志与补验日志分别保留。

原始日志 / coverage 位于 `build/bbr3-controller/linux/`；`results.json` 记录初次
完整回归（包括当时 vet 告警），最终补验见 `followup.json`，没有抹掉失败记录。
本地 QUIC 许可与模块缓存原文完全一致，差异清单见 `quic-fork-audit.json`；其中
8 个额外文件只是 Go 1.26 gofmt 规范化，没有算法或协议修改。

最终补验 `firewall-final` / `vet-final` 均为 0。测试专用补丁 SHA256 为
`acabc72fdf0574b1f1d4cbe565c60389c917cd83d0798dbee86d12b34592b204`；
`build/bbr3-controller/source.tar.gz` 是纳入该补丁后的最终 Go 源码归档：
`c4a7bea5e86d052a600556962921e7e7b4fd9363fa412675295c7b3dffaca19b`。
此前完整回归归档另保留为 `source-validated.tar.gz`，生产实现及 release 二进制未变。

### 新控制器网络与回退验证

最终 release 二进制、两端 Gecko / 证书校验：

- 受控 RTT 200ms / 10 Mbit/s、浅 / 深队列 / 0.1% 丢包，BBRv3 与 BBR 各三轮，
  每方向 4 MiB：**18/18 次双向传输完成**。
- 严格使用 `oh-my-hysteria-windows-amd64.exe` 的公网三轮、每方向 1 MiB：
  **6/6 次双向传输完成**。BBRv3 下载 / 上传中位 6.98 / 5.52 Mbit/s，BBR 对照
  6.24 / 5.45；不据此作算法排名。
- 两种控制器的 512 KiB TCP echo SHA256 均匹配，公网 UDP 合计 **24/24** 匹配。
- 受控日志实际出现全部七个 BBRv3 状态及 ProbeRTT，采样错误计数为零；公网短
  连接只观察到 Startup，不夸大为公网稳态 / 长期验证。
- 所有测试进程停止，VPS 和证据保留，没有持续测速负载或裸 QUIC 回退。

完整条件、范围与原始证据路径见
[本轮 BBRv3 网络报告](docs/network-test-bbr3-2026-10-29.md)。

## BBRv3 三档 profiles（2026-10-29，后续实验）

新增独立的 `conservative` / `standard` / `aggressive` BBRv3 预设。旧 BBR 的
profiles、默认算法和 Brutal 协商不变；BBRv3 standard 保持之前参数。设计及
全部数值见 [docs/bbrv3-profiles.md](docs/bbrv3-profiles.md)，不是草案的额外默认
档位，也没有因为旧 BBR 做过定制就忽略新控制器的计账 / 生命周期约束。

### 构建与功能验证

- Windows amd64、Linux amd64 / arm64 release 重新构建。产物仍位于 `build/`，
  当前 SHA256 / 大小见 `build/bbr3-profiles/artifacts.json`。上一阶段二进制另存
  `build/bbr3-controller/binaries/`，避免混淆历史证据。
- 新增 profile 解析、基线参数保真、实际 pacing / cwnd、headroom、探测调度、
  路径 / 错误恢复保持、CE / loss / ProbeRTT 不变量及两端配置测试。
- Gecko + 受信任 TLS 的三档 BBRv3 及旧 BBR 回退集成均通过：每档 1 MiB 随机
  TCP echo SHA256、32 次 UDP 回环。Sender fuzz 包含三档与重置，不只测试 standard。
- Windows `core` / `extras` / `app/cmd` 完整测试、相关模块 vet 通过；Linux 三个
  应用模块完整默认测试及本地 QUIC 根包 / internal / HTTP3 回归通过。
- Linux 全拥塞包 race、三档 Gecko 集成 race、全模块 / 本地 QUIC vet 通过。
  Sender/profile fuzz 30 秒、约 29069 次输入通过；现有 Go fuzz 缓存参与种子收集。
- 完整 bbr3 包在 Windows / Linux 的语句覆盖率均为 **96.1%**；Python 单元
  **21/21**，包含新增预算计数测试；gofumpt / gofmt 检查通过。

最终 Go / go.mod / 构建脚本共 **706 个文件**与上传快照逐字节一致，源码归档
`build/bbr3-profiles/source.tar.gz` 的 SHA256：

```text
f9f0c180dfb0669f78c27ff0439355b7449b46fb8fd307d6ece1b8831f1ef58d
```

Linux 原始结果位于 `build/bbr3-profiles/linux/`；VPS 隔离工作区为
`/opt/omhy-test/bbr3-profiles-20261029/`。没有改动模块缓存，未 commit / push / 发布。

### 不消耗 LTE 的受控测试

两端 Gecko，三档各在五场景运行两次，每方向 4 MiB：**30/30 次双向传输完成**。
总计 240 MiB 应用负载全部在 VPS 命名空间内部，不经过公网 / LTE。
五场景包括原有 200ms / 10 Mbit/s 浅 / 深队列 / 0.1% loss，以及新增
80ms / 20 Mbit/s / 1% loss、350ms / 5 Mbit/s / 1% loss。

三档均实际观察到全部七个状态，`SamplingErrors` 最大值均为 0。模型快照及
吞吐范围见 `controlled-models.json`、`controlled-summary.json`。aggressive 并非
在每个场景 / 方向都更快；保留预先声明的参数，不为迎合一次结果继续放宽 loss。

### LTE 出口小流量对照

仅限制中国电信 LTE 出口的流量：源码 / 24 MB Linux 二进制上传、SSH、日志
回收和本地构建仍使用普通宽带；没有为了省非 LTE 流量而减少验证。

- 公网客户端严格为 `oh-my-hysteria-windows-amd64.exe`，两端 Gecko、正常 TLS
  证书链与 SNI 校验；每档两次、每方向 256 KiB，**6/6 双向完成**。
- 顺序为 conservative / standard / aggressive，再反向执行；没有自动重试，
  未启动额外的大文件 / 长连接测速。所有公网快照的 profile 正确、采样错误为零，
  只观察到 Startup，不能代表稳态排名。
- 完成的应用负载合计 **3,145,728 字节（3 MiB）**。
- VPS 公网 eth0 上按测试 UDP 端口观测到 **4,031,132 IPv4 IP 字节（3.84 MiB）**，
  包括可见握手 / ACK / 重传开销，抓包丢弃为 0，未触及 6 MiB 观测预算。
  不保存报文内容；该值不等于运营商账单，也看不到到达 VPS 前丢失的上行数据、
  漫游隧道和链路层开销。
- 单次短连接不能可靠区分三档性能；例如 conservative / standard 下载中位
  2.845 / 2.840 Mbit/s，aggressive 2.675；上传分别 2.090 / 2.230 / 2.265。
  不据此重新选择默认值或宣称 aggressive 胜出。

原始日志和 `budget.json` 在 `build/bbr3-profiles/public/`；统计见
`public-summary.json` / `public-models.json`。配置、参数表及测试边界见
[profiles 说明](docs/bbrv3-profiles.md)。

## 实验性 COPA（2026-10-29）

### 研究与适配

- 基于 NSDI 2018 作者修订论文 §2.1–2.2，并固定 TQUIC Rust 参考到
  `d648bbe8cdd34d559cb542f1c83284432de67c0b`。完整参数和区别见
  [docs/copa.md](docs/copa.md)；新增 `congestion.type: copa`，不改变默认 BBR /
  Brutal 选择、不替换其他控制器。
- δ=0.04 沿用 TQUIC（论文 0.5），standing RTT 按论文使用 srtt/2；独立包
  历史、pacer、Startup / steady / velocity、每轮高 loss guard 及 Classic CE。
  没有宣称完成论文的 buffer-filler 检测或完整 TCP-competitive 模式。
- TQUIC 适配部分保留 Apache-2.0 版权；完整上游 `LICENSE` 字节不变，构建及
  Docker 分发新增 `LICENSE-tquic.txt`。原创 Go 适配、滤波器、pacer、测试 MIT-0。
- 审查时纠正了 socket receive timestamp 与 send 回调可交错的适配问题：不能
  因收到的时间早于刚处理的 send 而丢弃 ACK 记账。最终模型时钟取单调最大值，
  独立过滤真正过时的 RTT，新增交错时间回归测试。修正前源码 / 二进制保留在
  `build/copa/initial/`，不混作最终产物证据。
- 初版虽然受控 **30/30** 双向完成，但 COPA 快照的 `StateErrors` 最大值为
  **10**，证实时间戳拒绝策略不适合真实 QUIC；不能只凭传输完成就判定适配正确。
  初版完整 Linux / fuzz / 网络证据保留在 `build/copa/initial/linux/`，修改范围见
  `build/copa/revision.json`。该修正没有重设 δ、增益或按测速结果调参。

### 最终本地验证及构建

- Windows `core` / `extras` / `app/cmd` 完整默认测试、vet、格式 / diff 检查、
  Python **21/21** 通过。COPA 包语句覆盖率 **99.6%**。
- 新增公式、延迟增减、Startup 退出、velocity / 小数增量、每轮增长、10 秒 /
  standing 滤波器过期和容量、ACK 去重、app-limited、PMTU、loss-only、CE、
  退休、路径重置、时间交错、并发 Snapshot 及有界事件 fuzz 测试。
- Gecko + 受信任 TLS 的 COPA 集成完成 1 MiB 随机 TCP echo SHA256 和 32 次
  UDP 回环；旧 BBR / BBRv3 的 Gecko 回退回归也保留。均不消耗 LTE。
- Windows amd64、Linux amd64 / arm64 release 已重建，arm64 仅交叉编译。
  当前 `build/` 是 COPA 产物；上一阶段 profiles 二进制存入
  `build/bbr3-profiles/binaries/`。最终产物 / 许可哈希见 `build/copa/artifacts.json`。
- 最终上传归档与工作区 **713 个 Go / go.mod / 构建脚本文件**逐字节匹配。
  源码归档 `build/copa/source.tar.gz` SHA256：

```text
0071f6d7101b6c41f6fb8256d39bb5e55be617e914c930e6d1392a40075aadc1
```

版本仍为 `v1.0.0`，保留基线 `fb25dc...-dirty` 元数据；没有 commit / push /
打标签 / 远程 GitHub CI / 正式发布，也没有把实验性实现宣称为规范认证。

### 最终 Linux / 隔离网络验证

- Linux 三应用模块、本地 QUIC 根包 / internal / HTTP3、全拥塞包 race、
  COPA + BBRv3 Gecko race、全模块 vet 全部通过。
- 最终 COPA fuzz 30 秒、**376609 次执行**通过；包语句覆盖率 **99.6%**。
- 五场景 × COPA / BBRv3 standard / 旧 BBR standard × 两次，各方向 4 MiB：
  **30/30 双向完成**，240 MiB 应用负载全部在 VPS 内部，不经过 LTE。
- COPA 实际出现 Startup / Steady 和窗口下降，δ 观测到 0.04..0.5；
  `StateErrors` 最大值从初版 10 降为最终 **0**。`UnknownACKs` 最大 3，未知
  包不会增长窗口；不把合法的安装前 / 退休后未知 ACK 隐藏成“零错误”。
- BBRv3 实际出现七状态、采样错误为零；默认旧 BBR 与 Brutal 选择不变。
- 同时查看吞吐和负载 ICMP RTT：COPA 在本次深队列场景 RTT 更低，但 350ms
  场景 RTT 高于 BBRv3；不宣称 COPA 全面更快、更公平或全局最优。

最终 Linux 原始日志在 `build/copa/linux/`；`controlled-summary.json` 记录
应用吞吐及由逐包 ICMP 输出计算的 RTT 均值（含 Startup / 空闲间隙）。完整表格、
测量定义和局限见 [COPA 网络报告](docs/network-test-copa-2026-10-29.md)。

### COPA LTE 冒烟与清理

- 指定名称 Windows 客户端，Gecko-only、正常 TLS / SNI 验证，两个连接每方向
  256 KiB，**2/2 双向完成**；没有失败重试、裸 QUIC 回退或额外长测速。
- 本轮应用负载 **1,048,576 字节（1 MiB）**。VPS eth0 累计观测
  **1,287,758 IPv4 IP 字节（约 1.23 MiB）**，1376 包，capture drops 为 0，
  低于 3 MiB 观测预算；不落盘包内容。不是运营商账单，仍不含漫游隧道 /
  链路层开销和到达 VPS 前已丢失的上行包。
- 公网快照只有 Startup，状态错误为零，未知 ACK 最大 2。下载两次
  3.46 / 5.48 Mbit/s、上传均 2.39；没有同期 BBR 对照，不能与历史不同时间
  结果直接比较，也不能据此宣称 COPA 稳态更快。
- `build/copa/public/` 保存原始日志与预算，汇总在 `public-summary.json` /
  `public-models.json`；`cleanup.json` 已验证 UDP443 无监听、无命名空间，
  最终部署 SHA256 与本地产物一致。测试进程停止，VPS 保留至正式发布。

`build/copa/source.tar.gz` 保持为实际上传验证的快照（与 Linux 结果的 SHA256
对应）。测试结束后补全的网络报告及说明另随 `build/copa/source-final.tar.gz`
归档；二者全部 Go / go.mod / 构建脚本一致，最终归档哈希见 `artifacts.json`。
本地临时 SSH 凭证和 COPA 私有客户端配置在收尾时删除，不进入上述归档。

## 更实验性的 Geodesic（2026-10-29）

### 固定来源与适配

- KCC `c8bead4638c9257c98760c386a0a5cf4fe2e3d20` 与 UCP
  `927cb83bb509f293a44bd26be52edd34dae09863`，已核对 GitHub blob SHA1 和本地
  SHA256。KCC 选择其根许可明确提供的 BSD 两条款选项，UCP 保留 MIT；两个
  完整许可原样分发。原有各控制器、默认 BBR / Brutal 优先级和 /v2 模块不变。
- 新增 `type: geodesic`，使用较新 KCC 修正后的 round 级 G2 / G3、已确认
  min RTT 的 BDP、短路径锁释放和 ProbeBW_UP 的2 RTT超时；不复刻较早 UCP
  的每 ACK 路径确认、字节 / segment 错位和恢复条件自满足问题。
- 连接本地采样 / pacing 是本项目独立 BBRv3 基础设施的副本，旧 BBR sampler
  和既有 BBRv3 包未改动。没有加载内核模块、迁入 UCP/FEC 或全局 KF，也没有
  为通过测试而改写源仓库参数成“最优档位”。
- 初期单元测试发现纯 loss 事件不应把 conservation 窗口直接压到4包；另对
  极值 BDP 先限幅，避免分段取整后溢出。修正后才构建上传，边界回归已保留。
  详细公式、来源差异、模糊性和短路径锁盲区见 [Geodesic](docs/geodesic.md)。

### 已完成的本地验证与产物

- Windows `core` / `extras` / `app/cmd` 完整默认测试、全应用模块及相关 QUIC
  vet、gofumpt / gofmt、diff 检查通过，Geodesic 包覆盖率 **95.8%**。
- Python **23/23**，含新增 RTT阶跃定时器的一次执行、回收和整形失败判无效。
- Gecko + 受信任 TLS 的 Geodesic 随机1 MiB TCP echo SHA256 和32次 UDP
  回环通过；旧 BBR / BBRv3 / COPA 回归保留。新增事件 fuzz 初轮10秒通过。
- Windows amd64、Linux amd64 / arm64 release 已重建；arm64仅交叉编译，
  Docker未实建。当前二进制在 `build/`；上轮 COPA 最终二进制已保存在
  `build/copa/binaries/`，没有覆盖其历史证据。
- 实际上传快照与工作区 **724 个 Go / go.mod / 构建脚本文件**逐字节一致；
  产物、源归档和许可哈希见 `build/geodesic/artifacts.json`，参考文件核验在
  `build/geodesic/provenance.json`。源码快照 SHA256：

```text
c6c5908cb63089b5e4e382b894667a20dbfe57852be364830149dd9dac1df014
```

保持 `v1.0.0` 和基线 `fb25dc...-dirty` 元数据。未 commit / push / 打标签 /
运行远程 GitHub CI / 正式发布；不把源仓库的证明或仿真文案当作本适配的保证。

### Geodesic 初版隔离结果与未通过项（保留历史）

初版 Linux 三应用模块、本地 QUIC 根包 / internal / HTTP3、拥塞包 race、
全部 Gecko 控制器 race、vet 通过。Sender fuzz 30秒10545次、sampler 10秒
11594次、算术10秒144715次通过。7场景×4算法×2次全部完成（56/56），
每方向4MiB，448MiB应用负载均留在VPS内部；**完成不等于质量验收通过**。

- Geodesic 350ms/1%loss 的一次端到端 wall time **116.23秒**；upload speed
  3.78Mbps不包括上传完后的等待。server容量估计在Round33附近从约603KB/s
  降至228B/s，之后只有几十字节的控制包，导致 pacing 收尾停顿。
- 静态200ms浅队列曾将确认基线上调至242.666ms；静态80ms/1%loss曾在
  Drain上调至113.748ms，不能将这些G3解释为真实路径变化。
- 初版动态80→240ms两次均触发G3，240→80ms均恢复到约80.1ms，但下降场景
  一次另有错误向上确认。初版三状态及全部八相位可见，SamplingErrors=0，
  UnknownACKs最大1，History最大636，未观测policer激活。
- 静态200ms深队列 Geodesic负载ping均值约414.5ms，对照COPA约229.0、
  BBRv3约359.9、旧BBR约293.1ms；不是稳态排队指标，也不支持更低延迟结论。

初版归档、manifest、全部日志/汇总/覆盖率与匹配二进制已保存在
`build/geodesic/initial/`，不覆盖旧证据。发现问题后暂缓LTE，未消耗本轮LTE
测试应用流量。

修正版改为独立容量round时钟：仅有效、非app-limited、交付至少1 MSS的样本
推进10-round窗口；低控制流不淘汰容量，高app-limited样本仍可上调估计，真实
满载下降仍可在10个合格round内学习。G3上调只接受ProbeBW的合格数据round，
Startup/Drain/控制流断开证据，下降确认独立。新增相应回归，不改gain或G3阈值。
修正版复验预声明静态每方向4MiB、动态每方向16MiB（合计832MiB，全留VPS内部），
用于覆盖门控后的观察窗口，不与初版动态4MiB直接做性能比较。结果另行追加。

### Geodesic 修正版验证与仍未解决的限制

Windows `core` / `extras` / `app/cmd`、vet / 格式 / diff检查及Python **24/24**
通过；Linux三应用模块、本地QUIC根包/internal/HTTP3、拥塞包race、全部Gecko
控制器race、vet通过。覆盖率 **96.2%**；Sender fuzz30秒19799次，sampler
10秒16341次，算术10秒157484次通过。arm64仍仅交叉编译，Docker未实建。

源码/构建匹配核对扩大到Go与Python代码、go.mod、go.work和Dockerfile共
**740文件**；实际测试源码SHA256：

```text
43be2d1b4180512df4cf431eba36cc820386775e444192898ab4176f748b1a1e
```

三平台产物SHA256：

```text
Windows amd64 51f5e1437ca735a0dd9bf6a4e2fbfed39c9d0d5f073dbcc0efe636ead35888cc
Linux amd64   bb7af603637ed91742535c8817e555e78234a3e9fb54796ecc574578450a6f02
Linux arm64   0d1a6c669711feda8e33611f0af3bcd419cb89c3508245d5603f181867bf2a0e
```

修正版7场景×4算法×2次 **56/56** 完成，832MiB应用数据全部留在VPS隔离网络。
Geodesic三状态与八相位均可见，SamplingErrors=0，UnknownACKs最大2，History
最大601，未观测policer激活；未知ACK不用于采样。下表是Geodesic两次中位数，
speed不包含全部握手/收尾，**必须与wall time同时看**：

| 场景 | 每方向MiB | 下载Mbps | 上传Mbps | 总wall秒 | 负载ping均值ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 200ms浅队列 | 4 | 7.680 | 7.670 | 9.99 | 225.0 |
| 200ms深队列 | 4 | 7.700 | 7.845 | 9.89 | 397.2 |
| 200ms/0.1%loss | 4 | 8.260 | 7.785 | 9.61 | 260.7 |
| 80ms/1%loss | 4 | 15.890 | 16.015 | 4.75 | 98.3 |
| 350ms/1%loss | 4 | 3.990 | 3.685 | 19.66 | 418.0 |
| 80→240ms | 16 | 7.680 | 6.705 | 39.02 | 253.6 |
| 240→80ms | 16 | 8.980 | 9.325 | 30.51 | 142.2 |

负载ping为每次成功ICMP样本均值的中位数，包含握手、空隙和动态前后阶段，
不是稳态queue delay；SIGTERM退出的ping不据此推断全程丢包。静态350ms两个
wall分别19.44/19.89秒，未再观测初版的百秒收尾和控制流容量塌缩。10个静态
Geodesic样本G3均为0，**仅限这批样本**。

动态模型仍不可靠，不能把56/56等同于G3正确：

- 80→240ms：两个client均确认至约240.1ms；server一次确认，一次仍保持约
  80.1ms、最终容量约399KB/s，连续证据门控可能漏检。
- 240→80ms：负载中曾到约80.1ms，但一次server出现3次错误向上确认；最终
  client约114.1/116.7ms，server约80.1/116.9ms，持续队列仍污染已确认基线。
- 深队列Geodesic负载ping397.2ms，对照COPA229.1、BBRv3 361.3、旧BBR290.7ms；
  不支持低延迟或全面优于BBR的结论，也不按这一批结果调gain/阈值。

保留更实验性、opt-in、不推荐替换默认BBR的定位。公网2连接小负载测试的范围
仅为Gecko/TLS连通传输，不作为动态估计验收、公平性或性能背书。全部端点快照
和反例在 `build/geodesic/geodesic-steps.json`，汇总在 `controlled-summary.json`，
质量边界在 `quality-review.json`；最终文档补充不改变上述已测试Go/Python源码。

### Geodesic 有界LTE冒烟与清理

- 固定Windows文件名 `oh-my-hysteria-windows-amd64.exe`，客户端/服务端均显式
  `geodesic`，强制Gecko混淆并正常验证域名TLS；2个冷连接各256KiB下载/上传，
  **2/2完成、合计1MiB应用数据**，没有重试或裸QUIC回退。
- 两次下载2.54/2.48Mbps、上传1.88/1.84Mbps，总wall5.30/5.38秒。这不是
  稳态性能、延迟或算法排名；SSH、上传、日志回收没有走受限LTE进程。
- VPS观测 **1,308,066 IPv4字节 / 1395包**，低于3MiB预算；capture drops=0，
  monitor正常停止。IPv4长度不含漫游隧道/链路层开销，不能看到VPS前丢失的上行，
  不等于运营商计费量。
- 已核验UDP443无监听、隔离命名空间为空、本轮远端进程为空、私有server配置
  删除；证据在 `build/geodesic/cleanup.json`。VPS保留至正式发布。
- 本地临时配置/SSH凭证收尾删除，不进入源码或日志归档；最终文档/源码快照与
  manifest保存在 `build/geodesic/`。未commit/push/tag/发布。

## Blink L4 UDP 混淆（2026-10-29）

### 设计与固定边界

- 新增显式 `obfs.type: blink`，默认/Gecko/Salamander不变，没有混淆探测或裸QUIC
  回退。拥塞控制实现与Geodesic阶段源码保持一致，没有重调参数。
- 设计参考AmneziaWG Go `b5928efb6ca19f0153958460c3d141f04abc5c2e`，README、
  send/receive及LICENSE的Git blob与SHA256已固定核对。只参考理念，不导入/编译/
  执行其代码；独立Go封装与新测试MIT-0，不复制WireGuard消息格式。
- 24字节随机nonce + XChaCha20-Poly1305，32字节加密头，72字节固定开销/片；
  HKDF-SHA256派生方向密钥，原始数据报、头和padding全部认证加密。服务端不回应
  junk或无效包，验签/头验证前不分配会话和重组对象；不替代TLS、业务认证或QUIC。
- 前导junk客户端默认2、至多4包，每包64..192字节，socket终身至多一轮/768字节
  UDP payload，错误/PTO不重复；padding每内层数据报至多10%及配置上限（默认32）。
  **固定封装/IP头/分片/QUIC重传另计，总开销不是≤10%。**
- 内层QUIC固定1200字节，Blink下关闭内层PMTU/GSO/Chrome-parrot扩张；发送外层
  上限默认1400、可选512..1400，不分片至少1272。显式可选用户态分片，最多4片；
  额外随机二分有每4个合格消息最多1额外数据报的credit预算。无自动IP分片依赖、
  无外层PMTU/ICMP黑洞恢复；平台不能DF时不保证内核绝不分片。
- 验签token默认全局32768/秒、burst4096；固定256源哈希槽各1/4速率、burst2048；
  新会话准入64/秒、burst128；每IP/IPv6 /64至多8接收会话、全局1024（硬界4096）。
- 每会话32个缺片消息、全局512个，payload预算默认1MiB；实际默认payload上界
  600KiB，元数据和Go heap另计。仅回收本会话旧缺片，不驱逐其他会话。缺片3秒、
  接收会话空闲2分钟，惰性有界清理；额外检查当前目标TTL，不能跨过清理批量上限
  接受过期片。无每会话goroutine/无限队列；Close释放状态。

详细威胁模型、完整配置、分片损失倍增、CGNAT限制、重放/地址伪造及抓取合法密文
的准入攻击边界见 [Blink](docs/blink.md)。不是“无法识别/无法封锁”的保证，尚无
真实DPI盲测或第三方密码审计；首版不支持端口跳跃，Realm未专项验收。

### 开发期反例（保留，不掩盖）

- 初版4重组槽+较低burst在高速回环中因缺片占槽造成数秒等待；源码和日志保存在
  `build/blink/initial/`。调整为32槽及有界burst，并实现仅回收本会话旧缺片的进展
  规则，总条目/内存硬界不放宽为无限。
- 首轮Linux512字节模式紧接TCP突发的UDP验证超时，完整失败日志/快照保留在
  `build/blink/linux-first/` 与首轮 `source.tar.gz`。QUIC DATAGRAM无丢包重传保证；
  默认CPU限速会丢合法突发。最终测试将TCP/UDP分相，之间明确等待250ms恢复源桶，
  **未在生产加sleep或UDP重试，不声称混合洪泛负载下零丢包**。
- Windows race运行库无法启动（`0xc0000139`），记录为不可用，不能当通过。

### 已完成的Windows验证

Windows `core`/`extras`/`app/cmd`完整默认测试通过，最终差异再跑Blink、旧Gecko/
Salamander与PMTU opt-in回归通过；完整应用模块/相关QUIC vet、格式与Python24/24
通过。默认IPv4、IPv6外层1232、外层512三场景在正常TLS根证书校验下各完成1MiB
随机TCP echo SHA256和32次1000字节UDP回环；最终分相回环日志RateDrops和
ResourceDrops均为0，关闭后会话/重组为0。IPv6使用回环，仅验证封装大小约束，
没有修改链路MTU来冒充真实1280路径测试。

Windows有界fuzz：头解码20秒16531次、接收20秒32122次、认证重组状态30秒
222831次通过；TTL目标检查后状态fuzz另10秒30009次通过。Windows隔离null-sink
微基准（1200内层字节）仅表示本机封装成本，不含UDP系统调用/网络/接收限速：

| 模式 | ns/op | allocs/op | 数据报/op | UDP payload wire/inner |
| --- | ---: | ---: | ---: | ---: |
| 仅封装 | 1124 | 0 | 1 | 1.060 |
| 默认padding | 1042 | 0 | 1 | 1.070 |
| 分片1232 | 1518 | 0 | 2 | 1.138 |
| 分片512 | 2007 | 0 | 3 | 1.197 |

padding/profile随机、CPU调频和调度会改变数字；“padding比不padding更快”不具统计
意义。该表不证明线路吞吐、手机成本或抗识别效果，也不包含IP头及丢片后QUIC重传。
三平台release仍为v1.0.0，Windows/Linux amd64及Linux arm64已构建；arm64仅
交叉编译、Docker未实建。Geodesic最终产物已先保存在 `build/geodesic/binaries/`。

### Blink 最终Linux复验、来源快照与清理

- Linux最终三模块全量测试、Blink/旧Gecko/Salamander兼容race、PMTU opt-in、
  有界fuzz和vet均通过；三种分相TLS/TCP/UDP回环再次通过。这不是修改UDP超时为
  自动重试，也没有放开CPU/内存硬界。Windows race不可用的记录保留，不与Linux
  race结果混淆。
- Linux fuzz头解码20秒33302次、接收20秒45443次、认证重组状态30秒7161次通过；
  Blink文件单独语句覆盖率 **93.5%**（Windows同为93.5%）。仅跑Blink时整个obfs
  包会显示约59.6%，因为还含Gecko/Salamander等；不把两种覆盖率口径混为一谈。
- Linux隔离null-sink微基准（1200字节、AMD EPYC VM，非网络/手机性能）：

| 模式 | ns/op | allocs/op | 数据报/op | UDP payload wire/inner |
| --- | ---: | ---: | ---: | ---: |
| 仅封装 | 2925 | 0 | 1 | 1.060 |
| 默认padding | 4617 | 0 | 1 | 1.069 |
| 分片1232 | 5983 | 0 | 2 | 1.138 |
| 分片512 | 9643 | 0 | 3 | 1.201 |

默认源验签桶8192次/秒，在1200字节消息的1/2/3片模式下对应约79/39/26Mbps理论
内层上限，实际还受ACK、无效包、共享桶和QUIC约束；高速使用者需要显式调整预算，
不能从微基准的MB/s推断实际链路可达吞吐。

- 实测源码归档：`build/blink/final/source.tar.gz`，SHA256：

```text
95c407b702f51441166b0c08880c82a14040c217880113b4b0a99f1546111ee1
```

- 与工作区 **750个Go/Python/go.mod/go.work/Dockerfile代码构建文件**逐字节核对，
  测试后只补文档/许可说明。拥塞控制目录 **49文件**与Geodesic最终快照完全一致。
  最终源码/报告快照及二进制哈希在 `build/blink/artifacts.json`；参考来源核验在
  `provenance.json`，Linux全部日志在 `final/linux/`，初期反例不覆盖。
- VPS只运行回环测试/fuzz/微基准，没有公网Blink监听或LTE测试流量。清理确认
  UDP443为空、命名空间为空、本轮远端进程为空；没有创建临时私有服务配置或
  credential JSON，SSH口令仅在进程环境内使用，结束移除。`cleanup.json`保留核验。
- Windows进程仍命名 `oh-my-hysteria-windows-amd64.exe`，本轮只执行version，
  没有偷偷改名/发起LTE测速。VPS继续保留；未commit/push/tag/发布，远程CI未运行。

### Blink 用户授权后的首次公网对照（2026-10-29）

本节为上一实现阶段结束后的新增测试，用户明确允许公网Blink，因此对两个计划
条件使用Blink而非Gecko；两次Gecko为事先声明的时间对照，**不是失败后的回退**。
沿用已测release二进制，未修改/重建产品代码，没有调gain、padding或验签配额追逐
结果。SSH固定host key核验、上传Linux二进制SHA256核验、证书有效期预检均通过。

预声明4个冷连接、每方向256KiB、总应用上限2MiB，VPS观测IPv4预算6MiB；
首个失败即停、每连接超时30秒、无自动重试，无裸QUIC/其他混淆回退。统一旧
BBR standard，服务端ignoreClientBandwidth，客户端不填bandwidth且实际日志tx=0，
没有Brutal协商。Windows仅使用固定文件名的既有LTE进程分流；SSH、上传和日志
回收不走该受限进程，TLS用IPv4直连+域名SNI正常验证，未关闭证书校验。

| 计划条件 | 下载Mbps | 上传Mbps | 总wall秒 | 建连/auth约秒 | 观测IPv4字节 | IPv4包数 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Gecko前对照 | 2.95 | 2.06 | 3.250 | 0.536 | 680683 | 727 |
| Blink默认1400/不分片 | 2.88 | 2.08 | 3.250 | 0.522 | 633112 | 658 |
| Blink1232/分片 | 2.89 | 2.04 | 3.281 | 0.516 | 682021 | 1126 |
| Gecko后对照 | 2.94 | 2.13 | 3.187 | 0.529 | 635679 | 677 |

wall计时的同一本机Python 3.11.1使用GetTickCount64，分辨率约15.6ms；该时钟
信息事后核对记录在 `clock-info.json`，不是Go日志时间戳的精度。几十毫秒差值
不足以支持稳定的延迟优劣，分方向speed也不能替代含握手/收尾的wall time。

**4/4完成，2,097,152应用字节**，VPS观测 **2,631,495 IPv4字节 / 3188包**，
capture drops=0、budget error=null，低于6MiB预算；阶段间观测字节为0。字节/包
统计包含握手、ACK、控制、可能重传和收尾，不能当作纯padding/分片开销。IPv4
长度不含漫游隧道/链路层，不可见VPS前丢失的上行，不是运营商计费量。

外层UDP payload观测（客户端→服务端 / 服务端→客户端）：

- Blink默认：中位数1278/1281字节，P95为1300/1299，最大1304/1301，未超1400。
- Blink1232：中位数675/678字节，P95为687/694，最大1219/1227，未超1232。
- Gecko两次：中位数均1359/1288字节，最大1409/1417。这里只描述包长，不从
  直方图猜测每包内层帧、认证状态或精确分片丢失。

这批数据支持“所测路线、配置与小负载下Blink可用且表现接近Gecko”，**不证明
普遍不劣、抗DPI更强、稳态吞吐、公平性或长期稳定**。尤其分片模式1126包明显
多于默认658包；Gecko两次观测量也不同，不能由单点差值宣称流量节省。
本轮只用TCP测速流经QUIC/UDP，没有公网代理UDP回环、多流混合负载或无效包洪泛。
现有release CLI不输出BlinkStats，未测公网验签/重组丢弃、CPU/RSS或精确网络丢包；
capture drops=0只说明本次采集队列没有报告丢弃。

原始客户端/服务端日志、计划、总预算、包长直方图与汇总在 `build/blink/public/`，
无packet payload落盘；工具源码及哈希在 `build/blink/public-harness/`。服务、抓包、
临时配置均已停止/删除，无UDP443监听、本轮远端进程或命名空间；SSH口令仅在
进程环境使用并移除，不生成credential JSON，VPS继续保留。没有追加LTE连接。

## Presto：Keyed Traffic Grammar（2026-10-31）

### 范围、来源与测试环境

- 新增独立、默认关闭的 `obfs.type: presto`，唯一形态配置为 `obfs.presto.password`。
  32..1024 字节，建议至少 32 个随机字节；密码派生双向语法和独立密钥，运行时会话随机。
- 仅阅读 2013 年 arXiv:1305.3199v1 论文的理念，没有获取或使用 ScrambleSuit / obfsproxy
  代码、票据、握手、协议格式或依赖；Presto 实现及测试为本项目原创 MIT-0。
- 使用本项目既有的 MIT-0 来源归一、token bucket 和 256 消息重放窗口原语，不改变
  Blink 的密码域或线格式。Presto 自己使用 44 字节加密头、不等长分片和时间化新会话准入。
- 四状态 Markov 包长语法、前导、分片倾向、突发长度与有界间隔均由密码编译。
  具体帧头、派生域、安全限额和复现实验入口见 `docs/presto.md`。
- 默认 BBR、Brutal 协商、旧混淆保持原有选择逻辑；拥塞控制目录 49 文件与本轮前快照一致。
  同时保留 framed MTU 契约经过 realm port-map cleanup 包装层的传递。
- 旧 VPS 已销毁，本轮改用新的专用测试 VPS，经用户确认并固定其 ED25519 主机指纹后才使用 SSH 密码。
  密码只用于进程环境，不写入源码、测试参数或 credential JSON。
- VPS 未预装 Go / gcc；官方 Go 下载在 VPS 返回 HTTP404，改由本机普通宽带取得官方
  Go1.26.0 Linux amd64 包，核对官方 SHA256
  `aac1b08a0fb0c4e0a7c1555beb7b59180b05dfc5a3d62e40e9de90cd42f88235` 后上传并再次核对。
  测试工具在独立 `/opt/omhy-presto-20261031/` 下，Python 测试依赖使用锁定的 uv 环境。
- 本轮只进行本地和 VPS 内部回环/隔离网络验证，不启动公网 Presto listener 或 Windows LTE 流量。

### 首轮结果与修正记录

首轮源码 `build/presto/initial/source.tar.gz` SHA256：
`3077dd58346a9189f2fcadec1c217b1d670fa05873342e2c1f749968aae2412a`。
预先声明的 16 密码 × 8 独立会话原生 UDP 形态实验 **128/128 完成**，没有挑选密码或调参。
每密码前 4 个会话训练、后 4 个会话留出；全部 64 个留出会话按包长+相邻包长关系正确识别密码，
时序单独为 63/64，联合特征为 64/64。所有同密码的 8 次实际包长序列均不相同。
形态距离中位数同密码约 0.0596，异密码约 1.9624；这里使用平方欧氏距离于平方根归一化
直方图特征，不是延迟单位或 p 值。完整方法和所有行见 `tests/network/presto_analyze.py`。

首轮客户端→服务端按密码聚合的观测/诊断范围：平均 UDP payload 535.3..725.1 字节，
前导平均 1.00..3.00 包，发生分片的内层消息占比 55.0%..70.5%，每 1024 消息的计划
突发间隔计数约 82.2..294.2。外层 UDP payload / 内层数据量约 1.315..1.503，
不包括 IP/UDP 头。分片/计数仅作诊断，不作为分类器输入。

首轮未标记全量通过：

1. 初始单元测试的 short-buffer fixture 构造了 1284 字节的单片帧，被正确的 1232 上限
   丢弃，因而得到 EOF 而不是 short-buffer；改用合法 200 字节数据报，不放宽接收边界。
2. 全字段配置 fixture 遗漏 `presto.password`，补齐两端 YAML 及对应期望值，保留全字段检查。
3. Linux 既有 `TestClientServerTrafficLoggerTCP` 在连接关闭后、异步 UntraceStream 发生前
   结束测试，mock 清理过早失败。改为等待已预期的清理事件（最多 2 秒），不改产品行为。
4. Windows 全量 app 测试另有既有 Python TLS helper 对 `127.82.39.147` 的 WinError10049；
   不修改系统路由或跳过该测试来伪称通过。相关 core/extras/app-cmd/MTU 集成测试及 vet
   单列验证；完整 app 模块由 Linux 补充。失败日志保留在 `build/presto/`。

初轮及修正后源码、原始长度/时间记录、分类结果和日志分别保留，不覆盖失败证据。

### 最终验证

最终已测试源码 `build/presto/final/source.tar.gz` SHA256：
`b9a5b7972fe37bcdc1f152d2d1ab5d0643c5525f708829245d50e6aa254293ed`。

- Linux 三模块全量、Presto 预检、兼容 race（含 Blink/Gecko/Salamander/MTU）、vet、
  Python 27 项工具/分析测试全部通过；不把 Windows race 记作通过。
- 第二批原生 UDP 实验仍为 16 密码 × 8 会话 **128/128 完成**，留出形态分类64/64、
  联合64/64、时序59/64；首轮时序63/64的结果同样保留。两批都没有调语法或丢弃密码。
  最终包长+转移距离中位数为同密码0.05824、异密码1.94936。
- 最终所有 C2S/S2C 实验行验签限速/资源丢弃计数均为0，实际包长均未超过1232，
  每内层数据报的填充总预算和分片资源硬限额检查通过。随机客户端前导本来就不认证，
  其被丢弃不能当作网络丢包；不从用户态时间戳推算精确链路丢包。
- Fuzz 解码20秒231872次、接收20秒198884次、认证状态30秒43205次，全部通过。
- Presto 四个实现文件439/467语句，覆盖率 **94.0%**。planner 微基准 Linux 130.0ns/op、
  Windows 80.45ns/op，均0 alloc/op；这里只测计划器，不是加密、计时等待或网络吞吐。
- 纯隔离命名空间仅有 loopback，MTU1280、netem每次lo发送20ms延迟；实际正常TLS、
  256KiB TCP回环及32条代理UDP回环的三个条件全部通过，约9.94秒。没有注入丢包，
  不将其描述为公网或长期混合负载验证。
- Windows core/extras/app-cmd/MTU 相关全量集成包与 vet通过；完整app模块的既有Python
  TLS helper 地址错误仍保留失败，不用相关测试通过替代Windows全量通过。
- 当前762个Go/Python/模块/构建文件与最终验证快照逐字节一致，后续仅追加报告及文档结果。
  三平台release产物在 `build/presto/binaries/`，arm64仅交叉编译，Docker未实建。
  元数据显式使用 `fb25dc852ebbc70658e67889f411887a82b7c281-dirty`；未commit/push/tag/发布。

结果、覆盖率、全部原始长度/时序和清理记录在 `build/presto/final/`，清单在
`build/presto/artifacts.json`。VPS保留；最终driver核验无本轮进程、UDP443监听或命名空间。

### 实际 release CLI 冒烟

最终Linux amd64 release（SHA256
`d1e9396f8c17b27c41cb4041bb33fa9c3abfef7b5bea5978adea678f2a143e1e`）在新VPS的
`127.0.0.1:34031` 使用两个不同测试密码各完成一次冷连接，下载/上传各256KiB，
**2/2完成，共1MiB应用数据**，没有重试或协议回退，实际协商tx=0（自适应BBR）。
使用localhost SAN证书及显式信任的测试CA，正常TLS校验而非insecure；测速数字
只作可用性诊断，不把两个形态的短样本速度解释为排名。临时服务、配置和证书私钥已清理。
Windows最终release的version和Presto分享链接导出也核验；文件名保持
`oh-my-hysteria-windows-amd64.exe`，未启动公网客户端。

首个本轮本地构建未显式传dirty元数据，保留在 `build/presto/binaries-initial/`；
随后重新构建三平台，显式标记基线`-dirty`，产物及随附许可保存在 `build/presto/binaries/`。
这不是另一次协议修订，产品代码与完成的Linux验证快照一致。

### Presto 首次用户授权公网测试及控制端中断

用户随后明确授权沿用 `oh-my-hysteria-windows-amd64.exe` 的既有进程分流做小流量公网测试。
预声明 Gecko → Presto A → B → C → A重复 → Gecko，共6个冷连接，每方向128KiB，
最大1.5MiB应用数据；IPv4观测总预算6MiB，在4.5MiB提前停机留收尾余量。三份Presto
密码独立随机生成，不筛选形态、不调参；应用层首个失败即停，无CLI重试或协议回退。
使用已测Windows/Linux release哈希、旧BBR standard、不填客户端bandwidth、服务端
ignoreClientBandwidth；临时测试CA经固定SSH主机密钥取得，验证证书链和名称，
不启用insecure，不修改系统信任库。SSH、上传和日志回收不使用LTE客户端进程。

前三个连接（Gecko、Presto A、Presto B）均完成后控制端被中断。用户报告SentinelOne
杀死OpenCode，harness任务随服务重启被取消；观察到三个测试Python源文件、部分驱动、
当前Presto Windows二进制及其备份消失。已有结果与日志仍在，恢复时没有运行中的本地
测试客户端。远端监控自行到达300秒寿命，记录`Public experiment lifetime limit`并停止；
该错误不是Presto协议连接失败。其最终计数为1,316,580 IPv4字节、1913包、capture drops=0，
仅有前三个已完成阶段，无第四个客户端启动证据。恢复脚本再次确认远端监听/本轮进程为空。

没有重置或回放前三次数据连接。A密码仅存在于已丢失的控制进程内存，跳过原计划的重复A；
只续测未启动的C与末尾Gecko，C在首次使用前重新随机生成，控制组的混淆密码也重新生成。
新段硬预算为6MiB减去前段观测字节，提前停机阈值为4.5MiB减去前段计数；
两段合计最多5个实际连接、1.25MiB应用负载，保持原累计IPv4上限。时间/安全软件中断
使这不是一次连续的性能对照；原6连接计划、3连接检查点、监控寿命错误和修订计划均保留。

三个缺失的测试源文件从最终已验证源码包逐字节恢复，不覆盖其他修改。Windows产物按
原时间`2026-10-31T03:16:56Z`及原版本/提交/工具链参数恢复，重新得到**完全相同**的
SHA256 `b660d1ff2732ffd2f7d4e87d293078a1ebe522448fa07ee61b72dfd0a7fbfc71` 后才允许续测；
恢复和准备阶段没有发出LTE连接。原本地驱动缺失项单列记录，不伪称其历史副本仍完整；
接收监控源码从VPS取回并核对中断前哈希。没有更换产品代码、协议参数或默认算法。

#### 公网完成结果

| 已执行条件 | 下载Mbps | 上传Mbps | 客户端日志建连约秒 | 观测IPv4字节 | 包数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Gecko前对照 | 1.63 | 1.40 | 1.697 | 377477 | 401 |
| Presto A | 1.19 | 1.34 | 0.691 | 487081 | 842 |
| Presto B | 1.00 | 1.37 | 0.508 | 452022 | 670 |
| Presto C（恢复后） | 1.58 | 1.40 | 0.501 | 444862 | 701 |
| Gecko后对照（恢复后） | 1.45 | 1.34 | 0.518 | 376571 | 429 |

原计划6个，实际执行并完成 **5个**；Presto三个不同随机密码 **3/3成功**、Gecko
对照 **2/2成功**，跳过重复A，未把跳过记为通过，也未在中断后重跑前三次。
共 **1,310,720应用字节（1.25MiB）**，两段VPS观测合计 **2,138,013 IPv4字节 / 3043包**，
低于原6MiB预算及4.5MiB提前停机阈值。两段capture drops均0，阶段间观测字节0。
恢复后监控error=null；首段寿命错误按控制端中断保留，不改写成不存在。

Presto外层UDP payload中位数（客户端→服务端 / 服务端→客户端）分别为
A 716/490、B 621/718、C 556/817字节；对应最大值为1094/1107、1099/1204、1064/1056，
均未超过1232。原始直方图还保存128字节分桶转移计数、首12包长度及接收间隔分桶，
不记录包内容。Release CLI不导出PrestoStats，因此没有公网验签/重组丢弃率或CPU/RSS证据。

所有条件观测到同一公网源IPv4；这里只核验既有命名分流约定与观测端点，不从IP反推
审查设备存在、LTE全程路径或地理位置。TLS使用经固定SSH身份取得的一次性测试CA，
正常验证链及`presto-public.test`名称；服务端证书同时含VPS IP SAN，名称/IP验证均预检通过，
不启用insecure。
原程序及续测程序均使用固定文件名，无应用层重试、无混淆/裸QUIC回退；QUIC自身的
正常传输重传不属于CLI重试。控制组混淆密码在恢复后重新生成，已在恢复计划中标注。

结果支持“当前所测路线/时间内未观察到Presto被阻断”，**不证明审查设备已经介入且被
绕过**。负载仅为短TCP测速流经QUIC/UDP，没有公网代理UDP回环、长期混合流或DPI盲测。
控制端中断和时间间隔、随机网络波动、冷启动与开销差异使本轮不适合性能排名。
客户端wall使用QPC但包含SSH预算轮询收尾延迟，不作为精确延迟指标。整连接字节包含
握手/ACK/控制/可能重传/收尾，非纯填充开销；IPv4长度不是运营商计费量，也不包含
漫游隧道/链路层开销或到达VPS前丢失的上行。capture drops=0仅指本次采集没有报告丢弃。

汇总与分段原始证据在 `build/presto/public/summary.json`、`combined-results.json`、
`interruption/`、`continuation/`；恢复驱动及缺失历史项在 `build/presto/public-harness/`。
本轮服务、监控、临时配置、证书私钥均已停止/删除，无UDP443监听、本轮进程或命名空间。
VPS继续保留，不增加其他LTE连接；没有commit/push/tag/发布或修改已验证的产品代码。

## Trident：Key-Compiled Bytecode Dialect（2026-10-31）

### 实现与兼容范围

新增独立、默认关闭的 `obfs.type: trident`，唯一参数 `obfs.trident.password`，32..1024字节。
从密码无放回选出64个操作码，派生各自的0/1/2/4/8字节操作数长度及1/2/4字节对齐。
先以方向分离XChaCha20-Poly1305认证分片，再将密文按6位opcode索引+固定宽度操作数
进行Byte-Split Packing；不执行指令、不生成AST、不冒充真实VM。解码无搜索、无跨包状态，
严格规范尾部与对齐后仍须通过AEAD和头部校验，才允许分配有界会话/重组状态。

内层≤1200、每片≤516、外层UDP payload≤1232、最多4片，1200字节握手和数据报必分3–4片；
保留正常TLS，不解析内层握手。无前导、空闲cover、后台队列、外层重传或协议回退。
固定资源/重放/时效预算及线格式详见 `docs/trident.md`。实现及测试为本项目原创MIT-0，
复用已有地址归一、token bucket和重放窗口原语；接收状态从本项目MIT-0 Presto独立适配。

与Presto最终源码比较，仅修改既有两端配置/URI接线、全字段fixture和framed MTU注释；
原有混淆实现及拥塞控制目录没有修改，不替换默认BBR或改变Brutal协商。
新增代码/测试、README与设计文档及CI的Trident race/fuzz入口。远程GitHub CI未运行。

### 原生字节码检查

固定公开密码集16个，每密码4个全新会话，预设种子打乱执行顺序；每方向每会话128条同构
输入消息。只监听127.0.0.1，记录接收端真实UDP payload长度、已知ISA下opcode计数及
整方向序列SHA256，不保存载荷/nonce。**64/64会话成功，42,021个程序全部规范可解析**，
最大payload756字节，全部1200字节消息均由3或4包重组。

16个观测opcode集合互不相同，同密码的全部四次会话和双向集合相同；128条方向序列的
SHA256全部不同。合计13,377,536内层字节、20,047,090外层payload字节，比率**1.49856**，
逐密码均值范围1.45255..1.54276；不含IP/UDP头，不是任意应用的开销上限或运营商计费量。
这是持有密码的语法验证，不是盲分类、真实VM流量相似度或抗审查证明。
完整64行记录在 `build/trident/native-udp/`，汇总 `native-summary.json`。

### 单元、集成、模糊测试与工具

- Windows core全模块通过；extras首次在不含Flask的系统Python下，既有HTTP auth fixture失败。
  使用仓库既有`.venv/Scripts`后，单项及整个extras重新通过，不修改或跳过上游测试。
- Windows Trident/Presto/Blink/Gecko/Salamander相关app-cmd、配置/URI、MTU回归和三模块vet通过。
  两个密码IPv4、一个密码IPv6均正常校验证书，256KiB TCP及32×1000字节代理UDP回环通过。
  不将相关用例通过写成Windows app全量通过（历史TLS helper地址问题仍未改动）。
- Windows race仍在启动时返回`0xc0000139`，不记为通过；Linux补充的obfs/MTU/app-cmd
  race覆盖Trident及旧混淆全部通过。
- Linux首次三模块全量在无uplink的匿名命名空间中执行：除既有tinydoh外全部包通过。
  tinydoh需要访问真实`https://1.1.1.1/dns-query`，因network unreachable失败，原结果保留；
  随后仅在VPS主机单独补测该包并通过。没有重跑已通过模块，也不把首次全量命令改写成成功。
  此DoH请求不是Trident或Windows LTE测试流量。
- Linux后续race、obfs全量覆盖率、三模块vet及MTU1280/netem20ms全部在仅有loopback的
  新匿名命名空间内执行并通过。后者三个正常TLS TCP/UDP条件约9.84秒，未注入丢包。
  服务端MalformedDrops=1来自刻意注入的4096字节无效报文，不是合法Trident帧失败。
- 四个Trident实现文件覆盖**434/455语句（95.4%）**：连接164/176、codec45/48、
  ISA115/116、状态110/115；不把整个obfs包覆盖率当作Trident覆盖率。
- 四组Windows fuzz各20s：packing509205次、decode431900次、receive181334次、
  authenticated-state12434次，全部通过。测试包含多密码极端位流、认证后冲突、重放、
  源绑定、过期、资源上限、规范尾部及编码双射。
- Python30项通过，包括独立ChaCha20 RFC8439向量、编译golden及大整数packing参考；
  Go与Python的ISA及500字节packing向量完全一致，Linux/Windows golden一致。
- 600字节raw的packing/unpacking微基准均0 B/op、0 allocs/op。首轮1892/1954ns
  （317/307MB/s），与其他本机回归并行的末轮3611/4672ns（166/128MB/s）；首轮数值记录于此、
  末轮原始日志已落盘，
  不选择较快一批作为稳定吞吐承诺，不包含AEAD、分片、系统调用或网络。

### 验证驱动及格式限制

第一次取回Linux证据时，本机Python3.11.1不支持`TarFile.extractall(filter=...)`，
证据包已下载但本地提取失败；改为只接收平面普通文件、逐项验证文件名后恢复日志。
不是服务端或协议失败。Linux后续检查使用新的`formatted/`目录和源码包，保留原日志；
仅将新文件调整为gofumpt要求的type分组和0o八进制写法，没有修改协议或调节参数。

全仓`hyperbole.py format-check`仍指出既有`presto.go`和`presto_experiment_test.go`格式，
为保持旧混淆文件逐字节不动，本轮不顺手格式化它们；**全部新增及修改的Go文件**单独
通过gofumpt，不能写成全仓格式检查通过。CI已增加Trident，但尚未远程运行。

归档时初轮工具流式输出路径已不可读取，包括首轮单元/微基准和本地证据提取异常的
shell输出文件；原因未确认，不将它们伪称为完整原始日志。会话中的数值及失败事实记录
于本报告，关键最终命令、fuzz、64会话实验、Linux证据和清理均直接落盘，不依赖这些路径。

### 构建与安全边界

三平台v1.0.0产物独立放在 `build/trident/binaries/`，附完整许可；原 `build/` 与
`build/presto/` 公网已测产物均不覆盖。首次构建只带基线Git hash，保留于
`binaries-initial/`；随后显式标记`fb25dc852ebbc70658e67889f411887a82b7c281-dirty`重建，
不将未提交源码误当成已有干净提交。arm64仅交叉编译，Docker未实建。

Windows最终release的version和Trident URI导出通过，未发出公网连接。Linux实际release
首次冒烟驱动把Toolchain的构建主机`windows/amd64`误当成目标平台，版本预检即停止，
没有启动测试服务；改为核对独立Platform/Architecture字段，保留原失败证据。

最终Linux amd64实际release随后在匿名命名空间、loopback MTU1280下使用两个独立测试
密码，正常验证localhost证书链及名称，每次下载/上传各16KiB，**2/2通过**，共64KiB应用
数据；无应用重试或协议回退。短测速数字（含极小计时分母）不作为吞吐成绩。
临时配置、证书私钥、服务均已清理，命名空间内无剩余监听；详见 `release-smoke.json`。

合法opcode、对齐零字节和packing规则本身可能形成家族特征；密码共享的ISA也可关联。
本轮不宣称“看起来像真实程序”、更优于其他混淆或已绕过审查。没有公网Trident、Windows
LTE、DPI盲测或长期丢包负载测试，没有commit/push/tag/创建Release。VPS继续保留。

### 用户授权的首次Trident有界公网验证

用户随后明确要求公网测试。事先固定5个冷连接：Gecko→Trident A→B→C→Gecko，
每方向128KiB，总应用1.25MiB；IPv4累计预算6MiB，4.5MiB提前收停，每连接最多30秒，
远端监控300秒寿命，首个失败即停。三个Trident密码由CSPRNG独立生成，不挑选或调参；
前后Gecko使用相同混淆密码。原生Windows客户端仅使用既有命名分流约定，SSH、准备和
日志回收独立，不修改本机路由。新测试目录 `/opt/omhy-trident-public-20261031/`，
不访问已销毁旧VPS，不重跑Presto历史连接。

使用最终已验证release：Windows SHA256
`744927f5546aee157a69e09da5322089db8c5409060fd4aa08782a771a27068e`，Linux amd64
`2aa336af0c28b984d27e89df75c22515b64ccac7afa1b24e03635bbbd167a20f`，
Windows文件名保持`oh-my-hysteria-windows-amd64.exe`。全部773个Go/Python/模块/构建
文件仍与Linux验证快照逐字节一致，没有变更产品代码或实验参数。

固定已确认的ED25519主机身份，经SSH取得新的一次性测试CA，正常验证链及
`trident-public.test`名称，服务端证书另含VPS IP SAN，两种名称/IP验证均预检通过。
不启用insecure，不修改系统信任库；CA私钥在签发后即删除。时钟预检中点偏差约0.769秒，
往返不确定度约0.835秒，未超Trident新会话准入窗口。统一旧BBR standard，客户端不填
bandwidth、服务端ignoreClientBandwidth，实际tx=0；没有Brutal协商。

新监控复用已有IPv4预算解析器，每0.2秒累计读取内核capture drop计数；超限、解析异常、
捕获丢弃或超时均停止本轮服务。Trident包额外用独立Python参考编译的ISA检查opcode、
对齐、长度及规范尾部，执行前经96个参考向量交叉检查。报文内容只在内存解析，不保存
payload/nonce；落盘仅长度、转移/间隔直方图、opcode计数与端点。已知ISA检查不代表
AEAD认证，也不是盲分类器。监控即使控制端消失，也会到寿命上限停止服务并删除私钥。

| 条件 | 下载Mbps | 上传Mbps | 日志建连约秒 | 观测IPv4字节 | 包数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Gecko前对照 | 1.32 | 1.40 | 0.512 | 365221 | 403 |
| Trident A | 0.66913 | 1.24 | 1.137 | 623979 | 1248 |
| Trident B | 0.76955 | 1.06 | 0.483 | 540204 | 1117 |
| Trident C | 0.67892 | 1.40 | 0.882 | 542897 | 1143 |
| Gecko后对照 | 0.98417 | 1.41 | 0.515 | 404239 | 431 |

**5/5成功，Trident3/3、Gecko2/2**；所有10次单方向传输均为131072字节，共1,310,720
应用字节。累计 **2,476,540 IPv4字节 / 4342包**，远低于原预算与提前停机阈值；
capture drops=0、monitor error=null、controller error=null，阶段间字节0，
所有条件观测到同一公网源IPv4。没有中断、跳过、应用层重试或混淆/裸QUIC回退；
QUIC自身的传输重传不属于应用重试。

Trident实际3508个外层程序全部规范可解析，无语法异常；各密码双向均观测到64个
合法opcode，三个集合互异，同密码双向集合相同。UDP payload观测（上行/下行）如下：

| 密码 | 中位数 | P95 | 最大值 | 包数 |
| --- | ---: | ---: | ---: | ---: |
| A | 480/512 | 712/708 | 736/736 | 503/745 |
| B | 472/494 | 686/690 | 724/717 | 503/614 |
| C | 461/492 | 668/672 | 702/696 | 503/640 |

所有Trident外层均≤1232。本轮未在CLI导出TridentStats，因此没有公网验签、重组丢弃率、
CPU/RSS数据，也不从包数差异反推精确重传/丢包原因。

本轮Trident下载低于前后对照；三次整连接观测IPv4量均值569026.7字节，对照均值384730
字节，高 **47.90%**；平均包数1169.3对417，约 **2.80倍**。这描述当前小样本的代价，
不是稳定性能排名或单独的编码膨胀比。连接量含握手、ACK/控制、可能重传及收尾，
不能与本地固定合成负载的payload变换比率直接等同；IP长度不是运营商计费量，
不含漫游/链路层及到达VPS前损失的上行，capture drops=0也不等于网络无丢包。
QPC wall包括SSH预算轮询收尾延迟，不作为精确网络时延；没有做同一密码重复组。

可得结论是：所测路线/时间内三个密码均可用，实际字节码形态存在，但开销较大且本轮
下载偏慢。没有确认审查设备是否在场或已进行检测，**不证明绕过通用审查**，不保证
外部系统将不同密码视作独立应用。这里只是短TCP测速经QUIC/UDP，未做公网代理UDP
回环、长期负载、丢包注入或DPI盲测，也不从单一公网源地址反推LTE全程路径或地理位置。

计划、逐连接日志、监控直方图及汇总在 `build/trident/public/`；驱动和哈希在
`build/trident/public-harness/`。服务、监控、临时配置和证书私钥均已停止/清理，无本轮
进程、UDP443监听或命名空间。VPS保留，没有更多LTE连接或commit/push/tag/Release。

## Carakan：逆向tANS原型与本地验证（2026-10-31）

### 状态：已接入实验原型，严格分布目标未达成

用户要求密码编译的tANS Target-Spectrum Homophonic Shaping、可自定义目标Shannon熵、
膨胀关联目标熵，并对握手分片。本轮实现可逆逆向tANS、认证封装、握手/数据自动分片、
配置/URI和统计验证，但**不把近似边际谱写成严格分布成功**。有限表/有限包不能任意精确
实现实数熵；当前确定性收尾还造成实测的明显局部偏差，是尚未解决的设计问题。

新增四个生产文件位于`extras/obfs/carakan*.go`（不含测试）：`carakan.go`、
`carakan_tans.go`、`carakan_codec.go`、`carakan_state.go`。原创MIT-0，接收器适配本项目
MIT-0 Trident设计；没有引入FSE/Zstandard/真实引擎实现或新依赖。
配置为`obfs.type: carakan`、32..1024字节随机`password`及可选`targetEntropy`：默认4.00，
范围1.00..7.50 bits/output-byte，步长0.01，显式0/NaN/Inf/越界/更细精度拒绝。
目标熵也进入HKDF域，两端必须一致。URI包含`carakan-target-entropy`，缺省采用默认值。

L=16384、R=14，谱使用`m+h2(q)` homophone拆分和整数频数量化，密码决定字节标签及
完整解码行置换。先方向分离XChaCha20-Poly1305，再把nonce/长度/ciphertext一起输入
tANS解码器；前14个随机nonce位作为初态。接收端从终态0反向执行编码器，恢复源比特，
重编码检查规范性，然后验AEAD。没有裸高熵头/尾。编译时反向BFS检查所有状态可到达0，
最长收尾32符号，候选表最多16张；运行时不重采样密文或重试网络包。

内层1..1200、外层UDP payload≤1232。每片raw固定开销84字节，另加2字节源长度与整形。
根据最小耗位m及最长收尾，用确定性最坏界计算片容量64..600；1200字节报文（含握手）
必分2..19片，协议允许32片且使用uint32 mask。固定1024会话、每来源8个、512重组项/
600KiB payload、单会话32项、3秒缺片TTL、256消息重放窗口、新会话±30秒准入。
无端口跳跃、主动时延、空闲cover、外层重传或其他混淆/裸QUIC回退。

### 独立参考、失败与修正

Python参考使用独立大整数取位与区间搜索，不调用Go实现。H=1.00/4.50/7.50的完整谱表、
终止表及载荷SHA256与Go一致；额外覆盖多个熵与全零/全一/序列输入。
Go穷举全部651个受支持目标熵（每个使用不同公开测试密钥）检查编译、量化误差、
终止上限及fragment容量，全部通过。Go覆盖错密码/错熵/方向反射、认证破坏、各位置截断、
乱序/重放/缺片/冲突/重叠、32片边界、资源/freshness限额、短buffer、deadline与Close。

保留未通过的原型和测试假设，不把它们改写为一开始成功：

- 初始常规odd-step铺表在H=1时无法从所有状态到达终态，独立Python首先失败。
- 连续铺表虽可回环，但300000符号试验中H=1.5实测约1.3566，其他目标TV可达约0.096，
  因谱偏差被拒绝。仅打乱符号再顺序分配j仍会导致终态不可达。
- 最终置换完整的`symbol/nb/base`解码行，再检查可达性，保留唯一可逆的编码区间。
- 首个全obfs命令的未引号PowerShell coverprofile参数被误当包路径；最终整参数加引号。
- 随机源测试曾错误要求所有语法截断都失败。截断可能变成另一合法规范源流，完整性应由
  AEAD保证。修正测试口径，另对四个熵下真实认证包的每个截断点验证不被AEAD接受。

初轮Go日志与`prototype-history.json`保留；早期Python原型输出仅在会话出现，原始独立
stdout日志不齐全，未伪称已完整归档。

### 实际原生UDP谱实验

8公开测试密码×5目标熵×2会话，随机交错顺序、每方向64个固定混合尺寸消息：
**80/80成功**。观测8,360,960内层字节、49,320,072 UDP payload字节、47,360包；
160条完整方向序列SHA256互异。每个目标的8个名义密码谱互异，同密码双向/会话稳定。
认证、格式、重放、freshness、限速、资源及重组过期丢弃计数均为0；所有外层≤1232。
这不是TLS公网测量或DPI分类实验。

| 目标H | 名义谱熵 | 实测边际熵均值 | 外层/源¹ | 外层/内层 | 1200字节片数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1.00 | 1.000000 | 0.999999 | 7.9913 | 18.8282 | 19 |
| 2.50 | 2.500240 | 2.504096 | 3.2583 | 4.7598 | 6 |
| 4.00 | 4.000000 | 3.999915 | 2.0016 | 2.4496 | 3 |
| 4.50 | 4.500975 | 4.503267 | 1.7965 | 2.1985 | 3 |
| 7.50 | 7.498028 | 7.497610 | 1.0742 | 1.2581 | 2 |

¹源包括每片nonce/加密头/tag及2字节长度。后者不是随机信息，有限块结束/初态开销与状态
冗余也使比率不同于理想8/H。外层/内层不含IP/UDP头、QUIC重传或运营商开销。
按每个密码/会话/方向先分别算熵再取均值，不跨密码混合字节直方图人为抬高熵。
实测全包与名义谱的最大TV约0.028705，不能把它说成0或严格等分布。

**边界反例**：按同密码合并双向及跨会话计数，H=4的包首平均TV约0.0611、包尾约0.3502；
H=4.5为约0.0845/0.5264，单个密码的单一末字节占比最高0.2629。高H时有限包数也造成
明显采样误差（例如H=7.5首字节TV本来就约0.2863），但尾部额外偏差说明规范最短收尾
可能提供强指纹。**严格Target-Spectrum性质仍未达标**；全包平均Shannon熵接近目标只
证明降熵与膨胀趋势，不证明逐位置同分布、独立性、自然协议伪装或抗审查效果。
原始计数含First/Last直方图，分析器和汇总明确保留该失败性质。

### 本机验证、产物与未验证项

- Windows/amd64、Go1.26.0：core全模块、extras全模块、三应用模块vet通过。
  extras HTTP helper使用既有`.venv/Scripts`，没有改系统Python或网络路由。
- app相关兼容回归及正常TLS TCP/代理UDP集成通过；Carakan覆盖H=1/4.5/7.5、两个密码、
  IPv4/IPv6共5/5条件。正常验证本地证书链及localhost名称，无insecure；本轮未跑全app
  测试套件，不能抹去先前记录的Windows平台失败。
- 全obfs测试通过，Carakan四生产文件覆盖475/507语句，约93.69%。Python工具/参考及
  分析测试35/35通过；日志里故意模拟构建/测试失败的输出属于既有工具单元测试，不是
  这些35个测试本身失败。
- 四组各20秒fuzz通过：packing131513次、decode38289次、receive7073次、
  authenticated-state16537次（含seed/调度影响，非覆盖率或安全性证明）。
- 编码/解码微基准六组均0 B/op、0 allocs/op；H=1约22.2/10.7 MB/s，H=4.5约37.3/16.1，
  H=7.5约58.6/26.8。它们与其他验证并行，测的是分片raw字节处理，不含编译/加密/QUIC，
  不作为稳定代理吞吐承诺；没有CPU/RSS长期负载测量。
- Windows race仍以`0xc0000139`启动失败，不记为通过。本机WSL没有安装；未安装新系统、
  未连接VPS。本轮没有Linux runtime/race/netem测试，新增Linux CI入口也尚未运行。
- 全仓format-check仍仅指出既有`presto.go`和`presto_experiment_test.go`，不顺手改旧混淆；
  本轮新增/修改Go文件通过gofumpt，`git diff --check`通过。
- 三平台release编译产物单独放在`build/carakan/binaries/`：Windows amd64、Linux amd64/
  arm64，显式`-dirty`元数据。Windows version/share通过且URI保留4.5；两种Linux只交叉
  编译，未执行。旧根目录与Trident产物哈希不变。
- 与先前Linux已验证的773个Go/Python/模块/构建文件相比，仅5个既有文件变化：两端配置
  接线/fixtures断言和framed PMTU注释，其余768个逐字节不变。旧混淆与拥塞控制实现未改。

配置、谱/位序/收尾规范和限制在`docs/carakan.md`，结果与命令在`build/carakan/`。
本轮没有公网/LTE数据连接、SSH或VPS变更，也没有commit/push/tag/创建Release。

## Carakan后续推进：v2紧凑封装与零线长交织（2026-10-31）

用户随后要求继续尝试接近熵目标、并降低膨胀，不强求严格分布。本轮保留
`build/carakan/`全部126个既有证据文件及三平台二进制，新结果单独在
`build/carakan-refinement/`。不沿用公网授权，没有公网/LTE、SSH或VPS操作。

### 改动及安全边界

1. **固定raw开销84→52字节**：128位随机会话ID与`message<<5|index`合并为24字节
   XChaCha nonce，省去认证头中的重复session/message/index；size由认证明文长度得到，
   count-1高5位与total低11位合并。仍保留64位born、完整128位会话ID、24字节nonce及
   16字节tag。每会话消息号0..2^59-1，失败/部分发送也消费消息号，耗尽即拒绝，不回绕。
   会话内nonce编码单射；跨会话依赖128位随机前缀不碰撞，不声称每包仍有192个随机位。
2. 源流中的nonce先XOR公开的`SHA256(ciphertext_and_tag)[:24]`，接收端可逆恢复，避免
   同会话结构化nonce造成固定初态。这是无额外字节的白化，**不是新增保密/认证强度**，
   不依赖它替代AEAD安全性，也不声称移除了高阶相关性。
3. **零额外字节的循环交织**：密码派生HMAC-SHA256密钥，对程序长度和256字节计数做
   旋转不变PRF，派生循环位移。发送左移、接收按相同直方图求位移后右移，唯一逆变换，
   不搜索、不多次尝试AEAD、不增加随机填充。保持单包字节直方图与长度严格不变。
   它分散而非删除规范收尾接缝；低H直方图空间较小，偏移可能相关，没有严格IID证明。
4. 使用新salt`oh-my-hysteria/carakan/v2`分离所有表/密钥，并冻结自身的无偏置换工具，
   不再耦合Trident编译器。**与未发布v1原型不互通、两端同时更新、无回退**。
   应用版本不变，仍是v1.0.0准备版的dirty构建。配置/URI不增加额外用户参数。
5. 目标熵、L/R、最坏界MTU与接收资源预算不改；片容量96..632，1200字节报文含握手
   必分2..13片，协议32片边界仍覆盖。旧混淆和拥塞控制实现未变。

独立离线探针固定使用v1源包中的Python参考，4个其他公开密码×5目标×512包，先验证
直方图派生交织可逆且无新增字节，包尾TV相较未交织明显下降。原始输出和脚本均保留；
没有使用真实用户密码，也没有根据后续16个UDP密码的结果选表或调参。

### 实际UDP结果与同包消融

每目标8密码×2会话×每方向64条混合尺寸消息，第一批密码编号0..7，与v1基线相同；
第二批8..15作为独立留出。**对照80/80、留出80/80，共160/160成功**。每批内层字节
8,360,960；外层payload为37,347,121与37,348,776字节，包数均38,144。
捕获内容仍仅在内存统计，不保存载荷；所有片≤1232，认证/格式/限速/重放/资源/freshness
及缺片过期计数为0。两批共320个完整方向序列SHA256互异，每目标16个密码谱互异。

| H | v1外层/内层 | v2对照 | v2留出 | 对照payload减少 | v2对照平均Shannon熵 | 留出平均熵 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1.00 | 18.8282 | 12.7467 | 12.7475 | 32.30% | 0.999999 | 0.999998 |
| 2.50 | 4.7598 | 4.0653 | 4.0656 | 14.59% | 2.504547 | 2.504795 |
| 4.00 | 2.4496 | 2.2830 | 2.2831 | 6.80% | 3.999922 | 3.999906 |
| 4.50 | 2.1985 | 2.0492 | 2.0490 | 6.79% | 4.502867 | 4.503534 |
| 7.50 | 1.2581 | 1.1900 | 1.1900 | 5.42% | 7.496801 | 7.496316 |

整体熵仍接近目标，但没有所有H都更精确的系统性改善；某些误差略小、某些略大。
明确收益是边界与封装/分片开销。每1200字节的对照片数依H为13/5/3/3/2，原基线为
19/6/3/3/2。整批payload减少24.28%、包数减少约19.46%，高度受该负载中H=1权重影响，
不能外推为任意应用的节省幅度或稳定吞吐排名。这里只计UDP payload，不含IP/UDP头，
不是运营商计费量；合成内层负载不等于真实公网长连接。

新记录包含同包逆交织后的末字节，可直接做消融，不仅比较两个版本不同的随机样本：

| H | 未交织程序末字节TV | 线上首字节TV | 线上末字节TV | 留出末字节TV |
| --- | ---: | ---: | ---: | ---: |
| 1.00 | 0.0869 | 0.0097 | 0.0112 | 0.0126 |
| 2.50 | 0.4107 | 0.0311 | 0.0326 | 0.0272 |
| 4.00 | 0.3341 | 0.0634 | 0.0701 | 0.0692 |
| 4.50 | 0.5373 | 0.0901 | 0.0898 | 0.0828 |
| 7.50 | 0.6631 | 0.2829 | 0.2751 | 0.2848 |

按同密码合并双向及会话，再对密码取均值；高H的端点样本较少，采样TV本来很大。
这里支持“尾部与首部更接近”，不支持“严格服从目标分布/IID”。额外16个相对位置桶
的对照组每密码最大TV依H为0.0030/0.0101/0.0128/0.0174/0.0534；首尾各8位置计数
也落盘，避免只看最后一个字节。粗粒相邻联合分布相对经验边际乘积的平均TV为约
0.0003..0.0123；分析单元测试刻意保留可漏检相关流的粗粒统计反例，不把它当独立性证明。

### 回归、失败记录与产物

- Windows正常TLS TCP/代理UDP的Carakan五条件、既有混淆兼容回归、core全模块、最终
  extras全模块和三模块vet通过；所有651个合法目标熵的表/容量/收尾检查通过。
- Python参考及工具/分析37/37通过，v2三组完整表/载荷向量与Go逐字节SHA256一致。
  新增nonce元数据恢复、计数器边界/不复用、标准库HMAC交叉检查与旋转不变性测试。
- 专门obfs覆盖率产物有效：Carakan四生产文件517/548语句，约94.34%。四组各20秒
  fuzz通过：packing366016次、decode42858次、receive22855次、authenticated-state18328次。
- 十二条两轮微基准均0 B/op、0 allocs/op；H=1编码20.1..20.3、解码5.5..8.7 MB/s，
  H=4.5约56.5..90.3/33.1..36.3，H=7.5约142..144/48.8..57.2。增加哈希/交织有CPU成本，
  观察值有明显调度/频率波动，不与此前并发跑的基线微基准作稳定性能胜负比较，也不是
  代理吞吐、CPU/RSS或长负载测量。
- 首次“全extras+coverage”失败：无测试包报告Go工具`covdata`缺失，HTTP auth helper
  断言失败（该原有测试固定等待Python启动1秒，原命令没有回收helper stderr，确切原因
  未确认）。日志保留；不安装工具或修改旧测试来遮掩。随后无coverage、`-p=1`的全extras
  通过；另取专门obfs覆盖率。首次部分coverage文件不充作完整全extras通过证据。
- 当前Windows race仍在启动阶段`0xc0000139`失败，不记通过；本轮没有Linux runtime/
  race/netem，远程CI未运行。全仓format-check仍只有两个已有Presto格式问题；本轮Go
  文件单独gofumpt-clean，不顺手改旧算法。
- 三平台新产物在`build/carakan-refinement/binaries/`，显式dirty元数据；Windows
  version/share通过，没有数据连接。Linux amd64/arm64仅交叉编译。旧Carakan/Trident/
  Presto及根目录产物未覆盖。
- 与Carakan v1源包的786个Go/Python/模块/构建文件相比，仅9个Carakan实现、测试或
  分析文件变化，其余777个逐字节相同，接收资源状态文件及其他混淆/拥塞控制代码未变。

详细计数、比较及限制见`build/carakan-refinement/comparison.json`、matched/heldout汇总
和`docs/carakan.md`。信息论约8/H的部分仍不可消除；进一步降低开销不能靠静默削弱认证、
取消握手分片、提高用户熵目标或增加MTU。本轮不宣称严格分布、抗DPI或审查绕过；未做
公网/LTE测试，未commit、push、tag或创建Release。

## Carakan v2：有界公网验证与降熵阶梯（2026-10-31）

本节为之后单独获得授权的公网工作，更新上一节“仅交叉编译/未公网运行”的时间点状态。
**默认H=4及H=7.5/6/3/2已在所测路线完成小流量公网传输**，不是长期稳定或抗审查结论。
没有调整产品算法、默认参数或二进制来取得成功：788个代码/构建文件与公网前v2源包
逐字节一致。固定Windows文件名仍为`oh-my-hysteria-windows-amd64.exe`，只该进程沿用
已有LTE分流；SSH、上传、日志回收和VPS loopback不占该LTE测试预算，未改路由/系统信任。

### 执行历史、失败和两次额外授权

- Linux amd64 release先在VPS实际完成正常TLS H=1/4/7.5双向各16KiB的loopback冒烟，
  **3/3通过**。此后它也运行公网服务，不再仅是交叉编译证据；arm64仍仅交叉编译。
- 首次Gecko前对照`connect error: timeout: no recent network activity`，114265 IPv4
  字节/127包，立即停止，尚未启动Carakan。该失败原因未定位，不抹去或改算为通过。
- 用户明确授权一次Gecko重试。已销毁的密码/私钥无法复用，重新生成随机秘密与证书，
  所以不是严格同密码重测。续测监控缺`traffic_budget.py`时在启动检查退出，未启动任何
  Windows客户端或UDP443测试服务，不算另一次Gecko失败；原记录保留，修复只补辅助文件。
- 修复后的唯一Gecko重试成功：双向各128KiB，日志均1.32Mbps，446866 IPv4字节/478包。
- 随后H=1约10秒`connect error: timeout: handshake did not complete in time`，300368
  IPv4字节/254包，无完成传输，立即停止；原H=4/H=7.5/末Gecko都未启动。
- 用户另行授权从H=7.5下降，不再重复H=1。六档固定7.5/6/4/3/2/1.5，每档一个冷连接、
  双向各32KiB，同一个新随机密码；无新Gecko对照。五档完整通过，H=1.5约10秒握手超时，
  立即停止。它与旧H=1密码不同，不能据此构造受控的H=1..2稳定失败边界。

### 最新阶梯实测

| H | 结果 | 下载 / 上传 Kbps | 观测整连接IPv4字节 / 包数 | IPv4 / 完成测速字节 |
| --- | --- | ---: | ---: | ---: |
| 7.5 | 双向各32768字节完成 | 436.12 / 734.30 | 124882 / 211 | 1.9055 |
| 6 | 双向各32768字节完成 | 533.54 / 689.85 | 150355 / 215 | 2.2942 |
| 4（默认） | 双向各32768字节完成 | 357.77 / 742.62 | 256878 / 315 | 3.9196 |
| 3 | 双向各32768字节完成 | 326.64 / 404.54 | 358459 / 341 | 5.4697 |
| 2 | 双向各32768字节完成 | 121.35 / 728.18 | 657897 / 589 | 10.0387 |
| 1.5 | 握手未完成，无传输完成事件 | — | 240675 / 294 | 不定义 |

五档成功均有客户端连接和服务端认证事件、捕获peer一致、双向传输完成。只能报告
**本轮最低完整通过H=2，首个失败H=1.5**。32KiB测速不作吞吐排名；整连接倍率包含
IP/UDP头、握手、ACK/控制、可能的重传和收尾，不能充作纯封装膨胀倍率。与旧Gecko的
负载和时间不同，不作归一化性能胜负判断；未测公网UDP代理echo、长连接或netem故障注入。

全部外层payload≤1232、字母表外计数0，H=4实测双向边际Shannon熵3.999859/3.999933，
H=1.5虽失败仍约1.513727/1.510266；形态与连接结果分开记录。未采集逐包规范tANS解析、
AEAD验签率、接收重组丢弃率、CPU/RSS或Windows端抓包，不将直方图当作这些指标。
H=1及H=1.5的具体失败机制均未定位；不能判定是中间设备干预或声称成功绕过审查。

### 预算、清理与产物

- 原6MiB IPv4上限、4.5MiB停机线全程不变，首轮114265字节、之后861499字节的种子
  均完整继承而非另加一次；阶梯新增1789146字节/1965包。
- 最终累计 **2650645 IPv4字节/2824包（约2.528MiB）**，capture drops=0、error=null，
  低于原停机线；IPv4观察值不是运营商账单，capture无丢弃不是网络无丢包。
- 全程9次Windows尝试，6次完整通过（Gecko1+Carakan5）、3次初始化失败，确认完成
  测速应用数据589824字节。监控总活跃上限仍300秒，阶梯保留已消耗62秒、仅余238秒。
- driver finally清理后又只读SSH检查公共父目录所有子阶段：本轮进程、UDP443、namespace、
  私钥与临时配置均无残留；Windows客户端与四个runtime均无残留，VPS继续保留至发布。
- 原始失败、依赖启动错误、恢复阶段和阶梯的plan/results/log/budget均保留；分阶段执行
  脚本和manifest在`build/carakan-refinement/public-harness/`，不把不同版本混作同一次运行。
  离线汇总脚本另存`public-harness/post-public/`，未开启额外测试连接。
- 证据入口：`build/carakan-refinement/public/README.md`、`public/combined-summary.json`、
  `public/staircase/summary.json`、`public/cleanup.json`。旧合并结果保留为
  `public/combined-through-h1.json`，旧清理为`public/cleanup-through-h1.json`。
- 公网前索引保存为`artifacts-pre-public.json`，`source.tar.gz`仍是原已验证v2源包；
  更新文档的源码另归档`source-post-public.tar.gz`，二进制没有重建或覆盖。所有211个
  公网前索引文件、v1基线和旧二进制另做哈希复核，详细结论在`post-public-audit.json`。
- 未新增Linux race/netem或远程CI执行；Windows race启动失败、最初extras coverage失败
  以及两个既有Presto全仓格式问题仍保留，未掩盖。未commit、push、tag或创建Release。

## Carakan H<2：本机受损复现与双端公网诊断（2026-10-31）

用户要求调查真实公网失败。新工作独立存放`build/carakan-diagnosis/`，原
`build/carakan-refinement/artifacts.json`索引的344个文件、原release二进制与源包保留。
没有改变core/obfs产品算法或默认值；新增的是可选本机诊断、离线指纹联接工具及独立
echo-only诊断端点，不把它当作新release。详细分析与边界见`docs/carakan.md`诊断节。

### 本机机制验证

- 定位到`floor(H)`分片容量阶跃：旧公网H=2单片容量251、1200字节需5片；H=1.5
  容量98、同尺寸需13片。任一缺片阻止交付；3秒过期和10秒QUIC总握手超时会限制恢复。
- 三密码×H=1/1.5/1.99/2/4无丢包：15/15完成正常TLS与3456字节echo，相关丢弃计数0。
- 每方向50ms延迟，H=1.5/2/4在0%和5%下行外层UDP丢包下均完成；20%时H=1.5
  10.000秒握手超时、客户端10个重组过期且认证/格式/限速丢弃0，H=2/4完成。
  固定seed、不按结果调参；24条件23次完成，1次期望可观测失败，不能写为24连接全通过。
- 原编解码、651档表、认证/资源回归通过；既有Carakan正常TLS TCP/代理UDP集成通过；
  新工具及原Python测试42/42通过；app和独立诊断端点vet通过。未新增race/netem或远程CI。

### 单独授权的两次公网诊断

用户明确选择授权H=2→H=1.5各一次、每方向最多4KiB、首失败停止、沿用原预算。诊断
构建保留原core/obfs及UDP能力/PMTU契约，仅加双端内存包指纹、发送组和100ms计数；
正常TLS、新随机秘密/证书，同密码用于这两档。诊断程序、哈希观测与echo负载会改变
时序，不能当作原release严格重复，也不能把新成功反推为历史失败已修复。

两档均完成双向4096字节：H=2建连0.478秒，新增122418 IPv4字节/114包；H=1.5建连
1.330秒，新增321263字节/393包。H<2不是必然失败。未超出两次授权，也未重跑H=1。

指纹定位：H=1.5上行151/151包到达VPS接收socket，23个内层组均交付；下行242包
全部在VPS网卡出现，Windows读取点匹配227包。5个不完整组的其他片已在建连完成前
到达；最早1200字节组2/4/5只有12/13、11/13、12/13片，内层未交付。19个完整下行
组均交付，完整但未交付组0；未见认证、格式、限速或资源等丢弃。H=2也有一个5片组
缺1片，其余14个完整下行组均交付。4个关闭期间读取在最终Carakan计数快照之后，
因此223个ReceivedPackets与227个原始读取指纹不能直接相减判定解码丢弃。

这把**早期具体缺片**定位到VPS网卡出包之后、Windows诊断socket读取之前，但没有
Windows网卡捕获，仍不能区分运营商、NAT/隧道、进程分流或OS/socket。总缺片包含
关闭窗口，不将15/242伪称稳定网络丢包率。分片放大是优先解释，尚未证实旧失败的
唯一根因或审查介入；本轮不修改算法、取消分片、延长超时或降低TLS要求来“修好”。

新增合计443681字节/507包，全程累计 **3094326 IPv4字节/3331包（约2.951MiB）**，
包括先前所有失败；原4.5MiB提前停机/6MiB预算不变，本阶段额外限制增量1MiB。
监控保留已用163秒，最多再运行90秒，实际16秒；capture drops=0、error=null。
本次完成应用字节16384，连同旧589824共606208。旧9次release尝试与新2次诊断尝试
明确区分，不把它们混成同一受控性能试验。

driver finally清理后再次只读SSH检查两个父目录及所有子阶段，无本轮进程、UDP443、
namespace、私钥或临时配置；五个本地runtime均清理，VPS保留。起初诊断Go构建的变量
命名编译错误、一次vet命令形式错误及其日志保留，均发生在测试客户端启动前，不算
额外公网失败。原344文件及代码、旧二进制的保留核验在新`artifacts.json`中记录。
源包、二进制与诊断驱动单独归档，未commit、push、tag或创建Release。

## Carakan v3：认证纠删修复与本地配对/消融（2026-10-31）

用户要求按下行缺片和分片放大的诊断进一步优化。新结果单独在`build/carakan-fec/`，
没有新增公网/LTE、SSH或VPS操作；累计3094326 IPv4字节/3331包不变。旧v1/v2、
诊断构建及全部历史证据保留。本轮没有延长QUIC超时、改变H、MTU、TLS或握手分片，
默认旧BBR/profiles、Brutal与其他混淆未变。应用版本仍v1.0.0 dirty，未发布。

### 格式与实现

- `oh-my-hysteria/carakan/v3`独立域，与未发布v1/v2不互通，无自动回退。12字节加密头
  将offset改为认证片宽width，count编码数据片数k；固定nonce/头/tag开销仍52字节。
- 等宽系统条带，末片剩余正长度；k=1不加修复，k>1加`min(4,ceil(k/4))`个认证修复片。
  修复Cauchy GF(256)系数为`inverse(j XOR (32+i))`，多项式0x11d；新增原创MIT-0
  `extras/obfs/carakan_fec.go`，没有引入纠删库或其他第三方代码。
- 每个修复片也先单独XChaCha20-Poly1305认证加密，再tANS整形。接收只在规范解码、
  验签和头校验后使用FEC；收任意k个不同合法片可重建缺失数据，恢复补零必须为零。
  最大4阶消元、无无界搜索或外层反馈重传；nonce仍59位消息号+5位片号，部分失败消费。
- 1200字节仍必分2..13个系统片，实际发送3..17包。接收最多28数据+4修复覆盖index31；
  单组最多1832字节，总数据+修复缓冲仍严格≤600KiB、512项/每会话32项、TTL3秒。
- 新增修复收发字节、FEC恢复和失败统计；正常迟到修复单独计数。恢复后迟到系统片
  可能命中重放窗口，不能把所有ReplayDrops当攻击。分析器兼容旧记录，v3源字节加修复。

### 冻结计划与结果

改产品前编译冻结v2测试程序，三密码/seed×H1.5/2/4×无损、5%/20%独立下行丢包、
每31包连续丢3包，共36冷连接，用户态每方向50ms延迟、正常TLS、3456字节echo。
候选版本使用同一工具与计划，不挑seed、不自动重试。v3-no-repair消融在首次比较后
增加，只用本机Go overlay关闭修复，保留v3域/表/分条；不可分发或作为回退配置。

| 版本 | 全条件完成 | H1.5/20%组完成 | 该组建连中位数 | 该组恢复数据片 |
| --- | ---: | ---: | ---: | ---: |
| 冻结v2 | 33/36 | 0/3 | 10.001秒超时 | 0 |
| v3 FEC | 36/36 | 3/3 | 0.331秒 | 40 |
| v3无修复测试消融 | 33/36 | 0/3 | 10.000秒超时 | 0 |

H1.5突发组建连中位数约0.958→0.213秒，均3/3完成。不能外推为稳定成功概率或长期
吞吐排名：仅三次/单元、RNG一致不保证相同TLS/包化/实现损失，运行非CPU隔离。
独立丢包/固定突发不是LTE或容量受限队列模型；额外冗余可能在真实拥塞中反而不利。

**清洁路径成本增加**：相同小连接下，v3总UDP载荷相对v2约+33.6%/34.8%/37.3%
（H1.5/2/4）。80会话原生UDP的混合负载中，H1/2.5/4/4.5/7.5的外层payload/内层
倍率约16.7424/5.6576/3.1092/2.7920/1.7296，较v2约+31.35%..45.35%。因此本轮是
容错权衡，不是降低无丢包膨胀；不能对失败样本按不等应用负载比较“省流”。

### 验证与保留限制

- Go与独立Python纠删向量一致，13+4码字至多4片擦除的3214种子集全恢复；认证失败
  修复不能救回缺片，超能力不交付，补零/宽度/尺寸/冲突/资源/32片mask/重放边界覆盖。
- 全651档tANS表、独立v3向量和旧混淆兼容通过；core/extras全模块、app相关正常TLS
  IPv4/IPv6 TCP与代理UDP及三模块vet通过。Python45/45通过，四组20秒fuzz通过。
- 五个Carakan生产文件覆盖617/659语句（93.63%）。四片FEC编码/恢复微基准约
  2.65..2.98μs/5.15..5.55μs，全部16条两轮微基准0 B/op、0 allocs/op，不作代理性能结论。
- 原生谱80/80完成，8密码×2会话×5目标，内层8360960字节、外层约50.21MB。先前
  `udp-spectrum/`仍保留，但其MessagePackets读至交付口径不代表完整FEC码字；改成
  sender计数器差后另跑`udp-spectrum-final/`，使用最终汇总。所有片≤1232，边际熵
  接近目标但不证明严格IID、均匀位置分布或DPI不可识别，未称所有目标更精确。
- 两条Windows native参数启动错误保留，均未开始样本；之后通过Python参数数组启动，
  不因结果不理想重跑同一条件。旧Windows race无法启动、未执行Linux race/netem/远程CI
  的边界保留；没有新增相关通过声明。既有两项Presto全仓格式差异未顺手修复。
- 三平台release构建单独写入`build/carakan-fec/binaries/`，Windows version/share通过，
  Linux amd64/arm64本阶段仅交叉编译；没有执行任何新公网测试，不复用旧v2的执行结论。
- 原产物、诊断90文件与v2索引344文件均做保留核验；源包、运行脚本、配对计划和测试
  程序分别归档。比较为`comparison.json`，最终谱为`spectrum-final-summary.json`。
  默认配置、版本和Co-Developer署名不变。未commit、push、tag或创建Release。

## Carakan v3：用户授权的有界公网验证（2026-10-31）

用户随后要求公网测试。固定H=2→1.5、每档单个冷连接、双向各4KiB、首失败停止，
继承3094326 IPv4字节/3331包和原总预算。无新Gecko、H=1、自动重试或协议回退。
使用同核心的观测程序，而不是把原release二进制的version/share当成公网执行：
诊断程序只增加内存包指纹/分组/计数，正常TLS、echo-only；798个归档代码/构建文件
在启动前逐字节一致。原v3 shipping候选不重建，诊断构建单放`public-binaries/`，
在VPS先完成正常TLS H=2/1.5 loopback 2/2。Windows公网文件名及既有LTE路由保持。

| H | 结果 | 建连秒数 | 观测IPv4字节 / 包数 | 客户端FEC恢复消息 / 数据片 |
| --- | --- | ---: | ---: | ---: |
| 2 | 双向各4096字节完成 | 0.497499 | 176146 / 160 | 2 / 2 |
| 1.5 | 双向各4096字节完成 | 0.512665 | 290820 / 357 | 7 / 9 |

实际下行修复由两份证据交叉确认：接收端直接FEC计数，与双端内层/外层指纹、交付时
事件顺序。H=1.5服务端163包全见于VPS捕获点，客户端读取152；首个13+4消息只收
12数据+1修复即交付；组15的数据片1/2/3直到结束未见，10数据+3修复仍恢复完整1200
字节，内层指纹匹配。19个下行内层组均交付，实际恢复7消息9数据片，上行194/194
最终到达、22组交付且无需修复。H=2上行两片迟到，先修复后原片命中重放窗口，
不能把其ReplayDrops=2算作攻击或永久丢包。两档认证/格式/限速/资源/freshness/
过期/驱逐/FEC恢复失败均0；无用修复计数是预期行为。

新增466966字节/517包；全程累计 **3561292 IPv4字节/3848包（约3.396MiB）**，包括
所有历史失败，原6MiB/4.5MiB阈值不重置，本阶段另设1MiB增量线。capture drops=0、
error=null，不代表路径无丢包。监控保留179秒消耗，最多再90秒，实际16秒，累计195秒。
全程13次Windows尝试中10次完整完成、3次旧初始化失败，确认完成应用字节622592；
原release、v2诊断和v3诊断各阶段明确分开，不构造同密码受控对照。

本轮只支持“v3核心在这次真实缺片下成功恢复”。诊断哈希/echo负载、新秘密/证书和
路径时变限制仍在；单次/目标不能证明稳定阈值、长期性能或审查绕过。总缺片含关闭
窗口，不把163→152当恒定网络丢包率。没有测v3 H=4，也没有声称shipping release
二进制实际运行了本次公网测速；Linux shipping产物仍是交叉编译，观测Linux amd64
程序才有本次loopback/公网服务执行证据。

driver finally后只读SSH跨所有旧/新目录复核：无测试进程、UDP443、namespace、私钥
或配置残留，六个本地runtime已清理；VPS保留。旧356个公网前v3文件、旧二进制/源包
哈希保留，旧索引为`artifacts-pre-public.json`；当前入口`public/summary.json`与
`public/cleanup-final.json`。FEC-aware分析新增4个单元测试，全Python49/49通过；
观测器使用事件顺序避免微秒并列误判，也区分“晚到数据”和“未到数据”。更新文档与
新工具另存post-public源包，未改产品算法、未commit/push/tag/创建Release。

## v1.1.0 发布准备（2026-10-31）

按用户要求仅将当前 Carakan 认证纠删格式作为发布功能，重写 Carakan / Presto /
Trident 指南，按配置、设计、开销、验证和复现组织。README 仅保留一次功能状态提示，
共同部署和安全说明集中到 `docs/obfuscation.md`。旧版过程不再混入协议指南；本报告、
原始实验目录及 `build/release-v1.1.0/docs-before/` 保留历史，均不作为旧协议发布附件。

`VERSION`、`appVersion` 默认值、Python 项目与 uv lockfile、README 容器示例统一为
v1.1.0，Go 三模块继续使用 `/v2`。新增版本一致性、文档链接及当前格式检查。Carakan
五个生产文件与公网验证核心逐字节一致；Presto 生产文件只增加一个格式空行。其他
改动为示例断言、测试夹具及文件权限数字写法，没有修改算法或拥塞默认行为。

### 验证结果

| 检查 | 结果 | 记录 |
| --- | --- | --- |
| Python 工具、参考与文档 | 53/53 | `python-tests-final.log` |
| core / extras 全模块、app/cmd | 通过 | `go-tests-locked-env.log` |
| core / extras / app 全模块 vet | 通过 | `go-vet-locked-env.log` |
| 全仓 format-check | 通过 | `format-check-locked-env.log` |
| Presto 资源夹具重复 | 100/100 | `presto-fixture-repeat.log` |
| uv lock 离线一致性 | 通过 | `uv-lock-check.log` |
| 三平台 release 构建 | 通过 | `build-final.log`、`build-commands.json` |
| Windows 离线 CLI / share | 6/6 | `smoke-summary.json` |

实际 Go 回归使用 `uv run --locked --offline go test -count=1 -timeout=5m
./core/... ./extras/... ./app/cmd`。初次使用系统 Python，因缺 Flask 导致 HTTP 认证测试
失败；改用项目锁定环境后通过，没有修改认证代码。README 示例从 4.5 调整为默认 4.0
后同步更新相应断言。另一次资源测试暴露 `prestoTestHeader()` 在循环中跨秒生成不同
born 的夹具问题；改为一次固定出生时间，保留资源及 freshness 断言并重复 100 次通过。
此前两个 Presto 格式差异已修正。首轮失败及修正前日志均保留在本轮目录。

### 候选与发布状态

候选仅写入 `build/release-v1.1.0/binaries/`，三个文件名保持既有约定，并附七份适用
许可/说明和 `SHA256SUMS`。`source.tar.gz` 为当前源码快照，`summary.json` 与
`artifacts.json` 记录本轮元数据及哈希。原 Carakan 公网归档 411 项逐项哈希再次通过，
旧各阶段索引和候选不覆盖。

Windows 实际执行 `version`、`--help`、`check-update`，及 README 中 Carakan /
Presto / Trident 三种配置的 `share`，合计 6 次离线检查；没有启动客户端连接。
三平台均核对本地模块路径、GOOS/GOARCH、trimpath 和 dirty 构建元数据。trimpath 下
`go version -m` 不保留链接器参数，版本注入另以实际构建命令和 Windows 运行输出确认。
Linux amd64/arm64 仅交叉编译，未新增 Linux 执行、race、netem、Docker 或公网验证；
app/internal 全套 Windows 既有环境限制仍见前文，没有改算为本轮全量通过。

候选明确标记基线提交 `-dirty`，不是已发布的提交产物。正式发布前仍需审核、提交并
从确定提交重建。此次未 commit、push、tag 或创建 Release；VPS 保留，无新增 LTE 流量。

## Servo 开发接入（2026-11-06，计划进入 v1.2.0）

完整规格、计量及失败记录见 [Servo 实现记录](docs/designs/01-SERVO-IMPLEMENTATION.md)，
配置见 [Servo 指南](docs/servo.md)。应用版本暂为 v1.1.0 dev，CHANGELOG 列为 v1.2.0
Unreleased，不因仅完成 Servo 就封版。没有 commit、push、tag 或创建 Release。

- 已接入跨数据报两容器装箱、有限异步队列、独立包/消息去重、会话轮换、错误通道、
  统计、client/server 配置、分享链接及 cleanup 包装。没有 cover、padding、FEC 或 ARQ。
- 保留正常 TLS、1200B 内层 / 1232B 外层限制、原默认 CC 与旧协议行为；OOB/GSO/ECN
  不旁路。quic-go 仅新增 opt-in 发送时间/RTT/PTO/loss 观察，不重写原 CC 字节记账。
- Windows core/extras 全模块、app/cmd 与 quic-go 根包通过；Python 57/57；vet、格式
  与 diff 检查通过。Linux Servo / 时间队列回归及 race 通过，四组 fuzz 各 20s 通过。
- 隔离 Linux MTU1280、20ms delay、5% loss 下 TCP 通过；无随机丢包条件的代理 UDP
  正常。实际 pcap 的 762 个目标外包全部认证/语法通过，最大观测 payload 1142B。
- 同负载配对实验中，Servo 的混合突发 UDP 倍率为 1.0836..1.0931，300KiB 长输入为
  1.0861..1.0922；只属于这些回环样本，不是长期吞吐或家族不可识别结论。
- 新 VPS Gecko 对照与 Servo 各一个实际 dev CLI 冷连接，正常 TLS，均完成双向各
  4096B。Servo 应用完成后的两条 Close 取消警告保留，没有写成全程错误计数为零。
- 公网 UDP443 数据面累计从 3561292B / 3848 包 / 195s 续记，现为 **3628142B /
  3955 包 / 223s**；capture drops=0、error=null。未清零旧失败消耗，未触及提前停止线。
  SSH/工具链控制面不在此计量内，Windows 固定进程名及既有分流/系统信任/路由未改变。
- 新 VPS 保留；临时服务、namespace、私钥和配置清理，复核无 UDP443 与本轮测试进程。
  旧协议、v1.1.0 候选和历史原始证据不覆盖。开发构建及完整日志独立存于
  `build/servo-complete-20261106/`。

保留初次编译/夹具失败、VPS 工具链 URL 404 与 SSH 控制中断记录。已有 Windows race
环境启动问题不改算为通过；本次通过的是 Linux race。ARM64 仅交叉编译，家族识别与
长期稳定吞吐仍未验证。

## Tasman 开发接入（2026-11-06，v1.2.0仍未封版）

当前指南：[Tasman](docs/tasman.md)；冻结、完整命令环境及失败边界：
[实现记录](docs/designs/02-TASMAN-IMPLEMENTATION.md)。完整本地证据独立存于
`build/tasman-complete-20261106/`，不覆盖Servo/Carakan或v1.1.0候选。

- 完成SOURCE/REPAIR/COVER/SHORT、固定宽度短代际、GF(256)/0x11d两行Cauchy、
  跨代记录重组和独立消息去重；配置/URI/cleanup接入，仍需显式opt-in。
- 有限公平队列及绝对整形期限，独立可执行Rdata、已承诺Rrepair、不可转用的tiny条件
  预留与实际例外、有限尾窗口；所有封装/零尾/修复/cover/部分写均计费。无外层ARQ。
- QUIC按2*inner packet+62保守预留并pacing，恢复报告增加有限guard；不假装有逐外包
  ACK/loss/ECN或精确wire RTT。旧模式的负单调时刻回归发现并修正，未改默认CC/TLS。
- Windows core/extras全模块、app/cmd、quic-go根包和ackhandler通过；Python59/59，
  并发/取消/轮换/许可20次重复，Linux race与三组20s fuzz通过。
- IPv4/IPv6、首Initial片丢失的正常TLS TCP/代理UDP通过；隔离MTU1280、20ms延迟、
  独立5%loss和最终相关loss/乱序TCP样本通过。首轮相关损伤IPv6超时仍保留。
- 最终pcap **1157包**均认证/语法通过，最大payload **1229B**。固定trace长300KiB的
  Tasman UDP倍率1.5241..1.7676；孤立1B为63×，tiny例外明确计数，不宣传严格2×。
- 最终三平台dev构建完成；ARM64只交叉编译。共享coverpkg按源block OR合并，七个
  Tasman生产文件覆盖987/1161（85.01%），不是代码安全证明。
- VPS Gecko/Tasman各一次冷连接，正常TLS，均完成双向各4096B。Tasman完成后有
  一条消息23的Close取消警告，不宣称无任何错误或基于CLI用时推断吞吐优势。
- 公网累计现为 **3773303 IPv4字节 / 4226包 / 254s**，本轮新增145161B/271包/31s，
  capture drops=0、error=null。旧失败消耗未重置；后续必须使用此新种子。VPS保留，
  临时服务/namespace/配置/私钥清理，未改系统信任或路由。

未完成：单独no-aggregation消融、持续高PPS/单核/多NAT吞吐认证、完整外层反馈/ECN，
以及真实其它UDP和未见密码的低误报率分类。开发接入完成不等于研究门槛全部通过，
不封版v1.2.0；没有commit、push、tag或Release。保留tiny预留修正、mock构造器编译
失败、负时钟panic、HTTP夹具启动波动及早期突发损伤失败的原始日志。

## Mariner 与 v1.2.0 发布准备（2026-11-06）

完成Mariner v1：方向分离信封、密码编译HMAC流/非线性表/图、全位置交织、平衡两片、
规范padding/delta、认证后热点缓存与有界重组。客户端、服务端、URI与cleanup已接入，
不改变默认BBR、Brutal协商、TLS或其它混淆线格式。共享Servo状态工具只提取已认证入口。

- 独立Python/Go profile/图/AEAD向量一致；11520个长度图、35928个片长/delta组合通过。
- Windows Go1.26.10的core/extras/app全模块及QUIC根包/ackhandler回归通过，Python
  **63/63**；并发/关闭/路由/同NAT20次，vet与格式检查通过。
- Linux Go1.26.10 race、Wire/Plain/AuthenticatedTrace各20s fuzz，IPv4/IPv6、首Initial
  外包丢失、MTU1280、延迟/5%loss/相关loss乱序样本通过。最终pcap **915包**均通过
  关系/AEAD/规范检查，最大payload **948B**。之前两批证据独立保留。
- 最终6532B混合trace的Mariner UDP倍率1.4132..1.4605；300KiB长流1.4000..1.4340；
  孤立1B为81..84×。hot900结构编解码4668/3221ns、0alloc，完整Write1200约229634ns、
  16864B/45alloc，冷图编译仍是主要成本。五个obfs生产文件覆盖526/602（87.38%）。
- 12个公开测试PSK、同r/L/方向的盲分类及阶数/公共池/交织/关系/δ消融已执行。
  主模式无稳定密码区分收益；真实公开UDP的1%FPR校准未跨捕获泛化。完整负结果、
  样本、来源哈希和区间见[实现记录](docs/designs/03-MARINER-IMPLEMENTATION.md)。
- 扩大全app测试暴露旧证书夹具地址不兼容，改用标准回环和临时端口，保留证书/SNI断言。
  旧Go1.26.0出现一次高位指针损坏，与官方77975/78041的Windows抢占问题吻合；使用
  官方Go1.26.10重测和重建，不关闭ML-KEM或TLS。旧失败与下载代理失败均保留。
- 公网Gecko/Mariner各一次正常TLS冷连接，均双向各4096B，无重试/回退。新增143689B、
  214包、34s，最终累计 **3916992 IPv4字节 / 4440包 / 288s**，capture drops=0，
  monitor error=null。此为后续唯一有效种子，仅剩12s；不再进行本轮公网数据测试。
- 临时服务、namespace、私钥及配置清理，VPS保留；430个生产Go文件与远端验证源码一致，
  公网Linux候选哈希一致。原Servo180、Carakan411、Tasman317项证据逐项重新核验。

已统一VERSION、CLI、Python项目与lockfile、README和CHANGELOG到v1.2.0；工作区推荐
Go1.26.10。三平台优化候选、分平台压缩包、适用许可、SHA256和源码清单位于
`build/release-v1.2.0/`，Windows CLI/share六项冒烟，Linux ARM64仅交叉编译。
整理了当前指南与共同约定，重复告诫收敛，设计和历史原始结果留档。

本轮为发布准备，候选标明HEAD-dirty；未提交、推送、打tag或发布。正式发布前应审核
全部既有未提交工作，授权提交后从该提交重建，详见[发布清单](docs/release-v1.2.0.md)。

## OMHY v1.2.1：同步 Hysteria v2.14.0

以 `fb25dc8` 为 Hysteria 基线合入 `app/v2.14.0`（`c2b181e0`）的四个提交：
表达式 ACL、每请求的认证 ID / 客户端地址、UDP 转发优化、QUIC 更新和横幅工具。
原有 ACL 配置由上游翻译器兼容；新版工具支持 `acl translate` 和 `acl test`。

对 `third_party/quic-go` 单独做三方合并：旧基线 `a10df75c260c`、OMHY 工作树、
新基线 `2895f039137a`。三模块在工作区外也解析到此本地 fork。新增回归覆盖
同步首 Initial 的发送时间和 Tasman 额度，以及 MTU 探测丢失后先报告、再回收采样记录。
详见 [QUIC fork 说明](third_party/quic-go/OHMY-FORK.md)。

Go 1.26.10 Windows：`core/...`、`extras/...`、`app/...`、QUIC 根包 / internal / HTTP/3 /
qlog 回归通过；定向 race、vet 和 63 项 Python 测试通过。Windows MinGW 的默认 race
链接产物启动报 `0xc0000139`；显式链接 `-ldflags="-linkmode=external -extldflags=-lsynchronization"`
后执行通过。仅原样恢复了合并前已缺失、仍被引用的 `docs/obfuscation.md`（v1.2.0 快照）。

`build/omhy-v1.2.1/` 的 Windows amd64、Linux amd64 / arm64 产物已用 `build -r`
重建，替换此前的 dev 构建。Windows `version` 实测为 `BuildType: release`；
Linux 两个平台为交叉编译，三个二进制的 `SHA256SUMS` 已更新并核验。
当前源码标识仍为 `HEAD-dirty`，尚未正式发布。本次未使用公网 VPS。合并验证日志位于 `build/merge-omhy-121/`。

## NetFront v1 开发构建（2026-11-20，本机验证）

- 配置与线格式见 [NetFront](docs/netfront.md)。主路共用 Presto 的实现、使用 NetFront 派生的独立密钥。副路只使用当前主路会话，支持同 IP 不同 NAT 源端口。
- Go 1.26.10 / Windows amd64：`go test -count=1 -timeout=5m ./core/... ./extras/... ./app/...` 通过。`extras/obfs` 和 `app/cmd` 的 NetFront 定向 race 通过（同上方 MinGW 外部链接参数），`go vet ./extras/... ./app/...`、格式检查及 63 项 Python 测试通过。
- 正常 TLS、64 KiB 双向 TCP 回显及 32 条代理 UDP 回显在 IPv4 / IPv6 两种回环部署通过。另用独立 UDP socket 验证了两端真实小包走副路、阻断全部副路时仍由主路交付、调换端口顺序时不建立副路；两个同 IP 客户端同时运行，模拟副路已写出却返回错误，未见串包或重复交付。
- 两个方向的副路认证头由独立 Python 向量交叉核对。8 个密码各取 2 个会话，在相同输入和模拟时钟下观察到不同分布，并逐步核对主路包数与字节预算。没有使用真实游戏样本，也没有从这些结果推断分类效果。
- 本地 `build/netfront-dev/` 存放 Windows amd64 和交叉编译的 Linux amd64 / arm64 测试程序、许可及 `SHA256SUMS`。版本标识 `v1.2.1+netfront.1`，采用 `release` 编译参数；已核验三个二进制的 SHA256，Windows 实测 `version` 和 README 示例 `share`。这一阶段未连接公网测试机。

## NetFront v1 首次公网验证（2026-11-20）

**结果：三条副路双向可用、TCP 校验通过；代理 UDP 回显不完整。** 使用新测试 VPS、独立账本，没有复用旧 VPS 或监控种子。Windows 客户端使用原名 `oh-my-hysteria-windows-amd64.exe`，服务端为 Linux amd64，二者均核对 `v1.2.1+netfront.1` 候选的 SHA256。连接使用临时 CA、正常证书链及名称验证、BBR standard；服务端 ACL 只允许访问本机两个指定的回显端点。TCP 和 UDP 共用一次冷连接，没有公网补测。

| VPS 端口 | 收 / 发包数 | 收 / 发认证数据帧 | 最大 UDP 载荷（收 / 发） |
| --- | ---: | ---: | ---: |
| 443（主路） | 171 / 205 | — | 1112 / 785 B |
| 31011 | 7 / 8 | 4 / 2 | 288 / 308 B |
| 31012 | 3 / 2 | 0 / 0 | 141 / 198 B |
| 31013 | 5 / 7 | 0 / 3 | 219 / 232 B |

- `eth0` 上按本机地址、测试端口及方向过滤：**153838 IPv4 字节 / 408 包 / 8.682 秒服务活动时间**；抓包丢弃 0，未保存包内容。主路为 376 包、146020 IPv4 字节；32 个副包中有 3 个请求、3 个挑战、9 个数据帧和 17 个无业务包。副包类型使用测试密钥在内存中认证后计数，仅凭包长不能做这个判断。SSH 控制及二进制上传不在该数据面口径内；该口径也不证明全程经过某个运营商。
- TCP 回显双向各 **24576 B**，内容校验通过。UDP 发 **48 条 / 2816 B**，收到 **45 条 / 2688 B**，已收到的内容全部匹配，未观测到重复。缺少 3 条回显共 128 B。此次没有在远端应用回显点记录消息序号，因此不能区分上行、下行或端点丢弃；**不能把 3/48 当作单向丢包率，更不能归因于某条副路**。
- 公网前用 VPS 的 `lo` 验证两条副路，TCP 及 UDP 48/48 通过。公网后只在 Windows 本地做对照：原样的发送后集中接收模式在普通 UDP 回环收齐 48/48；同一版本的真实 CLI 在直连回环，以及主路 / 三副路单向分别延迟 65 / 12 / 115 / 35 ms、独立映射且不注入丢包的回环中，也均为 48/48。未复现现场缺包。下一次若诊断该现象，应先在客户端发送/接收和服务端应用收取/回写四处记录测试序号。
- 公网按 384 KiB 提前停止、512 KiB 硬计数线、10 秒服务期限执行；该轮低于三者。收尾确认本轮远程目录（含临时证书私钥及配置）已移除，测试进程为 0，四个 UDP 端口均可重新绑定。原始计数及本机诊断归档在 `build/netfront-field-20261120/`。

## NetFront `.2` 候选代理验收（2026-11-20）

**两副路、三副路均通过实际应用代理验收。** 使用 `build/netfront-rc2/` 的未发布候选 `v1.2.1+netfront.2`。修复同地址续期撤销旧凭证过早的问题；旧代仅接收在途数据、最长 2 秒且不超过原到期时间，不影响新路径证明。

- 20 次 Windows → Linux 公网传输对照（13 次 NetFront、7 次 Presto），正常代理握手、同流 TCP 前后两段校验全部通过。所有 1656 个应用 UDP 请求均被 VPS 收到并成功回写。对照和 NetFront 都观察到回程缺失；原方案的逐样本 90% 线路质量线没有全部达到，和实际代理功能分开记录。
- 在相同候选上再做两次真实公网应用验收。两种配置各用一条 OMHY 连接完成 HTTP GET、HTTP CONNECT 经 TLS 1.3 下载并校验 24 KiB、SOCKS5 经 TLS 1.3 上传并校验 16 KiB，以及 SOCKS5 UDP ASSOCIATE 查询 DNS。两个 DNS 事务均首次发送即得到正确应答。
- 另验证了副路续期、故障恢复、并发访问、错误凭证拒绝和与 `.1` 的互通。真实时钟回环 615 秒、20500 次回显均通过，发送会话在两个方向均轮换成功。Windows 三模块回归及 3 轮定向 race、Linux amd64 3 轮定向回归通过。
- [完整报告、二进制哈希和原始证据入口](docs/network-test-netfront-2026-11-20.md)。同台 VPS 账本从上节接续，终值 3834448 IPv4 字节 / 10272 包 / 200.616 秒；无抓包丢弃，临时监听、进程和配置已清理。

## OMHY v1.3.0 分发构建（2026-11-20）

维护者接受 NetFront `.2` 的代理功能验收结果。本版采用该实现，更新版本元数据与[发布说明](docs/release-v1.3.0.md)。上节的公网样本和哈希仍属于 `.2`；以下核对的是最终 `v1.3.0` 程序。

- **来源：** 在公开 OMHY v1.2.1 (`4ffa22b6ebbb55477dc3527164f168244542d1fd`) 的独立检出中加入本版改动并执行 release 构建。去掉公开树上 7 个旧 QUIC 文件；保留新版 `http3/qlog/event.go`、`internal/israce/` 及本地扩展。三模块单独使用 `GOWORK=off` 也解析到该 fork。构建早于维护者的发布提交，程序中的 `CommitHash` 如实标记为 `4ffa22b6ebbb55477dc3527164f168244542d1fd-dirty`。
- **构建：** Go 1.26.10，`BuildType: release`，`-trimpath`、`-s -w`、`CGO_ENABLED=0`。Windows amd64 原生运行 `version`；Linux amd64 / arm64 为交叉编译，核对了 ELF 架构、Go 构建信息与链接参数。三个平台分别与 `.2` 对照，所链接的 Go 依赖列表一致。
- **回归：** Windows 三模块和 QUIC `http3/qlog` 测试通过（33 个有测试的包），Python 65 项通过；`go vet ./app/cmd ./extras/obfs` 通过。用最终分发的 Windows 程序同时作为客户端和服务端，在本机回环复验了两副路、三副路的分享链接、HTTP 网页、HTTPS 下载、SOCKS5 上传和 UDP DNS；两次 DNS 均一次成功。最终版与 `.2` 互换客户端/服务端，TCP 内容一致、UDP 各 72/72。本次分发检查未增加公网代理样本。
- **交付：** `build/release-v1.3.0/assets/` 内是沿用原名的三个二进制、`LICENSES.zip` 和 `SHA256SUMS`。许可包逐文件核对；本地 `checks/` 保存构建参数、架构、依赖与应用校验结果。

| 分发二进制 | SHA256 |
| --- | --- |
| `oh-my-hysteria-linux-amd64` | `5cc898beea5f9912fcfca8ca32216c24ae789807366e800277da8d3b854a9ef9` |
| `oh-my-hysteria-linux-arm64` | `42174979689df352e98bcdadec12323c36ef188fefaeb81aa6b7ddcd99af9a5c` |
| `oh-my-hysteria-windows-amd64.exe` | `b14d3526594c810e3ee24b7f24c9197fb5282ae5eec8ee120a2defac703b9603` |

## OMHY v1.4.0 分发构建（2026-12-03）

- **身份：** Go 1.27.4，`python hyperbole.py build -r`。Windows 附件报告 `Version: v1.4.0`、`BuildType: release`。源码工作区无 Git 元数据，`CommitHash` 为 `Unknown`。
- **平台：** Windows amd64 原生运行；Linux amd64、arm64 交叉编译并核对 ELF 架构。三个程序的 Go 构建信息均确认了目标平台、`CGO_ENABLED=0` 和 `-trimpath`。
- **回归：** 本机 `app`、`core`、`extras` 全量 Go 测试及 65 项 Python 测试通过。三个应用模块以及本地 QUIC 主包、`internal/...`、`http3` 的 `go vet` 通过。
- **最终附件回环：** 用 Windows Release 程序复用同一 CA 签发 ML-DSA-44、65、87 叶证书。三组配置分别导入生成的分享链接，覆盖 `prestokmac`、`prestolitekmac` 以及两个固定混合交换组；每组均完成上传和下载各 64 KiB，且拒绝与本地固定组冲突的链接。
- **交付：** `build/release-v1.4.0/assets/` 内的 `SHA256SUMS` 校验三个二进制和 `LICENSES.zip`。许可包中的七份文件均与项目原件一致。

## OMHY v1.4.1 分发构建（2026-12-07）

- **身份：** 三个平台均使用 Go 1.27.4 和 `hyperbole.py` 的 release 构建路径（`-s -w -trimpath`）；`VERSION` 为 `v1.4.1`。工作区无 `.git`，`CommitHash: Unknown`。
- **Windows amd64：** 使用 MSYS2 MinGW-w64 GCC 16.2.0。Release 程序原生运行，PE 导入表仅列 `KERNEL32.dll` 和 `msvcrt.dll`。
- **Linux amd64 / arm64：** 在 Windows 上使用 Zig 0.14.1 交叉编译。每次将 `OH_MY_HYSTERIA_PLATFORMS` 设为单个目标，设置 `CGO_ENABLED=1`、`CGO_LDFLAGS="-O2 -g -static"`；`CC` 分别为 `zig cc -target x86_64-linux-musl`、`zig cc -target aarch64-linux-musl`。两个附件分别为 x86-64 和 AArch64 的静态 ELF64，无动态加载器或动态段；本次未在 Linux 主机运行。
- **构建信息：** `go version -m` 确认三个附件均启用 CGO，目标平台正确，包含 `go-libaegis v0.2.16` 和 `raptorq v1.6.0`。
- **回归：** Windows 上 `app`、`core`、`extras` 全量 Go 测试、`go vet` 和 65 项 Python 测试通过。Goanna、Presto AEGIS 和 ML-DSA 的专项竞态测试，以及禁用 CGO 的相关回归测试通过。
- **Windows 正式程序实连：** 用 `cert mldsa` 设置 90 天叶证书、5 年 CA，签发含通配符和 IPv4 SAN 的 ML-DSA-87 证书。通过分享链接导入配置，验证通配符内的具体域名，固定 `SecP384r1MLKEM1024`；Goanna 和四种 Presto AEGIS 模式各完成 64 KiB TCP 和 768 字节 UDP 回环。这是本机互通验证，不是公网性能测量。
- **交付：** `build/release-v1.4.1/assets/SHA256SUMS` 已用 `sha256sum -c` 校验三个程序及 `LICENSES.zip`。许可包包含项目、AEGIS、RaptorQ 和本次构建所用运行库的许可文件。
