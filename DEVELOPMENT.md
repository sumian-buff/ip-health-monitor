# IP 健康监测 4.1.0 开发与验证

本项目面向 Windows x64。一般用户用 [Windows 发行包](https://github.com/sumian-buff/ip-health-monitor/releases/tag/v4.1.0)。使用开发环境运行源码不会安装保护服务，也不能从任意开发目录启用该服务。

## 组件与数据边界

- `main.py`、`window.py`、`lamp.py`、`ui4.py`、`pages.py` 实现桌面灯、向导、可选功能与原因提示。`handbook.html` 是 F1 离线手册。
- `monitor.py` 沿用 `engine.py` 的单写入线程与证据更新逻辑。`judgement.py`、`contract.py`、`incidents.py`、`limits.py` 管理判定、事件与来源额度。旧守护仍由 `guard.py` 只读接入。
- `discovery.py` 与 `localcheck.py` 检查监听进程和代理配置。`audit.py` 静态识别部分 [Xray 路由](https://xtls.github.io/en/config/routing.html) 和 [sing-box 规则](https://sing-box.sagernet.org/en/docs/configuration/route/rule/)。外部规则集、Mihomo、动态选择、未列域名及 UDP 的实际分流可能无法静态确认。
- `sources.py` 限制请求目标和代理，`onboarding.py` 管理临时证据，`enrichment.py` 管理 DB-IP Lite 与可选 [IPQuery](https://ipquery.io/developers/api/)。没有主动访问 AI、支付站点或读取浏览器会话的步骤。
- `gate.py` 和 `manager/IPCheck.cs` 通过当前会话的用户级命名管道通信。`--allow-warn` 仅确认离线库分歧、静态分流未知。已启用朋友保护时，Claude 的命令行入口还要与服务登记路径匹配，启动前二次核验。其他被监测目标独立判定。参考 [Claude Code 代理支持范围](https://code.claude.com/docs/en/network-config)。
- `localdata.py`、`repository.py` 沿用配置格式 4、数据库版本 400 和 4.0 判断记录格式。个人目录是 `%LOCALAPPDATA%\IPHealthMonitor`。本机地址与可选凭据使用当前用户 DPAPI，摘要用于分组和绑定。状态快照不用于放行。
- `manager/InstallManager.cs`、`manager/Maintenance.cs` 负责当前用户安装和公版 RC3 的并排升级、回退。严格核对旧发行清单与逐文件摘要。仓库中的「发行参考清单-勿用于不同构建.json」固定代表公版 4.0 RC3。请勿拿新清单覆盖。历史 `manager/transfer.py` 只服务于 3.2.0 与原 RC3 的迁移，4.1 使用内置管理器。

## 可选 Claude 保护

第一次确认绑定后，用户主动勾选并保存，已安装客户端才会申请管理员权限。`shield_bridge.py` 核对组件内嵌的 SHA-256，通过 Windows 权限窗口启动固定的助手程序。启用、修复或移除都要求原用户身份。撤销选择时按归属移除服务和规则。禁用期间不进行保护出口核对。

- `shield/Setup.cs` 将组件和归属记录放在受保护的 Program Files 子目录，注册服务 `IPHealthClaudeShield41`。服务依赖 BFE，使用 LocalSystem。每台机器只支持一个保护所有者。已有独立守护时拒绝叠加。用户目录内 `shield-owner.bin` 存放 DPAPI 保护的同意记录、绑定摘要及来源等待时间。
- `shield/Targets.cs` 在固定的产品目录发现文件，限制路径并离线核对发布者签名。定期检查受支持的新版本。未知、重定向或未核实的路径不能继承放行。未登记路径在加入前可能独立联网。用户可写的应用目录和同用户恶意进程不属于安全隔离边界。
- `shield/Policy.cs`、`Native.cs` 使用专用的 Windows Filtering Platform 提供程序和子层。按 SID 和应用标识创建 IPv4、IPv6 连接阻断，核实后只给当前目标临时添加绑定的 IPv4 回环 TCP 端口例外。事务内读取规则核对条件。已登记的旧路径保留阻断，移除时依据归属清单清理。实现依据见微软的 [对象生命周期](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)、[过滤仲裁](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration) 和 [ALE 重新授权](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)。其他系统规则仍可能使连接失败。
- `shield/Channel.cs` 与 `shield_bridge.py` 通过专用本机管道通信。客户端交叉核对服务 PID，服务核对用户、进程身份及安装文件摘要，复查代理端口监听者和启动时间。消息只传绑定摘要、端口、进程与单调计时信息，服务不需要明文公网地址。
- `claude_shield.py` 经确认的本机 HTTP 代理查询 [ipify](https://www.ipify.org/)。活跃时一般 25 秒一次，单次超时 6 秒，匹配证据从发起起算最多 36 秒。一次短暂超时可以在原有效期内重试。检测到出口变化即撤回请求，本轮恢复需两次匹配，至少间隔 10 秒。前提还包括两家公共证据、代理身份、无明确分流冲突。保护只检查该代理访问核验来源的出口。
- `shield/Runtime.cs` 每次授权最多申请 4 秒，受以上证据中最早过期时间约束。正常轮询约 200 毫秒，另设超期监视线程。受调度、会话与系统策略影响，4 秒是单次申请上限，不是物理断网延迟保证。服务关闭时动态例外随会话消失。不要把系统启动早期、保护组件被管理员关闭或删除后的状态当作已验证。

## 构建

在具有 Windows 桌面、DPAPI 和 .NET Framework x64 C# 编译器的系统上，使用 Python 3.11.9 x64。第一次安装依赖需要软件源或匹配的本地 wheel 仓库。

```powershell
py -3.11 -m venv .venv
$py=(Resolve-Path -LiteralPath .\.venv\Scripts\python.exe).Path
& $py -m pip install --disable-pip-version-check --only-binary=:all: -r requirements.txt
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:QT_QPA_PLATFORM='offscreen'
.\build.ps1 -Python $py
```

脚本先执行回归测试，再构建正式助手、可视客户端、终端工具与安装管理器。发布前在新目录构建，重复构建需分别指定空的 `-Destination` 与 `-Scratch`。编译时间和工具版本会影响二进制摘要。实际使用客户端前应关闭测试终端，避免继承 offscreen 模式。

## 普通用户级验收

```powershell
& $py tests\release_walkthrough.py --build .\dist --screens .\ui-light
& $py tests\release_walkthrough.py --build .\dist --screens .\ui-dark --dark
& $py tests\accelerated.py --build .\dist --out .\matrix.json
& $py tests\shield_day.py --build .\dist
& $py manager\build.py .\dist --fixture
.\dist\ManagerFixture.exe .\dist .\fixture.png
```

向导从成品的 PYZ 读取业务模块，解释器和系统库由测试环境提供。模拟网络、服务、授权与启动集成。可在最后一行追加已解压的原公版 RC3 媒体根目录，验证快捷方式的升级、冲突回滚及旧版恢复。安装测试只在新建的临时目录中工作，输出该目录供复核。不要把测试二进制或目录打入发行包。

```powershell
$cc=Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$common=@('/nologo','/platform:x64','/optimize+','/codepage:65001','/reference:System.ServiceProcess.dll','/reference:System.Web.Extensions.dll','/reference:System.Security.dll')
$src=@(Get-ChildItem -LiteralPath .\shield -Filter '*.cs' | ForEach-Object { $_.FullName })
& $cc @common /target:exe /main:ShieldChecks /out:dist\ShieldChecks.exe @src tests\ShieldChecks.cs
.\dist\ShieldChecks.exe
& $cc @common /target:exe /main:ChannelCheck /define:CHANNEL_TEST /out:dist\ChannelCheck.exe @src tests\ShieldChannel.cs
.\dist\ChannelCheck.exe
& $py tests\release_channel.py --build .\dist --fixture .\dist\ChannelCheck.exe
```

原生单测默认只用合成目录。为 `ShieldChecks.exe` 追加 `--local-read-only` 可取得本机已识别的签名程序数量。管道测试使用独立测试名和回环监听，不安装服务。独立的 `tests/ShieldLab.cs` 是需要管理员权限的系统集成测试，只有专用测试构建才参与编译。只允许在批准的隔离测试环境使用。它会创建临时测试服务，规则只匹配测试文件，最后执行移除和回读。正式构建没有相应测试入口。

## 驻留与封包

```powershell
& $py tests\run_soak.py --build .\dist --directory .\smoke --seconds 600
& $py tests\verify_soak.py .\smoke
& $py manager\package.py --build .\dist --out .\release
& $py tests\release_archive.py --build .\dist --zip .\release\IPHealthMonitor-4.1.0-Windows-x64.zip
```

测试的 Job 只包含指定测试进程。10 分钟检查记为 SMOKE。完整 24 小时驻留须在全新目录执行 86400 秒并另行验收心跳、事件与清理。虚拟时钟演练独立报告。测试文件可能带有本机路径，不随发行包分发。

封包器按应用清单、明确的文档和第三方许可清单生成 ZIP。新构建文件或依赖变动需独立复核。安装管理器 `--verify-media` 仅核对媒体，`--verify` 优先核对已安装版本。ZIP 验收脚本用可信的本地构建逐字节验证，可用 `--extract` 指定不存在的目录。SHA-256 核对内容一致性，不能证明发布者身份。
