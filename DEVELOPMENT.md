# IP 健康监测 4.0.0-rc3

Windows x64 桌面端、只读命令行、当前用户安装管理器、独立的 3.2.0 升级和回退工具，以及离线回归用例。该目录用于开发和复核。一般用户请用成品包中的「安装管理.exe」，不要直接运行源码。成品均未签名。

## 能核实的范围

通过已选的本机 HTTP 或 SOCKS5h 代理，核对 Cloudflare、IPinfo 回显的公网地址和地区。Windows 端同时读取代理身份、网络变化和已接入的 Claude 守护报告。地区、地址与网站事件独立记录。桌面灯不读取平台内部风控库，不尝试登录，不拦截浏览器或用户自行打开的客户端。静态判断未涵盖 UDP、未列出的域名、动态选路及未识别的脚本和外部规则。程序没有登录高敏感站点的自动测试。

## 文件与数据

- `main.py`、`window.py`、`lamp.py`、`ui4.py` 实现托盘、桌面灯、实时说明、向导与设置。`handbook.html` 为 F1 离线说明。
- `monitor.py` 继承原 `engine.py`。证据、收发与等待由单独线程管理，终端查询由事件唤醒。`judgement.py`、`contract.py`、`incidents.py`、`limits.py` 负责判定、事件和额度。
- `localcheck.py`、`guard.py`、`discovery.py`、`routes.py` 检查 Windows 环境。`audit.py` 只读分析能确认归属的本地 Xray 和 sing-box 规则。详见 [Xray 路由](https://xtls.github.io/en/config/routing.html) 和 [sing-box 路由规则](https://sing-box.sagernet.org/en/docs/configuration/route/rule/)。
- `sources.py` 限定请求。`onboarding.py` 单独保存预览证据。`enrichment.py` 负责离线地区和可选信誉结果。DB-IP Lite 见 THIRD-PARTY.txt。IPQuery 参考 [接口文档](https://ipquery.io/developers/api/) 和 [字段表](https://ipquery.io/developers/fields/)。不包含服务商查询结果、个人凭据或 GeoLite2 数据。
- `gate.py` 与 `manager/IPCheck.cs` 使用当前用户、当前会话的本机命名管道。静态未知给出 1，明确直连、拒绝或意外线路给出 2。`--allow-warn` 只确认本次允许的补充提醒。其他前置条件独立检查。`pathlinks.py` 只在使用终端并再次确认后写用户 PATH。`ipcheck run` 只接受两个受管预设，不转发任意参数。
- `localdata.py` 和 `repository.py` 处理本用户 DPAPI、HMAC、SQLite 以及脱敏。个人文件在 `%LOCALAPPDATA%\IPHealthMonitor`，不在发行目录。配置版本 4，应用 ID 0x49504733，数据库版本 400，新判断记录策略 4.0。保留 3.1 历史。`status.json` 是本机排错用的低频记录，不能用来放行。
- `upgrade.py` 处理 301 至 400 的一致副本转换。`manager/transfer.py` 和 `manager/upgrade_tool.py` 在客户端退出后才进行受保护的版本切换。旧版不支持的记录保留在本机完整备份，不把新快照改成旧策略。两端发行清单的摘要写死在工具内，重新构建得到的不同二进制不可混用。

## 运行测试

推荐 64 位 Windows、Python 3.11.9、.NET Framework 4.x 的 x64 C# 编译器和交互式桌面。另需可用的本用户 DPAPI。首次安装依赖需要软件源或本地 wheel 仓库。下列测试输入全为合成数据。网络回归只使用回环模拟代理，守护、公共查询和真实工具进程均使用替身。安装测试与 PATH 测试分别使用临时目录和内存替身。

```powershell
py -3.11 -m venv .venv
$py=(Resolve-Path .\.venv\Scripts\python.exe).Path
& $py -m pip install --disable-pip-version-check --only-binary=:all: -r requirements.txt
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$env:QT_QPA_PLATFORM='offscreen'
& $py -m pytest tests -q --disable-warnings
```

已有匹配环境时只需最后三行，并把 $py 指向已有的解释器。已有完整离线 wheel 仓库时可在 pip 命令中添加 `--no-index --find-links <本地目录>`。此包没有带 Python 安装器及全部 wheel。

## 构建和复核

```powershell
.\build.ps1 -Python $py
.\manager\build-transfer.ps1 -Python $py
& $py manager\build.py .\dist --fixture
.\dist\ManagerFixture.exe .\dist .\fixture.png
```

构建脚本先执行测试，再生成 `dist\IPHealthMonitor`、`dist\installation.json` 和 `dist\安装管理.exe`。初次安装从完整目录启动管理器。二次构建应指定空的 `-Destination`、`-Scratch`。构建工具与时间会影响文件摘要。程序入口只支持前台打开与 `--tray`，执行程序可能访问真实个人目录，测试不需要启动它。不要给启动后的客户端保留 `QT_QPA_PLATFORM=offscreen`。

最后两行仅供测试。`ManagerFixture.exe` 不能进入发行包。升级工具构建在 `transfer-dist\IPHealthUpgrade` 中，须保持同级 `_internal`。要用新编译的媒体，开发者需先独立审计两端清单与程序身份、替换 HASHES 中的已核实摘要、重建并再次测试。不要绕过校验。发布的升级工具只识别本次发行的 3.2.0 和 4.0.0-rc3。

## 驻留和故障演练

这里的 `dist` 也可换成解压后的完整 Windows 媒体根目录。每次使用新的输出目录。测试读取媒体清单逐项核验，并直接加载指定 EXE 的 PYZ 业务模块。解释器、Qt 和系统库来自本机测试环境，网络、代理和守护均为模拟。生产应用不会加入测试 Job。

```powershell
& $py tests\accelerated.py --build .\dist --out .\matrix.json
& $py tests\run_soak.py --build .\dist --directory .\smoke --seconds 30
& $py tests\verify_soak.py .\smoke
& $py tests\run_soak.py --build .\dist --directory .\residence --seconds 86400
& $py tests\verify_soak.py .\residence
```

短测只记 SMOKE。长测必须读到正常结束摘要、实测时间、连续心跳、规定情形和收尾检查后才算通过。需要取消时，可在本轮输出目录内新建空文件 `cancel`，再等控制器正常退出并执行该轮 verify_soak。`--simulate cancel|error|controller|blocked` 每次只选一种，主动制造中止或超时。故障结果要按实际状态核对，绝不能并入正常长测。登记文件含本机路径，仅留在测试机，不随材料分享。

## 测试基线

原 438 个标识中保留 437 个。原本用 RU 当非法目标国家的一个用例换成 ZZ，另有多个国家、单家和双家转俄、同国换地址以及不同地址族覆盖。旧版库号断言改为 400，端口检查先建立合规的通用模式，严格请求清单增加经单独选择的 IPQuery。旧暂停的修复只在证据完整时成立，反例见 `tests/test_v4_migration.py`。新增用例分布在 `test_v4_*.py`，原来的测试文件继续参与全部回归。

## 隐私与发行

不要从已安装的程序目录、个人数据目录或开发目录整包压缩。成品只按明确清单打包。安装管理器的 `--verify` 在已安装时优先核对安装目录。独立升级工具的 `--verify-media` 只核对所带媒体。摘要用于对照字节，不能证明发布者身份。保持 Windows 防护开启。
