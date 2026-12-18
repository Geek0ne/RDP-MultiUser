# RDP-MultiUser — Windows 客户端版多用户并发远程桌面工具

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/Geek0ne/RDP-MultiUser)](https://github.com/Geek0ne/RDP-MultiUser/releases/latest)

让 **Windows 10/11 客户端 SKU**（专业版 / 专业工作站版 / 企业版 / Home）支持**多用户同时远程桌面登录**，
不修改磁盘上的 `termsrv.dll`、不破坏 SFC 完整性、完全可逆。

> 研究过程与机制分析见 [docs/RESEARCH.md](docs/RESEARCH.md)；用户验证步骤见 [docs/VERIFICATION.md](docs/VERIFICATION.md)。

## 下载

**[⬇ 最新版 RDP-MultiUser.exe](https://github.com/Geek0ne/RDP-MultiUser/releases/latest)** —— 单文件、免安装（约 0.3 MB，内嵌全部运行资源），
双击运行、按提示提权即可；Release 页附 SHA256 校验值。也可 `--run Status|Verify|...` 无头调用。

| 运行方式 | 说明 |
|---|---|
| [Release EXE](https://github.com/Geek0ne/RDP-MultiUser/releases/latest)（推荐） | 即用；资源释放到 `%ProgramData%\RDP-MultiUser\app`，移动/删除 EXE 不影响已装服务 |
| 仓库脚本 | `src\RDP-MultiUser.ps1 <命令>`（PowerShell 5.1+） |

## 原理（一句话）

采用社区成熟的 **RDP Wrapper** 架构：`rdpwrap.dll`（v1.7.4，sebaxakerhtc mod）顶替 TermService 的
`ServiceDll`，服务启动时把 termsrv 的单会话限制补丁**写入内存**（四个补丁点 + CSLQuery 钩子），
按 `rdpwrap.ini` 中 termsrv **数值版本**对应的节取偏移量。本工具的核心贡献：

1. **OffsetFinder 动态偏移量生成** —— termsrv 版本超出社区数据库时，用签名扫描 + 期望字节校验 +
   known-good 交叉比对自动生成 ini 节（fail-safe：任何不确定即拒绝）；
2. **原生安装/卸载** —— 对照 RDPWInst.dpr 源码用 PowerShell 复刻，不执行第三方安装 exe；
3. **活体验证** —— 读 TermService 进程内存确认补丁字节与运行时变量（zhibo0502 思路）；
4. **备份/清单/还原** —— 安装前全量备份（ServiceDll、注册表、防火墙、任务、文件指纹），一键还原；
5. **自愈** —— SYSTEM 计划任务（开机 + 每日）运行 `Refresh -Quiet`，Windows 更新后自动再生成配置。

## 环境要求

- Windows 10/11 **客户端 SKU**、x64（Server 版不适用；Home 版机制相同、未实测）
- 管理员权限（自动提权）
- Windows PowerShell 5.1+（系统自带）

## 图形界面（推荐：单文件 EXE）

`dist\RDP-MultiUser.exe` 是**单文件、免安装、可放任意目录**的完整程序：13 个运行所需资源
（主脚本 + 9 个库 + rdpwrap.ini + known-good.json + rdpwrap.dll）已压缩内嵌，不再依赖仓库的
`src\` / `data\` 目录。双击后按提示提权，界面上点按钮即可：

- **启用多用户远程桌面（安装 + 自愈）**：一键安装并使开机自愈生效
- **停用并还原系统**：用安装前备份还原
- **重新生成配置 / 活体验证 / 刷新状态**：对应 CLI 的 `Refresh` / `Verify` / `Status`
- **开机自愈任务**复选框：注册/删除 SYSTEM 计划任务（开机 + 每日）

无头模式（脚本/诊断）：`RDP-MultiUser.exe --run Status|Verify|...`、`--extract`（只释放内嵌资源并打印运行时路径）。

**运行时目录**：首次启动把内嵌资源释放到 `%ProgramData%\RDP-MultiUser\app`（不可写时退到
`%LOCALAPPDATA%\RDP-MultiUser\app`），按 SHA256 校验，缺失或变动才重写。自愈任务也指向该固定目录——
**移动、重命名、删除 EXE 后，已经安装的服务和开机自愈照常工作**；GUI 启动时会检测并自动把旧路径任务重注册到新目录。

从源码重建：`powershell -NoProfile -ExecutionPolicy Bypass -File src\gui\build.ps1`
（先运行 `Generate-Resources.ps1` 生成内嵌资源，再用 .NET Framework 4 的 `csc.exe` 编译，
需 Windows 自带 `csc`；生成文件 `EmbeddedResources.g.cs` 不入仓库）。

## 快速开始（PowerShell 直接调用）

```powershell
cd src
# 1) 查看状态（只读）
.\RDP-MultiUser.ps1 Status

# 2) 安装（备份 → 部署 → ServiceDll → 配置 → 重启服务 → 活体验证）
.\RDP-MultiUser.ps1 Install            # 交互确认
.\RDP-MultiUser.ps1 Install -Yes       # 免确认
.\RDP-MultiUser.ps1 Install -Yes -SelfHeal   # 同时注册自愈任务

# 3) 验证（状态 + 内存活体检查）
.\RDP-MultiUser.ps1 Verify

# 4) Windows 更新后（termsrv 变化时）
.\RDP-MultiUser.ps1 Refresh

# 5) 卸载还原
.\RDP-MultiUser.ps1 Uninstall          # 用最近备份还原
```

## 命令参考

| 命令 | 说明 |
|---|---|
| `Status` | 系统/termsrv/wrapper/ini/服务/防火墙/会话 诊断 + 类 RDPConf 判定 |
| `Install [-Yes] [-SelfHeal] [-NoRestart] [-Force]` | 安装（预检→备份→扫描→部署→配置→重启→活体验证） |
| `Refresh [-Quiet]` | 重新扫描/合并 ini/重启/活体验证（幂等；`-Quiet` 供计划任务） |
| `Verify` | 只读：状态 + TermService 内存补丁校验 |
| `Uninstall [-Yes]` | 卸载：优先用最近备份清单还原 |
| `Restore [-BackupDir <dir>]` | 从指定备份还原 |
| `ListBackups` | 备份列表 |
| `ExportIni` | 输出当前 termsrv 的 ini 节文本 |
| `SelfHealTask [-Remove]` | 注册/删除自愈计划任务 |

通用参数：`-WrapperDir <dir>`（默认 `C:\Program Files\RDP Wrapper`）。

## 目录结构

```
RDP-MultiUser/
├── src/
│   ├── RDP-MultiUser.ps1          # CLI（Status/Install/Refresh/Verify/Uninstall/...）
│   ├── lib/
│   │   ├── PE.ps1                 # PE 解析 / .rsrc 资源遍历
│   │   ├── RdpwResource.ps1       # rdpwrap.dll 资源提取（不运行第三方 exe）
│   │   ├── OffsetFinder.ps1       # 签名扫描 → ini 节生成（核心）
│   │   ├── IniReader.ps1          # rdpwrap.ini 解析 / 补丁计划
│   │   ├── RdpStatus.ps1          # 状态诊断
│   │   ├── WrapperSetup.ps1       # ServiceDll / 终端服务配置 / 防火墙 / 服务重启
│   │   ├── LiveVerify.ps1         # 内存活体验证（SeDebugPrivilege + ReadProcessMemory）
│   │   ├── StateStore.ps1         # 备份 / 清单 / 还原
│   │   └── SelfHeal.ps1           # 自愈计划任务
│   └── gui/                       # 图形界面（C# WinForms，单文件 EXE）
│       ├── RDPMultiUser.cs        # 主程序：内嵌资源释放 + 引擎调用 + WinForms 界面
│       ├── Generate-Resources.ps1 # 生成内嵌资源 EmbeddedResources.g.cs
│       ├── build.ps1              # csc 编译
│       └── app.manifest           # requireAdministrator（自动提权）
├── data/
│   ├── rdpwrap.ini                # 社区数据库捆绑（sebaxakerhtc/rdpwrap.ini，Updated=2026-11-16）
│   ├── known-good.json            # 组件哈希固定 + 签名/补丁模式 + 已验证版本记录
│   └── bin/rdpwrap.dll            # rdpwrap.dll 1.7.4.0（SHA256 固定）
├── dist/
│   └── RDP-MultiUser.exe          # 单文件独立 EXE（内嵌全部资源，免仓库运行）
├── tests/                         # OffsetFinder 测试（35 项）+ Run-All
├── docs/
│   ├── RESEARCH.md                # 研究文档（机制/选型/实证/事件记录）
│   └── VERIFICATION.md            # 用户验证指南
└── research/refs/                 # 上游源码/配置快照（脚本与第三方二进制本地留档，未入库）
```

## 组件与许可

| 组件 | 来源 | 许可 |
|---|---|---|
| rdpwrap.dll 1.7.4.0 | sebaxakerhtc/rdpwrap v1.8.6.1 资源提取 | Apache-2.0（stascorp 原作） |
| rdpwrap.ini | sebaxakerhtc/rdpwrap.ini（社区维护） | 随上游 |
| 本工具 | 本项目 | MIT（见 LICENSE） |

所有第三方组件 SHA256 固定于 `data/known-good.json`；提取/下载链全程校验。

## 常见问题

- **Defender 提示 PUA？** rdpwrap 系工具常见标记。本工具不运行第三方 exe；如被隔离，
  从 `data\bin\rdpwrap.dll`（哈希见 known-good.json）恢复并添加排除。
- **更新后变回单会话？** termsrv 新版本不在 ini → 运行 `Refresh`（或等每日自愈任务）。
- **`Listener state: not supported`？** ini 缺当前版本节 → `Refresh` 动态生成。
- **Server 版？** 不适用（预检会拒绝）——Server 自带 RDS 多会话。
- **支持域账户 / 加域设备吗？** 支持。本工具只改 termsrv 会话限制，不触碰认证层（LSA/SAM/AD）：
  域账户按普通 RDP 登录即可（目标机需能联到域控或缓存凭据可用，且账户有 RDP 权限——
  加入目标机 `Remote Desktop Users` 组或由 GPO 授予）；域加入的客户端 SKU 可正常安装
  （Server/域控被预检拒绝）。域 GPO 若统一管理 RDP 策略，以 GPO 为准。
- **移动/删除了 EXE 或项目目录？** 不影响——单文件 EXE 把资源释放到固定的
  `%ProgramData%\RDP-MultiUser\app`，自愈任务也指向该路径；GUI 启动时自动修正旧任务路径。
  如果只用 PowerShell 脚本方式（`src\RDP-MultiUser.ps1`）且移动了仓库，才需要手动运行
  `SelfHealTask` 或重新安装。
- **许可问题？** 客户端 SKU 多并发会话涉及 RDS CAL 授权条款，个人/实验室场景自行评估。

## 已验证环境

- Windows 10 Pro for Workstations 26H2（OS Build 26300.9974），x64。
- termsrv 数值版本 **10.0.26100.10248**（字符串版本 10.0.26100.9949）：由 26100.9818 经 Windows 更新升级，
  开机自愈自动扫描生成偏移，活体验证 **17/17**（`scan+known-good` 交叉校验）。
- 实战验证（2026-12-17/18）：Windows 更新 + 重启后自愈链路自动通过；`TESTPC\user2`（控制台）与 `TESTPC\user1`
  （RDP 远程）双用户会话并发 `Active`；磁盘 termsrv 始终未被修改，系统其它功能不受影响。
