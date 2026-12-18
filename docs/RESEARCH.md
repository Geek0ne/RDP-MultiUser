# 研究文档：Windows 客户端版多用户并发远程桌面（RDP Multi-Session）

> 项目：RDP-MultiUser · 研究阶段记录 · 2026-12-17
> 目标系统：Windows 10/11 专业版等非 Server 客户端 SKU（本机实测：Windows 10 Pro for Workstations 26H2，OS Build 26300.9974，termsrv.dll 数值版本 10.0.26100.9818 / 字符串版本 10.0.26100.9949，x64）

---

## 1. 问题本质

Windows **客户端** SKU（Home / Pro / Pro for Workstations / Enterprise）的 `termsrv.dll`
内置单会话限制：

- 入站 RDP 连接默认只允许 **1 个并发交互会话**（管理员控制台会话另计）；
- 第二个用户连接时报 "超出此计算机的连接数限制"；
- 该限制**不是**策略/注册表开关能完全解除的——它实现在 `termsrv.dll` 的代码路径里
  （许可/会话仲裁/默认策略等多个检查点）。

Server SKU 依靠 RDS CAL 授权天然支持多会话，因此本课题只针对客户端 SKU。

## 2. 候选方案对比

| 方案 | 原理 | 优点 | 缺点 | 结论 |
|---|---|---|---|---|
| A. 直接二进制补丁 termsrv.dll | 改 System32\termsrv.dll 字节 | 无需常驻组件 | 需夺权 TrustedInstaller、破坏 SFC/WRP 完整性、每次累积更新被还原、恢复复杂 | 否 |
| B. RDP Wrapper（ServiceDll 代理） | rdpwrap.dll 顶替 TermService 的 ServiceDll，启动时把补丁**写入内存**中已加载的 termsrv | 磁盘 termsrv.dll 零改动、SFC 完好、完全可逆、社区成熟 | 依赖第三方 DLL；Windows 更新后需新 offset | **采用** |
| C. 运行时内存补丁（SYSTEM 计划任务重放） | 服务启动后用 ReadProcessMemory/WriteProcessMemory 直接改内存 | 不依赖 wrapper 的 ini | 每次服务/开机都要重放；与 B 相比无额外收益 | 作为 B 的验证/自愈层借鉴（zhibo0502 思路） |
| D. 第三方一键包（各类 "RDP 多用户补丁"） | 混合 A+B+C | 省事 | 不透明、来源可疑、不可审计 | 否 |

### 为什么方案 B 满足"不影响系统其它功能"

1. **磁盘上的 `termsrv.dll` 一个字节都不改** —— Windows Resource Protection (SFC/WRP)
   完整性校验全部保持通过，不需要接管 TrustedInstaller 所有权、不改 ACL。
2. 全部改动可逆且范围明确：
   - 1 个注册表值：`HKLM\SYSTEM\CurrentControlSet\Services\TermService\Parameters\ServiceDll`
     （`%SystemRoot%\System32\termsrv.dll` → `C:\Program Files\RDP Wrapper\rdpwrap.dll`）；
   - 终端服务常规配置：`fDenyTSConnections=0`、`Licensing Core\EnableConcurrentSessions=1`、
     `Winlogon\AllowMultipleTSSessions=1`、AddIns 重定向器条目、防火墙 3389 规则；
   - `C:\Program Files\RDP Wrapper\` 目录（rdpwrap.dll + rdpwrap.ini）；
   - 可选：开机自愈计划任务。
3. 卸载 = ServiceDll 指回 termsrv.dll + 删除上述条目，系统即回到原始状态。
4. Windows 更新替换 termsrv.dll 后，wrapper 依旧从磁盘加载**新的** termsrv 并打内存补丁；
   只有当新版本号不在 ini 里时才退回单会话（可用本工具的签名扫描动态再生成，见 §5）。

## 3. RDP Wrapper 机制（源码级）

参考：stascorp/rdpwrap `src-x86-x64-Fusix/RDPWrap.cpp`、
sebaxakerhtc/rdpwrap `src-installer/RDPWInst.dpr`（RDP Wrapper Library v1.7.4 / Installer v2.6 / Mod by sebaxakerhtc 2021）。

### 3.1 加载链

```
svchost -k TermService
  └─ 读取 HKLM\SYSTEM\CurrentControlSet\Services\TermService\Parameters\ServiceDll
       └─ C:\Program Files\RDP Wrapper\rdpwrap.dll   (原为 %SystemRoot%\System32\termsrv.dll)
            ├─ LoadLibrary("termsrv.dll")            ← 原始模块，磁盘未动
            ├─ GetProcAddress: ServiceMain / SvchostPushServiceGlobals（代理转发）
            ├─ GetModuleVersion(termsrv.dll) → 四段版本号
            ├─ 读同目录 rdpwrap.ini → 节 "[major.minor.build.revision]"
            ├─ 冻结线程 → 按节内 offset 用 WriteProcessMemory 打内存补丁 → 恢复线程
            └─ 调用原 termsrv 的 ServiceMain
```

### 3.2 ini 结构（与 wrapper 一一对应）

```ini
[Main]
Updated=2026-11-16            ; 社区数据库日期

[PatchCodes]                  ; 补丁字节字典（名字 → 十六进制字节）
jmpshort=EB
mov_eax_1_nop_2=B8010000009090
CDefPolicy_Query_r9d_rdi_jmp=C7873806000000010000EB
...

[10.0.26100.9818]             ; 按 termsrv.dll 精确版本匹配（四段全等）
LocalOnlyPatch.x64=1
LocalOnlyOffset.x64=9FA61     ; CEnforcementCore::GetInstanceOfTSLicense
LocalOnlyCode.x64=jmpshort
SingleUserPatch.x64=1
SingleUserOffset.x64=AC5DB    ; CSessionArbitrationHelper::IsSingleSessionPerUserEnabled
SingleUserCode.x64=mov_eax_1_nop_2
DefPolicyPatch.x64=1
DefPolicyOffset.x64=A977D     ; CDefPolicy::Query
DefPolicyCode.x64=CDefPolicy_Query_r9d_rdi_jmp
SLInitHook.x64=1
SLInitOffset.x64=C0798        ; CSLQuery::Initialize 入口
SLInitFunc.x64=New_CSLQuery_Initialize

[10.0.26100.9818-SLInit]      ; 运行时策略变量 RVA（.data 段）
bInitialized.x64=135350
bServerSku.x64=135354
lMaxUserSessions.x64=135358
bAppServerAllowed.x64=135360
bRemoteConnAllowed.x64=13536C
bMultimonAllowed.x64=135370
ulMaxDebugSessions.x64=135378
bFUSEnabled.x64=13537C
```

### 3.3 四个补丁点 + SLInit 钩子的作用

| 补丁点 | 目标函数/位置 | 手法 | 效果 |
|---|---|---|---|
| LocalOnly | `CEnforcementCore::GetInstanceOfTSLicense` 内 `74`(je) | `74`→`EB`(jmp) | 绕过"仅本地许可"检查分支 |
| SingleUser | `CSessionArbitrationHelper::IsSingleSessionPerUserEnabled` 调用点 `48 FF 15 ...` | 改写为 `B8 01 00 00 00 90 90`（mov eax,1 + 2×nop） | 会话仲裁恒放行（后续 `85 C0 / 0F 84` 测试恒不跳 Restrict 路径） |
| DefPolicy | `CDefPolicy::Query`：`44 8B 8F 38 06 00 00 45 3B C1 75 XX` | `C7 87 38 06 00 00 00 01 00 00 EB`（mov [rdi+638],1; jmp） | 默认策略恒为"找到/允许" |
| SLInit | `CSLQuery::Initialize` 入口打 FARJMP 桩（`48 B8 <addr> 50 C3`） | 钩子先跑原函数，再覆写全局变量 | `bServerSku=0`、`bRemoteConnAllowed=1`、`bFUSEnabled=1`、`bAppServerAllowed=1`、`lMaxUserSessions` 等按 ini 设定 |

版本匹配 = termsrv.dll **文件版本四段精确匹配**（`wsprintfA(Sect,"%d.%d.%d.%d",...)`）。
> 注意：匹配键是 PE 版本资源的**数值字段**（VS_FIXEDFILEINFO 的 dwFileVersionMS/LS），不是字符串表。本机 termsrv.dll 数值版本 = 10.0.26100.9818（ini 查找键），字符串表 = "10.0.26100.9949 (WinBuild.160101.0800)"，二者可以不同。
节不存在 → 不打补丁 → 单会话（RDPConf 显示 `not supported`）。

## 4. 组件选型

| 组件 | 选择 | 来源 / 指纹 |
|---|---|---|
| Wrapper DLL | RDP Wrapper Library **v1.7.4**（sebaxakerhtc mod，Installer v2.6） | 从 `RDPW_Installer.exe` v1.8.9.9 的 PE `.rsrc` RCDATA 资源 `rdpw64` 直接提取（**不运行第三方 exe**），SHA256 固定于 `data/known-good.json` |
| 版本数据库 | sebaxakerhtc/rdpwrap.ini（社区维护，`[Main] Updated=2026-11-16`） | 随工具捆绑 `data/rdpwrap.ini`；可在线刷新 |
| 偏移量来源 | ① 社区 ini 已有版本 ② 本工具 OffsetFinder 签名扫描动态生成 ③ known-good 校验表 | 见 §5 |
| 安装方式 | 本工具 PowerShell 原生实现（对照 RDPWInst.dpr 源码逐步复刻） | 不执行 RDPWInst/RDPW_Installer exe |

备选（文档记录，未默认采用）：
- stascorp/rdpwrap v1.6.2 官方 zip（SHA256 `35A9481DDBED5177431A9EA4BD09468FE987797D7B1231D64942D17EB54EC269`）；
- sebaxakerhtc v1.8.6.1 zip 内 RDPWInst.exe。

## 5. OffsetFinder：动态偏移量生成（本项目核心）

社区 ini 只覆盖到部分版本。本机 termsrv **数值版本 10.0.26100.9818** 已被社区收录（字符串版本 9949 仅是显示差异）；当数值版本超前于社区数据库时（历史上发生过），需要本节动态生成能力。
VoidyV/RDPWrapper-AutoUpdater 与 zhibo0502/rdp-wrapper-hotpatch 证明：**签名扫描 + 字节校验**
可以为任意 26100.x 版本生成正确配置。本工具将其工程化：

### 5.1 签名表（x64，26100 系实测）

| 补丁点 | 特征签名 | 偏移推导 | 补丁点处期望原始字节 |
|---|---|---|---|
| LocalOnly | `85 C0 78 ?? 83 7D ?? 00 74 ?? 83 3D ?? ?? ?? ?? 02 BB 05 00 07 80` | match+8 | `74` |
| SingleUser | `4C 8B C0 8D 57 40 48 8D 4D 90 48 FF 15 ?? ?? ?? ?? 0F 1F 44 00 00 85 C0 0F 84` | match+10 | `48 FF 15`（call 形态） |
| DefPolicy | `44 8B 87 3C 06 00 00 44 8B 8F 38 06 00 00 45 3B C1 75` | match+7 | `44 8B 8F 38 06 00 00 45 3B C1 75` |
| SLInit | `BB 57 00 07 80 E9 ?? 00 00 00 39 1D ?? ?? ?? 00 75 ?? E8 ?? ?? ?? 00` | bInitRva=RVA(m+16)+Int32(m+12)；SLInitOff=RAW(RVA(m+23)+Int32(m+19)) | — |

SLInit 运行时变量 RVA = bInitialized + 固定增量：
`bServerSku+0x4, lMaxUserSessions+0x8, bAppServerAllowed+0x10, bRemoteConnAllowed+0x1C,
bMultimonAllowed+0x20, ulMaxDebugSessions+0x28, bFUSEnabled+0x2C`。

### 5.2 安全策略（fail-safe）

1. 每个签名必须**命中且结果唯一**（多命中时所有命中推导出相同结果才可接受）；
2. 每个补丁点写入前校验**期望原始字节**，不符即拒绝；
3. 与 known-good / 社区 ini 同版本节**交叉比对**，冲突即拒绝；
4. 任何一步失败 → 不写 ini、不动服务，报告原因。

### 5.3 本机实证（26100.9949，SHA256 `78A38198...C36910C7`）

签名扫描结果与社区 9818 节、zhibo0502 实测补丁**逐字节一致**：

| 补丁点 | 扫描值 | 社区 9818 节 | zhibo0502 期望原始字节 | 9949 实际字节 |
|---|---|---|---|---|
| LocalOnly | `9FA61` | `9FA61` ✓ | `74` | `74 44 83 3D 06 07 09 ...` ✓ |
| SingleUser | `AC5DB` | `AC5DB` ✓ | `48 FF 15 7E 96 03 00` | `48 FF 15 7E 96 03 00 0F 1F 44 ...` ✓ |
| DefPolicy | `A977D` | `A977D` ✓ | `44 8B 8F 38 06 00 00 45 3B C1 75` | 完全一致 ✓ |
| SLInit | `C0798` / bInit `135350` | `C0798` / `135350` ✓ | — | `40 57 48 81 EC A0 05 00 00 ...`（CSLQuery::Initialize 序言）✓ |

> 佐证：zhibo0502 仓库记录的 "10.0.26100.9818"（数值版本）termsrv SHA256 为
> `78A3819896BD4A43D696E41A7E7610213E2B4E686D27D5B092869DBCB36910C7`，
> 与本机 9949 的 termsrv.dll **哈希完全相同**——即本机这份 DLL 正是其真实登录验证过的同一文件
> （其版本字符串标注与文件版本存在出入，以哈希为准）。

## 6. Windows 更新后的自愈

- wrapper 在每次 TermService 启动时按 ini 重新打补丁；更新只换磁盘 termsrv，不影响 wrapper。
- 更新引入**新版本号**且社区 ini 未收录 → 退回单会话。对策：
  1. `Refresh` 命令：重扫 → 校验 → 更新 ini → 重启服务 → 活体验证；
  2. 可选 SYSTEM 计划任务（开机延迟运行 `Refresh -Quiet`），幂等、版本门禁、失败只报告不破坏；
  3. 在线刷新社区 ini（`[Main] Updated=` 日期比较）。

## 7. 活体验证设计（Verify）

仿 zhibo0502 preflight：定位 TermService 进程 → 枚举模块（rdpwrap.dll + termsrv.dll）→
`ReadProcessMemory`（SeDebugPrivilege）读取补丁点**打后字节**：

- LocalOnly `9FA61` = `EB`；SingleUser `AC5DB` = `B8 01 00 00 00 90 90`；
- DefPolicy `A977D` = `C7 87 38 06 00 00 00 01 00 00 EB`；SLInit `C0798` 首字节 `48 B8`（FARJMP 桩）；
- 运行时变量：`bServerSku`(base+135354)=0、`bRemoteConnAllowed`(base+13536C)=1、`bFUSEnabled`(base+13537C)=1；
- ServiceDll 注册表、服务状态、3389 监听、防火墙、`qwinsta` 会话表。

## 8. 风险与边界

- **许可**：客户端 SKU 多并发会话涉及 RDS CAL 授权问题，本工具用于个人/实验室场景，企业部署请评估微软授权条款。
- **Defender**：rdpwrap 二进制可能被标记 PUA；工具内置哈希校验，提取/安装路径全透明。
- **Server SKU**：检测到 Server 直接拒绝（无需此工具）。
- **x86 / ARM64**：本期仅 x64。
- **Home 版**：机制相同，未实测，文档标注。

## 9. 事件记录：RDPW_Installer.exe 无参行为（2026-12-17）

研究阶段用 `Select -First 15` 试跑 `RDPW_Installer.exe`（v1.8.9.9）"无参数看帮助"，
实际该构建**无参时直接进入卸载流程**（与 RDPWInst.dpr 源码的 usage+Exit 不符）：
删除了本机既有 `C:\Program Files\RDP Wrapper\`、重置 ServiceDll、`fDenyTSConnections=1`、
删除防火墙 "Remote Desktop" 规则、杀重启 TermService。
**处置**：状态已完整评估（见 git 提交说明），目标状态由本工具 Install 重建；
**设计修正**：工具一律不执行第三方安装 exe，改为 PE `.rsrc` 资源提取 + 原生 PowerShell 安装。

## 10. 安装实施事件记录（2026-12-17）

### 10.1 Merge 转义 bug → ini 损坏 → wrapper 解析器堆溢出（已修复）

**现象**：Install 后 TermService 崩溃循环（SCM 7034）；WER：`svchost.exe_TermService`，
故障模块 `rdpwrap.dll 1.7.4.0`，偏移 `0x8fa3`，异常 `0xC0000005`。

**定位**：
1. 受控复现 harness：LoadLibrary rdpwrap.dll → 直接调用其 `ServiceMain` 导出（无需重启服务）；
2. `LogFile` 重定向 + `rdpwrap.txt` 日志：崩溃点在 "Configuration file:" 之后、
   "Initializing RDP Wrapper..." 之前 → INI_FILE 构造/解析阶段；
3. 反汇编 `rdpwrap.dll+0x8fa3` = `rep stosb`（memset 类填充），目标指针无效；
4. ini 差异二分：损坏的 `[10.0.26100.9818-SLInit]` 节整节挤成一行（含字面反斜杠转义序列，
   且尾部粘连下一节头 `[10.0.26100.32230-SLInit]`，行长 ~300）。

**根因**（两个 bug 叠加）：
- **本工具 Merge-VersionSection**：替换串用了 C 风格转义（PowerShell 需反引号转义），
  产出字面反斜杠 r/n 文本；
- **wrapper 解析器**（stascorp IniFile.cpp 同源）：`Parse()` 对以 `[` 开头 `]` 结尾的行执行
  `memcpy(SectionName[255], &line[1], lineLen-2)` —— 300 字符的"节名"直接堆溢出，
  覆写相邻 INI_SECTION 的 VariablesCount/Variables 指针 → 后续查询 AV。

**修复**：
- Merge 改用 `[char]13+[char]10` 显式构造 CRLF（消除转义歧义）；
- 新增 `Test-MergedIniSanity` 门禁：行长 >300、`[` 开头非 `]` 结尾、字面反斜杠转义序列、
  必需节键（12 主键 + 8 SLInit 键 + PatchCodes/SLInit/Main）——任一不过即拒绝写入；
- 恢复干净捆绑 ini 后重装 → 服务正常、活体验证 17/17。

**附带发现**（上游解析器弱点，记录备查）：
- `FillVariable` 的 `memcpy(..., StrSize-(i-1))` 比正确值多 2 字节（短值时落到零填充区，未爆）；
- `GetFileStringFromNum` 行长上限 512（超长行被静默忽略）；
- 节名上限 255（无校验）——本次崩溃的放大点。

### 10.2 活体验证/自愈任务的小修

- `LiveVerify`：`IntPtr` 到 `[uint64]` 直接强转失败（用 `.ToInt64()`）；hashtable 用
  `.PSObject.Properties.Name` 迭代混入适配器属性（改 `.Keys`）；单字节补丁被 PS 解包为标量
  （`@(...)` 强制数组）。
- `SelfHeal`：`New-ScheduledTaskTrigger -AtStartup` 的 `Delay` 属性序列化为 `00:02:00`
  （schema 需 `PT2M`）→ 改为 cmdlet 注册后导出 XML、插入 `<Delay>PT2M</Delay>` 重注册。
- 自愈任务实测：SYSTEM 运行 `Refresh -Quiet`，`LastTaskResult=0`，日志正常。

### 10.3 本机安装结果

- termsrv 数值版本 10.0.26100.9818（社区 ini 已覆盖）→ 捆绑 ini 直接生效；
- OffsetFinder 扫描与社区节交叉比对一致（scan+known-good）；
- 活体验证 17/17：四补丁点字节 + SLInit 桩（指向 rdpwrap.dll）+ 8 运行时变量；
- 状态：Listener=Listening / Service=Installed / Version patch=fully supported。

### 10.4 终态复核（2026-12-17 晚）

- 全链路 QA：Install（活体 17/17）→ Verify → Uninstall（还原纯净：ServiceDll=termsrv.dll、
  fDenyTSConnections=1、3389 停听）→ Install -SelfHeal（终态，自愈任务注册）；
- 自愈任务终态注册（BootTrigger 延迟 PT2M + 每日 03:00，SYSTEM/最高权限）手动触发：
  LastTaskResult=0，日志 `Refresh: 配置一致且补丁已生效，无需操作`；
- 防火墙：3 条 RDP 入站规则 Enabled、Profile=Any（本机网络配置文件为 Public，仍被覆盖）；
- 验证账户：`TESTPC\user1` / `TESTPC\user2` 均为 Administrators（默认允许 RDP）；LocalSessionManager 事件证实
  双用户 RDP-Tcp 会话共存（user1 id=2，15:44 自远程客户端重连成功；user2 id=6 本地连接）——
  机器级 RDP 通路与多会话共存已有事件级证据，登录链路正常。

### 10.5 Windows 更新实战验证（2026-12-17 夜 → 12-18）

- 12-17 23:02 机器重启；**23:05 开机自愈（BootTrigger +2min）自动运行**：termsrv.dll 已被 Windows 更新
  替换 **10.0.26100.9818 → 10.0.26100.10248**（新 SHA256 8B04ACB1…，字符串版本仍 9949，社区库当时未覆盖）；
  OffsetFinder 签名扫描 + 期望字节校验动态生成 10248 节（`scan(byte-verified)`），重启 TermService → 活体 **17/17**；
- 12-18 03:00 每日自愈：10248 配置一致、补丁已生效，无需操作；
- 重启后 `TESTPC\user2`（控制台 id=1）与 `TESTPC\user1`（RDP 远程，id=2）**双用户会话持续 Active**；
- 将 10248 已验证偏移记入 `known-good.json`（verifiedTermsrv），重建 EXE 后来源升级为 `scan+known-good`
  （交叉校验），活体仍 17/17；
- **结论**：真实 Windows 更新 + 重启场景下，"自愈 → 动态偏移生成 → 活体验证 → 多用户并发"全链路自动通过；
  磁盘 termsrv 始终未被修改，系统其它功能不受影响。

## 11. 参考资料

- stascorp/rdpwrap（原始项目，Apache-2.0）：`technical.txt`、`src-x86-x64-Fusix/RDPWrap.cpp`、`src-installer/RDPWInst.dpr`
- sebaxakerhtc/rdpwrap（维护分支，RDP Wrapper v1.7.4）+ sebaxakerhtc/rdpwrap.ini（社区数据库）
- zhibo0502/rdp-wrapper-hotpatch（版本门禁 + 活字节校验 + SYSTEM 重放，26100.9444/9549/9818 实测）
- VoidyV/RDPWrapper-AutoUpdater（签名扫描动态生成 ini，MIT，纯文本可审计）
- 本机研究快照：`research/refs/`（源码、ini 等文本证据；参考脚本与第三方二进制本地留档、未入库）
