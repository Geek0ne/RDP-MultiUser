# 用户验证指南 — 多用户并发远程桌面

> 前提：已运行 `.\src\RDP-MultiUser.ps1 Install` 且 `Verify` 全部通过。
> 本机现状（2026-12-17）：Wrapper 已安装，TermService 运行中，3389 监听，
> 活体验证 17/17（LocalOnly/SingleUser/DefPolicy/SLInit + 8 个运行时变量）。

## 0a. 单文件 EXE 自检（2026-12-17）

`dist\RDP-MultiUser.exe` 内嵌全部 13 个资源，可复制到任意目录、甚至改名后运行：

```powershell
Copy-Item dist\RDP-MultiUser.exe "$env:TEMP\RDP-Test\Tool.exe"
& "$env:TEMP\RDP-Test\Tool.exe" --extract     # 打印 C:\ProgramData\RDP-MultiUser\app，返回码 0
& "$env:TEMP\RDP-Test\Tool.exe" --run Status  # 应显示 Listener=Listening / Service=Installed
& "$env:TEMP\RDP-Test\Tool.exe" --run Verify  # 17/17 PASS，返回码 0
```

自检点：把 EXE 移到别的目录、改名、甚至删除原仓库后，以上命令仍应通过；GUI 启动时会自动检查
`RDP-MultiUser SelfHeal` 计划任务是否指向 `%ProgramData%\RDP-MultiUser\app\src\RDP-MultiUser.ps1`，
不是则自动重注册。

## 0. 准备（一次性）

1. **确认两个带密码的账户**（例如 `user1`、`user2`；密码必须非空，RDP 默认不接受空密码）：
   ```powershell
   net user user1        # 查看账户状态/密码策略
   net localgroup "Remote Desktop Users" user1 /add  # 授权远程桌面（管理员默认可以）
   net localgroup "Remote Desktop Users" user2 /add
   ```

   > 实测（2026-12-17）：两个测试账户均已在 `Administrators` 组（默认允许远程桌面），
   > 上面的加组命令为幂等操作，可跳过；`qwinsta` 中两账户均已出现过 RDP 会话，登录通路正常。
2. **确认 RDP 开启**：`Status` 应显示 `fDenyTSConnections=0`、`3389 监听: True`。
3. **记下本机 IP**：`ipconfig`（例如 192.168.x.x）。

## 1. 核心验证：两台机器（或本机回环）并发登录

### 方式 A：另一台电脑
1. 机器 1：`mstsc /v:<本机IP>` → 用 **user1** 登录 → **保持窗口不关**（最小化即可）。
2. 机器 2（或同机不同用户）：`mstsc /v:<本机IP>` → 登录 **user2**
   （若提示凭据，选"更多选择 → 使用其他账户"）。
3. 回到本机 PowerShell：
   ```powershell
   qwinsta
   ```
   **判定**：应看到 user1 与 user2 各一个 `RDP-Tcp#N` 会话，状态 `Active`。

### 方式 B：只有这一台机器（回环）
1. 当前控制台会话下打开第一个 mstsc：`mstsc /v:localhost` → user1 登录。
2. 以 user2 身份再开一个 mstsc（runas）：
   ```powershell
   runas /user:user2 powershell
   # 在弹出的窗口里：mstsc /v:localhost
   ```
3. `qwinsta` → 两个 RDP 会话 `Active`。
   （注意：本机回环时第一个会话可能顶掉控制台显示，属正常现象。）

## 2. 会话独立性抽查

- 两个会话里分别打开"任务管理器 → 用户"：应显示两个不同用户。
- 各自开一个记事本/命令提示符，互不影响。
- 分别注销/断开其中一个 → 另一个仍 `Active`（或 `Disc` 后可重连）。

## 3. 重启持久性

```powershell
Restart-Computer
# 重启后：
.\src\RDP-MultiUser.ps1 Verify     # 应全部 PASS（wrapper 随服务自动加载，无需人工干预）
```
- 自愈任务（如已注册）开机 2 分钟后会再跑一次 `Refresh -Quiet`：
  `Get-ScheduledTaskInfo -TaskName 'RDP-MultiUser SelfHeal'` → `LastTaskResult = 0`。

## 4. Windows 更新韧性（可选，日后）

- 累积更新替换 termsrv.dll 后，若版本号超出 ini 覆盖：
  - 表现：RDP 变回单会话 / `Verify` 活体项失败 / `Status` 显示 `not supported`；
  - 处理：`.\src\RDP-MultiUser.ps1 Refresh`（签名扫描动态再生成）；
  - 自愈任务每日 03:00 也会自动处理。

## 5. 回滚验证（可选）

```powershell
.\src\RDP-MultiUser.ps1 Uninstall      # 用安装前备份还原
.\src\RDP-MultiUser.ps1 Status         # Wrapper: 未安装；ServiceDll 指回 termsrv.dll
```
- 卸载后 mstsc 第二用户登录 → 应恢复"连接数受限"提示（单会话行为还原）。
- 重新安装：`.\src\RDP-MultiUser.ps1 Install -Yes`。

## 6. 判定汇总

| 检查 | 通过标准 |
|---|---|
| `Verify` 活体 | 17 项全 PASS |
| 并发登录 | `qwinsta` 两个不同用户的 RDP 会话均 `Active` |
| 重启持久 | 重启后 `Verify` 仍全 PASS |
| 回滚 | `Uninstall` 后状态还原、单会话限制恢复 |

## 许可提醒

客户端 SKU 开启多并发会话涉及 **RDS CAL 授权**条款；本指南面向个人/实验室场景验证。
