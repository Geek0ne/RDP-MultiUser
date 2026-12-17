# ============================================================================
# RDP-MultiUser.ps1 — Windows 客户端版多用户并发远程桌面工具
#
#   用法:
#     .\RDP-MultiUser.ps1 Status                 # 状态诊断（只读）
#     .\RDP-MultiUser.ps1 Install  [-Yes] [-SelfHeal] [-NoRestart] [-Force]
#     .\RDP-MultiUser.ps1 Refresh  [-Quiet]      # Windows 更新后再生成/校验配置
#     .\RDP-MultiUser.ps1 Verify                 # 活体验证（只读内存校验）
#     .\RDP-MultiUser.ps1 Uninstall [-Yes]       # 卸载并还原
#     .\RDP-MultiUser.ps1 Restore  [-BackupDir <dir>]
#     .\RDP-MultiUser.ps1 ListBackups
#     .\RDP-MultiUser.ps1 ExportIni              # 输出生成的 ini 节文本
#     .\RDP-MultiUser.ps1 SelfHealTask [-Remove]
#
#   原理：RDP Wrapper（rdpwrap.dll 1.7.4 作为 TermService 的 ServiceDll 代理），
#   按 termsrv.dll 数值版本从 rdpwrap.ini 取偏移量做内存补丁；磁盘 termsrv.dll
#   零改动。详见 docs/RESEARCH.md。
# ============================================================================
#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('Status','Install','Refresh','Verify','Uninstall','Restore','ListBackups','ExportIni','SelfHealTask')]
    [string]$Command = 'Status',

    [switch]$Yes,
    [switch]$SelfHeal,
    [switch]$Quiet,
    [switch]$NoRestart,
    [switch]$Force,
    [switch]$Remove,
    [string]$WrapperDir = (Join-Path $env:ProgramFiles 'RDP Wrapper'),
    [string]$BackupDir
)

$ErrorActionPreference = 'Stop'
$ScriptRoot = $PSScriptRoot
$RepoRoot = Split-Path $ScriptRoot -Parent
$LibDir = Join-Path $ScriptRoot 'lib'
$DataDir = Join-Path $RepoRoot 'data'

. (Join-Path $LibDir 'PE.ps1')
. (Join-Path $LibDir 'RdpwResource.ps1')
. (Join-Path $LibDir 'OffsetFinder.ps1')
. (Join-Path $LibDir 'IniReader.ps1')
. (Join-Path $LibDir 'StateStore.ps1')
. (Join-Path $LibDir 'RdpStatus.ps1')
. (Join-Path $LibDir 'WrapperSetup.ps1')
. (Join-Path $LibDir 'LiveVerify.ps1')
. (Join-Path $LibDir 'SelfHeal.ps1')

# ---------------------------------------------------------------------------
# 提权
# ---------------------------------------------------------------------------
$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($Quiet) { Write-Error '需要管理员权限'; exit 2 }
    $reArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath), '-Command', $Command)
    if ($Yes) { $reArgs += '-Yes' }
    if ($SelfHeal) { $reArgs += '-SelfHeal' }
    if ($Force) { $reArgs += '-Force' }
    if ($NoRestart) { $reArgs += '-NoRestart' }
    if ($WrapperDir) { $reArgs += @('-WrapperDir', ('"{0}"' -f $WrapperDir)) }
    try { Start-Process -FilePath 'powershell.exe' -ArgumentList $reArgs -Verb RunAs | Out-Null }
    catch { Write-Error "提权失败: $_"; exit 2 }
    exit
}

function Get-KnownGood {
    $p = Join-Path $DataDir 'known-good.json'
    if (-not (Test-Path -LiteralPath $p)) { throw "known-good.json 缺失: $p" }
    return [System.IO.File]::ReadAllText($p, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
}

function Write-Info { param([string]$Msg) Write-Host $Msg }
function Write-Ok { param([string]$Msg) Write-Host $Msg -ForegroundColor Green }
function Write-Warn2 { param([string]$Msg) Write-Host $Msg -ForegroundColor Yellow }
function Write-Err2 { param([string]$Msg) Write-Host $Msg -ForegroundColor Red }

# ---------------------------------------------------------------------------
# rdpwrap.dll 保障（捆绑 → 资源提取 → 固定哈希下载）
# ---------------------------------------------------------------------------
function Ensure-WrapperDll {
    param([parameter(Mandatory)][string]$RepoRoot2, [parameter(Mandatory)][object]$KnownGood)
    $dataBin = Join-Path $RepoRoot2 'data\bin\rdpwrap.dll'
    $wantSha = $KnownGood.wrapper.rdpwrapDll.sha256
    if (Test-Path -LiteralPath $dataBin) {
        $got = (Get-FileHash -LiteralPath $dataBin -Algorithm SHA256).Hash
        if ($got -eq $wantSha) { return $dataBin }
        Write-Warn2 ("捆绑 rdpwrap.dll 哈希不符（{0}），尝试重新提取" -f $got)
    }
    $exeWant = $KnownGood.wrapper.rdpwInstExeSha256
    $candidates = @(Get-ChildItem -Path (Join-Path $RepoRoot2 'research\refs') -Filter 'RDPWInst.exe' -Recurse -ErrorAction SilentlyContinue)
    foreach ($c in $candidates) {
        if ((Get-FileHash -LiteralPath $c.FullName -Algorithm SHA256).Hash -eq $exeWant) {
            $r = Export-RdpwResource -InstallerPath $c.FullName -Name 'rdpw64' -Destination $dataBin
            if ($r.SHA256 -eq $wantSha) { Write-Ok ("从 {0} 提取 rdpwrap.dll 成功" -f $c.Name); return $dataBin }
        }
    }
    $zipUrl = $KnownGood.wrapper.zipUrl
    $zipWant = $KnownGood.wrapper.zipSha256
    $tmp = Join-Path $env:TEMP ('rdpm-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    try {
        Write-Info ("下载 wrapper 包: {0}" -f $zipUrl)
        $zip = Join-Path $tmp 'pkg.zip'
        Invoke-WebRequest -UseBasicParsing -Uri $zipUrl -OutFile $zip -TimeoutSec 300
        if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $zipWant) { throw "zip SHA256 不符: $zip" }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $tmp)
        $exe = Join-Path $tmp 'RDPWInst.exe'
        if (-not (Test-Path -LiteralPath $exe) -or (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $exeWant) {
            throw 'RDPWInst.exe 未找到或哈希不符'
        }
        $r = Export-RdpwResource -InstallerPath $exe -Name 'rdpw64' -Destination $dataBin
        if ($r.SHA256 -ne $wantSha) { throw "提取的 rdpwrap.dll 哈希不符: $($r.SHA256)" }
        Write-Ok '下载并提取 rdpwrap.dll 成功（哈希固定）'
        return $dataBin
    } finally {
        try { [System.IO.Directory]::Delete($tmp, $true) } catch { }
    }
}

# ---------------------------------------------------------------------------
# ini 节合并
# ---------------------------------------------------------------------------
function Get-SectionBlock {
    param([parameter(Mandatory)][string]$IniText, [parameter(Mandatory)][string]$Section)
    $pattern = '(?ms)^\[' + [regex]::Escape($Section) + '\][ \t]*\r?\n.*?(?=^\[|\z)'
    $m = [regex]::Match($IniText, $pattern)
    if ($m.Success) { return $m.Value }
    return $null
}

function ConvertTo-NormalIniLines {
    param([string[]]$Lines)
    # 规范化 key=value（去 = 两侧空格、去注释、排序），用于节内容比较
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($l in $Lines) {
        $t = $l.Trim()
        if (-not $t -or $t.StartsWith(';') -or $t.StartsWith('!')) { continue }
        $eq = $t.IndexOf('=')
        if ($eq -lt 1) { $out.Add($t); continue }
        $k = $t.Substring(0, $eq).Trim()
        $v = $t.Substring($eq + 1).Trim()
        $out.Add(($k + '=' + $v))
    }
    return @($out | Sort-Object)
}
function Test-MergedIniSanity {
    param([string]$IniText, [string]$Version)
    # 合并后健全性校验：防字面转义/超长行/缺键（历史上 Merge 曾产出损坏 ini 导致 wrapper 解析崩溃）
    $problems = New-Object System.Collections.Generic.List[string]
    $lineNo = 0
    foreach ($line in ($IniText -split "`r?`n")) {
        $lineNo++
        $t = $line.Trim()
        if ($t.Length -gt 300) { $problems.Add(("line {0} too long ({1})" -f $lineNo, $t.Length)) }
        if ($t.StartsWith('[') -and -not $t.EndsWith(']')) { $problems.Add(("line {0} open-bracket section: '{1}'" -f $lineNo, $t.Substring(0, [Math]::Min(60, $t.Length)))) }
        if ($t -match '\\\\r\\\\n') { $problems.Add(("line {0} contains backslash-r-backslash-n sequence" -f $lineNo)) }
    }
    $sec = Get-IniSection -Text $IniText -Section $Version
    $requiredMain = @('LocalOnlyPatch.x64','LocalOnlyOffset.x64','LocalOnlyCode.x64','SingleUserPatch.x64','SingleUserOffset.x64','SingleUserCode.x64','DefPolicyPatch.x64','DefPolicyOffset.x64','DefPolicyCode.x64','SLInitHook.x64','SLInitOffset.x64','SLInitFunc.x64')
    foreach ($k in $requiredMain) { if (-not $sec.ContainsKey($k)) { $problems.Add(("[{0}] missing {1}" -f $Version, $k)) } }
    $slSec = Get-IniSection -Text $IniText -Section ($Version + '-SLInit')
    $requiredSL = @('bInitialized.x64','bServerSku.x64','lMaxUserSessions.x64','bAppServerAllowed.x64','bRemoteConnAllowed.x64','bMultimonAllowed.x64','ulMaxDebugSessions.x64','bFUSEnabled.x64')
    foreach ($k in $requiredSL) { if (-not $slSec.ContainsKey($k)) { $problems.Add(("[{0}-SLInit] missing {1}" -f $Version, $k)) } }
    foreach ($s in @('PatchCodes','SLInit','Main')) {
        if ($IniText -notmatch ('(?m)^\[' + [regex]::Escape($s) + '\]')) { $problems.Add(("missing [{0}] section" -f $s)) }
    }
    return $problems.ToArray()
}

function Merge-VersionSection {
    [OutputType([pscustomobject])]
    param(
        [parameter(Mandatory)][string]$IniText,
        [parameter(Mandatory)][string]$SectionText
    )
    $crlf = [string]::Join('', ([char]13, [char]10))   # 显式 CRLF，避免转义歧义
    $blocks = New-Object System.Collections.Generic.List[object]
    foreach ($line in ($SectionText -split "`r?`n")) {
        $t = $line.Trim()
        if ($t -match '^\[(.+)\]$') { $blocks.Add([pscustomobject]@{ Name = $Matches[1]; Lines = (New-Object System.Collections.Generic.List[string]) }) }
        elseif ($blocks.Count -gt 0 -and $t -ne '') { $blocks[$blocks.Count - 1].Lines.Add($t) }
    }
    if ($blocks.Count -eq 0) { throw 'Merge: SectionText 无有效节' }
    $result = $IniText.TrimEnd()
    $changes = New-Object System.Collections.Generic.List[string]
    foreach ($b in $blocks) {
        $existing = Get-SectionBlock -IniText $result -Section $b.Name
        $newBody = ConvertTo-NormalIniLines $b.Lines
        if ($existing) {
            $oldBody = ConvertTo-NormalIniLines (($existing -split "`r?`n") | Select-Object -Skip 1)
            $same = ($oldBody.Count -eq $newBody.Count)
            if ($same) { for ($i = 0; $i -lt $oldBody.Count; $i++) { if ($oldBody[$i] -cne $newBody[$i]) { $same = $false; break } } }
            if ($same) { $changes.Add(('{0} (一致)' -f $b.Name)); continue }
            $pattern = '(?ms)^\[' + [regex]::Escape($b.Name) + '\][ \t]*\r?\n.*?(?=^\[|\z)'
            $replacement = ('[' + $b.Name + ']' + $crlf + ($newBody -join $crlf) + $crlf)
            $result = [regex]::Replace($result, $pattern, { param($mm) $replacement })
            $changes.Add(('{0} (已替换)' -f $b.Name))
        } else {
            $result = $result.TrimEnd() + $crlf + $crlf + '[' + $b.Name + ']' + $crlf + ($newBody -join $crlf) + $crlf
            $changes.Add(('{0} (已追加)' -f $b.Name))
        }
    }
    $verName = ($blocks[0].Name -replace '-SLInit$', '')
    $sanity = Test-MergedIniSanity -IniText $result -Version $verName
    if ($sanity.Count -gt 0) {
        throw ('Merge 后 ini 校验失败: ' + ($sanity -join '; '))
    }
    return [pscustomobject]@{ Text = $result; Changes = $changes.ToArray() }
}

# ---------------------------------------------------------------------------
# 预检
# ---------------------------------------------------------------------------

function Invoke-Preflight {
    param([parameter(Mandatory)][object]$Status)
    $problems = New-Object System.Collections.Generic.List[string]
    $warnings = New-Object System.Collections.Generic.List[string]
    if ($Status.Os.IsServer) { $problems.Add('Server SKU —— 本工具面向客户端 SKU（Pro / Enterprise / Home 等），Server 自带多会话/RDS 授权') }
    if (-not $Status.Os.Is64Bit) { $problems.Add('需要 x64 系统') }
    if (-not $Status.Termsrv) { $problems.Add('未找到 termsrv.dll') }
    $sd = $Status.Wrapper.ServiceDllExpanded
    if ($sd -and ($sd -notlike '*\termsrv.dll') -and ($sd -notlike '*rdpwrap.dll')) {
        $problems.Add(("ServiceDll 指向第三方库: {0}" -f $sd))
    }
    if ($Status.Os.ProductName -match 'Home') { $warnings.Add('Home 版：机制相同，未实测') }
    if ($Status.Wrapper.Installed -and $Status.Wrapper.DllSha256) {
        $kg = Get-KnownGood
        if ($Status.Wrapper.DllSha256 -ne $kg.wrapper.rdpwrapDll.sha256) {
            $warnings.Add(("已装 rdpwrap.dll 哈希与固定值不同: {0}" -f $Status.Wrapper.DllSha256))
        }
    }
    return [pscustomobject]@{ Problems = $problems.ToArray(); Warnings = $warnings.ToArray() }
}

# ---------------------------------------------------------------------------
# 命令实现
# ---------------------------------------------------------------------------
function Do-Status {
    param([string]$WrapperDir)
    $s = Get-RdpStatus -WrapperDir $WrapperDir
    Format-RdpStatus $s
    $kg = Get-KnownGood
    $prop = $kg.verifiedTermsrv.PSObject.Properties | Where-Object { $_.Name -eq $s.Termsrv.NumericVersion } | Select-Object -First 1
    if ($prop) { Write-Info ("known-good: 有 {0} 记录（{1}）" -f $s.Termsrv.NumericVersion, $prop.Value.verification) }
    else { Write-Info ("known-good: 无 {0} 记录（Refresh 时可动态生成）" -f $s.Termsrv.NumericVersion) }
    if (-not $s.Wrapper.Installed) { Write-Warn2 '下一步: .\RDP-MultiUser.ps1 Install' }
    elseif ($s.Verdict.VersionPatch -notlike 'fully*') { Write-Warn2 '下一步: .\RDP-MultiUser.ps1 Refresh' }
    else { Write-Info '状态良好。用户验证方法见 docs\VERIFICATION.md' }
}

function Do-Install {
    param([string]$WrapperDir, [bool]$DoSelfHeal, [bool]$NoRestart, [bool]$Force)
    Write-Info '== 预检 =='
    $s = Get-RdpStatus -WrapperDir $WrapperDir
    $pre = Invoke-Preflight $s
    foreach ($w in $pre.Warnings) { Write-Warn2 "  警告: $w" }
    if ($pre.Problems.Count -gt 0) {
        foreach ($p in $pre.Problems) { Write-Err2 "  问题: $p" }
        throw '预检未通过，未做任何更改'
    }
    Write-Ok '  预检通过'

    $kg = Get-KnownGood
    Write-Info '== 偏移量扫描 =='
    $scan = Get-TermsrvPatchSection -TermsrvPath $s.Termsrv.Path -KnownGood $kg
    Write-Info ("  termsrv 数值版本: {0}  (SHA256 {1})" -f $scan.Version, $scan.TermsrvSha256.Substring(0, 16))
    Write-Info ("  偏移: LocalOnly={0} SingleUser={1} DefPolicy={2} SLInit={3}  来源={4}" -f $scan.Offsets.LocalOnly, $scan.Offsets.SingleUser, $scan.Offsets.DefPolicy, $scan.Offsets.SLInit, $scan.Source)

    if (-not $Yes) {
        Write-Warn2 ''
        Write-Warn2 '即将进行（全部可逆）:'
        Write-Warn2 ('  1. 部署 rdpwrap.dll + rdpwrap.ini 到 ' + $WrapperDir)
        Write-Warn2 '  2. TermService\Parameters\ServiceDll -> rdpwrap.dll'
        Write-Warn2 '  3. 终端服务配置: fDenyTSConnections=0, EnableConcurrentSessions=1, AllowMultipleTSSessions=1, AddIns'
        Write-Warn2 '  4. 防火墙: 启用内置"远程桌面"规则组'
        Write-Warn2 '  5. 重启 TermService（若你正通过远程桌面连接，会断开！）'
        $ans = Read-Host '继续？(y/N)'
        if ($ans -notmatch '^[yY]') { Write-Info '已取消'; return }
    }

    # 备份
    $backup = New-InstallBackup -WrapperDir $WrapperDir -Reason 'Install'
    Write-Ok ("  备份: {0}" -f $backup)

    # wrapper 文件
    $dll = Ensure-WrapperDll -RepoRoot2 $RepoRoot -KnownGood $kg
    $iniBundled = Join-Path $DataDir 'rdpwrap.ini'
    $iniBundledText = [System.IO.File]::ReadAllText($iniBundled, [System.Text.Encoding]::UTF8)
    if ($iniBundledText -notmatch '(?m)^\[PatchCodes\]') { throw '捆绑 ini 缺少 [PatchCodes] 节' }
    if ($iniBundledText -notmatch '(?m)^\[SLInit\]') { throw '捆绑 ini 缺少 [SLInit] 节' }

    # 目标 ini：已安装且存在 → 在现有基础上合并；否则用捆绑版
    $installedIni = $s.Wrapper.IniPath
    $baseText = $null
    if ($s.Wrapper.Installed -and $installedIni -and (Test-Path -LiteralPath $installedIni)) {
        $baseText = [System.IO.File]::ReadAllText($installedIni, [System.Text.Encoding]::UTF8)
        Write-Info '  在现有 rdpwrap.ini 基础上合并版本节'
    } else {
        $baseText = $iniBundledText
        Write-Info '  使用捆绑社区 rdpwrap.ini'
    }
    $merge = Merge-VersionSection -IniText $baseText -SectionText $scan.SectionText
    $iniChanged = @($merge.Changes | Where-Object { $_ -notmatch '一致' }).Count -gt 0
    foreach ($c in $merge.Changes) { Write-Info ("    {0}" -f $c) }

    $finalIniPath = Join-Path $WrapperDir 'rdpwrap.ini'
    if (-not (Test-Path -LiteralPath $WrapperDir)) { New-Item -ItemType Directory -Path $WrapperDir -Force | Out-Null }
    Copy-Item -LiteralPath $dll -Destination (Join-Path $WrapperDir 'rdpwrap.dll') -Force
    if ($iniChanged) {
        [System.IO.File]::WriteAllText($finalIniPath, $merge.Text, (New-Object System.Text.ASCIIEncoding))
    } elseif (-not (Test-Path -LiteralPath $finalIniPath)) {
        Copy-Item -LiteralPath $iniBundled -Destination $finalIniPath -Force
    }
    Write-Ok ("  文件: {0}" -f (Join-Path $WrapperDir 'rdpwrap.dll'))

    # ServiceDll + 配置
    if (-not $s.Wrapper.Installed) {
        Set-ServiceDllValue -Value ((Join-Path $WrapperDir 'rdpwrap.dll'))
        Write-Ok '  ServiceDll -> rdpwrap.dll'
    } else { Write-Info '  ServiceDll 已指向 rdpwrap.dll' }
    Ensure-TermServiceDependencies
    Set-TerminalServerConfig -Enable $true
    $fw = Set-RdpFirewall -Enable $true
    Write-Info ("  防火墙规则组启用 (netsh exit={0})" -f $fw.ExitCode)

    # 重启服务
    $needsRestart = (-not $s.Wrapper.Installed) -or $iniChanged -or $Force
    if (-not $needsRestart) {
        # 已安装且 ini 无变更 → 检查是否已实际生效（活体）
        $svcState = (Get-CimInstance Win32_Service -Filter "Name='TermService'").State
        if ($svcState -ne 'Running') { $needsRestart = $true }
        else {
            $preLive = Test-RdpPatchLive -IniPath $finalIniPath -Version $scan.Version
            if (-not $preLive.AllPassed) { $needsRestart = $true }
        }
    }
    if ($NoRestart) {
        Write-Warn2 '  -NoRestart: 跳过服务重启（配置将在下次 TermService 启动时生效）'
    } elseif ($needsRestart) {
        Write-Warn2 '  重启 TermService ...'
        $r = Restart-TermService
        Write-Info ("    TermService: {0} (pid {1})" -f $r.State, $r.ProcessId)
        Start-Sleep -Seconds 3
        if ($r.State -eq 'Running') {
            Write-Info '== 活体验证 =='
            $live = Test-RdpPatchLive -IniPath $finalIniPath -Version $scan.Version
            Format-LiveVerify $live
            if (-not $live.AllPassed) { Write-Warn2 '  活体验证有未通过项 —— 运行 Verify 查看，或 Restart 后重试' }
        }
    } else {
        Write-Info '  无变更，跳过重启'
    }

    if ($DoSelfHeal) {
        $t = Register-SelfHealTask -ScriptPath $PSCommandPath
        Write-Ok ("  自愈任务已注册: {0} ({1})" -f $t.TaskName, $t.State)
    }

    Write-Ok ''
    Write-Ok '== 安装完成 =='
    Write-Info '  用户验证: 见 docs\VERIFICATION.md（两个用户并发 mstsc 登录 + qwinsta 查看会话）'
    Write-Ok ('  还原方法: .\RDP-MultiUser.ps1 Uninstall   (备份: {0})' -f $backup)
}

function Do-Refresh {
    param([string]$WrapperDir, [bool]$Quiet)
    if (-not $Quiet) { Write-Info '== Refresh ==' }
    $s = Get-RdpStatus -WrapperDir $WrapperDir
    if (-not $s.Wrapper.Installed) {
        if ($Quiet) { Write-ToolLog 'Refresh: wrapper 未安装，跳过' 'WARN' } else { Write-Warn2 'wrapper 未安装，先运行 Install' }
        return
    }
    $kg = Get-KnownGood
    $scan = Get-TermsrvPatchSection -TermsrvPath $s.Termsrv.Path -KnownGood $kg
    if ($Quiet) { Write-ToolLog ("Refresh: termsrv {0} (sha {1}) 来源 {2}" -f $scan.Version, $scan.TermsrvSha256.Substring(0,16), $scan.Source) }
    else { Write-Info ("  termsrv 数值版本: {0}  来源={1}" -f $scan.Version, $scan.Source) }

    $iniPath = $s.Wrapper.IniPath
    if (-not $iniPath -or -not (Test-Path -LiteralPath $iniPath)) {
        $iniPath = Join-Path $WrapperDir 'rdpwrap.ini'
        Copy-Item -LiteralPath (Join-Path $DataDir 'rdpwrap.ini') -Destination $iniPath -Force
        if ($Quiet) { Write-ToolLog 'Refresh: ini 缺失，已用捆绑版重建' 'WARN' } else { Write-Warn2 'ini 缺失，已用捆绑版重建' }
    }
    $iniText = [System.IO.File]::ReadAllText($iniPath, [System.Text.Encoding]::UTF8)
    $merge = Merge-VersionSection -IniText $iniText -SectionText $scan.SectionText
    $iniChanged = @($merge.Changes | Where-Object { $_ -notmatch '一致' }).Count -gt 0
    foreach ($c in $merge.Changes) { if ($Quiet) { Write-ToolLog ("Refresh: {0}" -f $c) } else { Write-Info ("    {0}" -f $c) } }

    $needRestart = $iniChanged
    if (-not $iniChanged) {
        # 配置一致 → 活体验证；未生效则重启重放
        $live = Test-RdpPatchLive -IniPath $iniPath -Version $scan.Version
        if ($live.AllPassed) {
            if ($Quiet) { Write-ToolLog 'Refresh: 配置一致且补丁已生效，无需操作' }
            else { Write-Ok '  配置一致，补丁已生效，无需操作' }
            return
        }
        $needRestart = $true
        if ($Quiet) { Write-ToolLog 'Refresh: 活体验证未通过，重启 TermService 重放' 'WARN' } else { Write-Warn2 '  活体验证未通过，重启 TermService 重放' }
    }

    if ($iniChanged) {
        [System.IO.File]::WriteAllText($iniPath, $merge.Text, (New-Object System.Text.ASCIIEncoding))
    }
    if ($needRestart -and -not $NoRestart) {
        $r = Restart-TermService
        if ($Quiet) { Write-ToolLog ("Refresh: TermService -> {0}" -f $r.State) } else { Write-Info ("  TermService: {0}" -f $r.State) }
        Start-Sleep -Seconds 3
        $live = Test-RdpPatchLive -IniPath $iniPath -Version $scan.Version
        if ($Quiet) { Write-ToolLog ("Refresh: 活体验证 {0} ({1})" -f $(if ($live.AllPassed) { 'OK' } else { 'FAIL' }), $live.Note) }
        else { Format-LiveVerify $live }
    }
    if ($Quiet) { Write-ToolLog 'Refresh: 完成' }
}

function Do-Verify {
    param([string]$WrapperDir)
    $s = Get-RdpStatus -WrapperDir $WrapperDir
    Format-RdpStatus $s
    if (-not $s.Wrapper.Installed) { Write-Warn2 'wrapper 未安装'; return }
    $iniPath = $s.Wrapper.IniPath
    if (-not $iniPath -or -not (Test-Path -LiteralPath $iniPath)) { Write-Err2 'ini 不存在'; return }
    Write-Info '== 活体验证（读 TermService 内存）=='
    $live = Test-RdpPatchLive -IniPath $iniPath -Version $s.Termsrv.NumericVersion
    Format-LiveVerify $live
}

function Do-Uninstall {
    param([string]$WrapperDir, [bool]$Yes)
    $s = Get-RdpStatus -WrapperDir $WrapperDir
    if (-not $s.Wrapper.Installed -and -not (Test-Path -LiteralPath $WrapperDir)) { Write-Info '未安装，无需卸载'; return }
    if (-not $Yes) {
        $ans = Read-Host '卸载 RDP Wrapper 并还原系统配置？(y/N)'
        if ($ans -notmatch '^[yY]') { Write-Info '已取消'; return }
    }
    $backups = Get-BackupList
    if ($backups.Count -gt 0) {
        Write-Info ("使用最近备份还原: {0}" -f $backups[0].dir)
        Restore-InstallBackup -BackupDir $backups[0].dir -Yes
    } else {
        Write-Warn2 '无备份记录，执行最小还原'
        Set-ServiceDllValue -Value '%SystemRoot%\System32\termsrv.dll'
        Set-TerminalServerConfig -Enable $false
        Set-RdpFirewall -Enable $false | Out-Null
        Unregister-SelfHealTask | Out-Null
        if (Test-Path -LiteralPath $WrapperDir) {
            Get-ChildItem -LiteralPath $WrapperDir -File | Where-Object { $_.Name -like 'rdpwrap.*' } | Remove-Item -Force
            if (@(Get-ChildItem -LiteralPath $WrapperDir).Count -eq 0) { [System.IO.Directory]::Delete($WrapperDir) }
        }
        Restart-TermService | Out-Null
    }
    $s2 = Get-RdpStatus -WrapperDir $WrapperDir
    Write-Ok ("卸载完成。ServiceDll = {0}" -f $s2.Wrapper.ServiceDll)
}

function Do-Restore {
    param([string]$BackupDirArg)
    $backups = Get-BackupList
    if ($backups.Count -eq 0) { Write-Warn2 '无备份记录'; return }
    if ($BackupDirArg) {
        $target = $backups | Where-Object { $_.dir -eq $BackupDirArg -or $_.name -eq $BackupDirArg } | Select-Object -First 1
        if (-not $target) { throw "备份不存在: $BackupDirArg" }
    } else { $target = $backups[0] }
    Restore-InstallBackup -BackupDir $target.dir -Yes
}

function Do-ListBackups {
    $backups = Get-BackupList
    if ($backups.Count -eq 0) { Write-Info '无备份'; return }
    $backups | Select-Object name, createdAt, reason, termsrvVersion, wrapperExisted, dir | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
}

function Do-ExportIni {
    $kg = Get-KnownGood
    $scan = Get-TermsrvPatchSection -TermsrvPath (Join-Path $env:SystemRoot 'System32\termsrv.dll') -KnownGood $kg
    Write-Info ("# termsrv 数值版本 {0}  来源 {1}" -f $scan.Version, $scan.Source)
    Write-Host $scan.SectionText
}

function Do-SelfHealTask {
    param([bool]$Remove)
    if ($Remove) {
        if (Unregister-SelfHealTask) { Write-Ok '自愈任务已删除' } else { Write-Info '自愈任务不存在' }
        return
    }
    $t = Register-SelfHealTask -ScriptPath $PSCommandPath
    Write-Ok ("自愈任务: {0}  状态={1}" -f $t.TaskName, $t.State)
    Write-Info '  触发器: 开机延迟 2 分钟 + 每日 03:00（SYSTEM）'
    Write-Info '  动作: RDP-MultiUser.ps1 Refresh -Quiet（版本门禁 + 幂等）'
}

# ---------------------------------------------------------------------------
# 分发
# ---------------------------------------------------------------------------
try {
    switch ($Command) {
        'Status'       { Do-Status -WrapperDir $WrapperDir }
        'Install'      { Do-Install -WrapperDir $WrapperDir -DoSelfHeal $SelfHeal -NoRestart $NoRestart -Force $Force }
        'Refresh'      { Do-Refresh -WrapperDir $WrapperDir -Quiet $Quiet }
        'Verify'       { Do-Verify -WrapperDir $WrapperDir }
        'Uninstall'    { Do-Uninstall -WrapperDir $WrapperDir -Yes $Yes }
        'Restore'      { Do-Restore -BackupDirArg $BackupDir }
        'ListBackups'  { Do-ListBackups }
        'ExportIni'    { Do-ExportIni }
        'SelfHealTask' { Do-SelfHealTask -Remove $Remove }
    }
} catch {
    Write-Err2 ("错误: {0}" -f $_.Exception.Message)
    Write-Err2 $_.ScriptStackTrace
    exit 1
}