# ============================================================================
# StateStore.ps1 — 安装前备份 / 清单 / 恢复
#   所有状态落在 %ProgramData%\RDP-MultiUser\（backups\、logs\）
#   清单记录：ServiceDll、终端服务注册表、防火墙规则、AddIns、计划任务、
#   wrapper 文件指纹、termsrv 指纹、服务状态 —— 足以完整还原
# ============================================================================

function Get-StateRoot {
    Join-Path $env:ProgramData 'RDP-MultiUser'
}

function Get-BackupRoot {
    Join-Path (Get-StateRoot) 'backups'
}

function Get-LogRoot {
    Join-Path (Get-StateRoot) 'logs'
}

function Write-ToolLog {
    param([string]$Message, [string]$Level = 'INFO')
    $dir = Get-LogRoot
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $file = Join-Path $dir ("selfheal-{0}.log" -f (Get-Date -Format 'yyyyMMdd'))
    $line = "[{0}] [{1}] {2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Add-Content -LiteralPath $file -Value $line -Encoding UTF8
}

# ---------------------------------------------------------------------------
function Get-RegValueInfo {
    param([parameter(Mandatory)][string]$Path, [parameter(Mandatory)][string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) {
        return [ordered]@{ path = $Path; name = $Name; existed = $false }
    }
    $item = Get-Item -LiteralPath $Path
    $kind = $item.GetValueKind($Name)
    if ($null -eq $kind) {
        return [ordered]@{ path = $Path; name = $Name; existed = $false }
    }
    return [ordered]@{ path = $Path; name = $Name; existed = $true; type = $kind.ToString(); value = $item.GetValue($Name) }
}

function Remove-RegValue {
    param(
        [parameter(Mandatory)][string]$Path,
        [parameter(Mandatory)][string]$Name
    )
    # 显式 .NET RegistryKey 可写句柄删除（Provider 句柄的 DeleteValue 在部分键上被拒）
    $hive = $null
    $sub = $null
    if ($Path -like 'HKLM:\*') { $hive = [Microsoft.Win32.RegistryHive]::LocalMachine; $sub = $Path.Substring(6) }
    elseif ($Path -like 'HKCU:\*') { $hive = [Microsoft.Win32.RegistryHive]::CurrentUser; $sub = $Path.Substring(6) }
    elseif ($Path -like 'HKCR:\*') { $hive = [Microsoft.Win32.RegistryHive]::ClassesRoot; $sub = $Path.Substring(6) }
    else { throw "不支持的注册表根: $Path" }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, [Microsoft.Win32.RegistryView]::Registry64)
    $k = $base.OpenSubKey($sub, $true)
    if (-not $k) { $base.Close(); throw "键不存在: $Path" }
    $k.DeleteValue($Name)
    $k.Close(); $base.Close()
}
function Set-RegValueInfo {
    param([parameter(Mandatory)][object]$Info)
    if (-not $Info.existed) { return }
    $kindMap = @{ DWord = 'DWord'; String = 'String'; ExpandString = 'ExpandString'; QWord = 'QWord'; MultiString = 'MultiString'; Binary = 'Binary' }
    $type = $kindMap[[string]$Info.type]
    if (-not $type) { $type = 'String' }
    if (-not (Test-Path -LiteralPath $Info.path)) { New-Item -Path $Info.path -Force | Out-Null }
    # New-ItemProperty -Force 对存在/不存在的值均可靠（实测 Get-Item.DeleteValue 在部分键上被拒）
    New-ItemProperty -LiteralPath $Info.path -Name $Info.name -Value $Info.value -PropertyType $type -Force | Out-Null
}

# ---------------------------------------------------------------------------
function New-InstallBackup {
    [OutputType([string])]
    param(
        [parameter(Mandatory)][string]$WrapperDir,
        [string]$Reason = 'Install',
        [string]$TaskName = 'RDP-MultiUser SelfHeal'
    )
    $ts = Get-Date -Format 'yyyyMMdd-HHmmss'
    $dir = Join-Path (Get-BackupRoot) $ts
    New-Item -ItemType Directory -Path $dir -Force | Out-Null

    $os = Get-CimInstance Win32_OperatingSystem
    $nt = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $termsrvPath = Join-Path $env:SystemRoot 'System32\termsrv.dll'
    $tv = (Get-Item -LiteralPath $termsrvPath).VersionInfo

    $tsSvc = Get-CimInstance Win32_Service -Filter "Name='TermService'"

    $manifest = [ordered]@{
        createdAt  = (Get-Date).ToString('s')
        reason     = $Reason
        os         = [ordered]@{
            caption     = $os.Caption
            productType = [int]$os.ProductType
            buildNumber = $os.BuildNumber
            productName = $nt.ProductName
            editionId   = $nt.EditionID
        }
        termsrv    = [ordered]@{
            path           = $termsrvPath
            numericVersion = '{0}.{1}.{2}.{3}' -f $tv.FileMajorPart, $tv.FileMinorPart, $tv.FileBuildPart, $tv.FilePrivatePart
            stringVersion  = $tv.FileVersion
            sha256         = (Get-FileHash -LiteralPath $termsrvPath -Algorithm SHA256).Hash
        }
        serviceDll = [ordered]@{
            original = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\TermService\Parameters' -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
        }
        registry   = @(
            (Get-RegValueInfo 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'),
            (Get-RegValueInfo 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fSingleSessionPerUser'),
            (Get-RegValueInfo 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\Licensing Core' 'EnableConcurrentSessions'),
            (Get-RegValueInfo 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AllowMultipleTSSessions')
        )
        addIns     = [ordered]@{
            path   = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\AddIns'
            existed = (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\AddIns')
        }
        firewall   = @(
            Get-NetFirewallRule -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -match 'Remote Desktop|远程桌面' } |
                ForEach-Object { [ordered]@{ name = $_.Name; displayName = $_.DisplayName; enabled = ([bool]::Parse([string]$_.Enabled)) } }
        )
        scheduledTask = [ordered]@{
            name    = $TaskName
            existed = [bool](Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)
        }
        wrapper    = [ordered]@{
            dir      = $WrapperDir
            existed  = (Test-Path -LiteralPath $WrapperDir)
            files    = @(Get-ChildItem -LiteralPath $WrapperDir -File -ErrorAction SilentlyContinue | ForEach-Object {
                [ordered]@{ name = $_.Name; size = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
            })
        }
        services   = @(
            Get-CimInstance Win32_Service | Where-Object { $_.Name -in @('TermService','UmRdpService','SessionEnv') } |
                ForEach-Object { [ordered]@{ name = $_.Name; state = $_.State; startMode = $_.StartMode } }
        )
    }
    if ($manifest.scheduledTask.existed) {
        $manifest.scheduledTask.xml = Export-ScheduledTask -TaskName $TaskName
    }

    # 备份已存在的 wrapper 文件（ini / dll）
    if ($manifest.wrapper.existed) {
        foreach ($f in (Get-ChildItem -LiteralPath $WrapperDir -File -ErrorAction SilentlyContinue)) {
            Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $dir $f.Name) -Force
        }
    }

    $manifest | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $dir 'manifest.json') -Encoding UTF8
    return $dir
}

function Get-BackupList {
    $root = Get-BackupRoot
    if (-not (Test-Path $root)) { return @() }
    Get-ChildItem -LiteralPath $root -Directory | Sort-Object Name -Descending | ForEach-Object {
        $mf = Join-Path $_.FullName 'manifest.json'
        $info = [ordered]@{ dir = $_.FullName; name = $_.Name }
        if (Test-Path $mf) {
            try {
                $m = Get-Content $mf -Raw -Encoding UTF8 | ConvertFrom-Json
                $info.reason = $m.reason
                $info.createdAt = $m.createdAt
                $info.termsrvVersion = $m.termsrv.numericVersion
                $info.wrapperExisted = $m.wrapper.existed
            } catch { $info.reason = "(manifest 解析失败)" }
        }
        [pscustomobject]$info
    }
}

function Restore-InstallBackup {
    param(
        [parameter(Mandatory)][string]$BackupDir,
        [switch]$Yes
    )
    $mfPath = Join-Path $BackupDir 'manifest.json'
    if (-not (Test-Path $mfPath)) { throw "清单不存在: $mfPath" }
    $m = Get-Content $mfPath -Raw -Encoding UTF8 | ConvertFrom-Json

    Write-Host "== 恢复备份 $($m.createdAt)（$($m.reason)）=="

    # 1) ServiceDll
    if ($m.serviceDll.original) {
        Set-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TermService\Parameters' -Name ServiceDll -Value $m.serviceDll.original -Type ExpandString
        Write-Host "  ServiceDll -> $($m.serviceDll.original)"
    }

    # 2) 注册表值
    foreach ($r in $m.registry) {
        if ($r.existed) {
            Set-RegValueInfo -Info $r
        } else {
            $item = Get-Item -LiteralPath $r.path -ErrorAction SilentlyContinue
            if ($item -and ($item.GetValueKind($r.name))) { Remove-RegValue -Path $r.path -Name $r.name }
        }
        Write-Host ("  注册表 {0}\{1} = {2}" -f $r.path, $r.name, $(if ($r.existed) { $r.value } else { '(删除)' }))
    }

    # 3) AddIns
    $addInsPath = $m.addIns.path
    if (-not $m.addIns.existed) {
        if (Test-Path -LiteralPath $addInsPath) { Remove-Item -LiteralPath $addInsPath -Recurse -Force }
        Write-Host "  AddIns -> 删除（安装前不存在）"
    }

    # 4) 防火墙规则
    foreach ($fw in $m.firewall) {
        $rule = Get-NetFirewallRule -Name $fw.name -ErrorAction SilentlyContinue
        if ($rule -and (([bool]::Parse([string]$rule.Enabled)) -ne $fw.enabled)) {
            Set-NetFirewallRule -Name $fw.name -Enabled $fw.enabled
            Write-Host ("  防火墙 {0} Enabled -> {1}" -f $fw.displayName, $fw.enabled)
        }
    }

    # 5) 计划任务
    $taskName = $m.scheduledTask.name
    $cur = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if (-not $m.scheduledTask.existed) {
        if ($cur) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false; Write-Host "  计划任务 $taskName -> 删除" }
    } elseif ($m.scheduledTask.xml -and -not $cur) {
        Register-ScheduledTask -TaskName $taskName -Xml $m.scheduledTask.xml -Force | Out-Null
        Write-Host "  计划任务 $taskName -> 从 XML 还原"
    }

    # 6) 重启服务（先释放可能占用的 rdpwrap.dll 模块）
    Write-Host '  重启 TermService ...'
    Stop-Service -Name TermService -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    Start-Service -Name TermService -ErrorAction SilentlyContinue
    Start-Service -Name UmRdpService -ErrorAction SilentlyContinue

    # 7) wrapper 目录/文件
    $wDir = $m.wrapper.dir
    if (-not $m.wrapper.existed) {
        if (Test-Path -LiteralPath $wDir) {
            $removed = $false
            for ($try = 0; $try -lt 5; $try++) {
                try { Remove-Item -LiteralPath $wDir -Recurse -Force -ErrorAction Stop; $removed = $true; break }
                catch { Start-Sleep -Seconds 2 }
            }
            if ($removed) { Write-Host '  wrapper 目录 -> 删除（安装前不存在）' }
            else { Write-Host ("  wrapper 目录删除失败（被占用？）: {0}" -f $wDir) -ForegroundColor Yellow }
        }
    } else {
        foreach ($f in $m.wrapper.files) {
            $src = Join-Path $BackupDir $f.name
            if (Test-Path -LiteralPath $src) {
                if (-not (Test-Path $wDir)) { New-Item -ItemType Directory -Path $wDir -Force | Out-Null }
                Copy-Item -LiteralPath $src -Destination (Join-Path $wDir $f.name) -Force
            }
        }
        Write-Host '  wrapper 文件 -> 从备份还原'
    }

    Write-Host "  恢复完成。" -ForegroundColor Green
}