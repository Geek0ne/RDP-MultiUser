# ============================================================================
# WrapperSetup.ps1 — RDP Wrapper 原生安装/卸载（对照 RDPWInst.dpr 行为）
#   不执行第三方 exe；所有步骤可审计、可回滚
# ============================================================================

function Get-ServiceDllValue {
    (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\TermService\Parameters' -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
}

function Set-ServiceDllValue {
    param([parameter(Mandatory)][string]$Value)
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\TermService\Parameters'
    if (-not (Test-Path -LiteralPath $path)) { throw "注册表键不存在: $path" }
    $kind = (Get-Item -LiteralPath $path).GetValueKind('ServiceDll')
    if ($null -ne $kind -and $kind.ToString() -eq 'ExpandString') {
        Set-ItemProperty -LiteralPath $path -Name ServiceDll -Value $Value
    } else {
        # 类型不符或不存在：显式 .NET 可写句柄（删除 + 重建）
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $k = $base.OpenSubKey('SYSTEM\CurrentControlSet\Services\TermService\Parameters', $true)
        if (-not $k) { $base.Close(); throw "注册表键不存在: $path" }
        if ($k.GetValueKind('ServiceDll')) { $k.DeleteValue('ServiceDll') }
        $k.SetValue('ServiceDll', $Value, [Microsoft.Win32.RegistryValueKind]::ExpandString)
        $k.Close(); $base.Close()
    }
}

function Set-TerminalServerConfig {
    param([parameter(Mandatory)][bool]$Enable)
    # 对照 RDPWInst.dpr TSConfigRegistry
    $tsPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    Set-ItemProperty -LiteralPath $tsPath -Name fDenyTSConnections -Value $(if ($Enable) { 0 } else { 1 }) -Type DWord

    if ($Enable) {
        $licPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\Licensing Core'
        if (-not (Test-Path -LiteralPath $licPath)) { New-Item -Path $licPath -Force | Out-Null }
        Set-ItemProperty -LiteralPath $licPath -Name EnableConcurrentSessions -Value 1 -Type DWord

        $wlPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        Set-ItemProperty -LiteralPath $wlPath -Name AllowMultipleTSSessions -Value 1 -Type DWord

        # AddIns（仅当 AddIns 键原本不存在时创建，对照源码逻辑）
        $addIns = Join-Path $tsPath 'AddIns'
        if (-not (Test-Path -LiteralPath $addIns)) {
            New-Item -Path $addIns -Force | Out-Null
            $clip = Join-Path $addIns 'Clip Redirector'
            New-Item -Path $clip -Force | Out-Null
            Set-ItemProperty -LiteralPath $clip -Name Name -Value 'RDPClip'
            Set-ItemProperty -LiteralPath $clip -Name Type -Value 3 -Type DWord
            $dnd = Join-Path $addIns 'DND Redirector'
            New-Item -Path $dnd -Force | Out-Null
            Set-ItemProperty -LiteralPath $dnd -Name Name -Value 'RDPDND'
            Set-ItemProperty -LiteralPath $dnd -Name Type -Value 3 -Type DWord
            $vc = Join-Path $addIns 'Dynamic VC'
            New-Item -Path $vc -Force | Out-Null
            Set-ItemProperty -LiteralPath $vc -Name Type -Value -1 -Type DWord
        }
    }
}

function Set-RdpFirewall {
    param([parameter(Mandatory)][bool]$Enable)
    # 内置 "远程桌面" 规则组（按组 ID 引用，免本地化问题）
    $arg = 'advfirewall firewall set rule group="@FirewallAPI.dll,-28752" new enable=' + $(if ($Enable) { 'Yes' } else { 'No' })
    $tmpOut = Join-Path $env:TEMP ('rdp-fw-' + [guid]::NewGuid().ToString('N') + '.txt')
    $p = Start-Process -FilePath netsh.exe -ArgumentList $arg -NoNewWindow -Wait -PassThru -RedirectStandardOutput $tmpOut
    $txt = Get-Content -LiteralPath $tmpOut -Raw -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $tmpOut -Force -ErrorAction SilentlyContinue
    return [pscustomobject]@{ ExitCode = $p.ExitCode; Output = $txt }
}

function Ensure-TermServiceDependencies {
    # 对照 RDPWInst.dpr CheckTermsrvDependencies：CertPropSvc / SessionEnv 若被禁用则改为手动启动
    foreach ($svc in @('CertPropSvc', 'SessionEnv')) {
        $s = Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f $svc)
        if ($s -and $s.StartMode -eq 'Disabled') {
            Set-Service -Name $svc -StartupType Manual
            Write-Host "  服务 $svc : Disabled -> Manual"
        }
    }
}

function Get-DependentServices {
    param([parameter(Mandatory)][string]$Name)
    # 注册表枚举：所有 DependOnService 含 $Name 的服务（比 sc enumdepend 解析更稳）
    $result = New-Object System.Collections.Generic.List[string]
    $svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    foreach ($k in Get-ChildItem -LiteralPath $svcRoot -ErrorAction SilentlyContinue) {
        $d = (Get-ItemProperty -LiteralPath $k.PSPath -Name DependOnService -ErrorAction SilentlyContinue).DependOnService
        if ($d) {
            $arr = @($d)
            if (($arr -contains $Name) -and ($k.PSChildName -ne $Name)) { $result.Add($k.PSChildName) }
        }
    }
    return $result.ToArray()
}

function Stop-ServiceTree {
    param([parameter(Mandatory)][string]$Name, [int]$TimeoutSec = 30)
    $svc = Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f $Name)
    if (-not $svc -or $svc.State -eq 'Stopped') { return }
    Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
    $waited = 0
    while ($waited -lt $TimeoutSec) {
        $svc = Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f $Name)
        if (-not $svc -or $svc.State -eq 'Stopped') { return }
        $deps = Get-DependentServices -Name $Name
        foreach ($d in $deps) {
            $ds = Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f $d)
            if ($ds -and $ds.State -eq 'Running') {
                Write-Host "  停止依赖服务: $d"
                Stop-Service -Name $d -Force -ErrorAction SilentlyContinue
            }
        }
        Start-Sleep -Seconds 2; $waited += 2
    }
}

function Restart-TermService {
    param([int]$TimeoutSec = 45)
    Stop-ServiceTree -Name 'TermService' -TimeoutSec $TimeoutSec
    Start-Service -Name TermService -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    Start-Service -Name UmRdpService -ErrorAction SilentlyContinue
    $ts = Get-CimInstance Win32_Service -Filter "Name='TermService'"
    return [pscustomobject]@{ State = $ts.State; ProcessId = [int]$ts.ProcessId }
}

function Install-WrapperFiles {
    param(
        [parameter(Mandatory)][string]$WrapperDir,
        [parameter(Mandatory)][string]$RdpwDllPath,
        [parameter(Mandatory)][string]$IniSourcePath
    )
    if (-not (Test-Path -LiteralPath $WrapperDir)) { New-Item -ItemType Directory -Path $WrapperDir -Force | Out-Null }
    $dllDest = Join-Path $WrapperDir 'rdpwrap.dll'
    $iniDest = Join-Path $WrapperDir 'rdpwrap.ini'
    Copy-Item -LiteralPath $RdpwDllPath -Destination $dllDest -Force
    Copy-Item -LiteralPath $IniSourcePath -Destination $iniDest -Force
    return [pscustomobject]@{ DllPath = $dllDest; IniPath = $iniDest }
}