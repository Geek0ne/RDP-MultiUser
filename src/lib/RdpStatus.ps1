# ============================================================================
# RdpStatus.ps1 — 状态诊断（只读）
#   汇总 OS / termsrv / wrapper / ini / 服务 / RDP 配置 / 会话，
#   并给出类 RDPConf 的判定（Listener / Service / Version patch）
# ============================================================================

function Get-OsInfo {
    $os = Get-CimInstance Win32_OperatingSystem
    $nt = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    [pscustomobject]@{
        Caption      = $os.Caption
        ProductName  = $nt.ProductName
        DisplayVersion = $nt.DisplayVersion
        EditionId    = $nt.EditionID
        BuildNumber  = [int]$os.BuildNumber
        UBR          = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR -ErrorAction SilentlyContinue).UBR
        Arch         = $os.OSArchitecture
        ProductType  = [int]$os.ProductType    # 1=Workstation(客户端) 2=DC 3=Server
        IsServer     = ([int]$os.ProductType -ge 2)
        Is64Bit      = [Environment]::Is64BitOperatingSystem
    }
}

function Get-TermsrvInfo {
    $path = Join-Path $env:SystemRoot 'System32\termsrv.dll'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $vi = (Get-Item -LiteralPath $path).VersionInfo
    [pscustomobject]@{
        Path           = $path
        NumericVersion = '{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
        StringVersion  = $vi.FileVersion
        Size           = (Get-Item -LiteralPath $path).Length
        Sha256         = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        LastWrite      = (Get-Item -LiteralPath $path).LastWriteTime
    }
}

function Get-WrapperInfo {
    param([string]$WrapperDir = (Join-Path $env:ProgramFiles 'RDP Wrapper'))
    $svcParams = 'HKLM:\SYSTEM\CurrentControlSet\Services\TermService\Parameters'
    $serviceDll = (Get-ItemProperty -LiteralPath $svcParams -Name ServiceDll -ErrorAction SilentlyContinue).ServiceDll
    $expanded = if ($serviceDll) { [Environment]::ExpandEnvironmentVariables($serviceDll) } else { $null }
    $installed = ($expanded -like '*rdpwrap.dll')

    $dllPath = $null; $dllVersion = $null; $dllSha = $null; $dllHashOk = $null
    $iniPath = $null; $iniUpdated = $null; $iniSize = $null
    if ($installed -and $expanded -and (Test-Path -LiteralPath $expanded)) {
        $dllPath = $expanded
        $ivi = (Get-Item -LiteralPath $expanded).VersionInfo
        $dllVersion = '{0}.{1}.{2}.{3}' -f $ivi.FileMajorPart, $ivi.FileMinorPart, $ivi.FileBuildPart, $ivi.FilePrivatePart
        $dllSha = (Get-FileHash -LiteralPath $expanded -Algorithm SHA256).Hash
        $iniPath = Join-Path $WrapperDir 'rdpwrap.ini'
    }
    if ($iniPath -and (Test-Path -LiteralPath $iniPath)) {
        $iniSize = (Get-Item -LiteralPath $iniPath).Length
        $m = [regex]::Match((Get-Content -LiteralPath $iniPath -TotalCount 30 -Encoding UTF8) -join "`n", 'Updated=(\d{4}-\d{2}-\d{2})')
        if ($m.Success) { $iniUpdated = $m.Groups[1].Value }
    }
    [pscustomobject]@{
        WrapperDir  = $WrapperDir
        ServiceDll  = $serviceDll
        ServiceDllExpanded = $expanded
        Installed   = $installed
        DllPath     = $dllPath
        DllVersion  = $dllVersion
        DllSha256   = $dllSha
        IniPath     = $iniPath
        IniSize     = $iniSize
        IniUpdated  = $iniUpdated
    }
}

function Get-IniVersionSupport {
    param([string]$IniPath, [string]$NumericVersion)
    if (-not $IniPath -or -not (Test-Path -LiteralPath $IniPath)) {
        return [pscustomobject]@{ HasSection = $false; HasSLInit = $false; SectionMatches = $false }
    }
    $text = [System.IO.File]::ReadAllText($IniPath, [System.Text.Encoding]::UTF8)
    $hasSec = $text -match ('(?m)^\[' + [regex]::Escape($NumericVersion) + '\]\s*$')
    $hasSL  = $text -match ('(?m)^\[' + [regex]::Escape($NumericVersion) + '-SLInit\]\s*$')
    [pscustomobject]@{ HasSection = $hasSec; HasSLInit = $hasSL; SectionMatches = ($hasSec -and $hasSL) }
}

function Get-RdpRuntimeInfo {
    $tsSvc = Get-CimInstance Win32_Service -Filter "Name='TermService'"
    $umSvc = Get-CimInstance Win32_Service -Filter "Name='UmRdpService'"
    $seSvc = Get-CimInstance Win32_Service -Filter "Name='SessionEnv'"
    $fDeny = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections
    $fSingle = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fSingleSessionPerUser
    $concurrent = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\Licensing Core' -ErrorAction SilentlyContinue).EnableConcurrentSessions
    $multiTs = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue).AllowMultipleTSSessions
    $fw = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Remote Desktop|远程桌面' })
    $fwEnabled = @($fw | Where-Object { ([bool]::Parse([string]$_.Enabled)) -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' }).Count
    $port = @(Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue).Count

    # qwinsta 会话
    $sessions = @()
    try {
        $out = & qwinsta 2>$null
        foreach ($line in $out | Select-Object -Skip 2) {
            if ($line.Length -lt 55) { continue }
            $name = $line.Substring(0, [Math]::Min(25, $line.Length)).Trim()
            $user = $line.Substring(25, [Math]::Min(24, $line.Length - 25)).Trim()
            $idStr = $line.Substring(49, [Math]::Min(5, $line.Length - 49)).Trim()
            $state = $line.Substring(54, [Math]::Min(7, $line.Length - 54)).Trim()
            if ($state -match 'Active|Disc|Conn|Down|Idle') {
                $sessions += [pscustomobject]@{ SessionName = $name; User = $user; Id = $idStr; State = $state }
            }
        }
    } catch { }

    [pscustomobject]@{
        TermService           = if ($tsSvc) { [pscustomobject]@{ State = $tsSvc.State; StartMode = $tsSvc.StartMode; ProcessId = [int]$tsSvc.ProcessId } } else { $null }
        UmRdpService          = if ($umSvc) { [pscustomobject]@{ State = $umSvc.State; StartMode = $umSvc.StartMode } } else { $null }
        SessionEnv            = if ($seSvc) { [pscustomobject]@{ State = $seSvc.State; StartMode = $seSvc.StartMode } } else { $null }
        fDenyTSConnections    = $fDeny
        fSingleSessionPerUser = $fSingle
        EnableConcurrentSessions = $concurrent
        AllowMultipleTSSessions  = $multiTs
        FirewallRdpRulesAllowingIn = $fwEnabled
        Port3389Listening     = ($port -gt 0)
        Sessions              = $sessions
        ActiveSessionCount    = @($sessions | Where-Object { $_.State -in @('Active','Conn') }).Count
    }
}

function Get-RdpStatus {
    param([string]$WrapperDir = (Join-Path $env:ProgramFiles 'RDP Wrapper'))
    $os = Get-OsInfo
    $ts = Get-TermsrvInfo
    $w = Get-WrapperInfo -WrapperDir $WrapperDir
    $rt = Get-RdpRuntimeInfo
    $support = Get-IniVersionSupport -IniPath $w.IniPath -NumericVersion $ts.NumericVersion

    $listener = 'Not listening'
    if ($rt.fDenyTSConnections -eq 0 -and $rt.TermService -and $rt.TermService.State -eq 'Running' -and $rt.Port3389Listening) {
        $listener = 'Listening'
    }
    $versionPatch = 'unknown'
    if ($w.Installed) {
        if ($support.SectionMatches) { $versionPatch = 'fully supported' }
        elseif ($support.HasSection) { $versionPatch = 'partially supported (缺 -SLInit 节)' }
        else { $versionPatch = 'not supported (ini 无此版本节)' }
    }

    [pscustomobject]@{
        Os               = $os
        Termsrv          = $ts
        Wrapper          = $w
        Runtime          = $rt
        IniSupport       = $support
        Verdict          = [ordered]@{
            ListenerState  = $listener
            ServiceState   = $(if ($w.Installed) { 'Installed' } else { 'Not installed' })
            VersionPatch   = $versionPatch
        }
    }
}

function Format-RdpStatus {
    param([parameter(Mandatory)][object]$Status)
    $os = $Status.Os; $ts = $Status.Termsrv; $w = $Status.Wrapper; $rt = $Status.Runtime; $v = $Status.Verdict
    Write-Host ''
    Write-Host '================ RDP-MultiUser 状态 ================' -ForegroundColor Cyan
    Write-Host ("系统        : {0}  (Build {1}.{2}, {3})" -f $os.ProductName, $os.BuildNumber, $os.UBR, $os.Arch)
    Write-Host ("            ProductType={0} ({1})" -f $os.ProductType, $(if ($os.IsServer) { 'SERVER — 本工具不适用' } else { '客户端 SKU' }))
    Write-Host ("termsrv     : {0}  (字符串版本: {1})" -f $ts.NumericVersion, $ts.StringVersion)
    Write-Host ("            SHA256={0}" -f $ts.Sha256.Substring(0, 16) + '...')
    Write-Host ("ServiceDll  : {0}" -f $(if ($w.ServiceDll) { $w.ServiceDll } else { '(未设置)' }))
    Write-Host ("Wrapper     : {0}" -f $(if ($w.Installed) { "已安装 ($($w.DllPath), v$($w.DllVersion))" } else { '未安装' }))
    if ($w.IniPath) {
        Write-Host ("rdpwrap.ini: {0}  ({1} bytes, Updated={2})" -f $w.IniPath, $w.IniSize, $(if ($w.IniUpdated) { $w.IniUpdated } else { '?' }))
    }
    Write-Host ("TermService : {0} ({1}, pid {2})" -f $rt.TermService.State, $rt.TermService.StartMode, $rt.TermService.ProcessId)
    Write-Host ("UmRdpService: {0}   SessionEnv: {1}" -f $rt.UmRdpService.State, $rt.SessionEnv.State)
    Write-Host ("fDenyTSConnections={0}  fSingleSessionPerUser={1}  EnableConcurrentSessions={2}  AllowMultipleTSSessions={3}" -f $rt.fDenyTSConnections, $rt.fSingleSessionPerUser, $rt.EnableConcurrentSessions, $rt.AllowMultipleTSSessions)
    Write-Host ("防火墙 RDP 入站允许规则: {0}   3389 监听: {1}" -f $rt.FirewallRdpRulesAllowingIn, $rt.Port3389Listening)
    Write-Host ("会话 ({0} 个活跃):" -f $rt.ActiveSessionCount)
    foreach ($s in $rt.Sessions) { Write-Host ("    {0,-24} {1,-16} id={2,-4} {3}" -f $s.SessionName, $s.User, $s.Id, $s.State) }
    Write-Host '---------------- 判定 (类 RDPConf) ----------------'
    Write-Host ("Listener state : {0}" -f $v.ListenerState) -ForegroundColor $(if ($v.ListenerState -eq 'Listening') { 'Green' } else { 'Yellow' })
    Write-Host ("Service state  : {0}" -f $v.ServiceState)
    Write-Host ("Version patch  : {0}" -f $v.VersionPatch) -ForegroundColor $(if ($v.VersionPatch -like 'fully*') { 'Green' } else { 'Yellow' })
    Write-Host '===================================================' -ForegroundColor Cyan
    Write-Host ''
}