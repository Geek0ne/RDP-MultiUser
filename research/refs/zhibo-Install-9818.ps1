[CmdletBinding()]
param([switch]$Apply)

$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run Windows PowerShell as administrator.' }
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }
$root = Split-Path $PSScriptRoot -Parent
$base = 'C:\ProgramData\RDPWrapperHotpatch'
$ini = 'C:\Program Files\RDP Wrapper\rdpwrap.ini'
$dll = "$env:SystemRoot\System32\termsrv.dll"
$expectedHash = '78A3819896BD4A43D696E41A7E7610213E2B4E686D27D5B092869DBCB36910C7'
if ((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash -ne $expectedHash) { throw 'Unsupported termsrv.dll SHA256; no installation attempted.' }
$serviceDll = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\TermService\Parameters').ServiceDll
if ([Environment]::ExpandEnvironmentVariables($serviceDll) -ine 'C:\Program Files\RDP Wrapper\rdpwrap.dll') { throw 'Install and configure RDP Wrapper at the documented path first.' }
$patcher = Join-Path $PSScriptRoot 'persistent-termservice-hotpatch.9818.ps1'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $patcher -PreflightOnly
if ($LASTEXITCODE -ne 0) { throw 'Live preflight failed; no installation attempted.' }
if (-not $Apply) { Write-Output 'Preflight passed. Use -Apply to install, restart TermService and register the SYSTEM task.'; exit 0 }
$backup = Join-Path $base ('backups\9818-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $backup -Force | Out-Null
Copy-Item -LiteralPath $ini -Destination (Join-Path $backup 'rdpwrap.ini')
Copy-Item -LiteralPath 'C:\Program Files\RDP Wrapper\rdpwrap.dll' -Destination $backup
Copy-Item -LiteralPath $dll -Destination $backup
& reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\TermService' (Join-Path $backup 'TermService.reg') /y
if ($LASTEXITCODE -ne 0) { throw 'Registry backup failed.' }
$oldTask = Get-ScheduledTask -TaskName 'RDPWrapperHotpatch' -ErrorAction SilentlyContinue
$oldXml = if ($oldTask) { Export-ScheduledTask -TaskName 'RDPWrapperHotpatch' } else { $null }
if ($oldXml) { $oldXml | Set-Content (Join-Path $backup 'RDPWrapperHotpatch.task.xml') -Encoding Unicode }
$destination = Join-Path $base 'persistent-termservice-hotpatch.9818.ps1'
if (Test-Path $destination) { Copy-Item $destination (Join-Path $backup 'persistent-termservice-hotpatch.9818.ps1') }
$previousPatcherPath = $null
if ($oldXml -and $oldXml -match '([A-Za-z]:\\[^\s"<>]+\.ps1)') { $previousPatcherPath = $Matches[1] }
if ($previousPatcherPath -and $previousPatcherPath -ne $destination -and (Test-Path -LiteralPath $previousPatcherPath)) {
    Copy-Item -LiteralPath $previousPatcherPath (Join-Path $backup 'previous-active-patcher.ps1')
}
$changed = $false
$taskRegistered = $false
try {
    if ($oldTask) { Disable-ScheduledTask -TaskName 'RDPWrapperHotpatch' | Out-Null }
    $changed = $true
    $snippet = [IO.File]::ReadAllText((Join-Path $root 'config\10.0.26100.9818.ini')).Trim()
    $current = [IO.File]::ReadAllText($ini)
    if ($current.Contains('[10.0.26100.9818]')) {
        if (-not (($current -replace '\r\n', "`n").Contains(($snippet -replace '\r\n', "`n")))) { throw 'Existing 9818 configuration differs; review it before installation.' }
    } else {
        if ($current.Contains('[10.0.26100.9818-SLInit]')) { throw 'Partial 9818 configuration exists; review before installation.' }
        [IO.File]::WriteAllText($ini, $current.TrimEnd() + "`r`n`r`n" + ($snippet -replace '\r?\n', "`r`n") + "`r`n", [Text.Encoding]::ASCII)
    }
    Copy-Item -LiteralPath $patcher -Destination $destination -Force
    Restart-Service -Name TermService -Force
    Start-Sleep -Seconds 8
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $destination
    if ($LASTEXITCODE -ne 0) { throw 'Patch verification failed.' }
    Start-Sleep -Seconds 2
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $destination
    if ($LASTEXITCODE -ne 0) { throw 'Repeat verification failed.' }
    $xml = [IO.File]::ReadAllText((Join-Path $root 'config\RDPWrapperHotpatch.9818.task.xml'))
    Register-ScheduledTask -TaskName 'RDPWrapperHotpatch' -Xml $xml -Force | Out-Null
    $taskRegistered = $true
    Enable-ScheduledTask -TaskName 'RDPWrapperHotpatch' | Out-Null
    Start-ScheduledTask -TaskName 'RDPWrapperHotpatch'
    Start-Sleep -Seconds 15
    $task = Get-ScheduledTask -TaskName 'RDPWrapperHotpatch'
    $info = Get-ScheduledTaskInfo -TaskName 'RDPWrapperHotpatch'
    if ($task.State -eq 'Running' -or $info.LastTaskResult -ne 0) { throw 'SYSTEM task did not finish successfully within the verification window.' }
    Write-Output "Installed 9818 profile. Backup: $backup"
    Write-Output 'Test a real remote login; verify cold start after your next normal reboot.'
} catch {
    $failure = $_
    if ($changed) {
        Copy-Item (Join-Path $backup 'rdpwrap.ini') $ini -Force
        if ($oldXml) { Register-ScheduledTask -TaskName 'RDPWrapperHotpatch' -Xml $oldXml -Force | Out-Null }
        elseif ($taskRegistered) { Unregister-ScheduledTask -TaskName 'RDPWrapperHotpatch' -Confirm:$false }
        if (Test-Path (Join-Path $backup 'persistent-termservice-hotpatch.9818.ps1')) { Copy-Item (Join-Path $backup 'persistent-termservice-hotpatch.9818.ps1') $destination -Force }
        if ($previousPatcherPath -and (Test-Path (Join-Path $backup 'previous-active-patcher.ps1'))) { Copy-Item (Join-Path $backup 'previous-active-patcher.ps1') $previousPatcherPath -Force }
        Restart-Service -Name TermService -Force
    }
    throw $failure
}
