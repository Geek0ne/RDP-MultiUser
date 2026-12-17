# ============================================================================
# SelfHeal.ps1 — 开机/每日自愈计划任务（SYSTEM）
#   动作：RDP-MultiUser.ps1 Refresh -Quiet
#   版本门禁 + 幂等：termsrv 未变化时只验证不写入
# ============================================================================

function Get-SelfHealTaskName { 'RDP-MultiUser SelfHeal' }

function Get-SelfHealTaskInfo {
    param([string]$TaskName = (Get-SelfHealTaskName))
    Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
}

function Register-SelfHealTask {
    param(
        [parameter(Mandatory)][string]$ScriptPath,
        [string]$TaskName = (Get-SelfHealTaskName)
    )
    if (-not (Test-Path -LiteralPath $ScriptPath)) { throw "脚本不存在: $ScriptPath" }
    $arg = '-NoProfile -ExecutionPolicy Bypass -File "{0}" Refresh -Quiet' -f $ScriptPath
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
    $trigStart = New-ScheduledTaskTrigger -AtStartup
    try { $trigStart.Delay = [TimeSpan]::FromMinutes(2) } catch { }
    $trigDaily = New-ScheduledTaskTrigger -Daily -At (Get-Date -Hour 3 -Minute 0 -Second 0)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::FromMinutes(10))
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($trigStart, $trigDaily) -Principal $principal -Settings $settings -Force | Out-Null
    return Get-SelfHealTaskInfo -TaskName $TaskName
}

function Unregister-SelfHealTask {
    param([string]$TaskName = (Get-SelfHealTaskName))
    $t = Get-SelfHealTaskInfo -TaskName $TaskName
    if ($t) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false; return $true }
    return $false
}