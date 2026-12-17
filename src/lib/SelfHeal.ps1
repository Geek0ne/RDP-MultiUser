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
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $ScriptPath + '" Refresh -Quiet')
    $trigBoot = New-ScheduledTaskTrigger -AtStartup
    $trigDaily = New-ScheduledTaskTrigger -Daily -At (Get-Date -Hour 3 -Minute 0 -Second 0)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::FromMinutes(10)) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($trigBoot, $trigDaily) -Principal $principal -Settings $settings -Force | Out-Null
    # BootTrigger 延迟 2 分钟：导出 XML → 插入 PT2M → 重注册（规避 Delay 属性序列化问题）
    $xml = Export-ScheduledTask -TaskName $TaskName
    $patched = $xml -replace '<BootTrigger\s*/>', '<BootTrigger><Delay>PT2M</Delay></BootTrigger>'
    $patched = $patched -replace '<BootTrigger>\s*</BootTrigger>', '<BootTrigger><Delay>PT2M</Delay></BootTrigger>'
    if ($patched -ne $xml) {
        Register-ScheduledTask -TaskName $TaskName -Xml $patched -Force | Out-Null
    }
    return Get-SelfHealTaskInfo -TaskName $TaskName
}

function Unregister-SelfHealTask {
    param([string]$TaskName = (Get-SelfHealTaskName))
    $t = Get-SelfHealTaskInfo -TaskName $TaskName
    if ($t) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false; return $true }
    return $false
}