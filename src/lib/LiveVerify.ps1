# ============================================================================
# LiveVerify.ps1 — 活体验证：读取 TermService 进程内存，确认补丁已生效
#   （思路来自 zhibo0502/rdp-wrapper-hotpatch 的 preflight，改为只读验证）
# ============================================================================

if (-not ('RdpMultiUser.Win32Mem' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
namespace RdpMultiUser {
  public static class Win32Mem {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, uint nSize, out UIntPtr lpNumberOfBytesRead);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr hObject);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out long lpLuid);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);
    [StructLayout(LayoutKind.Sequential)]
    public struct TOKEN_PRIVILEGES {
      public uint PrivilegeCount;
      public uint LuidLow;
      public uint LuidHigh;
      public uint Attributes;
    }
  }
}
"@
}

function Enable-DebugPrivilege {
    $token = [IntPtr]::Zero
    $ok = [RdpMultiUser.Win32Mem]::OpenProcessToken(
        [System.Diagnostics.Process]::GetCurrentProcess().Handle, 0x0028, [ref]$token)
    if (-not $ok) { return $false }
    $luid = 0L
    $ok = [RdpMultiUser.Win32Mem]::LookupPrivilegeValue($null, 'SeDebugPrivilege', [ref]$luid)
    if (-not $ok) { return $false }
    $tp = New-Object RdpMultiUser.Win32Mem+TOKEN_PRIVILEGES
    $tp.PrivilegeCount = 1
    $tp.LuidLow = [uint32]($luid -band 0xFFFFFFFF)
    $tp.LuidHigh = [uint32](($luid -shr 32) -band 0xFFFFFFFF)
    $tp.Attributes = 0x00000002
    $prev = [IntPtr]::Zero
    return [RdpMultiUser.Win32Mem]::AdjustTokenPrivileges($token, $false, [ref]$tp, 0, $prev, $prev)
}

function Read-TargetBytes {
    param(
        [parameter(Mandatory)][IntPtr]$Handle,
        [parameter(Mandatory)][IntPtr]$Address,
        [parameter(Mandatory)][int]$Length
    )
    $buf = New-Object byte[] $Length
    $read = [UIntPtr]::Zero
    $ok = [RdpMultiUser.Win32Mem]::ReadProcessMemory($Handle, $Address, $buf, [uint32]$Length, [ref]$read)
    if (-not $ok -or ([uint64]$read -ne $Length)) { return $null }
    return ,$buf
}

function Test-RdpPatchLive {
    [OutputType([pscustomobject])]
    param(
        [parameter(Mandatory)][string]$IniPath,
        [parameter(Mandatory)][string]$Version
    )
    $checks = New-Object System.Collections.Generic.List[object]
    function Add-Check2 { param($Name, $Passed, $Detail) $checks.Add([pscustomobject]@{ Name = $Name; Passed = [bool]$Passed; Detail = $Detail }) }

    $svc = Get-CimInstance Win32_Service -Filter "Name='TermService'"
    if (-not $svc -or $svc.State -ne 'Running' -or [int]$svc.ProcessId -le 0) {
        Add-Check2 'TermService-running' $false "State=$($svc.State)"
        return [pscustomobject]@{ AllPassed = $false; Checks = $checks.ToArray(); Note = 'TermService 未运行' }
    }
    $pidv = [int]$svc.ProcessId
    Add-Check2 'TermService-running' $true "pid=$pidv"

    $proc = Get-Process -Id $pidv -ErrorAction Stop
    $mods = $proc.Modules
    $termMod = $mods | Where-Object { $_.ModuleName -ieq 'termsrv.dll' } | Select-Object -First 1
    $wrapMod = $mods | Where-Object { $_.ModuleName -ieq 'rdpwrap.dll' } | Select-Object -First 1
    if (-not $termMod) {
        Add-Check2 'termsrv-loaded' $false '未找到 termsrv.dll 模块'
        return [pscustomobject]@{ AllPassed = $false; Checks = $checks.ToArray(); Note = 'termsrv 未加载' }
    }
    Add-Check2 'termsrv-loaded' $true ("{0} @ 0x{1:X}" -f $termMod.FileName, [uint64]$termMod.BaseAddress.ToInt64())
    Add-Check2 'rdpwrap-loaded' ($null -ne $wrapMod) $(if ($wrapMod) { "0x{0:X}" -f [uint64]$wrapMod.BaseAddress.ToInt64() } else { 'rdpwrap.dll 未加载' })

    $base = [IntPtr]$termMod.BaseAddress

    $iniText = [System.IO.File]::ReadAllText($IniPath, [System.Text.Encoding]::UTF8)
    $plan = Get-IniPatchPlan -IniText $iniText -Version $Version
    if (-not $plan) {
        Add-Check2 'ini-plan' $false "ini 中无 [$Version] 节"
        return [pscustomobject]@{ AllPassed = $false; Checks = $checks.ToArray(); Note = 'ini 无版本节' }
    }
    Add-Check2 'ini-plan' $true "[$Version] 解析成功"

    $null = Enable-DebugPrivilege
    $h = [RdpMultiUser.Win32Mem]::OpenProcess(0x0410, $false, [uint32]$pidv)
    if ($h -eq [IntPtr]::Zero) {
        Add-Check2 'OpenProcess' $false "err=$([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
        return [pscustomobject]@{ AllPassed = $false; Checks = $checks.ToArray(); Note = 'OpenProcess 失败' }
    }
    Add-Check2 'OpenProcess' $true ("handle=0x{0:X}" -f [uint64]$h.ToInt64())

    try {
        foreach ($pt in @('LocalOnly', 'SingleUser', 'DefPolicy')) {
            $p = $plan.$pt
            if (-not $p.Enabled -or (@($p.PatchBytes).Count -eq 0)) { continue }
            $off = [Convert]::ToUInt32($p.Offset, 16)
            $patchBytes = @($p.PatchBytes)
            $len = $patchBytes.Count
            $addr = [IntPtr]::Add($base, [uint32]$off)
            $live = Read-TargetBytes -Handle $h -Address $addr -Length $len
            if ($null -eq $live) { Add-Check2 ("{0}:read" -f $pt) $false "读取 0x$($p.Offset) 失败"; continue }
            $liveHex = ($live | ForEach-Object { $_.ToString('X2') }) -join ' '
            $wantHex = ($patchBytes | ForEach-Object { $_.ToString('X2') }) -join ' '
            $ok = ($liveHex -eq $wantHex)
            Add-Check2 ("{0}:patched" -f $pt) $ok ("off=0x{0:X} 期望[{1}] 实际[{2}]" -f $off, $wantHex, $liveHex)
        }

        if ($plan.SLInit.Enabled -and $plan.SLInit.Offset) {
            $off = [Convert]::ToUInt32($plan.SLInit.Offset, 16)
            $addr = [IntPtr]::Add($base, [uint32]$off)
            $stub = Read-TargetBytes -Handle $h -Address $addr -Length 12
            if ($stub) {
                $isStub = ($stub[0] -eq 0x48 -and $stub[1] -eq 0xB8 -and $stub[10] -eq 0x50 -and $stub[11] -eq 0xC3)
                $imm = [BitConverter]::ToInt64($stub, 2)
                $inWrap = $false
                if ($wrapMod) {
                    $wBase = [uint64]$wrapMod.BaseAddress.ToInt64()
                    $inWrap = ($imm -ge $wBase) -and ($imm -lt ($wBase + $wrapMod.ModuleMemorySize))
                }
                Add-Check2 'SLInit:stub' ($isStub -and $inWrap) ("off=0x{0:X} stub={1} imm=0x{2:X} 指向rdpwrap={3}" -f $off, $(if ($isStub) { 'OK' } else { 'MISMATCH' }), $imm, $inWrap)
            } else { Add-Check2 'SLInit:stub' $false '读取失败' }
        }

        foreach ($k in @($plan.SLInitVars.Keys)) {
            $v = $plan.SLInitVars.$k
            $rva = [Convert]::ToUInt32($v.Rva, 16)
            $addr = [IntPtr]::Add($base, [uint32]$rva)
            $raw = Read-TargetBytes -Handle $h -Address $addr -Length 4
            if ($null -eq $raw) { Add-Check2 ("var:{0}" -f $k) $false "读取 0x$($v.Rva) 失败"; continue }
            $val = [BitConverter]::ToInt32($raw, 0)
            Add-Check2 ("var:{0}" -f $k) ($val -eq $v.Value) ("{0} @0x{1:X} = {2} (期望 {3})" -f $k, $rva, $val, $v.Value)
        }
    } finally {
        [RdpMultiUser.Win32Mem]::CloseHandle($h) | Out-Null
    }

    $all = @($checks | Where-Object { -not $_.Passed })
    [pscustomobject]@{
        AllPassed = ($all.Count -eq 0)
        Checks    = $checks.ToArray()
        Note      = $(if ($all.Count -eq 0) { '全部通过' } else { "$($all.Count) 项未通过" })
    }
}

function Format-LiveVerify {
    param([parameter(Mandatory)][object]$Result)
    foreach ($c in $Result.Checks) {
        $color = if ($c.Passed) { 'Green' } else { 'Red' }
        Write-Host ("  [{0}] {1} — {2}" -f $(if ($c.Passed) { 'PASS' } else { 'FAIL' }), $c.Name, $c.Detail) -ForegroundColor $color
    }
    Write-Host ("  结论: {0}" -f $Result.Note) -ForegroundColor $(if ($Result.AllPassed) { 'Green' } else { 'Red' })
}