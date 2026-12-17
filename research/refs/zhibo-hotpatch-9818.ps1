param(
    [switch]$PreflightOnly,
    [string]$ArtifactDir = 'C:\ProgramData\RDPWrapperHotpatch\logs'
)

$ErrorActionPreference = 'Stop'
$baseDir = 'C:\ProgramData\RDPWrapperHotpatch'
$artifactDir = $ArtifactDir
New-Item -ItemType Directory -Path $artifactDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$resultPath = Join-Path $artifactDir "termservice-hotpatch-$stamp.json"

$knownGood = [pscustomobject]@{
    termsrvFileVersion = '10.0.26100.9818'
    termsrvSha256 = '78A3819896BD4A43D696E41A7E7610213E2B4E686D27D5B092869DBCB36910C7'
}

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class NativePatch {
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern IntPtr OpenProcess(UInt32 dwDesiredAccess, bool bInheritHandle, UInt32 dwProcessId);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, UIntPtr nSize, out UIntPtr lpNumberOfBytesRead);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, UIntPtr nSize, out UIntPtr lpNumberOfBytesWritten);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool VirtualProtectEx(IntPtr hProcess, IntPtr lpAddress, UIntPtr dwSize, UInt32 flNewProtect, out UInt32 lpflOldProtect);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool CloseHandle(IntPtr hObject);
}
"@

function Convert-HexStringToBytes([string]$hex) {
    $clean = $hex -replace '[^0-9A-Fa-f]', ''
    if (($clean.Length % 2) -ne 0) { throw "Invalid hex string length: $hex" }
    $bytes = New-Object byte[] ($clean.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bytes[$i] = [Convert]::ToByte($clean.Substring($i * 2, 2), 16)
    }
    return ,$bytes
}

function Format-Bytes([byte[]]$bytes) {
    if (-not $bytes -or $bytes.Length -eq 0) { return '' }
    return (($bytes | ForEach-Object { $_.ToString('X2') }) -join ' ')
}

function Test-BytePrefix([byte[]]$actual, [byte[]]$expected) {
    if ($null -eq $actual -or $null -eq $expected -or $actual.Length -lt $expected.Length) {
        return $false
    }
    for ($i = 0; $i -lt $expected.Length; $i++) {
        if ($actual[$i] -ne $expected[$i]) {
            return $false
        }
    }
    return $true
}

function Get-FileVersionString([string]$path) {
    $versionInfo = (Get-Item -LiteralPath $path).VersionInfo
    return ('{0}.{1}.{2}.{3}' -f $versionInfo.FileMajorPart, $versionInfo.FileMinorPart, $versionInfo.FileBuildPart, $versionInfo.FilePrivatePart)
}

function Write-HotpatchResult([pscustomobject]$result) {
    $result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $resultPath -Encoding UTF8
    $result | ConvertTo-Json -Depth 8
}

function New-BaseResult([string]$status, [string]$reason) {
    [pscustomobject]@{
        timestamp = (Get-Date).ToString('s')
        status = $status
        reason = $reason
        writeAttempted = $false
        knownGood = $knownGood
        pid = $null
        termsrvBase = $null
        termsrvPath = $null
        termsrvFileVersion = $null
        termsrvSha256 = $null
        rdpwrapLoaded = $false
        checks = @()
        patches = @()
        resultPath = $resultPath
    }
}

function Test-RunningAsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Read-ProcessBytes($handle, [IntPtr]$address, [int]$length, [string]$label) {
    $buffer = New-Object byte[] $length
    $read = [UIntPtr]::Zero
    $readOk = [NativePatch]::ReadProcessMemory($handle, $address, $buffer, [UIntPtr]::new([uint64]$length), [ref]$read)
    if (-not $readOk -or ([uint64]$read -ne [uint64]$length)) {
        throw "ReadProcessMemory failed at $label; read=$([uint64]$read) expected=$length"
    }
    return $buffer
}

$patches = @(
    [pscustomobject]@{ name = 'SingleUser_9818'; rva = 0xAC5DB; expectedOriginal = '48 FF 15 7E 96 03 00'; patch = 'B8 01 00 00 00 90 90' },
    [pscustomobject]@{ name = 'DefPolicy_9818'; rva = 0xA977D; expectedOriginal = '44 8B 8F 38 06 00 00 45 3B C1 75'; patch = 'C7 87 38 06 00 00 00 01 00 00 EB' },
    [pscustomobject]@{ name = 'LocalOnly_9818'; rva = 0x9FA61; expectedOriginal = '74'; patch = 'EB' }
)

try {
    if (-not (Test-RunningAsAdministrator)) {
        $result = New-BaseResult 'refused' 'administrator_required_for_termservice_module_preflight'
        $result.checks = @([pscustomobject]@{ name = 'running_as_administrator'; passed = $false; actual = 'false'; expected = 'true' })
        Write-HotpatchResult $result
        exit 2
    }

    $svc = $null
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        $svc = Get-CimInstance Win32_Service -Filter "Name='TermService'"
        if ($svc -and $svc.State -eq 'Running' -and [int]$svc.ProcessId -gt 0) { break }
        Start-Sleep -Seconds 2
    }
    if (-not $svc -or $svc.State -ne 'Running' -or [int]$svc.ProcessId -le 0) {
        $result = New-BaseResult 'refused' 'termservice_not_running'
        $result.checks = @([pscustomobject]@{ name = 'TermService'; passed = $false; actual = $svc.State; expected = 'Running with ProcessId' })
        Write-HotpatchResult $result
        exit 2
    }

    $pidValue = [int]$svc.ProcessId
    $proc = Get-Process -Id $pidValue
    $termModule = $proc.Modules | Where-Object { $_.ModuleName -eq 'termsrv.dll' } | Select-Object -First 1
    if (-not $termModule) {
        $result = New-BaseResult 'refused' 'termsrv_not_loaded'
        $result.pid = $pidValue
        $result.checks = @([pscustomobject]@{ name = 'termsrv_loaded'; passed = $false; actual = 'missing'; expected = 'termsrv.dll loaded in TermService' })
        Write-HotpatchResult $result
        exit 2
    }
    $rdpwrapModule = $proc.Modules | Where-Object { $_.ModuleName -eq 'rdpwrap.dll' } | Select-Object -First 1

    $termsrvPath = $termModule.FileName
    $termsrvFileVersion = Get-FileVersionString $termsrvPath
    $termsrvSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $termsrvPath).Hash.ToUpperInvariant()
    $buildChecks = @(
        [pscustomobject]@{ name = 'termsrv_file_version'; passed = ($termsrvFileVersion -eq $knownGood.termsrvFileVersion); actual = $termsrvFileVersion; expected = $knownGood.termsrvFileVersion },
        [pscustomobject]@{ name = 'termsrv_sha256'; passed = ($termsrvSha256 -eq $knownGood.termsrvSha256); actual = $termsrvSha256; expected = $knownGood.termsrvSha256 }
    )

    $PROCESS_VM_READ = 0x0010
    $PROCESS_QUERY_INFORMATION = 0x0400
    $readHandle = [NativePatch]::OpenProcess($PROCESS_VM_READ -bor $PROCESS_QUERY_INFORMATION, $false, [uint32]$pidValue)
    if ($readHandle -eq [IntPtr]::Zero) { throw "OpenProcess read preflight failed for PID $pidValue" }

    try {
        $preflightPatches = foreach ($patchSpec in $patches) {
            $patchBytes = Convert-HexStringToBytes $patchSpec.patch
            $expectedBytes = Convert-HexStringToBytes $patchSpec.expectedOriginal
            $readLen = [Math]::Max($patchBytes.Length, $expectedBytes.Length)
            $addr = [IntPtr]($termModule.BaseAddress.ToInt64() + [int64]$patchSpec.rva)
            $before = Read-ProcessBytes $readHandle $addr $readLen $patchSpec.name
            $currentOriginalPrefix = Format-Bytes $before[0..($expectedBytes.Length - 1)]
            $currentPatchPrefix = Format-Bytes $before[0..($patchBytes.Length - 1)]
            $expectedPrefix = Format-Bytes $expectedBytes
            $patchPrefix = Format-Bytes $patchBytes
            $alreadyPatched = Test-BytePrefix $before $patchBytes
            $originalMatches = Test-BytePrefix $before $expectedBytes
            [pscustomobject]@{
                name = $patchSpec.name
                rva = ('0x{0:X}' -f $patchSpec.rva)
                address = ('0x{0:X}' -f $addr.ToInt64())
                before = Format-Bytes $before
                expectedOriginal = $expectedPrefix
                patch = $patchPrefix
                originalMatches = $originalMatches
                alreadyPatched = $alreadyPatched
                safeToWrite = ($originalMatches -or $alreadyPatched)
            }
        }
    }
    finally {
        [NativePatch]::CloseHandle($readHandle) | Out-Null
    }

    $byteChecks = @($preflightPatches | ForEach-Object { [pscustomobject]@{ name = "bytes_$($_.name)"; passed = $_.safeToWrite; actual = $_.before; expected = "original=$($_.expectedOriginal); patched=$($_.patch)" } })
    $allChecks = @($buildChecks + $byteChecks)
    $failedChecks = @($allChecks | Where-Object { -not $_.passed })
    if ($failedChecks.Count -gt 0) {
        $result = New-BaseResult 'refused' 'termsrv_build_or_bytes_mismatch'
        $result.pid = $pidValue
        $result.termsrvBase = ('0x{0:X}' -f $termModule.BaseAddress.ToInt64())
        $result.termsrvPath = $termsrvPath
        $result.termsrvFileVersion = $termsrvFileVersion
        $result.termsrvSha256 = $termsrvSha256
        $result.rdpwrapLoaded = [bool]$rdpwrapModule
        $result.checks = @($allChecks)
        $result.patches = @($preflightPatches)
        Write-HotpatchResult $result
        exit 2
    }

    if ($PreflightOnly) {
        $result = New-BaseResult 'preflight_ok' 'known_good_termsrv_build_and_bytes_verified'
        $result.pid = $pidValue
        $result.termsrvBase = ('0x{0:X}' -f $termModule.BaseAddress.ToInt64())
        $result.termsrvPath = $termsrvPath
        $result.termsrvFileVersion = $termsrvFileVersion
        $result.termsrvSha256 = $termsrvSha256
        $result.rdpwrapLoaded = [bool]$rdpwrapModule
        $result.checks = @($allChecks)
        $result.patches = @($preflightPatches)
        Write-HotpatchResult $result
        exit 0
    }

    $PROCESS_VM_OPERATION = 0x0008
    $PROCESS_VM_WRITE = 0x0020
    $PAGE_EXECUTE_READWRITE = 0x40
    $handle = [NativePatch]::OpenProcess($PROCESS_VM_OPERATION -bor $PROCESS_VM_READ -bor $PROCESS_VM_WRITE -bor $PROCESS_QUERY_INFORMATION, $false, [uint32]$pidValue)
    if ($handle -eq [IntPtr]::Zero) { throw "OpenProcess write failed for PID $pidValue" }

    try {
        $results = foreach ($patchSpec in $patches) {
            $preflight = $preflightPatches | Where-Object { $_.name -eq $patchSpec.name } | Select-Object -First 1
            $patchBytes = Convert-HexStringToBytes $patchSpec.patch
            $addr = [IntPtr]($termModule.BaseAddress.ToInt64() + [int64]$patchSpec.rva)
            $oldProtect = [uint32]0
            $protectOk = [NativePatch]::VirtualProtectEx($handle, $addr, [UIntPtr]::new([uint64]$patchBytes.Length), $PAGE_EXECUTE_READWRITE, [ref]$oldProtect)
            if (-not $protectOk) { throw "VirtualProtectEx failed at $($patchSpec.name)" }
            if (-not $preflight.alreadyPatched) {
                $written = [UIntPtr]::Zero
                $writeOk = [NativePatch]::WriteProcessMemory($handle, $addr, $patchBytes, [UIntPtr]::new([uint64]$patchBytes.Length), [ref]$written)
                if (-not $writeOk -or ([uint64]$written -ne [uint64]$patchBytes.Length)) {
                    throw "WriteProcessMemory failed at $($patchSpec.name); written=$([uint64]$written)"
                }
            }
            $restoredProtect = [uint32]0
            [NativePatch]::VirtualProtectEx($handle, $addr, [UIntPtr]::new([uint64]$patchBytes.Length), $oldProtect, [ref]$restoredProtect) | Out-Null
            $after = Read-ProcessBytes $handle $addr $patchBytes.Length $patchSpec.name
            [pscustomobject]@{
                name = $patchSpec.name
                rva = $preflight.rva
                address = $preflight.address
                before = $preflight.before
                expectedOriginal = $preflight.expectedOriginal
                patch = $preflight.patch
                after = Format-Bytes $after
                alreadyPatched = $preflight.alreadyPatched
                applied = (-not $preflight.alreadyPatched)
                verified = ((Format-Bytes $after) -eq $preflight.patch)
            }
        }
    }
    finally {
        [NativePatch]::CloseHandle($handle) | Out-Null
    }

    if (@($results | Where-Object { -not $_.verified }).Count -gt 0) { throw 'Runtime patch readback failed.' }

    $result = [pscustomobject]@{
        timestamp = (Get-Date).ToString('s')
        status = 'ok'
        reason = 'known_good_termsrv_hotpatch_verified'
        writeAttempted = [bool](@($results | Where-Object { $_.applied }).Count -gt 0)
        knownGood = $knownGood
        pid = $pidValue
        termsrvBase = ('0x{0:X}' -f $termModule.BaseAddress.ToInt64())
        termsrvPath = $termsrvPath
        termsrvFileVersion = $termsrvFileVersion
        termsrvSha256 = $termsrvSha256
        rdpwrapLoaded = [bool]$rdpwrapModule
        checks = @($allChecks)
        patches = @($results)
        resultPath = $resultPath
    }
    Write-HotpatchResult $result
}
catch {
    $result = New-BaseResult 'error' 'hotpatch_script_error'
    $result.checks = @([pscustomobject]@{ name = 'exception'; passed = $false; actual = $_.Exception.Message; expected = 'no exception' })
    Write-HotpatchResult $result
    throw
}
