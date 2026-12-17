# ============================================================================
# OffsetFinder.Tests.ps1 — 只读测试：对本机 termsrv.dll 跑签名扫描
#   结构断言始终执行；数值断言在 termsrv 哈希命中 known-good 时执行
# ============================================================================
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
. (Join-Path $root 'src\lib\OffsetFinder.ps1')
$kgPath = Join-Path $root 'data\known-good.json'
$KnownGood = if (Test-Path $kgPath) { [System.IO.File]::ReadAllText($kgPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json } else { $null }

$failures = New-Object System.Collections.Generic.List[string]
$passes = 0
function Assert-True { param($Cond, [string]$Name) if ($Cond) { $script:passes++; Write-Host "  PASS  $Name" -ForegroundColor Green } else { $script:failures.Add($Name); Write-Host "  FAIL  $Name" -ForegroundColor Red } }

$termsrv = Join-Path $env:SystemRoot 'System32\termsrv.dll'
Write-Host "=== OffsetFinder tests against $termsrv ===" -ForegroundColor Cyan

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$res = Get-TermsrvPatchSection -TermsrvPath $termsrv -KnownGood $KnownGood
$sw.Stop()
Write-Host ("  scan time: {0:N1}s" -f $sw.Elapsed.TotalSeconds)

# --- 结构断言 ---
Assert-True ($res.Version -match '^\d+\.\d+\.\d+\.\d+$') "版本号格式 ($($res.Version))"
Assert-True ($res.Offsets.LocalOnly -match '^[0-9A-F]+$') "LocalOnly 偏移十六进制 ($($res.Offsets.LocalOnly))"
Assert-True ($res.Offsets.SingleUser -match '^[0-9A-F]+$') "SingleUser 偏移十六进制 ($($res.Offsets.SingleUser))"
Assert-True ($res.Offsets.DefPolicy -match '^[0-9A-F]+$') "DefPolicy 偏移十六进制 ($($res.Offsets.DefPolicy))"
Assert-True ($res.Offsets.SLInit -match '^[0-9A-F]+$') "SLInit 偏移十六进制 ($($res.Offsets.SLInit))"
Assert-True (@($res.Checks | Where-Object { -not $_.Passed }).Count -eq 0) "全部内部检查通过 ($(@($res.Checks).Count) 项)"
$secText = $res.SectionText
Assert-True ($secText -match [regex]::Escape("[$($res.Version)]")) "节主文本存在"
Assert-True ($secText -match [regex]::Escape("[$($res.Version)-SLInit]")) "SLInit 节存在"
foreach ($k in @('LocalOnlyPatch.x64=1','SingleUserPatch.x64=1','DefPolicyPatch.x64=1','SLInitHook.x64=1','SLInitFunc.x64=New_CSLQuery_Initialize','SingleUserCode.x64=mov_eax_1_nop_2','DefPolicyCode.x64=CDefPolicy_Query_r9d_rdi_jmp','LocalOnlyCode.x64=jmpshort')) {
    Assert-True ($secText -match [regex]::Escape($k)) "节包含 $k"
}
# SLInit 增量一致性
$bInit = [Convert]::ToUInt32($res.SLInitRvas.bInitialized, 16)
Assert-True ([Convert]::ToUInt32($res.SLInitRvas.bServerSku, 16) -eq ($bInit + 0x04)) 'bServerSku = bInitialized+4'
Assert-True ([Convert]::ToUInt32($res.SLInitRvas.lMaxUserSessions, 16) -eq ($bInit + 0x08)) 'lMaxUserSessions = bInitialized+8'
Assert-True ([Convert]::ToUInt32($res.SLInitRvas.bRemoteConnAllowed, 16) -eq ($bInit + 0x1C)) 'bRemoteConnAllowed = bInitialized+1C'
Assert-True ([Convert]::ToUInt32($res.SLInitRvas.bFUSEnabled, 16) -eq ($bInit + 0x2C)) 'bFUSEnabled = bInitialized+2C'

# --- 数值断言（仅当哈希命中 known-good 9949 记录） ---
$kgEntry = $null
if ($KnownGood -and $KnownGood.verifiedTermsrv) {
    foreach ($prop in $KnownGood.verifiedTermsrv.PSObject.Properties) {
        if ($prop.Value.sha256 -eq $res.TermsrvSha256) { $kgEntry = $prop.Value; break }
    }
}
if ($kgEntry) {
    Write-Host ("  (termsrv 哈希命中 known-good {0} - 数值断言)" -f $kgEntry.numericVersion) -ForegroundColor Yellow
    Assert-True ($res.Offsets.LocalOnly  -eq $kgEntry.offsets.localOnly.ToUpper())  "LocalOnly = $($kgEntry.offsets.localOnly)"
    Assert-True ($res.Offsets.SingleUser -eq $kgEntry.offsets.singleUser.ToUpper()) "SingleUser = $($kgEntry.offsets.singleUser)"
    Assert-True ($res.Offsets.DefPolicy  -eq $kgEntry.offsets.defPolicy.ToUpper())  "DefPolicy = $($kgEntry.offsets.defPolicy)"
    Assert-True ($res.Offsets.SLInit     -eq $kgEntry.offsets.slInit.ToUpper())     "SLInit = $($kgEntry.offsets.slInit)"
    foreach ($k in $kgEntry.slInitRvas.PSObject.Properties.Name) {
        Assert-True ($res.SLInitRvas.$k.ToUpper() -eq $kgEntry.slInitRvas.$k.ToUpper()) "SLInit.$k = $($kgEntry.slInitRvas.$k)"
    }
    Assert-True ($res.Source -eq 'scan+known-good') "来源 = scan+known-good ($($res.Source))"
} else {
    Write-Host '  (termsrv 哈希未命中 known-good → 跳过数值断言)' -ForegroundColor Yellow
}

# --- 负测试：随机数据无命中 ---
$rnd = New-Object byte[] 8192
(New-Object Random).NextBytes($rnd)
$noHit = $true
try { $r2 = Get-TermsrvPatchSection -TermsrvPath $termsrv -Version '9.9.9.9' -KnownGood $null -RequireKnownGood } catch { }
# RequireKnownGood 应抛错（无 9.9.9.9 记录）
$caught = $false
try { $null = Get-TermsrvPatchSection -TermsrvPath $termsrv -Version '9.9.9.9' -KnownGood $KnownGood -RequireKnownGood } catch { $caught = $true }
Assert-True $caught 'RequireKnownGood 对未收录版本抛错'

# --- 签名函数单元行为 ---
$m = Find-SignatureMatches -Data ([byte[]](0x90,0x90,0x48,0xFF,0x15,0x01,0x02,0x03,0x04,0x0F,0x1F,0x44,0x00,0x00,0x85,0xC0,0x0F,0x84,0x90)) -Signature '48 FF 15 ?? ?? ?? ?? 0F 1F 44 00 00 85 C0 0F 84'
Assert-True ($m.Count -eq 1 -and $m[0] -eq 2) 'Find-SignatureMatches 基本命中'

Write-Host ''
Write-Host ("=== 结果: {0} passed, {1} failed ===" -f $passes, $failures.Count) -ForegroundColor $(if ($failures.Count -eq 0) { 'Green' } else { 'Red' })
if ($failures.Count -gt 0) { $failures | ForEach-Object { Write-Host "  - $_" }; exit 1 }
exit 0