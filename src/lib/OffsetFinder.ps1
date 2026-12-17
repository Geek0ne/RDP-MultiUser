# ============================================================================
# OffsetFinder.ps1 — termsrv.dll 补丁偏移量动态生成（x64，26100 系实测签名）
#
# 流程：
#   1. 读 termsrv.dll → PE 解析（要求 x64）
#   2. 四组特征签名扫描（LocalOnly / SingleUser / DefPolicy / SLInit）
#   3. 每个补丁点做"期望原始字节"校验（不符即拒绝）
#   4. 与 known-good.json 同版本记录交叉比对（有记录必须一致）
#   5. 生成 rdpwrap.ini 节文本（sebaxakerhtc 格式）
#
# Fail-safe 原则：命中不唯一 / 字节不符 / 交叉比对冲突 → 抛错，绝不产出配置。
# ============================================================================

. (Join-Path $PSScriptRoot 'PE.ps1')

function Find-SignatureMatches {
    [OutputType([int[]])]
    param(
        [parameter(Mandatory)][byte[]]$Data,
        [parameter(Mandatory)][string]$Signature,
        [int]$ScanStart = 0
    )
    $toks = $Signature -split '\s+' | Where-Object { $_ -ne '' }
    if ($toks.Count -lt 2) { throw "签名过短: $Signature" }
    $len = $toks.Count
    $pat = New-Object 'int[]' $len
    for ($i = 0; $i -lt $len; $i++) {
        if ($toks[$i] -eq '??') { $pat[$i] = -1 } else { $pat[$i] = [Convert]::ToInt32($toks[$i], 16) }
    }
    # 第一个固定字节做快速定位
    $firstIdx = 0
    while ($firstIdx -lt $len -and $pat[$firstIdx] -lt 0) { $firstIdx++ }
    $firstByte = [byte]$pat[$firstIdx]
    $hits = New-Object System.Collections.Generic.List[int]
    $pos = [Array]::IndexOf($Data, $firstByte, $ScanStart)
    while ($pos -ge 0) {
        $a = $pos - $firstIdx
        if ($a -ge 0) {
            $ok = $true
            for ($j = 0; $j -lt $len; $j++) {
                if ($pat[$j] -ge 0 -and [int]$Data[$a + $j] -ne $pat[$j]) { $ok = $false; break }
            }
            if ($ok) { $hits.Add($a) }
        }
        $pos = [Array]::IndexOf($Data, $firstByte, $pos + 1)
    }
    return ,$hits.ToArray()
}

function Get-HexBytesAt {
    param([byte[]]$Data, [int]$Offset, [int]$Count)
    if ($Offset -lt 0 -or ($Offset + $Count) -gt $Data.Length) { return $null }
    $out = New-Object byte[] $Count
    [Array]::Copy($Data, $Offset, $out, 0, $Count)
    return ($out | ForEach-Object { $_.ToString('X2') }) -join ' '
}

# ---------------------------------------------------------------------------
# 主入口：为 termsrv.dll 生成 ini 节
# ---------------------------------------------------------------------------
function Get-TermsrvPatchSection {
    [OutputType([pscustomobject])]
    param(
        [parameter(Mandatory)][string]$TermsrvPath,
        [string]$Version,                       # 缺省取文件版本
        [object]$KnownGood,                     # known-good.json 反序列化对象（可选）
        [switch]$RequireKnownGood               # 无 known-good 记录时拒绝
    )

    $checks = New-Object System.Collections.Generic.List[object]
    function Add-Check { param($Name, $Passed, $Detail) $checks.Add([pscustomobject]@{ Name = $Name; Passed = [bool]$Passed; Detail = $Detail }) }

    if (-not (Test-Path -LiteralPath $TermsrvPath)) { throw "termsrv.dll 不存在: $TermsrvPath" }
    $pe = Get-PEInfo -Path $TermsrvPath
    if (-not $pe.Is64) { throw ("仅支持 x64 termsrv.dll（Machine=0x{0:X4}）" -f $pe.Machine) }
    Add-Check 'PE-x64' $true ("Machine=0x{0:X4}" -f $pe.Machine)

    $data = $pe.Bytes
    $sha256 = (Get-FileHash -LiteralPath $TermsrvPath -Algorithm SHA256).Hash

    if (-not $Version) {
        $vi = (Get-Item -LiteralPath $TermsrvPath).VersionInfo
        $Version = '{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart
    }
    Add-Check 'Version' $true $Version

    $patterns = $null
    if ($KnownGood -and $KnownGood.patchPatterns) { $patterns = $KnownGood.patchPatterns }
    if (-not $patterns) {
        # 内置签名表（与 data/known-good.json 同步）
        $patterns = @{
            localOnly  = @{ signature = '85 C0 78 ?? 83 7D ?? 00 74 ?? 83 3D ?? ?? ?? ?? 02 BB 05 00 07 80'; offsetFromMatch = 8;  expectedByteAtOffset = '74'; patchCode = 'jmpshort' }
            singleUser = @{ signature = '4C 8B C0 8D 57 40 48 8D 4D 90 48 FF 15 ?? ?? ?? ?? 0F 1F 44 00 00 85 C0 0F 84';                    offsetFromMatch = 10; expectedByteAtOffset = '48 FF 15'; patchCode = 'mov_eax_1_nop_2' }
            defPolicy  = @{ signature = '44 8B 87 3C 06 00 00 44 8B 8F 38 06 00 00 45 3B C1 75';              offsetFromMatch = 7;  expectedByteAtOffset = '44 8B 8F 38 06 00 00 45 3B C1 75'; patchCode = 'CDefPolicy_Query_r9d_rdi_jmp' }
            slInit     = @{ signature = 'BB 57 00 07 80 E9 ?? 00 00 00 39 1D ?? ?? ?? 00 75 ?? E8 ?? ?? ?? 00' }
        }
    }

    # --- 通用：扫描 + 字节校验，返回唯一化后的偏移 --------------------------
    function Resolve-PatchPoint {
        param([string]$Id, [object]$Pattern, [int]$ExpectedByteCount)
        $hits = Find-SignatureMatches -Data $data -Signature $Pattern.signature
        Add-Check ("{0}:signature-hits" -f $Id) ($hits.Count -ge 1) ("{0} 处命中" -f $hits.Count)
        if ($hits.Count -lt 1) { throw ("{0}: 签名未命中 —— 该版本可能不受支持" -f $Id) }
        $verified = New-Object System.Collections.Generic.List[string]
        foreach ($m in $hits) {
            $off = [uint32]($m + $Pattern.offsetFromMatch)
            $actual = Get-HexBytesAt -Data $data -Offset $off -Count $ExpectedByteCount
            $expected = $Pattern.expectedByteAtOffset
            if ($actual -ieq $expected) { $verified.Add($off.ToString('X').ToUpper()) }
        }
        $distinct = @($verified | Sort-Object -Unique)
        Add-Check ("{0}:unique-offset" -f $Id) ($distinct.Count -eq 1) ("命中 {0}，字节校验通过 {1}，唯一偏移 {2}" -f $hits.Count, $verified.Count, ($distinct -join '/'))
        if ($distinct.Count -ne 1) { throw ("{0}: 偏移不唯一或字节校验失败（{1}）" -f $Id, ($distinct -join '/')) }
        return [uint32]::Parse($distinct[0], [System.Globalization.NumberStyles]::HexNumber)
    }

    $offLocal  = Resolve-PatchPoint 'LocalOnly'  $patterns.localOnly  1
    $offSingle = Resolve-PatchPoint 'SingleUser' $patterns.singleUser 3
    $offDef    = Resolve-PatchPoint 'DefPolicy'  $patterns.defPolicy  11

    # --- SLInit --------------------------------------------------------------
    $slHits = Find-SignatureMatches -Data $data -Signature $patterns.slInit.signature
    Add-Check 'SLInit:signature-hits' ($slHits.Count -ge 1) ("{0} 处命中" -f $slHits.Count)
    if ($slHits.Count -lt 1) { throw 'SLInit: 签名未命中' }
    $slResults = New-Object System.Collections.Generic.List[object]
    foreach ($m in $slHits) {
        if (($m + 23) -gt $data.Length) { continue }
        $disp32 = [BitConverter]::ToInt32($data, [int]($m + 12))
        $rel32  = [BitConverter]::ToInt32($data, [int]($m + 19))
        $bInitRva  = [uint32]((Convert-RawToRva -PE $pe -Raw ([uint32]($m + 16))) + $disp32)
        $slInitRva = [uint32]((Convert-RawToRva -PE $pe -Raw ([uint32]($m + 23))) + $rel32)
        $slRaw = Convert-RvaToRaw -PE $pe -Rva $slInitRva
        $slResults.Add([pscustomobject]@{ BInit = $bInitRva; SLRaw = $slRaw })
    }
    $uniq = @($slResults | Group-Object { '{0:X8}-{1:X8}' -f $_.BInit, $_.SLRaw })
    Add-Check 'SLInit:unique-result' ($uniq.Count -eq 1) ("{0} 处命中，{1} 种结果" -f $slHits.Count, $uniq.Count)
    if ($uniq.Count -ne 1) { throw ("SLInit: 结果不唯一（{0} 种）" -f $uniq.Count) }
    $bInitRva = [uint32]$uniq[0].Group[0].BInit
    $slInitRaw = [uint32]$uniq[0].Group[0].SLRaw

    # SLInit 目标应位于 .text 且非 jmp 开头（函数入口）
    $textSec = Get-PESection -PE $pe -Name '.text'
    $inText = ($slInitRaw -ge $textSec.PointerToRawData) -and ($slInitRaw -lt ($textSec.PointerToRawData + $textSec.SizeOfRawData))
    Add-Check 'SLInit:in-text' $inText ("raw=0x{0:X8}" -f $slInitRaw)
    if (-not $inText) { throw 'SLInit: 钩子位置不在 .text 内' }

    # 运行时变量 RVA（.data 范围 sanity check）
    $deltas = @{ bInitialized = 0x00; bServerSku = 0x04; lMaxUserSessions = 0x08; bAppServerAllowed = 0x10; bRemoteConnAllowed = 0x1C; bMultimonAllowed = 0x20; ulMaxDebugSessions = 0x28; bFUSEnabled = 0x2C }
    $dataSec = $pe.Sections | Where-Object { $_.Name -eq '.data' } | Select-Object -First 1
    $slRvas = @{}
    foreach ($k in $deltas.Keys) {
        $rva = [uint32]($bInitRva + $deltas[$k])
        $slRvas[$k] = $rva.ToString('X').ToUpper()
    }
    if ($dataSec) {
        $span = [Math]::Max($dataSec.VirtualSize, $dataSec.SizeOfRawData)
        $inData = ($bInitRva -ge $dataSec.VirtualAddress) -and ($bInitRva -lt ($dataSec.VirtualAddress + $span))
        Add-Check 'SLInit:rva-in-data' $inData ("bInitialized=0x{0:X8}, .data VA=0x{1:X8}+0x{2:X8}" -f $bInitRva, $dataSec.VirtualAddress, $span)
        if (-not $inData) { throw 'SLInit: bInitialized 不在 .data 范围' }
    }

    # --- known-good 交叉比对 --------------------------------------------------
    $source = 'scan(byte-verified)'
    $kgEntry = $null
    if ($KnownGood -and $KnownGood.verifiedTermsrv) {
        $prop = $KnownGood.verifiedTermsrv.PSObject.Properties | Where-Object { $_.Name -eq $Version } | Select-Object -First 1
        if ($prop) { $kgEntry = $prop.Value }
    }
    if ($kgEntry) {
        if ($kgEntry.sha256 -and ($kgEntry.sha256 -ine $sha256)) {
            Add-Check 'known-good:sha256' $false ("记录={0} 实际={1}" -f $kgEntry.sha256, $sha256)
            throw ("known-good SHA256 不匹配（版本 {0}）—— 文件可能已被替换" -f $Version)
        }
        $kgOff = $kgEntry.offsets
        if ($kgOff) {
            $mismatch = @()
            if ($kgOff.localOnly  -and ($kgOff.localOnly.ToUpper()  -ne $offLocal.ToString('X').ToUpper()))  { $mismatch += "localOnly kg=$($kgOff.localOnly) scan=$($offLocal.ToString('X'))" }
            if ($kgOff.singleUser -and ($kgOff.singleUser.ToUpper() -ne $offSingle.ToString('X').ToUpper())) { $mismatch += "singleUser kg=$($kgOff.singleUser) scan=$($offSingle.ToString('X'))" }
            if ($kgOff.defPolicy  -and ($kgOff.defPolicy.ToUpper()  -ne $offDef.ToString('X').ToUpper()))    { $mismatch += "defPolicy kg=$($kgOff.defPolicy) scan=$($offDef.ToString('X'))" }
            if ($kgOff.slInit     -and ($kgOff.slInit.ToUpper()     -ne $slInitRaw.ToString('X').ToUpper())) { $mismatch += "slInit kg=$($kgOff.slInit) scan=$($slInitRaw.ToString('X'))" }
            Add-Check 'known-good:cross-check' ($mismatch.Count -eq 0) ($(if ($mismatch.Count -eq 0) { '一致' } else { $mismatch -join '; ' }))
            if ($mismatch.Count -gt 0) { throw ("known-good 交叉比对冲突: {0}" -f ($mismatch -join '; ')) }
        }
        if ($kgEntry.sha256) { Add-Check 'known-good:sha256' $true $sha256 }
        $source = 'scan+known-good'
    } else {
        Add-Check 'known-good:entry' (-not $RequireKnownGood) ($(if ($RequireKnownGood) { '缺失且 RequireKnownGood' } else { "无 $Version 记录（纯扫描+字节校验）" }))
        if ($RequireKnownGood) { throw ("known-good 无 {0} 记录且启用了 RequireKnownGood" -f $Version) }
    }

    # --- 生成节文本 ------------------------------------------------------------
    $secMain = @"
[$Version]
LocalOnlyPatch.x64=1
LocalOnlyOffset.x64=$($offLocal.ToString('X').ToUpper())
LocalOnlyCode.x64=jmpshort
SingleUserPatch.x64=1
SingleUserOffset.x64=$($offSingle.ToString('X').ToUpper())
SingleUserCode.x64=mov_eax_1_nop_2
DefPolicyPatch.x64=1
DefPolicyOffset.x64=$($offDef.ToString('X').ToUpper())
DefPolicyCode.x64=CDefPolicy_Query_r9d_rdi_jmp
SLInitHook.x64=1
SLInitOffset.x64=$($slInitRaw.ToString('X').ToUpper())
SLInitFunc.x64=New_CSLQuery_Initialize
"@
    $slLines = foreach ($k in @('bInitialized','bServerSku','lMaxUserSessions','bAppServerAllowed','bRemoteConnAllowed','bMultimonAllowed','ulMaxDebugSessions','bFUSEnabled')) {
        '{0}.x64={1}' -f $k, $slRvas[$k]
    }
    $secSLInit = @"
[$Version-SLInit]
$($slLines -join "`r`n")
"@

    [pscustomobject]@{
        Version       = $Version
        TermsrvSha256 = $sha256
        Source        = $source
        Offsets       = [ordered]@{
            LocalOnly  = $offLocal.ToString('X').ToUpper()
            SingleUser = $offSingle.ToString('X').ToUpper()
            DefPolicy  = $offDef.ToString('X').ToUpper()
            SLInit     = $slInitRaw.ToString('X').ToUpper()
        }
        SLInitRvas    = [ordered]@{
            bInitialized       = $slRvas['bInitialized']
            bServerSku         = $slRvas['bServerSku']
            lMaxUserSessions   = $slRvas['lMaxUserSessions']
            bAppServerAllowed  = $slRvas['bAppServerAllowed']
            bRemoteConnAllowed = $slRvas['bRemoteConnAllowed']
            bMultimonAllowed   = $slRvas['bMultimonAllowed']
            ulMaxDebugSessions = $slRvas['ulMaxDebugSessions']
            bFUSEnabled        = $slRvas['bFUSEnabled']
        }
        SectionText   = ($secMain + "`r`n`r`n" + $secSLInit)
        Checks        = $checks.ToArray()
    }
}