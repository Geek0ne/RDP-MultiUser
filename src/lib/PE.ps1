# ============================================================================
# PE.ps1 — 轻量 PE 解析（PS 5.1 兼容）
#   提供：节表、RVA<->文件偏移换算、.rsrc 资源目录遍历（RCDATA 提取）
#   用于从 RDPW_Installer.exe 的资源中提取 rdpwrap.dll（不运行第三方程序）
# ============================================================================

function Get-PEInfo {
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Path
    )
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x400) { throw ("文件过小，不是有效 PE: {0}" -f $Path) }
    $eLfanew = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($eLfanew -le 0 -or ($eLfanew + 264) -gt $bytes.Length) {
        throw ("无效 e_lfanew (0x{0:X}): {1}" -f $eLfanew, $Path)
    }
    $sig = [System.Text.Encoding]::ASCII.GetString($bytes, $eLfanew, 4)
    if ($sig -ne "PE`0`0") { throw ("PE 签名不匹配: {0}" -f $Path) }

    $coff     = $eLfanew + 4
    $machine  = [BitConverter]::ToUInt16($bytes, $coff)
    $numSec   = [BitConverter]::ToUInt16($bytes, $coff + 2)
    $sizeOpt  = [BitConverter]::ToUInt16($bytes, $coff + 16)
    $optStart = $coff + 20
    $magic    = [BitConverter]::ToUInt16($bytes, $optStart)   # 0x20B = PE32+ (x64)

    $sections = New-Object System.Collections.Generic.List[object]
    $secStart = $optStart + $sizeOpt
    for ($i = 0; $i -lt $numSec; $i++) {
        $o = $secStart + ($i * 40)
        $name = ([System.Text.Encoding]::ASCII.GetString($bytes, $o, 8)).TrimEnd([char]0)
        $sections.Add([pscustomobject]@{
            Name             = $name
            VirtualSize      = [BitConverter]::ToUInt32($bytes, $o + 8)
            VirtualAddress   = [BitConverter]::ToUInt32($bytes, $o + 12)
            SizeOfRawData    = [BitConverter]::ToUInt32($bytes, $o + 16)
            PointerToRawData = [BitConverter]::ToUInt32($bytes, $o + 20)
        })
    }

    [pscustomobject]@{
        Path      = $Path
        Bytes     = $bytes
        Machine   = $machine
        Magic     = $magic
        Is64      = ($magic -eq 0x20B)
        Sections  = $sections
    }
}

function Get-PESection {
    param([parameter(Mandatory)][object]$PE, [parameter(Mandatory)][string]$Name)
    $PE.Sections | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
}

function Convert-RvaToRaw {
    param([parameter(Mandatory)][object]$PE, [parameter(Mandatory)][uint32]$Rva)
    foreach ($s in $PE.Sections) {
        $span = [Math]::Max($s.VirtualSize, $s.SizeOfRawData)
        if ($Rva -ge $s.VirtualAddress -and $Rva -lt ($s.VirtualAddress + $span)) {
            return [uint32]($Rva - $s.VirtualAddress + $s.PointerToRawData)
        }
    }
    throw ("RVA 0x{0:X8} 不在任何节内" -f $Rva)
}

function Convert-RawToRva {
    param([parameter(Mandatory)][object]$PE, [parameter(Mandatory)][uint32]$Raw)
    foreach ($s in $PE.Sections) {
        if ($Raw -ge $s.PointerToRawData -and $Raw -lt ($s.PointerToRawData + [Math]::Max($s.VirtualSize, $s.SizeOfRawData))) {
            return [uint32]($Raw - $s.PointerToRawData + $s.VirtualAddress)
        }
    }
    return [uint32]$Raw
}

# ---------------------------------------------------------------------------
# .rsrc 遍历：返回 RCDATA 类型下的所有命名资源
#   输出: Name, FileOffset, Size
#   目录/数据指针均相对 .rsrc 节起始（PointerToRawData）
# ---------------------------------------------------------------------------
function Get-RcDataEntries {
    [OutputType([object[]])]
    param(
        [parameter(Mandatory)][object]$PE,
        [string]$TypeName = 'RCDATA'    # 'RCDATA'（等价类型 ID 10）或数字 ID
    )
    $bytes = $PE.Bytes
    $rsrc = Get-PESection -PE $PE -Name '.rsrc'
    if (-not $rsrc) { return @() }
    $rsrcRaw = [uint32]$rsrc.PointerToRawData

    $results = New-Object System.Collections.Generic.List[object]

    function Read-DirEntries {
        param([uint32]$DirOff)   # 相对 .rsrc 起始的偏移
        $hdr = $rsrcRaw + $DirOff
        $named = [BitConverter]::ToUInt16($bytes, $hdr + 12)
        $idCnt = [BitConverter]::ToUInt16($bytes, $hdr + 14)
        $entries = @()
        for ($i = 0; $i -lt ($named + $idCnt); $i++) {
            $e = $hdr + 16 + ($i * 8)
            $entries += [pscustomobject]@{
                NameOrId     = [BitConverter]::ToUInt32($bytes, $e)
                OffsetToData = [BitConverter]::ToUInt32($bytes, $e + 4)
            }
        }
        return ,$entries
    }

    function Get-ResName {
        param([uint32]$NameOrId)
        if ($NameOrId -band 0x80000000) {
            $no = $rsrcRaw + ($NameOrId -band 0x7FFFFFFF)
            $len = [BitConverter]::ToUInt16($bytes, $no)
            return [System.Text.Encoding]::Unicode.GetString($bytes, $no + 2, $len * 2)
        }
        return $null
    }

    # 第 1 层：类型目录（RCDATA = 数字 ID 10，也接受名为 RCDATA 的类型）
    $typeNameIds = @()
    foreach ($t in (Read-DirEntries 0)) {
        $isId = -not ($t.NameOrId -band 0x80000000)
        $match = $false
        if ($isId) {
            if (($TypeName -eq 'RCDATA' -or $TypeName -eq '10') -and ($t.NameOrId -eq 10)) { $match = $true }
            elseif ($TypeName -match '^\d+$' -and ([uint32]$TypeName -eq $t.NameOrId)) { $match = $true }
        } else {
            $n = Get-ResName $t.NameOrId
            if ($n -and ($n -eq $TypeName)) { $match = $true }
        }
        if ($match) { $typeNameIds += ($t.OffsetToData -band 0x7FFFFFFF) }
    }

    # 第 2/3 层：名称 -> 语言 -> DATA_ENTRY
    foreach ($typeOff in $typeNameIds) {
        foreach ($nameEntry in (Read-DirEntries $typeOff)) {
            $n = Get-ResName $nameEntry.NameOrId
            if (-not $n) { continue }   # 只收命名资源
            $langDirOff = $nameEntry.OffsetToData -band 0x7FFFFFFF
            foreach ($langEntry in (Read-DirEntries $langDirOff)) {
                if (-not ($langEntry.OffsetToData -band 0x80000000)) {
                    # DATA_ENTRY: { OffsetToData(4), Size(4), CodePage(4), Reserved(4) }
                    # 注意：DATA_ENTRY.OffsetToData 是相对镜像基址的 RVA（实测），
                    #       目录/名称指针才是相对 .rsrc 节起始
                    $dataEntryOff = $rsrcRaw + $langEntry.OffsetToData
                    $dataRva      = [BitConverter]::ToUInt32($bytes, $dataEntryOff)
                    $dataSize     = [BitConverter]::ToUInt32($bytes, $dataEntryOff + 4)
                    $dataFileOff  = Convert-RvaToRaw -PE $PE -Rva $dataRva
                    if (($dataFileOff + $dataSize) -gt $bytes.Length) { continue }
                    $results.Add([pscustomobject]@{
                        Name       = $n
                        FileOffset = [uint32]$dataFileOff
                        Size       = $dataSize
                    })
                }
            }
        }
    }
    return ,$results.ToArray()
}