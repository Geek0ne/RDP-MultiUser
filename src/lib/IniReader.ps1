# ============================================================================
# IniReader.ps1 — 轻量 rdpwrap.ini 读取（节 / 键值 / PatchCodes）
# ============================================================================

function Get-IniSections {
    param([parameter(Mandatory)][string]$Text)
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($line in ($Text -split "`r?`n")) {
        $t = $line.Trim()
        if ($t.StartsWith('[') -and $t.EndsWith(']')) { $names.Add($t.Substring(1, $t.Length - 2)) }
    }
    return $names.ToArray()
}

function Get-IniSection {
    [OutputType([hashtable])]
    param(
        [parameter(Mandatory)][string]$Text,
        [parameter(Mandatory)][string]$Section
    )
    $result = @{}
    $inSec = $false
    foreach ($line in ($Text -split "`r?`n")) {
        $t = $line.Trim()
        if ($t.StartsWith('[') -and $t.EndsWith(']')) {
            $inSec = ($t.Substring(1, $t.Length - 2) -eq $Section)
            continue
        }
        if (-not $inSec) { continue }
        if ($t -eq '' -or $t.StartsWith(';') -or $t.StartsWith('!')) { continue }
        $eq = $t.IndexOf('=')
        if ($eq -lt 1) { continue }
        $k = $t.Substring(0, $eq).Trim()
        $v = $t.Substring($eq + 1).Trim()
        $result[$k] = $v
    }
    return $result
}

function Convert-HexStringToBytes {
    param([parameter(Mandatory)][string]$Hex)
    $clean = $Hex -replace '[^0-9A-Fa-f]', ''
    if ($clean.Length % 2 -ne 0) { throw "十六进制长度非法: $Hex" }
    $bytes = New-Object byte[] ($clean.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($clean.Substring($i * 2, 2), 16) }
    return ,$bytes
}

# 从 ini 文本解析某版本的补丁描述（offset + PatchCodes 字节）
function Get-IniPatchPlan {
    param(
        [parameter(Mandatory)][string]$IniText,
        [parameter(Mandatory)][string]$Version
    )
    $sec = Get-IniSection -Text $IniText -Section $Version
    if ($sec.Count -eq 0) { return $null }
    $codes = Get-IniSection -Text $IniText -Section 'PatchCodes'
    $slSec = Get-IniSection -Text $IniText -Section ($Version + '-SLInit')
    $slVals = Get-IniSection -Text $IniText -Section 'SLInit'

    function Code-Bytes { param($secRef, $codeName) if (-not $codeName) { return $null }; if ($secRef.ContainsKey($codeName)) { return (Convert-HexStringToBytes $secRef[$codeName]) } return $null }

    $plan = [ordered]@{ Version = $Version }
    $points = @(
        @{ Key = 'LocalOnly';  Off = 'LocalOnlyOffset.x64';  Code = 'LocalOnlyCode.x64' },
        @{ Key = 'SingleUser'; Off = 'SingleUserOffset.x64'; Code = 'SingleUserCode.x64' },
        @{ Key = 'DefPolicy';  Off = 'DefPolicyOffset.x64';  Code = 'DefPolicyCode.x64' }
    )
    foreach ($p in $points) {
        $offHex = if ($sec.ContainsKey($p.Off)) { $sec[$p.Off] } else { $null }
        $codeName = if ($sec.ContainsKey($p.Code)) { $sec[$p.Code] } else { $null }
        $enabledKey = ($p.Key + 'Patch.x64')
        $enabled = $sec.ContainsKey($enabledKey) -and ($sec[$enabledKey] -eq '1')
        $plan[$p.Key] = [ordered]@{
            Enabled    = $enabled
            Offset     = $offHex
            CodeName   = $codeName
            PatchBytes = $(if ($enabled -and $offHex -and $codeName) { Code-Bytes $codes $codeName } else { $null })
        }
    }
    $slOff = if ($sec.ContainsKey('SLInitOffset.x64')) { $sec['SLInitOffset.x64'] } else { $null }
    $slHooked = $sec.ContainsKey('SLInitHook.x64') -and ($sec['SLInitHook.x64'] -eq '1')
    $plan['SLInit'] = [ordered]@{ Enabled = $slHooked; Offset = $slOff }

    # 运行时变量：RVA 来自 [version-SLInit]，写入值来自 [SLInit]（缺省同 wrapper 源码）
    $defaults = @{ bServerSku = 1; bRemoteConnAllowed = 1; bFUSEnabled = 1; bAppServerAllowed = 1; bMultimonAllowed = 1; lMaxUserSessions = 0; ulMaxDebugSessions = 1; bInitialized = 1 }
    $vars = @{}
    foreach ($k in $defaults.Keys) {
        $rvaHex = if ($slSec.ContainsKey(($k + '.x64'))) { $slSec[$k + '.x64'] } else { $null }
        $val = if ($slVals.ContainsKey($k)) { [int]$slVals[$k] } else { $defaults[$k] }
        if ($rvaHex) { $vars[$k] = [ordered]@{ Rva = $rvaHex; Value = $val } }
    }
    $plan['SLInitVars'] = $vars
    return [pscustomobject]$plan
}