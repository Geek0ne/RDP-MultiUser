# ============================================================================
# RdpwResource.ps1 — 从 RDPW_Installer.exe / RDPWInst.exe 提取 RCDATA 资源
#   资源名（Delphi TResourceStream, RT_RCDATA）：
#     rdpw64   → x64 rdpwrap.dll
#     rdpw32   → x86 rdpwrap.dll
#     config   → 安装器内置 rdpwrap.ini
#     license  → 许可文本
#     rdpclip / rfxvmt → 辅助重定向组件
# ============================================================================

. (Join-Path $PSScriptRoot 'PE.ps1')

function Get-RdpwResourceList {
    param([Parameter(Mandatory)][string]$InstallerPath)
    $pe = Get-PEInfo -Path $InstallerPath
    $entries = Get-RcDataEntries -PE $pe -TypeName 'RCDATA'
    [pscustomobject]@{
        PE      = $pe
        Entries = $entries
    }
}

function Export-RdpwResource {
    param(
        [Parameter(Mandatory)][string]$InstallerPath,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Destination
    )
    $list = Get-RdpwResourceList -InstallerPath $InstallerPath
    $entry = $list.Entries | Where-Object { $_.Name -ieq $Name } | Select-Object -First 1
    if (-not $entry) {
        $avail = ($list.Entries | ForEach-Object { $_.Name }) -join ', '
        throw "资源 '$Name' 未找到。可用: $avail"
    }
    $bytes = $list.PE.Bytes
    $len = $entry.Size
    if (($entry.FileOffset + $len) -gt $bytes.Length) { throw "资源 '$Name' 越界" }
    $data = New-Object byte[] $len
    [Array]::Copy($bytes, $entry.FileOffset, $data, 0, $len)
    $dir = Split-Path -Parent $Destination
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllBytes($Destination, $data)
    [pscustomobject]@{
        Name      = $entry.Name
        Path      = (Resolve-Path $Destination).Path
        Size      = $len
        SHA256    = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash
    }
}