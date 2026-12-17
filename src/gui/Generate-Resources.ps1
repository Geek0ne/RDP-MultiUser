# Generate-Resources.ps1 — 把引擎与数据资源内嵌进 EXE（生成 EmbeddedResources.g.cs）
# 用法：powershell -NoProfile -ExecutionPolicy Bypass -File src\gui\Generate-Resources.ps1
# 生成物由 build.ps1 编译进 RDP-MultiUser.exe，EXE 可在任意目录单独运行。
$ErrorActionPreference = 'Stop'
$gui  = Split-Path -Parent $MyInvocation.MyCommand.Path          # <repo>\src\gui
$repo = Split-Path -Parent (Split-Path -Parent $gui)             # <repo>

# 运行 EXE 真正需要的全部文件（不含 research/refs、测试、临时脚本）
$files = @('src/RDP-MultiUser.ps1')
Get-ChildItem -LiteralPath (Join-Path $repo 'src\lib') -Filter '*.ps1' | Sort-Object Name | ForEach-Object {
    $files += ('src/lib/' + $_.Name)
}
$files += @('data/rdpwrap.ini', 'data/known-good.json', 'data/bin/rdpwrap.dll')

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('// 自动生成，请勿手改：由 src\gui\Generate-Resources.ps1 生成')
[void]$sb.AppendLine('using System;')
[void]$sb.AppendLine('using System.IO;')
[void]$sb.AppendLine('using System.IO.Compression;')
[void]$sb.AppendLine('namespace RDPMultiUser')
[void]$sb.AppendLine('{')
[void]$sb.AppendLine('    internal static class EmbeddedResources')
[void]$sb.AppendLine('    {')

function Emit-Strings([System.Text.StringBuilder]$b, [string]$field, [string[]]$values, [switch]$Raw) {
    [void]$b.AppendLine('        internal static readonly string[] ' + $field + ' = {')
    for ($i = 0; $i -lt $values.Count; $i++) {
        $suffix = if ($i -lt $values.Count - 1) { ',' } else { '' }
        if ($Raw) { [void]$b.AppendLine('            ' + $values[$i] + $suffix) }
        else      { [void]$b.AppendLine('            "' + $values[$i] + '"' + $suffix) }
    }
    [void]$b.AppendLine('        };')
}

$names  = @()
$hashes = @()
$payloads = @()
foreach ($rel in $files) {
    $path = Join-Path $repo ($rel -replace '/', '\')
    if (-not (Test-Path -LiteralPath $path)) { throw "缺少资源文件: $path" }
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $sha = [System.BitConverter]::ToString(([System.Security.Cryptography.SHA256]::Create()).ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()

    $ms = New-Object System.IO.MemoryStream
    $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Compress, $true)
    $gz.Write($bytes, 0, $bytes.Length)
    $gz.Close()
    $b64 = [Convert]::ToBase64String($ms.ToArray())
    $ms.Close()

    # 切成 96 字符一段，避免超长单行影响 csc
    $chunks = @()
    for ($i = 0; $i -lt $b64.Length; $i += 96) {
        $len = [Math]::Min(96, $b64.Length - $i)
        $chunks += $b64.Substring($i, $len)
    }
    $names += $rel
    $hashes += $sha
    $payloads += ('(' + [string]::Join(' +', ($chunks | ForEach-Object { '"' + $_ + '"' })) + ')')
    Write-Host ("  {0}  {1} 字节  sha={2}" -f $rel, $bytes.Length, $sha.Substring(0, 12))
}

Emit-Strings $sb 'Names'    $names
Emit-Strings $sb 'Hashes'   $hashes
Emit-Strings $sb 'Payloads' $payloads -Raw
[void]$sb.AppendLine('        internal static int Count { get { return Names.Length; } }')
[void]$sb.AppendLine(@'
        internal static byte[] Get(int index)
        {
            byte[] packed = Convert.FromBase64String(Payloads[index]);
            using (MemoryStream ms = new MemoryStream(packed))
            using (GZipStream gz = new GZipStream(ms, CompressionMode.Decompress))
            using (MemoryStream outMs = new MemoryStream())
            {
                byte[] buf = new byte[81920];
                int n;
                while ((n = gz.Read(buf, 0, buf.Length)) > 0) outMs.Write(buf, 0, n);
                return outMs.ToArray();
            }
        }
'@)
[void]$sb.AppendLine('    }')
[void]$sb.AppendLine('}')

$out = Join-Path $gui 'EmbeddedResources.g.cs'
[System.IO.File]::WriteAllText($out, $sb.ToString(), (New-Object System.Text.UTF8Encoding $true))
Write-Host ("已生成：{0}  ({1} 个资源, {2:N0} 字节)" -f $out, $names.Count, (Get-Item $out).Length)
