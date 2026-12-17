# build.ps1 — 编译单文件 RDP-MultiUser.exe（.NET Framework WinForms，csc.exe）
# 用法：powershell -NoProfile -ExecutionPolicy Bypass -File src\gui\build.ps1
# 先把 9 个库脚本 + 主脚本 + 3 个数据文件压进 EmbeddedResources.g.cs，再编译进 EXE。
$ErrorActionPreference = 'Stop'
$gui  = Split-Path -Parent $MyInvocation.MyCommand.Path          # <repo>\src\gui
$repo = Split-Path -Parent (Split-Path -Parent $gui)             # <repo>
& (Join-Path $gui 'Generate-Resources.ps1')
if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw "资源内嵌失败 exit=$LASTEXITCODE" }
$generated = Join-Path $gui 'EmbeddedResources.g.cs'
if (-not (Test-Path -LiteralPath $generated)) { throw '未生成 EmbeddedResources.g.cs' }
$csc  = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc)) { $csc = 'C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path -LiteralPath $csc)) { throw '未找到 csc.exe（.NET Framework 4.x 编译器）' }
$dist = Join-Path $repo 'dist'
New-Item -ItemType Directory -Path $dist -Force | Out-Null
$out = Join-Path $dist 'RDP-MultiUser.exe'
$refs = @('/reference:System.dll','/reference:System.Drawing.dll','/reference:System.Windows.Forms.dll','/reference:System.Core.dll')
$argList = @('/nologo','/target:winexe','/platform:x64',('/win32manifest:' + (Join-Path $gui 'app.manifest')),('/out:' + $out),('/warn:2')) + $refs + @((Join-Path $gui 'RDPMultiUser.cs'), $generated)
Write-Host '== 编译 RDP-MultiUser.exe =='
& $csc $argList
if ($LASTEXITCODE -ne 0) { throw "编译失败 exit=$LASTEXITCODE" }
$fi = Get-Item -LiteralPath $out
Write-Host ("已生成: {0}  ({1} 字节)" -f $fi.FullName, $fi.Length)