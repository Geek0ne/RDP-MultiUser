# ============================================================================
# Run-All.ps1 — 运行 tests\ 下所有 *.Tests.ps1
# ============================================================================
$root = Split-Path $PSScriptRoot -Parent
$tests = @(Get-ChildItem -Path (Join-Path $root 'tests') -Filter '*.Tests.ps1' | Sort-Object Name)
$fail = 0
foreach ($t in $tests) {
    Write-Host ''
    Write-Host ("### {0}" -f $t.Name) -ForegroundColor Cyan
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $t.FullName
    if ($LASTEXITCODE -ne 0) { $fail++ }
}
Write-Host ''
Write-Host ("### 总计: {0} 个测试文件, {1} 个失败" -f $tests.Count, $fail)
exit $fail