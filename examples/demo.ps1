$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir

$Cli = Get-Command runner-guard -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $Cli) {
    $VenvCli = Join-Path $RepoRoot ".venv\Scripts\runner-guard.exe"
    if (Test-Path $VenvCli) {
        $Cli = $VenvCli
    } else {
        Write-Error "runner-guard not found in PATH or $VenvCli"
        exit 1
    }
}

$Py = if (Get-Command python3 -ErrorAction SilentlyContinue) { "python3" } else { "python" }

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("runner-guard-demo-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
    Push-Location $TmpDir
    & $Cli init-policy --out policy.json
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $Cli run --policy policy.json --md audit-report.md -- $Py -c "print('clean build')"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "`nGenerated files in ${TmpDir}:"
    Get-ChildItem $TmpDir | Format-Table Name, Length
    Write-Host "`nPreview of audit-report.md:"
    Get-Content (Join-Path $TmpDir "audit-report.md") -TotalCount 25
}
finally {
    Pop-Location -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
