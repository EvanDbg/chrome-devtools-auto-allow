$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $repo "auto_allow.log"
$errorLog = Join-Path $repo "auto_allow.error.log"
$python = Join-Path $repo ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $python)) {
    $uv = Join-Path $env:USERPROFILE ".local\bin\uv.exe"
    if (-not (Test-Path -LiteralPath $uv)) {
        $uvCommand = Get-Command uv.exe -ErrorAction SilentlyContinue
        if ($uvCommand) {
            $uv = $uvCommand.Source
        }
    }
    if (-not (Test-Path -LiteralPath $uv)) {
        throw "uv.exe was not found. Install uv or create the project virtual environment first."
    }
    & $uv sync --project $repo
    if ($LASTEXITCODE -ne 0) {
        throw "uv sync failed with exit code $LASTEXITCODE"
    }
}

Set-Location -LiteralPath $repo
$process = Start-Process `
    -FilePath $python `
    -ArgumentList @("-u", (Join-Path $repo "auto_allow.py")) `
    -WorkingDirectory $repo `
    -RedirectStandardOutput $log `
    -RedirectStandardError $errorLog `
    -WindowStyle Hidden `
    -PassThru `
    -Wait
exit $process.ExitCode
