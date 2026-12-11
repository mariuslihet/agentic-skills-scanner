param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments)
$ErrorActionPreference = 'Stop'
$pythonPath = Join-Path $PSScriptRoot '../ai-agent-runtime-guard/.tools/python311/python.exe'
if (-not (Test-Path -LiteralPath $pythonPath)) { $pythonPath = (Get-Command python -ErrorAction Stop).Source }
& $pythonPath (Join-Path $PSScriptRoot 'launch.py') @Arguments
exit $LASTEXITCODE
