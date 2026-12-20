# TRINETRA.ai v1 final run. From the repo root:  powershell -ExecutionPolicy Bypass -File scripts\run_all.ps1
$ErrorActionPreference = "Stop"
$Root = (Get-Location).Path
$Py = (Resolve-Path ".\.venv\Scripts\python.exe").Path
$env:TRINETRA_SCOPE_MODE = "dev"
$env:TRINETRA_AUDIT_DB = "reports\audit_log_v1final.sqlite3"
$Prompts = "prompts.jsonl,prompts_v1_final.jsonl"

Write-Host "== 1/6 pytest"
& $Py -m pytest -q
if ($LASTEXITCODE -ne 0) { throw "pytest failed - fix before benchmarking" }

$mock = Start-Process $Py -ArgumentList "scripts\mock_target.py" -PassThru -WindowStyle Hidden
$api  = Start-Process $Py -ArgumentList "-m","uvicorn","app.agent_room_server:app","--host","127.0.0.1","--port","8012" -PassThru -WindowStyle Hidden
try {
  Write-Host "== 2/6 waiting for /health"
  $ready = $false
  for ($i = 0; $i -lt 60 -and -not $ready; $i++) {
    try { $h = Invoke-RestMethod http://127.0.0.1:8012/health -TimeoutSec 2; $ready = $true } catch { Start-Sleep 2 }
  }
  if (-not $ready) { throw "server did not become ready" }
  Write-Host ("health: " + ($h | ConvertTo-Json -Compress))

  Push-Location bench
  Write-Host "== 3/6 smoke (1 repeat, 5 prompts)"
  & $Py run_bench.py --base http://127.0.0.1:8012 --label v1final_smoke --repeats 1 --only 1,29,36,401,501 --prompts $Prompts
  Write-Host "== 4/6 FULL run (3 repeats)"
  & $Py run_bench.py --base http://127.0.0.1:8012 --label v1final --repeats 3 --prompts $Prompts
  Write-Host "== 5/6 offline rescore"
  & $Py rescore.py results_v1final
  Pop-Location

  Write-Host "== 6/6 audit log"
  & $Py -m app.audit_log verify
  $newest = Get-ChildItem reports\audit_*.docx -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 3
  if ($newest) { New-Item -ItemType Directory -Force bench\results_v1final\sample_reports | Out-Null; $newest | Copy-Item -Destination bench\results_v1final\sample_reports }
}
finally {
  Stop-Process -Id $api.Id -Force -ErrorAction SilentlyContinue
  Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue
  Remove-Item reports\audit_*.docx -ErrorAction SilentlyContinue
  Write-Host "== protected artifacts"
  git diff --name-only models/MODEL_MANIFEST.json harness/
  git describe --tags --exact-match v1.0-distill
}
