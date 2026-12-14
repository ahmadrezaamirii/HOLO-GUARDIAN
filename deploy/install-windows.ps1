# HOLO Guardian - Windows installer. Run in an ELEVATED PowerShell from the extracted folder:
#   Set-ExecutionPolicy -Scope Process Bypass -Force; .\deploy\install-windows.ps1
#   .\deploy\install-windows.ps1 -Uninstall        (keeps config and data)
#   .\deploy\install-windows.ps1 -Purge            (removes everything)
# NOTE: written for v0.7.1 but NOT yet run on a real Windows machine - see TESTING.md.
param([switch]$Uninstall, [switch]$Purge, [switch]$NoService)
$ErrorActionPreference = "Stop"
$src   = (Resolve-Path "$PSScriptRoot\..").Path
$dst   = Join-Path $env:ProgramFiles "HoloGuardian"
$state = Join-Path $env:ProgramData  "HoloGuardian"
$bin   = Join-Path $env:SystemRoot   "System32\holo.cmd"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Run this in an elevated PowerShell (Run as administrator)." }

if ($Uninstall -or $Purge) {
  Stop-ScheduledTask -TaskName "HoloGuardian" -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName "HoloGuardian" -Confirm:$false -ErrorAction SilentlyContinue
  Remove-Item $bin -Force -ErrorAction SilentlyContinue
  if ($Purge) { Remove-Item $dst, $state -Recurse -Force -ErrorAction SilentlyContinue }
  else { foreach ($d in "guardian","rules","deploy",".venv","tests") { Remove-Item (Join-Path $dst $d) -Recurse -Force -ErrorAction SilentlyContinue }
         Write-Host "Kept $dst\config, $dst\data and $state (use -Purge to delete)." }
  Write-Host "Uninstalled."; return
}

$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) { throw "Python 3.10+ not found. Install from python.org (tick 'Add to PATH') and re-run." }
$ver = & python -c "import sys; print('%d.%d' % sys.version_info[:2])"
if ([version]$ver -lt [version]"3.10") { throw "Python >= 3.10 required (found $ver)." }

# stop a running instance before replacing files
Stop-ScheduledTask -TaskName "HoloGuardian" -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $dst, "$dst\config", "$dst\data", $state | Out-Null
foreach ($d in "guardian","rules","deploy") { if (Test-Path "$dst\$d") { Remove-Item "$dst\$d" -Recurse -Force }; Copy-Item -Recurse -Force "$src\$d" "$dst\$d" }
foreach ($f in "holo","requirements.txt","pyproject.toml","README.md","ARCHITECTURE.md","SECURITY.md","CHANGELOG.md","TESTING.md","INSTALL.md") { if (Test-Path "$src\$f") { Copy-Item -Force "$src\$f" $dst } }
Copy-Item -Force "$src\config\config.example.yaml" "$dst\config\"
Get-ChildItem $dst -Recurse -Directory -Filter __pycache__ | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

python -m venv "$dst\.venv"
& "$dst\.venv\Scripts\python.exe" -m pip install --quiet --upgrade pip
& "$dst\.venv\Scripts\python.exe" -m pip install --quiet -r "$dst\requirements.txt"

# global command: holo <args>   (uses system state dir so service and CLI agree)
@"
@echo off
set HOLO_STATE_DIR=$state
"$dst\.venv\Scripts\python.exe" "$dst\holo" %*
"@ | Set-Content -Encoding ASCII $bin

# lock down: only SYSTEM and Administrators may write; config/data/state not readable by plain Users
icacls $dst   /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null
icacls $state /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
icacls "$dst\config" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
icacls "$dst\data"   /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null

if (-not $NoService) {
  $act = New-ScheduledTaskAction -Execute "$dst\.venv\Scripts\python.exe" -Argument "`"$dst\holo`" start" -WorkingDirectory $dst
  $trg = New-ScheduledTaskTrigger -AtStartup
  $pr  = New-ScheduledTaskPrincipal -UserId "SYSTEM" -RunLevel Highest
  $set = New-ScheduledTaskSettingsSet -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
  # the task inherits HOLO_STATE_DIR via the machine environment
  [Environment]::SetEnvironmentVariable("HOLO_STATE_DIR", $state, "Machine")
  Register-ScheduledTask -TaskName "HoloGuardian" -Action $act -Trigger $trg -Principal $pr -Settings $set -Force | Out-Null
  Start-ScheduledTask -TaskName "HoloGuardian"
  Write-Host "Scheduled task started (mode alert_only)."
}
Write-Host "Done. Open a NEW elevated terminal, then:  holo doctor   |   holo selftest   |   holo setting"
Write-Host "Optional: install Sysmon for real-time process events (event 1)."
