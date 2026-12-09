# Proves a check run is window-free: polls for NEW browser processes that are headed while you run the check
# in another terminal. Start this first, run `scripts/check.sh`, then create the stop file (or wait for -MaxSeconds).
#   powershell -NoProfile -File scripts/prove-window-free.ps1 -StopFile .tmp/stop-watch -MaxSeconds 1800
# A new process counts as headed when it has a visible main window (MainWindowHandle != 0) or its command line
# is a browser main process without --headless / -headless / --type=. Browsers that were already running when this
# script started (the user's own) are ignored. Exit code 0 = no headed browser appeared; 3 = one did.
param([string]$StopFile = ".tmp/stop-watch", [int]$MaxSeconds = 1800, [int]$IntervalMs = 250)
$names = 'msedge','chrome','firefox','chromium','chrome-headless-shell','playwright','webkit','minibrowser','pw_run'
function Get-Browsers { Get-CimInstance Win32_Process | Where-Object { $names -contains (($_.Name -replace '\.exe$','').ToLower()) } }
$baseline = @{}; foreach ($p in Get-Browsers) { $baseline[[int]$p.ProcessId] = 1 }
Remove-Item $StopFile -ErrorAction SilentlyContinue
$found = @{}; $seen = @{}; $polls = 0; $end = (Get-Date).AddSeconds($MaxSeconds)
Write-Host ("watching (baseline browser processes: {0}); stop file: {1}" -f $baseline.Count, $StopFile)
while ((Get-Date) -lt $end -and -not (Test-Path $StopFile)) {
  $polls++
  foreach ($p in Get-Browsers) {
    $id = [int]$p.ProcessId
    if ($baseline.ContainsKey($id) -or $seen.ContainsKey($id)) { continue }
    $seen[$id] = $p.Name
    $cl = [string]$p.CommandLine
    $isChild = $cl -match '--type=|-contentproc'
    $headless = $cl -match '(^|\s)-{1,2}headless'
    $win = $false
    try { $win = (Get-Process -Id $id -ErrorAction Stop).MainWindowHandle -ne 0 } catch {}
    if ($win -or (-not $isChild -and -not $headless -and $cl -ne '')) {
      $found[$id] = ("{0} window={1} cmd={2}" -f $p.Name, $win, $cl.Substring(0, [Math]::Min(160, $cl.Length)))
    }
  }
  Start-Sleep -Milliseconds $IntervalMs
}
$byName = ($seen.Values | Group-Object | ForEach-Object { "{0}x{1}" -f $_.Name, $_.Count }) -join ' '
Write-Host ("polls={0} new-browser-processes-seen={1} ({2}) headed-or-windowed={3}" -f $polls, $seen.Count, $byName, $found.Count)
foreach ($k in $found.Keys) { Write-Host ("HEADED: pid={0} {1}" -f $k, $found[$k]) }
if ($found.Count -gt 0) { exit 3 }
exit 0
