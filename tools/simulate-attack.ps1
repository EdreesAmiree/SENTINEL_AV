<#
  simulate-attack.ps1 - SAFE, self-contained ransomware-behaviour simulator.

  It does exactly two things inside ONE folder you name:
    1. creates a few hundred small .bin files
    2. renames them to .locked  (the "encryption" rename pattern)
    3. touches their timestamps

  It does NOT delete anything, does NOT touch any other folder, needs no admin
  rights, and every file it makes is yours to delete afterwards.

  Use it to prove that SENTINEL detects + contains fast file activity.

  Usage (in PowerShell, from the folder that contains SENTINEL.exe):
      powershell -ExecutionPolicy Bypass -File tools\simulate-attack.ps1 -Folder C:\SentinelLab -Seconds 45
#>

param(
    [Parameter(Mandatory = $true)][string]$Folder,
    [int]$Seconds = 45,
    [int]$Batch = 40
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Folder)) {
    New-Item -ItemType Directory -Path $Folder | Out-Null
    Write-Host "Created test folder: $Folder"
}

$Folder = (Resolve-Path -LiteralPath $Folder).Path

Write-Host ""
Write-Host "SENTINEL attack simulator (benign)" -ForegroundColor Cyan
Write-Host "  target folder : $Folder"
Write-Host "  duration      : $Seconds s"
Write-Host "  this script deletes NOTHING outside that folder." -ForegroundColor DarkGray
Write-Host ""
Write-Host "Watch SENTINEL's Process page: a row should turn 'SUSPENDED'." -ForegroundColor Yellow
Write-Host "Press Ctrl+C to stop early." -ForegroundColor DarkGray
Write-Host ""

$payload = ('X' * 512)   # 512-byte filler, not random data
$deadline = (Get-Date).AddSeconds($Seconds)
$i = 0
$renamed = 0
$sw = [Diagnostics.Stopwatch]::StartNew()

try {
    while ((Get-Date) -lt $deadline) {
        for ($b = 0; $b -lt $Batch; $b++) {
            $name = Join-Path $Folder ("sentinel-sim-{0:d4}.bin" -f $i)
            Set-Content -LiteralPath $name -Value $payload -Encoding ASCII -NoNewline
            $i++
        }
        # rename the previous generation -> mass-rename + new extension
        for ($b = 0; $b -lt [int]($Batch / 2); $b++) {
            $src = Join-Path $Folder ("sentinel-sim-{0:d4}.bin" -f $renamed)
            $dst = Join-Path $Folder ("sentinel-sim-{0:d4}.locked" -f $renamed)
            if (Test-Path -LiteralPath $src) {
                Move-Item -LiteralPath $src -Destination $dst -Force
                $renamed++
            }
        }
        Start-Sleep -Milliseconds 60
        if ($sw.Elapsed.TotalSeconds -ge 2) {
            $sw.Restart()
            $n = (Get-ChildItem -LiteralPath $Folder -File | Measure-Object).Count
            Write-Host ("  files now: {0,6}   ({1} created, {2} renamed)" -f $n, $i, $renamed)
        }
    }
}
finally {
    Write-Host ""
    Write-Host ("Done. {0} files created, {1} renamed in {2}" -f $i, $renamed, $Folder) -ForegroundColor Cyan
    Write-Host "Clean up with:  Remove-Item -LiteralPath '$Folder\sentinel-sim-*' -Force" -ForegroundColor DarkGray
}
