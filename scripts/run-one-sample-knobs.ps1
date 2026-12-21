#Requires -Version 5.1
<#
.SYNOPSIS
    Runs ONE sample: baseline + each countermeasure (-de..-dp) + -da.
    Uses Invoke-TomwarePinRun (same method as benchmark-infected.ps1).

.EXAMPLE
    cd C:\TOMWare
    .\scripts\run-one-sample-knobs.ps1 -Sample C:\TOMWare\malwares\infected\36685efc....exe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Sample = "",

    [int]$TimeoutSeconds = 120,
    [bool]$FollowChild = $true,

    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $repoRoot
. (Join-Path $repoRoot "scripts/lib/TomwareBenchmark.ps1")

$pinExe = Join-Path $repoRoot "pin/pin.exe"
$toolDll = Join-Path $repoRoot "x64/$Configuration/TOMWare.dll"

if (-not $Sample) {
    $Sample = (Get-ChildItem "C:\TOMWare\malwares\infected\36685efc*.exe" -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty FullName)
}
if (-not $Sample -or -not (Test-Path $Sample)) {
    throw "Set -Sample or place the sample in malware\infected\"
}
if (-not (Test-Path $toolDll)) {
    throw "TOMWare.dll not found: $toolDll"
}

$scenarios = @(
    @{ Name = "baseline (TOMWare without CM)"; Knobs = @() }
    @{ Name = "-de (environment)";           Knobs = @("-de", "-q") }
    @{ Name = "-dm (memory)";            Knobs = @("-dm", "-q", "-sf", "config/signatures.txt") }
    @{ Name = "-do (timing)";             Knobs = @("-do", "-q") }
    @{ Name = "-dd (anti-debug)";         Knobs = @("-dd", "-q") }
    @{ Name = "-dp (processes)";          Knobs = @("-dp", "-q") }
    @{ Name = "-da (all)";              Knobs = @("-da", "-q", "-sf", "config/signatures.txt") }
)

Write-Host "Sample: $Sample" -ForegroundColor Cyan
Write-Host "Timeout: ${TimeoutSeconds}s | Method: Invoke-TomwarePinRun (same as benchmark)`n"

$results = @()
foreach ($sc in $scenarios) {
    Write-Host "=== $($sc.Name) ===" -ForegroundColor Yellow
    $run = Invoke-TomwarePinRun `
        -PinExe $pinExe `
        -ToolDll $toolDll `
        -SamplePath $Sample `
        -Knobs $sc.Knobs `
        -FollowChild:$FollowChild `
        -TimeoutSeconds $TimeoutSeconds `
        -Scenario $sc.Name

    Write-Host "  outcome=$($run.Outcome) sec=$($run.Seconds) exit=$($run.ExitCode)" -ForegroundColor Green
    $results += [PSCustomObject]@{
        Scenario  = $sc.Name
        Outcome  = $run.Outcome
        Seconds = $run.Seconds
        Exit     = $run.ExitCode
    }
}

$base = $results[0].Seconds
Write-Host "`n=== COMPARISON (baseline = ${base}s) ===" -ForegroundColor Cyan
$results | ForEach-Object {
    [PSCustomObject]@{
        Scenario         = $_.Scenario
        Outcome         = $_.Outcome
        Seconds        = $_.Seconds
        DeltaVsBaseline = [math]::Round($_.Seconds - $base, 2)
        Exit            = $_.Exit
    }
} | Format-Table -AutoSize

$da = $results | Where-Object { $_.Scenario -like "-da*" } | Select-Object -First 1
if ($da.Seconds -gt ($base * 1.25) -and $base -lt $TimeoutSeconds) {
    Write-Host "Conclusion: -da prolonged execution vs baseline (+$([math]::Round($da.Seconds - $base, 1))s)" -ForegroundColor Green
}
else {
    Write-Host "Conclusion: in this run, no scenario clearly extended vs baseline." -ForegroundColor Yellow
    Write-Host "Compare Outcome/Seconds - overhead from -do/-da can increase time even without avoided detection." -ForegroundColor DarkGray
}
