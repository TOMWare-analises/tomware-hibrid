<#
.SYNOPSIS
    Build TOMWare v2 + TestTaxonomySuite.exe on Windows x64 and run the
    3-way PhD evaluation (Native vs Pin Baseline vs Pin + TOMWare -da -mc).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File experiment\apps\src\TestTaxonomySuite\Build-And-Evaluate.ps1 -Repetitions 5
#>
param(
    [switch]$SkipBuild,
    [int]$Repetitions = 5,
    [string]$OutDir = "experiment\apps\local\taxonomy_eval"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")).Path
$PinExe   = Join-Path $RepoRoot "pin\pin.exe"
$DllPath  = Join-Path $RepoRoot "x64\Release\TOMWare.dll"
$SrcCpp   = Join-Path $PSScriptRoot "TestTaxonomySuite.cpp"
$SuiteExe = Join-Path $RepoRoot "experiment\apps\oracles\TestTaxonomySuite.exe"
$OutPath  = Join-Path $RepoRoot $OutDir

New-Item -ItemType Directory -Force -Path $OutPath | Out-Null

if (-not $SkipBuild) {
    $vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vsWhere) {
        $vsPath = & $vsWhere -latest -products * -requires Microsoft.Component.MSBuild -property installationPath
        $msbuild = Join-Path $vsPath "MSBuild\Current\Bin\MSBuild.exe"
        if (Test-Path $msbuild) {
            Write-Host "[1/2] Building TOMWare.sln (Release|x64)..." -ForegroundColor Cyan
            & $msbuild (Join-Path $RepoRoot "TOMWare.sln") /p:Configuration=Release /p:Platform=x64 /m
        }
    }

    Write-Host "[2/2] Compiling TestTaxonomySuite.exe..." -ForegroundColor Cyan
    & cl.exe /O2 /EHsc /W3 /nologo $SrcCpp /Fe:$SuiteExe /link psapi.lib winmm.lib
}

if (-not (Test-Path $SuiteExe)) {
    throw "TestTaxonomySuite.exe not found at $SuiteExe"
}

$summaryRows = @()

for ($r = 1; $r -le $Repetitions; $r++) {
    Write-Host "`n--- Repetition $r/$Repetitions ---" -ForegroundColor Yellow

    # 1. Native
    $natJson = Join-Path $OutPath "native_r$r.json"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $SuiteExe --json $natJson | Out-Null
    $sw.Stop()
    $nat = Get-Content $natJson -Raw | ConvertFrom-Json
    $summaryRows += [PSCustomObject]@{
        Repetition = $r; Condition = "Native"; WallMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
        Detected = $nat.detected_count; Transparent = $nat.transparent_count; Total = $nat.total_checks
    }

    if ((Test-Path $PinExe) -and (Test-Path $DllPath)) {
        # 2. Pin + TOMWare disabled (baseline)
        $baseJson = Join-Path $OutPath "pin_baseline_r$r.json"
        $sw.Restart()
        & $PinExe -t $DllPath -q -- $SuiteExe --json $baseJson | Out-Null
        $sw.Stop()
        $base = Get-Content $baseJson -Raw | ConvertFrom-Json
        $summaryRows += [PSCustomObject]@{
            Repetition = $r; Condition = "Pin_Baseline"; WallMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
            Detected = $base.detected_count; Transparent = $base.transparent_count; Total = $base.total_checks
        }

        # 3. Pin + TOMWare -da -mc -q
        $tmwJson = Join-Path $OutPath "pin_tomware_da_r$r.json"
        $mcJson  = Join-Path $OutPath "module_events_r$r.json"
        $sw.Restart()
        & $PinExe -t $DllPath -da -mc -mcf $mcJson -q -- $SuiteExe --json $tmwJson | Out-Null
        $sw.Stop()
        $tmw = Get-Content $tmwJson -Raw | ConvertFrom-Json
        $summaryRows += [PSCustomObject]@{
            Repetition = $r; Condition = "TOMWare_DA"; WallMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
            Detected = $tmw.detected_count; Transparent = $tmw.transparent_count; Total = $tmw.total_checks
        }
    }
}

$csvPath = Join-Path $OutPath "taxonomy_summary.csv"
$summaryRows | Export-Csv -NoTypeInformation -Path $csvPath
Write-Host "`nEvaluation complete. Summary written to: $csvPath" -ForegroundColor Green
$summaryRows | Format-Table -AutoSize
