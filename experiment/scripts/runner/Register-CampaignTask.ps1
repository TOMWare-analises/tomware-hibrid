#Requires -Version 5.1
<#
.SYNOPSIS
  Schedule the campaign in a hidden task (not dependent on the PowerShell window).
  does NOT isolate malware: if the OS is compromised, the task may also die.
  Use this only as a supplement. The actual isolation is the revert on the HOST.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$CampaignId,
    [string]$RepoRoot = "C:\TOMWare",
    [string]$BlockId = ""
)

$runner = Join-Path $RepoRoot "experiment\scripts\runner\Run-Campaign.ps1"
$logDir = Join-Path $RepoRoot ("experiment\campaigns\" + $CampaignId + "\logs")
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir "task_stdout.log"

$arg = "-NoProfile -ExecutionPolicy Bypass -File `"$runner`" -CampaignId $CampaignId"
if ($BlockId) { $arg = $arg + " -BlockId $BlockId" }

$tr = "powershell.exe $arg >> `"$log`" 2>&1"
schtasks /Create /TN "TOMWareCampaign" /SC ONCE /ST 00:00 /SD 01/01/2099 /RU SYSTEM /RL HIGHEST /F /TR $tr | Out-Null
schtasks /Run /TN "TOMWareCampaign" | Out-Null
Write-Host "TOMWareCampaign task started (hidden). Log: $log" -ForegroundColor Green
Write-Host "This does NOT replace snapshot revert on the host." -ForegroundColor Yellow
