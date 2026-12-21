#Requires -Version 5.1
<#
.SYNOPSIS
  One-time preparation of clean VM snapshot (run BEFORE taking snapshot tomware_ready).
  It does not replace snapshot revert: it only reduces shutdown, hibernation and external network.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = "C:\TOMWare"
)

$ErrorActionPreference = "Continue"

Write-Host "=== Prepare-GuestIsolation ===" -ForegroundColor Cyan

# 1. Don't hibernate / don't sleep
try { powercfg -h off | Out-Null } catch {}
try { powercfg /change monitor-timeout-ac 0 | Out-Null } catch {}
try { powercfg /change standby-timeout-ac 0 | Out-Null } catch {}
try { powercfg /change hibernate-timeout-ac 0 | Out-Null } catch {}
try { powercfg /change monitor-timeout-dc 0 | Out-Null } catch {}
try { powercfg /change standby-timeout-dc 0 | Out-Null } catch {}

# 2. Defender: deleting the TOMWare tree (otherwise it deletes samples halfway through)
try {
    Add-MpPreference -ExclusionPath $RepoRoot -ErrorAction SilentlyContinue
    Add-MpPreference -ExclusionPath (Join-Path $RepoRoot "malwares") -ErrorAction SilentlyContinue
    Write-Host "Defender exclusions OK" -ForegroundColor Green
} catch {
    Write-Host "Defender exclusions failed (OK if Defender is off)" -ForegroundColor Yellow
}

# 3. Impedir shutdown.exe via Image File Execution Options (watchdog extra)
$ifeo = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\shutdown.exe"
try {
    New-Item -Path $ifeo -Force | Out-Null
    New-ItemProperty -Path $ifeo -Name Debugger -Value "systray.exe" -PropertyType String -Force | Out-Null
    Write-Host "IFEO shutdown.exe OK" -ForegroundColor Green
} catch {
    Write-Host "IFEO shutdown.exe failed (needs Admin)" -ForegroundColor Yellow
}

#4. Shutdown /a watchdog as independent campaign PowerShell task
$wdDir = Join-Path $RepoRoot "experiment\scripts\runner"
$wdPath = Join-Path $wdDir "ShutdownAbortWatchdog.ps1"
@'
while ($true) {
  try { & shutdown.exe /a 2>$null | Out-Null } catch {}
  Start-Sleep -Seconds 2
}
'@ | Set-Content -Path $wdPath -Encoding ASCII

schtasks /Create /TN "TOMWareShutdownAbort" /SC ONSTART /RU SYSTEM /RL HIGHEST /F /TR "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$wdPath`"" | Out-Null
try { schtasks /Run /TN "TOMWareShutdownAbort" | Out-Null } catch {}

# 5. Disable the guest network adapters (VMware Tools / Guest Additions continue to work)
Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
    try {
        Disable-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host ("NIC disabled: " + $_.Name) -ForegroundColor Yellow
    } catch {}
}

# 6. Not entering Automatic Repair after power-off (the snapshot is crash-consistent)
try {
    bcdedit /set `{default`} recoveryenabled No | Out-Null
    bcdedit /set `{default`} bootstatuspolicy IgnoreAllFailures | Out-Null
    Write-Host "BCD: recoverydisabled + IgnoreAllFailures OK" -ForegroundColor Green
} catch {
    Write-Host "BCD boot policy failed (needs Admin)" -ForegroundColor Yellow
}

# 7. Windows Update e popups
try { Stop-Service wuauserv -Force -ErrorAction SilentlyContinue } catch {}
try { Set-Service wuauserv -StartupType Disabled -ErrorAction SilentlyContinue } catch {}
try {
    New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting" -Force | Out-Null
    New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting" -Name Disabled -Value 1 -PropertyType DWord -Force | Out-Null
} catch {}

Write-Host "`nGuest isolation applied." -ForegroundColor Green
Write-Host "NEXT STEP: take a VMware/VBox snapshot called tomware_ready WITH the folder C:\TOMWare already copied and the samples extracted." -ForegroundColor Cyan
Write-Host "The complete campaign MUST be orchestrated on the HOST (Run-HostCampaign.ps1), not in this window." -ForegroundColor Cyan
