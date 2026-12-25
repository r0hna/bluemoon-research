<#
.SYNOPSIS
  Checks whether this host is exposed to the BlueMoon exploit chain.
.DESCRIPTION
  Read-only version check for:
    CVE-2026-85046  V8 type confusion
    CVE-2026-87491  V8 sandbox escape
    CVE-2026-85880  Windows ALPC elevation of privilege

  v2 changes:
    - Finds every install of every supported browser, from 4 sources:
      known folders (all user profiles), App Paths, Uninstall registry keys
      (machine + every loaded user hive), and running processes (catches
      portable copies and custom locations).
    - Lists every version folder on disk for each install, the version(s)
      actually running, and a pending update (new_chrome.exe / new_msedge.exe).
    - Shows whether each install is per-machine, per-user or another location.
    - Warns when not run as administrator (other users' installs and
      processes cannot be read).
    - Prints a summary: installs per browser and results per status.

  Exit codes: 0 = no exposure found, 1 = partial exposure,
              2 = full chain possible, 3 = manual review needed
.EXAMPLE
  .\bluemoon-patch-check.ps1
.EXAMPLE
  .\bluemoon-patch-check.ps1 -AsJson
#>
[CmdletBinding()]
param([switch]$AsJson)

# ---------------- Fixed versions ----------------
$ChromeFix = @{
    'CVE-2026-85046' = [version]'152.0.7977.82'
    'CVE-2026-87491' = [version]'153.0.8010.36'
}
$EdgeFix = @{
    'CVE-2026-85046' = [version]'152.0.4191.62'
    'CVE-2026-87491' = [version]'153.0.4234.32'
}

# Build -> minimum patched revision (UBR). $null = no known fix.
# Targeted = build is accepted by the BlueMoon kernel exploit.
$OsRules = @{
    14393 = @{ Fix = 9512;  Targeted = $false }   # Win10 1607 / Server 2016
    17763 = @{ Fix = 9245;  Targeted = $true  }   # Win10 1809 / Server 2019
    19041 = @{ Fix = 7725;  Targeted = $true  }
    19042 = @{ Fix = 7725;  Targeted = $true  }
    19043 = @{ Fix = 7725;  Targeted = $true  }
    19044 = @{ Fix = 7725;  Targeted = $true  }
    19045 = @{ Fix = 7725;  Targeted = $true  }
    20348 = @{ Fix = 5622;  Targeted = $true  }   # Server 2022
    22000 = @{ Fix = $null; Targeted = $true  }   # Win11 21H2
}

# Rule: Chrome/Edge = exact comparison, Brave = Chromium major only,
#       Manual = file version does not reveal the Chromium version
# Dll  = the versioned DLL that marks a version folder (chrome.dll, msedge.dll ...)
$BrowserDefs = @(
    @{ Name='Google Chrome';  Exe='chrome.exe';  Rule='Chrome'; Dll='chrome.dll';  Sub='Google\Chrome\Application' }
    @{ Name='Chrome Beta';    Exe='chrome.exe';  Rule='Chrome'; Dll='chrome.dll';  Sub='Google\Chrome Beta\Application' }
    @{ Name='Chrome Dev';     Exe='chrome.exe';  Rule='Chrome'; Dll='chrome.dll';  Sub='Google\Chrome Dev\Application' }
    @{ Name='Chrome Canary';  Exe='chrome.exe';  Rule='Chrome'; Dll='chrome.dll';  Sub='Google\Chrome SxS\Application' }
    @{ Name='Chromium';       Exe='chrome.exe';  Rule='Chrome'; Dll='chrome.dll';  Sub='Chromium\Application' }
    @{ Name='Microsoft Edge'; Exe='msedge.exe';  Rule='Edge';   Dll='msedge.dll';  Sub='Microsoft\Edge\Application' }
    @{ Name='Edge Beta';      Exe='msedge.exe';  Rule='Edge';   Dll='msedge.dll';  Sub='Microsoft\Edge Beta\Application' }
    @{ Name='Edge Dev';       Exe='msedge.exe';  Rule='Edge';   Dll='msedge.dll';  Sub='Microsoft\Edge Dev\Application' }
    @{ Name='Edge Canary';    Exe='msedge.exe';  Rule='Edge';   Dll='msedge.dll';  Sub='Microsoft\Edge SxS\Application' }
    @{ Name='Brave';          Exe='brave.exe';   Rule='Brave';  Dll='chrome.dll';  Sub='BraveSoftware\Brave-Browser\Application' }
    @{ Name='Vivaldi';        Exe='vivaldi.exe'; Rule='Manual'; Dll='vivaldi.dll'; Sub='Vivaldi\Application' }
    @{ Name='Opera';          Exe='opera.exe';   Rule='Manual'; Dll=$null;         Sub='Programs\Opera' }
    @{ Name='Opera';          Exe='opera.exe';   Rule='Manual'; Dll=$null;         Sub='Opera' }
)

# Used when an install is found somewhere that matches no known folder.
$FallbackDefs = @{
    'chrome.exe'  = @{ Name='Chrome/Chromium (other location)'; Exe='chrome.exe';  Rule='Chrome'; Dll='chrome.dll' }
    'msedge.exe'  = @{ Name='Edge (other location)';            Exe='msedge.exe';  Rule='Edge';   Dll='msedge.dll' }
    'brave.exe'   = @{ Name='Brave (other location)';           Exe='brave.exe';   Rule='Brave';  Dll='chrome.dll' }
    'vivaldi.exe' = @{ Name='Vivaldi (other location)';         Exe='vivaldi.exe'; Rule='Manual'; Dll='vivaldi.dll' }
    'opera.exe'   = @{ Name='Opera (other location)';           Exe='opera.exe';   Rule='Manual'; Dll=$null }
}
$BrowserExes = @($FallbackDefs.Keys)

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# User profile folders, used for search roots and for the Scope column.
$Profiles = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\*' -ErrorAction SilentlyContinue |
    Where-Object { $_.ProfileImagePath } |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.ProfileImagePath).TrimEnd('\') })

# ---------------- Functions ----------------
function Get-OsResult {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int]$cv.CurrentBuildNumber
    $ubr = if ($null -ne $cv.UBR) { [int]$cv.UBR } else { 0 }

    $caption = $cv.ProductName
    try {
        $caption = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption
    } catch { Write-Verbose 'CIM unavailable; using the registry product name.' }

    $rule = $OsRules[$build]
    $targeted = $false
    if ($rule) {
        $targeted = $rule.Targeted
        if ($null -eq $rule.Fix) {
            $status = 'VULNERABLE'
            $note = 'No fixed build known. Upgrade Windows.'
        } elseif ($ubr -lt $rule.Fix) {
            $status = 'VULNERABLE'
            $note = "Needs 10.0.$build.$($rule.Fix) or later (or a supported release)."
        } else {
            $status = 'PATCHED'
            $note = "At or above 10.0.$build.$($rule.Fix)."
        }
    } elseif ($build -gt 22000) {
        $status = 'NOT AFFECTED'
        $note = 'Build is not targeted by BlueMoon.'
    } else {
        $status = 'REVIEW'
        $note = 'No rule for this build. Check the MSRC advisory for CVE-2026-85880.'
    }

    $reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
              (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')

    [pscustomobject]@{
        Name = $caption; Build = "10.0.$build.$ubr"; Targeted = $targeted
        Status = $status; RebootPending = $reboot; Note = $note
    }
}

function Resolve-Def([string]$Path) {
    # Match the path to a known browser folder; otherwise use the fallback for its exe name.
    $exe = [IO.Path]::GetFileName($Path).ToLowerInvariant()
    foreach ($def in $BrowserDefs) {
        if ($def.Exe -eq $exe -and $Path.IndexOf("\$($def.Sub)\", [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            return $def
        }
    }
    return $FallbackDefs[$exe]
}

function Get-Scope([string]$Path) {
    foreach ($p in $Profiles) {
        if ($Path.StartsWith("$p\", [StringComparison]::OrdinalIgnoreCase)) {
            return "Per-user ($(Split-Path $p -Leaf))"
        }
    }
    foreach ($pf in @($env:ProgramFiles, $env:ProgramW6432, ${env:ProgramFiles(x86)}) | Where-Object { $_ }) {
        if ($Path.StartsWith("$pf\", [StringComparison]::OrdinalIgnoreCase)) { return 'Per-machine' }
    }
    return 'Other location'
}

function Find-Browsers {
    $found = [ordered]@{}   # key = normalised full path; value = @{ Def; Sources }

    function Add-Found([string]$Path, [string]$Source) {
        if (-not $Path) { return }
        try { $full = [IO.Path]::GetFullPath($Path.Trim().Trim('"')) } catch { return }
        $exe = [IO.Path]::GetFileName($full).ToLowerInvariant()
        if ($BrowserExes -notcontains $exe) { return }
        if (-not [IO.File]::Exists($full)) { return }
        $key = $full.ToLowerInvariant()
        if (-not $found.Contains($key)) {
            $found[$key] = @{ Path = $full; Def = (Resolve-Def $full); Sources = New-Object System.Collections.Generic.List[string] }
        }
        if (-not $found[$key].Sources.Contains($Source)) { $found[$key].Sources.Add($Source) }
    }

    # 1. Known folders: Program Files + every profile's AppData\Local
    $roots = @($env:ProgramFiles, $env:ProgramW6432, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA)
    $roots += $Profiles | ForEach-Object { Join-Path $_ 'AppData\Local' }
    $roots = $roots | Where-Object { $_ } | Sort-Object -Unique
    foreach ($def in $BrowserDefs) {
        foreach ($root in $roots) {
            Add-Found ([IO.Path]::Combine($root, $def.Sub, $def.Exe)) 'Folder'
        }
    }

    # 2. App Paths (custom install locations)
    $appPaths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths',
                'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths'
    foreach ($exe in $BrowserExes) {
        foreach ($key in $appPaths) {
            $item = Get-ItemProperty "$key\$exe" -ErrorAction SilentlyContinue
            if ($item -and $item.'(default)') {
                Add-Found ([Environment]::ExpandEnvironmentVariables($item.'(default)')) 'AppPaths'
            }
        }
    }

    # 3. Uninstall keys: machine (64/32-bit) + every loaded user hive (per-user installs)
    $uninstallKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } |
        ForEach-Object { $uninstallKeys += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" }
    foreach ($k in $uninstallKeys) {
        foreach ($app in Get-ItemProperty $k -ErrorAction SilentlyContinue) {
            if ($app.DisplayIcon) {
                Add-Found ([Environment]::ExpandEnvironmentVariables(($app.DisplayIcon -split ',')[0])) 'Uninstall'
            }
            if ($app.InstallLocation) {
                foreach ($exe in $BrowserExes) {
                    Add-Found (Join-Path ([Environment]::ExpandEnvironmentVariables($app.InstallLocation)) $exe) 'Uninstall'
                }
            }
        }
    }

    # 4. Running processes (portable copies and unusual folders)
    $filter = ($BrowserExes | ForEach-Object { "Name='$_'" }) -join ' OR '
    try {
        Get-CimInstance Win32_Process -Filter $filter -ErrorAction Stop |
            ForEach-Object { Add-Found $_.ExecutablePath 'Running' }
    } catch {
        foreach ($n in $BrowserExes) {
            Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($n)) -ErrorAction SilentlyContinue |
                ForEach-Object { Add-Found $_.Path 'Running' }
        }
    }

    foreach ($entry in $found.Values) {
        [pscustomobject]@{
            Name = $entry.Def.Name; Rule = $entry.Def.Rule; Dll = $entry.Def.Dll
            Path = $entry.Path; FoundBy = ($entry.Sources -join ',')
        }
    }
}

function Get-DiskVersions([string]$ExePath, [string]$Dll) {
    # Chromium browsers keep one folder per version next to the exe while an update waits.
    if (-not $Dll) { return @() }
    $dir = Split-Path $ExePath -Parent
    @(Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' -and (Test-Path -LiteralPath (Join-Path $_.FullName $Dll)) } |
        ForEach-Object { [version]$_.Name } | Sort-Object)
}

function Get-RunningVersions([string]$ExePath, [string]$Dll) {
    # An updated browser keeps running old code until it is relaunched.
    # The loaded DLL's versioned folder shows what is really in memory.
    if (-not $Dll) { return @() }
    $dir = (Split-Path $ExePath -Parent) + '\'
    $procName = [IO.Path]::GetFileNameWithoutExtension($ExePath)
    $pattern = '\\(\d+\.\d+\.\d+\.\d+)\\' + [regex]::Escape($Dll) + '$'
    $versions = foreach ($p in Get-Process -Name $procName -ErrorAction SilentlyContinue) {
        try {
            foreach ($m in $p.Modules) {
                if ($m.FileName -and
                    $m.FileName.StartsWith($dir, [StringComparison]::OrdinalIgnoreCase) -and
                    $m.FileName -match $pattern) {
                    [version]$Matches[1]
                }
            }
        } catch { Write-Verbose "Cannot inspect PID $($p.Id) (run as administrator to see other users' processes)" }
    }
    @($versions | Sort-Object -Unique)
}

function Get-BrowserResult($Browser) {
    $missing = @()
    $running = @()
    $installed = $null
    try {
        $fi = [Diagnostics.FileVersionInfo]::GetVersionInfo($Browser.Path)
        $installed = New-Object version($fi.FileMajorPart, $fi.FileMinorPart, $fi.FileBuildPart, $fi.FilePrivatePart)
    } catch { Write-Verbose "Cannot read version of $($Browser.Path)" }

    # @() keeps an empty result as an empty array (a bare $null would break the version comparison).
    $onDisk  = @(Get-DiskVersions $Browser.Path $Browser.Dll)
    $exeName = [IO.Path]::GetFileName($Browser.Path)
    $pending = Test-Path -LiteralPath (Join-Path (Split-Path $Browser.Path -Parent) "new_$exeName")
    $notes   = New-Object System.Collections.Generic.List[string]

    if ($null -eq $installed -or $installed.Major -eq 0) {
        $status = 'REVIEW'
        $notes.Add('Could not read the file version.')
    }
    elseif ($Browser.Rule -in 'Chrome','Edge') {
        $fixes = if ($Browser.Rule -eq 'Edge') { $EdgeFix } else { $ChromeFix }
        $running = @(Get-RunningVersions $Browser.Path $Browser.Dll)

        # Effective version = the oldest code that is installed or still running.
        $effective = (@($installed) + $running | Sort-Object | Select-Object -First 1)

        $missing = @($fixes.Keys | Where-Object { $effective -lt $fixes[$_] } | Sort-Object)
        if ($missing.Count -eq 0) {
            $status = 'PATCHED'
            $notes.Add('Both V8 fixes present.')
        } else {
            $status = 'VULNERABLE'
            if ($running | Where-Object { $_ -lt $installed }) { $notes.Add('Old version still running. Relaunch the browser.') }
            if ($pending) { $notes.Add('Update downloaded but not applied. Relaunch the browser.') }
            $notes.Add("Update to $($fixes['CVE-2026-87491']) or later.")
        }
    }
    elseif ($Browser.Rule -eq 'Brave') {
        # Brave file versions are <Chromium major>.1.x.y
        if ($installed.Major -lt 152) {
            $missing = @('CVE-2026-85046','CVE-2026-87491')
            $status = 'VULNERABLE'
            $notes.Add('Chromium major is below 152. Update Brave.')
        } elseif ($installed.Major -ge 154) {
            $status = 'PATCHED'
            $notes.Add('Chromium major is newer than the fixed release.')
        } else {
            $status = 'REVIEW'
            $notes.Add('Check brave://version. Chromium must be 153.0.8010.36 or later.')
        }
    }
    else {
        $status = 'REVIEW'
        $notes.Add('Update, then check the Chromium version or vendor security notes.')
    }

    # Older version folders left on disk are not running code, so they are reported, not scored.
    $stale = @($onDisk | Where-Object { $installed -and $_ -lt $installed })
    if ($stale.Count) { $notes.Add("Older version folder(s) still on disk: $($stale -join ', ').") }

    [pscustomobject]@{
        Name          = $Browser.Name
        Scope         = Get-Scope $Browser.Path
        Installed     = "$installed"
        Running       = ($running -join ', ')
        OnDisk        = ($onDisk -join ', ')
        PendingUpdate = $pending
        Status        = $status
        MissingFixes  = $missing
        Note          = ($notes -join ' ')
        FoundBy       = $Browser.FoundBy
        Path          = $Browser.Path
    }
}

# ---------------- Evaluate ----------------
$os = Get-OsResult
$browsers = @(Find-Browsers | ForEach-Object { Get-BrowserResult $_ } | Sort-Object Name, Scope, Path)

$vulnerable  = @($browsers | Where-Object { $_.Status -eq 'VULNERABLE' })
$missingBoth = @($vulnerable | Where-Object { $_.MissingFixes.Count -eq 2 })
$review      = @($browsers | Where-Object { $_.Status -eq 'REVIEW' })

if ($os.Status -eq 'VULNERABLE' -and $os.Targeted -and $missingBoth.Count -gt 0) {
    $code = 2; $verdict = 'FULL CHAIN POSSIBLE: patch browser and Windows now'
} elseif ($os.Status -eq 'VULNERABLE' -or $vulnerable.Count -gt 0) {
    $code = 1; $verdict = 'PARTIAL EXPOSURE: at least one link is unpatched'
} elseif ($os.Status -eq 'REVIEW' -or $review.Count -gt 0) {
    $code = 3; $verdict = 'MANUAL REVIEW NEEDED'
} else {
    $code = 0; $verdict = 'NO EXPOSURE FOUND'
}

$summary = @($browsers | Group-Object Name | Sort-Object Name | ForEach-Object {
    [pscustomobject]@{
        Browser    = $_.Name
        Installs   = $_.Count
        Versions   = (@($_.Group.Installed | Sort-Object -Unique) -join ', ')
        Vulnerable = @($_.Group | Where-Object Status -eq 'VULNERABLE').Count
        Review     = @($_.Group | Where-Object Status -eq 'REVIEW').Count
        Patched    = @($_.Group | Where-Object Status -eq 'PATCHED').Count
    }
})

# ---------------- Output ----------------
if ($AsJson) {
    [pscustomobject]@{
        Computer  = $env:COMPUTERNAME
        CheckedAt = (Get-Date).ToString('s')
        IsAdmin   = $IsAdmin
        Verdict   = $verdict
        ExitCode  = $code
        OS        = $os
        Summary   = $summary
        Browsers  = $browsers
    } | ConvertTo-Json -Depth 5
} else {
    $colors = @{
        'VULNERABLE' = 'Red'; 'REVIEW' = 'Yellow'
        'PATCHED' = 'Green'; 'NOT AFFECTED' = 'Green'
    }
    Write-Host "`nBlueMoon exposure check: $env:COMPUTERNAME" -ForegroundColor Cyan
    if (-not $IsAdmin) {
        Write-Host "Not running as administrator: other users' installs and running browsers may be missed." -ForegroundColor Yellow
    }

    Write-Host "`nWindows (CVE-2026-85880)"
    Write-Host "  $($os.Name)  $($os.Build)"
    Write-Host "  [$($os.Status)] $($os.Note)" -ForegroundColor $colors[$os.Status]
    Write-Host "  Targeted by BlueMoon: $($os.Targeted)"
    if ($os.RebootPending) { Write-Host '  Reboot pending: updates may not be active yet.' -ForegroundColor Yellow }

    Write-Host "`nBrowsers (CVE-2026-85046, CVE-2026-87491): $($browsers.Count) install(s) found"
    if ($browsers.Count -eq 0) { Write-Host '  No supported browser found.' }
    $i = 0
    foreach ($b in $browsers) {
        $i++
        Write-Host "  [$i] $($b.Name)  $($b.Installed)  ($($b.Scope))"
        if ($b.Running -and $b.Running -ne $b.Installed) {
            Write-Host "      Running version(s): $($b.Running)" -ForegroundColor Yellow
        }
        if ($b.OnDisk -and $b.OnDisk -ne $b.Installed) { Write-Host "      Version folders on disk: $($b.OnDisk)" }
        Write-Host "      [$($b.Status)] $($b.Note)" -ForegroundColor $colors[$b.Status]
        if ($b.MissingFixes.Count) { Write-Host "      Missing: $($b.MissingFixes -join ', ')" }
        Write-Host "      $($b.Path)  (found by: $($b.FoundBy))" -ForegroundColor DarkGray
    }

    if ($summary.Count) {
        Write-Host "`nSummary by browser"
        $summary | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
    }

    $color = switch ($code) { 0 {'Green'} 2 {'Red'} default {'Yellow'} }
    Write-Host "Result: $verdict`n" -ForegroundColor $color
}
exit $code

# ---This bluemoon-patch-check.ps1 powershell script is created using AI---.

# Run (as administrator for full coverage):
#   powershell.exe -ExecutionPolicy Bypass -File .\bluemoon-patch-check.ps1

# Limitations:
# - Brave, Vivaldi and Opera: their file versions don't show the full Chromium version, so the script often reports REVIEW rather than guessing.
# - Portable browsers: found only while they are running (or if registered in App Paths / Uninstall keys).
# - Per-user installs of users who are not logged on: found through their AppData folder (needs admin), but their
#   Uninstall keys are only read for user hives that are currently loaded.
# - Older version folders on disk are reported but not scored: they hold no running code.
# - Chrome Extended Stable 152: this may be flagged even if Google backported the fix, so check its release notes.
# - Untargeted Windows builds: an old browser is still exploitable there. Only BlueMoon's Windows stage is blocked,
#   so treat PARTIAL EXPOSURE as needing a patch.
# - Past compromise: a clean result doesn't show that the machine was never attacked. For machines that were unpatched around
#   August and September, check the indicators in Proofpoint's report, which include dropped files, scheduled tasks and registry changes. (proofpoint)