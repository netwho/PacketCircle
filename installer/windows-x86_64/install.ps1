# =============================================================================
# PacketCircle Installer for Windows (x86_64)
# =============================================================================
#
#   1. Detects Wireshark and its version (4.x loads PacketCircle as an epan
#      plugin, 5.x as a UI plugin).
#   2. Lists every plugin of ours it finds (PacketCircle, WS-PluginManager,
#      PacketSanitizer Pro, PacketReporter Pro and our Lua plugins) in all
#      Wireshark version folders, and offers to remove any or all of them.
#      An ASK (our Lua plugin) older than 0.2.8 cannot load in Wireshark 5: the
#      installer offers to update it from ask\ask.lua, or else to remove it.
#   3. Installs / upgrades PacketCircle for the detected Wireshark version, or
#      uninstalls it (optionally with its saved preferences in %USERPROFILE%\.PacketCircle).
#
# Plugin folders:
#   Personal: %APPDATA%\Wireshark\plugins\<4.6>\epan\    Wireshark 4.x
#             %APPDATA%\Wireshark\plugins\<5.0>\ui\      Wireshark 5.x
#   System:   C:\Program Files\Wireshark\plugins\<ver>\{epan,ui}\   (needs admin)
#
# Binaries per release folder (v.X.Y.Z\):
#   packetcircle-ws46.dll   Wireshark 4.6.x (from v.0.6.1 on)
#   packetcircle-ws50.dll   Wireshark 5.0.x (from v.0.6.1 on)
#   packetcircle.dll        Wireshark 4.x   (releases before v.0.6.1)
# Whatever the source name, the plugin is installed as packetcircle.dll.
#
# Usage:  install.bat   (or: powershell -ExecutionPolicy Bypass -File install.ps1)
#   -WiresharkVersion 5.0.0 / -WiresharkDir <folder> override the detection.
# =============================================================================
param(
    [string] $WiresharkVersion = "",
    [string] $WiresharkDir = ""
)
$ErrorActionPreference = "Stop"

$ScriptDir     = Split-Path -Parent $MyInvocation.MyCommand.Path
$PluginName    = "packetcircle.dll"
$LatestVersion = "0.6.5"
$LegacyVersion = "0.4.7"
$PrefsDir      = Join-Path $env:USERPROFILE ".PacketCircle"
$SettingsFile  = Join-Path $PrefsDir "settings.ini"

function Pause-Exit($code) { Read-Host "Press Enter to exit" | Out-Null; exit $code }
function Ask($prompt, $default) {
    $r = Read-Host $prompt
    if ([string]::IsNullOrWhiteSpace($r)) { return $default }
    return $r.Trim()
}
function YesNo($prompt, $default) { (Ask $prompt $default) -match '^(y|yes)$' }
# ASK (Analyst's Shark Knife, our Lua plugin): versions before 0.2.8 fail to load in Wireshark 5
$AskMin = [version]"0.2.8"
function Get-AskVersion($path) {
    try {
        $m = Select-String -LiteralPath $path -Pattern 'version = "(\d+\.\d+\.\d+)"' -List -ErrorAction Stop
        if ($m) { return [version]$m.Matches[0].Groups[1].Value }
    } catch {}
    return $null
}
function Pretty($p) {
    foreach ($pair in @(@($env:APPDATA, '%APPDATA%'), @($env:LOCALAPPDATA, '%LOCALAPPDATA%'), @($env:USERPROFILE, '%USERPROFILE%'))) {
        if ($pair[0] -and $p.StartsWith($pair[0], [StringComparison]::OrdinalIgnoreCase)) { return $pair[1] + $p.Substring($pair[0].Length) }
    }
    return $p
}

Write-Host ""
Write-Host "===========================================================" -ForegroundColor Cyan
Write-Host "   PacketCircle Installer for Windows (x86_64)" -ForegroundColor Cyan
Write-Host "   Available: v.$LatestVersion (latest), v.$LegacyVersion" -ForegroundColor Cyan
Write-Host "===========================================================" -ForegroundColor Cyan
Write-Host ""

# --- double-click warning: prompts may scroll away when not started from a console ---
try {
    $parentId   = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID" -ErrorAction SilentlyContinue).ParentProcessId
    $parentName = (Get-Process -Id $parentId -ErrorAction SilentlyContinue).ProcessName
    if ($parentName -and $parentName -notmatch '^(cmd|powershell|pwsh|WindowsTerminal|explorer)$') {
        Write-Host "  Tip: run install.bat from a Command Prompt so you can scroll back." -ForegroundColor Yellow
    }
} catch {}

# =============================================================================
# Wireshark
# =============================================================================
$WiresharkPath = $null
$candidates = @($WiresharkDir, "$env:ProgramFiles\Wireshark", "${env:ProgramFiles(x86)}\Wireshark", "$env:LOCALAPPDATA\Programs\Wireshark") | Where-Object { $_ }
foreach ($p in $candidates) {
    if (Test-Path (Join-Path $p "Wireshark.exe")) { $WiresharkPath = $p; break }
}
$WsVersion = $WiresharkVersion
if (-not $WsVersion -and $WiresharkPath) {
    try {
        $vi = (Get-Item (Join-Path $WiresharkPath "Wireshark.exe")).VersionInfo
        $WsVersion = "$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart)"
    } catch {}
}
if (-not $WsVersion) {
    foreach ($ts in @((Get-Command tshark -ErrorAction SilentlyContinue).Source, $(if ($WiresharkPath) { Join-Path $WiresharkPath "tshark.exe" }))) {
        if ($ts -and (Test-Path $ts)) {
            $out = & $ts --version 2>&1 | Select-Object -First 1
            if ("$out" -match '(\d+\.\d+\.\d+)') { $WsVersion = $Matches[1]; break }
        }
    }
}
if (-not $WsVersion) {
    Write-Host "Could not detect the Wireshark version." -ForegroundColor Yellow
    $WsVersion = (Ask "Enter Wireshark major.minor version (e.g. 4.6 or 5.0)" "") + ".0"
}
if ($WsVersion -notmatch '^(\d+)\.(\d+)') { Write-Host "Invalid Wireshark version '$WsVersion'." -ForegroundColor Red; Pause-Exit 1 }
$WsMajor = [int]$Matches[1]; $WsMinor = [int]$Matches[2]
Write-Host "[OK] Wireshark $WsVersion" -ForegroundColor Green -NoNewline
if ($WiresharkPath) { Write-Host "  ($WiresharkPath)" } else { Write-Host "" }

if ($WsMajor -ge 5) { $PluginType = "ui";   $SourceCandidates = @("packetcircle-ws50.dll") }
else                { $PluginType = "epan"; $SourceCandidates = @("packetcircle-ws46.dll", "packetcircle.dll") }
$SourceBinary = $SourceCandidates[0]
# Name of the binary for this Wireshark in release folder v.<ver>, or $null if it has none.
function Get-SourceBinary($ver) {
    foreach ($n in $SourceCandidates) { if (Test-Path (Join-Path $ScriptDir "v.$ver\$n")) { return $n } }
    return $null
}

$PluginPathId = "$WsMajor.$WsMinor"
foreach ($base in @($(if ($WiresharkPath) { Join-Path $WiresharkPath "plugins" }), "$env:APPDATA\Wireshark\plugins") | Where-Object { $_ }) {
    if (-not (Test-Path $base)) { continue }
    $d = Get-ChildItem $base -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^$WsMajor[\.\-]$WsMinor$" } | Select-Object -First 1
    if ($d) { $PluginPathId = $d.Name; break }
}
$PersonalPluginDir = Join-Path $env:APPDATA "Wireshark\plugins\$PluginPathId\$PluginType"
$SystemPluginDir   = if ($WiresharkPath) { Join-Path $WiresharkPath "plugins\$PluginPathId\$PluginType" } else { $null }
Write-Host "     Plugin type " -NoNewline; Write-Host $PluginType -ForegroundColor Cyan -NoNewline
Write-Host ", folder " -NoNewline; Write-Host (Pretty $PersonalPluginDir) -ForegroundColor Cyan

# VC++ runtime
$vcVersion = $null
foreach ($kp in @("HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\X64", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\X64")) {
    try { if (Test-Path $kp) { $vcVersion = (Get-ItemProperty $kp -ErrorAction SilentlyContinue).Version; if ($vcVersion) { break } } } catch {}
}
if (-not $vcVersion) {
    Write-Host "[!!] Visual C++ 2015-2022 x64 runtime not found; PacketCircle needs it:" -ForegroundColor Yellow
    Write-Host "     https://aka.ms/vs/17/release/vc_redist.x64.exe" -ForegroundColor Yellow
}

# =============================================================================
# Our plugins already on this PC
# =============================================================================
$ScanRoots = @("$env:APPDATA\Wireshark\plugins", "$env:LOCALAPPDATA\Wireshark\plugins")
if ($WiresharkPath) { $ScanRoots += (Join-Path $WiresharkPath "plugins") }

function Get-Product($name) {
    switch -Regex ($name.ToLower()) {
        '^packetcircle.*\.dll'        { return "PacketCircle" }
        '^ws_pluginmgr.*\.dll'        { return "WS-PluginManager" }
        '^packetsanitizer.*\.dll'     { return "PacketSanitizer Pro" }
        '^packetreporterpro.*\.dll'   { return "PacketReporter Pro" }
        '^packet_reporter\.lua'       { return "PacketReporter (Lua)" }
        '^wifi_reporter\.lua'         { return "Wi-Fi Reporter (Lua)" }
        '^comm_matrix.*\.lua'         { return "Communication Matrix (Lua)" }
        '^wireshark_reporter.*\.lua'  { return "Wireshark Reporter (Lua)" }
        '^vulners_correlator.*\.lua'  { return "Vulners Correlator (Lua)" }
        '^packetsanitizer.*\.lua'     { return "PacketSanitizer (Lua)" }
        '^ask\.lua'                   { return "ASK (Lua)" }
        '^scan_detector\.lua'         { return "ASK Scan Detector (Lua)" }
    }
    return $null
}

function Scan-Ours {
    $found = @()
    $seen = @{}
    foreach ($root in $ScanRoots) {
        if (-not (Test-Path $root)) { continue }
        foreach ($f in (Get-ChildItem $root -Recurse -Depth 3 -File -ErrorAction SilentlyContinue | Sort-Object FullName)) {
            $prod = Get-Product $f.Name
            if (-not $prod -or $seen.ContainsKey($f.FullName.ToLower())) { continue }
            $seen[$f.FullName.ToLower()] = $true
            $lname = $f.Name.ToLower()
            $kind  = if ($lname -match '\.lua') { "lua" } else { "bin" }
            $rel   = $f.FullName.Substring($root.Length)
            $vd    = ($rel -split '[\\/]' | Where-Object { $_ -match '^\d+[\.\-]\d+$' } | Select-Object -Last 1)
            $note  = ""
            if ($lname -notmatch '\.(dll|lua)$') {
                $note = "inactive copy ($($f.Extension.TrimStart('.'))), not loaded"
            } elseif ($kind -eq "lua") {
                $note = "Lua plugin"
                if ($lname -eq "ask.lua") {
                    $av = Get-AskVersion $f.FullName
                    if ($av) { $note = "v$av, Lua plugin" }
                    if ($WsMajor -ge 5 -and (-not $av -or $av -lt $AskMin)) { $note += "; fails to load in Wireshark 5 (needs ASK $AskMin or newer)" }
                }
            } else {
                $vmaj = $null; $vmin = $null
                if ($vd -match '^(\d+)[\.\-](\d+)$') { $vmaj = [int]$Matches[1]; $vmin = [int]$Matches[2] }
                if ($vd -and ($vmaj -ne $WsMajor -or $vmin -ne $WsMinor)) {
                    $note = "for Wireshark $vmaj.$vmin, not loaded by your $WsMajor.$WsMinor"
                } elseif ($prod -eq "PacketCircle" -and $WsMajor -ge 5 -and $rel -match '[\\/]epan[\\/]') {
                    $note = "wrong folder: Wireshark 5 fails to load it from epan\"
                } elseif ($prod -eq "PacketCircle" -and $WsMajor -lt 5 -and $rel -match '[\\/]ui[\\/]') {
                    $note = "wrong folder: Wireshark 4 does not load it from ui\"
                } else {
                    $note = "loaded by your Wireshark"
                }
                if ($prod -eq "PacketCircle") {
                    try {
                        $text = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($f.FullName))
                        if ($text -match 'v\.(\d+\.\d+\.\d+)') { $note = "v.$($Matches[1]), $note" }
                    } catch {}
                }
            }
            $found += [pscustomobject]@{ Path = $f.FullName; Product = $prod; Kind = $kind; Note = $note }
        }
    }
    return ,$found
}

function Show-Found($list) {
    if ($list.Count -eq 0) { Write-Host "  none found" -ForegroundColor DarkGray; return }
    for ($i = 0; $i -lt $list.Count; $i++) {
        $e = $list[$i]
        $col = "Gray"
        if ($e.Note -match 'fails to load|wrong folder') { $col = "Red" } elseif ($e.Note -match 'not loaded') { $col = "DarkGray" } elseif ($e.Note -match 'loaded by') { $col = "Green" }
        Write-Host ("  {0,2}) {1,-28} {2}" -f ($i + 1), $e.Product, (Pretty $e.Path))
        Write-Host ("      {0}" -f $e.Note) -ForegroundColor $col
    }
}

function Remove-PluginFile($path) {
    try { Remove-Item -LiteralPath $path -Force -ErrorAction Stop; return $true }
    catch {
        Write-Host "  Could not remove $path ($($_.Exception.Message.Trim()))." -ForegroundColor Red
        if ($path -like "$env:ProgramFiles*") { Write-Host "  Files under Program Files need an installer started as administrator." -ForegroundColor Yellow }
        return $false
    }
}

Write-Host ""
Write-Host "Our plugins found on this PC:" -ForegroundColor White
$Found = Scan-Ours
Show-Found $Found

if ($Found.Count -gt 0) {
    Write-Host ""
    Write-Host "Remove any of them?"
    Write-Host "  numbers (e.g. 1 3), b = all binary plugins, a = all, Enter = keep all"
    $sel = Ask "Remove" ""
    $idx = @()
    switch -Regex ($sel) {
        '^[aA]$' { $idx = 0..($Found.Count - 1) }
        '^[bB]$' { $idx = @(0..($Found.Count - 1) | Where-Object { $Found[$_].Kind -eq "bin" }) }
        default {
            foreach ($t in ($sel -split '[\s,]+' | Where-Object { $_ })) {
                if ($t -match '^\d+$' -and [int]$t -ge 1 -and [int]$t -le $Found.Count) { $idx += ([int]$t - 1) }
                else { Write-Host "  ignored '$t'" -ForegroundColor Yellow }
            }
        }
    }
    if ($idx.Count -gt 0) {
        foreach ($i in $idx) {
            if (Remove-PluginFile $Found[$i].Path) { Write-Host "  [OK] removed $(Pretty $Found[$i].Path)" -ForegroundColor Green }
        }
        $Found = Scan-Ours
    }
}

# =============================================================================
# ASK: update an old copy, or remove it where Wireshark 5 cannot load it
# =============================================================================
$AskBundled = @((Join-Path $ScriptDir "ask\ask.lua"), (Join-Path $ScriptDir "..\common\ask\ask.lua")) | Where-Object { Test-Path $_ } | Select-Object -First 1
$AskBundledVer = if ($AskBundled) { Get-AskVersion $AskBundled } else { $null }
$AskChanged = $false
foreach ($e in @($Found | Where-Object { $_.Product -eq "ASK (Lua)" -and (Split-Path $_.Path -Leaf) -ieq "ask.lua" })) {
    $v = Get-AskVersion $e.Path
    $old = (-not $v) -or ($v -lt $AskMin)
    $newer = [bool]$AskBundledVer -and ((-not $v) -or ($v -lt $AskBundledVer))
    if (-not ($old -or $newer)) { continue }
    $vs = if ($v) { "$v" } else { "unknown" }
    Write-Host ""
    Write-Host "ASK (Analyst's Shark Knife) $(Pretty $e.Path) is version $vs." -ForegroundColor White
    if ($old -and $WsMajor -ge 5) {
        Write-Host "  ASK before $AskMin does not load in Wireshark 5. Wireshark 5 runs its Lua plugins on Lua 5.5," -ForegroundColor Yellow
        Write-Host "  which ASK $(if ($v) { $vs } else { '0.2.7' }) and older stop on (`"attempt to assign to const variable 'line'`"), and" -ForegroundColor Yellow
        Write-Host "  Wireshark shows that error at every start." -ForegroundColor Yellow
    }
    if ($newer) {
        Write-Host "  This installer includes ASK $AskBundledVer, which runs on Wireshark 4 and 5. Only ask.lua is"
        Write-Host "  replaced: your API keys (%USERPROFILE%\.ask\) stay, the old file is saved in %USERPROFILE%\.ask\."
        if (YesNo "  Update ASK to ${AskBundledVer}? [Y/n]" "Y") {
            $bakDir = Join-Path $env:USERPROFILE ".ask"
            $bak = Join-Path $bakDir "ask.lua.$(if ($v) { $vs } else { 'old' }).bak"
            try {
                New-Item -ItemType Directory -Force -Path $bakDir | Out-Null
                Copy-Item -LiteralPath $e.Path $bak -Force
                Copy-Item -LiteralPath $AskBundled $e.Path -Force -ErrorAction Stop
                Write-Host "  [OK] ASK updated to $AskBundledVer (old file: $(Pretty $bak))" -ForegroundColor Green
                $AskChanged = $true; continue
            } catch {
                Write-Host "  Could not update $($e.Path) ($($_.Exception.Message.Trim()))." -ForegroundColor Red
                if ($e.Path -like "$env:ProgramFiles*") { Write-Host "  Files under Program Files need an installer started as administrator." -ForegroundColor Yellow }
            }
        }
    }
    if ($old -and $WsMajor -ge 5) {
        if (YesNo "  Remove this ASK so Wireshark 5 starts without the error? [Y/n]" "Y") {
            if (Remove-PluginFile $e.Path) {
                Write-Host "  [OK] removed $(Pretty $e.Path). Reinstall ASK $AskMin or newer from https://github.com/netwho/ask" -ForegroundColor Green
                $AskChanged = $true
            }
        } else {
            Write-Host "  Kept. Wireshark 5 keeps showing the Lua error until ASK is updated or removed."
        }
    }
}
if ($AskChanged) { $Found = Scan-Ours }

# =============================================================================
# Main menu
# =============================================================================
$PcFiles = @($Found | Where-Object { $_.Product -eq "PacketCircle" -and $_.Kind -eq "bin" })
Write-Host ""
Write-Host "What would you like to do?"
Write-Host ""
Write-Host "  i) Install / upgrade PacketCircle for Wireshark $WsMajor.$WsMinor" -ForegroundColor Green
if ($PcFiles.Count -gt 0) { Write-Host "  u) Uninstall PacketCircle (all copies, optionally its preferences)" -ForegroundColor Red }
Write-Host "  q) Quit" -ForegroundColor Yellow
Write-Host ""
$action = (Ask "Choice [i]" "i").ToLower()

if ($action -eq "q") { Write-Host "Bye."; Pause-Exit 0 }
if ($action -eq "u") {
    if ($PcFiles.Count -eq 0) { Write-Host "PacketCircle is not installed." -ForegroundColor Yellow; Pause-Exit 0 }
    Write-Host ""
    Write-Host "PacketCircle files to remove:"
    $PcFiles | ForEach-Object { Write-Host "  $(Pretty $_.Path)" }
    if (-not (YesNo "Remove them? [y/N]" "N")) { Write-Host "Uninstall cancelled."; Pause-Exit 0 }
    $n = 0
    foreach ($e in $PcFiles) { if (Remove-PluginFile $e.Path) { $n++ } }
    Write-Host "[OK] Removed $n PacketCircle file(s)." -ForegroundColor Green
    if (Test-Path $PrefsDir) {
        Write-Host ""
        Write-Host "Saved preferences: $(Pretty $PrefsDir)"
        Write-Host "  (window layout, thresholds, report configuration, Graph View opt-in)"
        if (YesNo "Delete the saved preferences too? [y/N]" "N") {
            Remove-Item -LiteralPath $PrefsDir -Recurse -Force
            Write-Host "[OK] Preferences deleted." -ForegroundColor Green
        } else { Write-Host "  Preferences kept." }
    }
    Write-Host ""
    Write-Host "PacketCircle uninstalled. Restart Wireshark if it is running." -ForegroundColor Green
    Pause-Exit 0
}
if ($action -ne "i") { Write-Host "Invalid choice." -ForegroundColor Red; Pause-Exit 1 }

# =============================================================================
# Install
# =============================================================================
$InstalledVersion = $null
foreach ($e in $PcFiles) { if ($e.Note -match 'loaded by your Wireshark' -and $e.Note -match '(\d+\.\d+\.\d+)') { $InstalledVersion = $Matches[1] } }

$Versions = @($LatestVersion, $LegacyVersion | Where-Object { Get-SourceBinary $_ })
if ($Versions.Count -eq 0) {
    Write-Host "This installer has no PacketCircle build for Wireshark $WsMajor.$WsMinor ($SourceBinary missing)." -ForegroundColor Red
    Pause-Exit 1
}
Write-Host ""
Write-Host "Select the version to install:"
Write-Host ""
for ($i = 0; $i -lt $Versions.Count; $i++) {
    $v = $Versions[$i]
    $label = if ($v -eq $LatestVersion) { "latest: new PDF reports, Wireshark 5.0, native-style circle view, TCP quality score, compare conversations" } else { "legacy: table view, protocol info dialogs, Wi-Fi mode" }
    if ($v -eq $InstalledVersion) { $label += " (installed, reinstall)" }
    Write-Host ("  {0}) v.{1}  {2}" -f ($i + 1), $v, $label) -ForegroundColor Green
}
if ($WsMajor -ge 5 -and -not (Get-SourceBinary $LegacyVersion)) {
    Write-Host "  (v.$LegacyVersion has no Wireshark 5 build)" -ForegroundColor DarkGray
}
$c = Ask "Choice [1]" "1"
if ($c -notmatch '^\d+$' -or [int]$c -lt 1 -or [int]$c -gt $Versions.Count) { Write-Host "Invalid choice." -ForegroundColor Red; Pause-Exit 1 }
$SelectedVersion = $Versions[[int]$c - 1]
$SourceBinary = Get-SourceBinary $SelectedVersion
$PluginFile = Join-Path $ScriptDir "v.$SelectedVersion\$SourceBinary"
Write-Host "[OK] PacketCircle v.$SelectedVersion ($SourceBinary, $([math]::Round((Get-Item $PluginFile).Length / 1KB)) KB)" -ForegroundColor Green

$EnableExperimental = $null
if ($SelectedVersion -eq $LatestVersion) {
    Write-Host ""
    Write-Host "Feature set:"
    Write-Host ""
    Write-Host "  1) Full (recommended): Circle view, Table view, Wi-Fi mode, protocol analyses," -ForegroundColor Green
    Write-Host "     PDF reports, ntopng/Malcolm integration and the Graph View (beta): topology with"
    Write-Host "     8 layouts and TCP Quality / Expert Info / Anomaly / High Risk edge colours"
    Write-Host "  2) Without Graph View: everything above except the Graph View" -ForegroundColor Cyan
    switch (Ask "Choice [1]" "1") { "1" { $EnableExperimental = $true } "2" { $EnableExperimental = $false } default { Write-Host "Invalid choice." -ForegroundColor Red; Pause-Exit 1 } }
}

if (-not (($PluginType -eq "ui" -and "$WsMajor.$WsMinor" -eq "5.0") -or ($PluginType -eq "epan" -and "$WsMajor.$WsMinor" -eq "4.6"))) {
    Write-Host ""
    Write-Host "The Windows builds are for Wireshark 4.6.x and 5.0.x; you have $WsVersion." -ForegroundColor Yellow
    if (-not (YesNo "The plugin may not load. Install anyway? [y/N]" "N")) { Write-Host "Installation cancelled."; Pause-Exit 1 }
}

Write-Host ""
Write-Host "Where should it go?"
Write-Host ""
Write-Host "  1) Personal folder (recommended, survives Wireshark updates)" -ForegroundColor Green
Write-Host "     $PersonalPluginDir"
if ($SystemPluginDir) {
    Write-Host "  2) Wireshark program folder (needs admin)" -ForegroundColor Yellow
    Write-Host "     $SystemPluginDir"
}
$InstallDir = if ((Ask "Choice [1]" "1") -eq "2" -and $SystemPluginDir) { $SystemPluginDir } else { $PersonalPluginDir }
$Target = Join-Path $InstallDir $PluginName

# Other PacketCircle copies this Wireshark would also load (or fail on)
foreach ($e in $PcFiles) {
    if ($e.Path -ieq $Target) { continue }
    if ($e.Note -match 'loaded by your Wireshark|wrong folder') {
        Write-Host ""
        Write-Host "Another copy for this Wireshark: $(Pretty $e.Path)" -ForegroundColor Yellow
        Write-Host "  ($($e.Note))"
        if (YesNo "Remove it so only the new one is loaded? [Y/n]" "Y") {
            if (Remove-PluginFile $e.Path) { Write-Host "  [OK] removed" -ForegroundColor Green }
        }
    }
}

Write-Host ""
Write-Host "Installing to $InstallDir" -ForegroundColor Cyan
try {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item $PluginFile $Target -Force
    try { Unblock-File $Target -ErrorAction SilentlyContinue } catch {}
} catch {
    Write-Host "Installation failed: $($_.Exception.Message)" -ForegroundColor Red
    if ($InstallDir -like "$env:ProgramFiles*") { Write-Host "Start install.bat as administrator for the program folder." -ForegroundColor Yellow }
    Pause-Exit 1
}

# Graph View ([Beta] EnableGraphView in settings.ini): on with Full, removed with "Without Graph View"
if ($EnableExperimental -eq $true) {
    New-Item -ItemType Directory -Force -Path $PrefsDir | Out-Null
    $lines = @(); if (Test-Path $SettingsFile) { $lines = @(Get-Content $SettingsFile | Where-Object { $_ -notmatch '^EnableGraphView=' }) }
    $out = @(); $done = $false
    foreach ($l in $lines) { $out += $l; if ($l -eq "[Beta]") { $out += "EnableGraphView=true"; $done = $true } }
    if (-not $done) { $out += ""; $out += "[Beta]"; $out += "EnableGraphView=true" }
    [System.IO.File]::WriteAllLines($SettingsFile, [string[]]$out)   # UTF-8 without BOM (QSettings)
    Write-Host "[OK] Graph View (beta) enabled in $(Pretty $SettingsFile)" -ForegroundColor Cyan
} elseif ($EnableExperimental -eq $false -and (Test-Path $SettingsFile) -and (Select-String -Path $SettingsFile -Pattern '^EnableGraphView=' -Quiet)) {
    [System.IO.File]::WriteAllLines($SettingsFile, [string[]]@(Get-Content $SettingsFile | Where-Object { $_ -notmatch '^EnableGraphView=' }))
    Write-Host "[OK] Graph View (beta) opt-in removed" -ForegroundColor Cyan
}

Write-Host ""
Write-Host "===========================================================" -ForegroundColor Green
Write-Host "   Installation successful!" -ForegroundColor Green
Write-Host "===========================================================" -ForegroundColor Green
Write-Host ""
Write-Host "  PacketCircle v.$SelectedVersion for Wireshark $WsMajor.$WsMinor ($PluginType plugin)" -ForegroundColor Cyan -NoNewline
if ($EnableExperimental -eq $true) { Write-Host "  [Graph View enabled]" -ForegroundColor Cyan } else { Write-Host "" }
Write-Host "  $Target"
Write-Host ""
Write-Host "  1. Restart Wireshark"
Write-Host "  2. Open a capture"
Write-Host "  3. Tools -> PacketCircle"
Write-Host ""
if (-not $vcVersion) {
    Write-Host "  If PacketCircle does not load, install the Visual C++ runtime:" -ForegroundColor Yellow
    Write-Host "  https://aka.ms/vs/17/release/vc_redist.x64.exe" -ForegroundColor Yellow
    Write-Host ""
}
Write-Host "  Run install.bat again to uninstall (u) or to change the feature set."
Write-Host ""
Pause-Exit 0
