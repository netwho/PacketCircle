# PacketCircle — Installation Guide

Everything you need to install, update, or remove PacketCircle on any supported platform.

---

## Getting the Files

### No git? Download the zip for your platform

| Platform | Download | Then |
|---|---|---|
| **macOS** (Apple Silicon + Intel) | **[⬇ PacketCircle-v0.6.6-macOS-universal.zip](https://github.com/netwho/PacketCircle/raw/main/downloads/PacketCircle-v0.6.6-macOS-universal.zip)** | in Terminal, in the unzipped folder: `./install.sh` |
| **Linux** x86_64 | **[⬇ PacketCircle-v0.6.6-Linux-x86_64.zip](https://github.com/netwho/PacketCircle/raw/main/downloads/PacketCircle-v0.6.6-Linux-x86_64.zip)** | in the unzipped folder: `./install.sh` |
| **Windows** x64 | **[⬇ PacketCircle-v0.6.6-Windows-x86_64.zip](https://github.com/netwho/PacketCircle/raw/main/downloads/PacketCircle-v0.6.6-Windows-x86_64.zip)** | double-click `install.bat` in the unzipped folder |

Each zip unpacks to one folder with the installer script(s), the current release (v.0.6.6), the legacy v.0.4.7 and a README.txt. No account, no git needed. The platform sections below explain the installer.

### git users (all platforms)

```bash
git clone https://github.com/netwho/PacketCircle.git
cd PacketCircle
```

The `installer/` directory is included in the repository at the root level, with all platforms and both plugin versions (v.0.6.6 and v.0.4.7).

---

## Prerequisites

| Platform | Wireshark | Additional |
|---|---|---|
| **macOS** 14.4+ (Sonoma) | 4.6.x, 5.0.x | None — Universal Binary (Intel + Apple Silicon) |
| **Windows** 10/11 x86_64 | 4.6.x, 5.0.x | VC++ 2022 Redistributable x64 ¹ |
| **Linux** x86_64 | 4.0.x / 4.2.x / 4.4.x / 4.6.x / 5.0.x | Qt6 runtime (4.0.x only) ² |

> ¹ The Windows installer checks for the VC++ runtime and provides the download link if missing.
> ² The Linux installer detects missing Qt6 and offers to install `libqt6widgets6` automatically.

> **Wireshark 5.0** loads PacketCircle as a **UI plugin** from `plugins/5.0/ui/` (macOS: `plugins/5-0/ui/`), not from `epan/`. Wireshark 4.x uses `epan/`. The installers pick the right folder and binary for you.

---

## Which Version to Install?

The installer offers **v.0.6.6** (latest) and **v.0.4.7** (last v0.4.x). **Always choose v.0.6.6** unless you have a specific reason to stay on v.0.4.7. Only v.0.6.6 runs on Wireshark 5.0.

| Version | Highlights |
|---|---|
| **v.0.6.6** (recommended) | Cipher strength ratings for TLS and SSH, TLS version and process badges in the connection panel, RSA key size in the TLS details and the PDF report, TCP Stats with six charts, host names from the capture, legend with the real protocols, process name in the conversation panel, EC / P-256 info per TLS connection, Detailed PDF report, Wireshark 5.0 support, native-style Circle view with conversation list and docked connection panel, TCP Quality score, Wireshark Expert Info per connection, Follow TCP / TCP Details / TCP Stats, compare two conversations, protocol button for detected protocols (HTTP, FTP, DNS, TLS, …) |
| **v.0.4.7** (legacy) | 20+ protocol info dialogs, ntopng & Malcolm/Arkime integration, settings menu, TCP/UDP transport details, Connection Details popup & context menu |

For v.0.6.6 the installer also asks for a **feature set**: **Full** (default) includes the Graph View beta; **Without Graph View** leaves it off.

You can switch versions at any time by re-running the installer.

### What every installer does

- Detects your Wireshark version and the matching plugin folder (`epan/` on 4.x, `ui/` on 5.x)
- Lists the plugins of ours it finds in any Wireshark version folder (PacketCircle, WS-PluginManager, PacketSanitizer Pro, PacketReporter Pro, ASK and our other Lua plugins) with their status, and offers to remove any or all of them
- Installs the build for your Wireshark and offers to remove other PacketCircle copies the same Wireshark would load
- Finds an older **ASK** (Analyst's Shark Knife) and offers to update it to the ASK 0.2.8 included in the installer (`ask/ask.lua`; your API keys in `~/.ask/` stay, the old file is saved there). ASK before 0.2.8 does not load in Wireshark 5 (Lua 5.5): on Wireshark 5 the installer explains this and, if you do not update, offers to remove it
- Offers **u) Uninstall** when PacketCircle is installed, optionally deleting its saved settings (`~/.PacketCircle`)

---

## macOS (Intel & Apple Silicon) — Wireshark 4.6.x / 5.0.x

### Installer (recommended)

From the unzipped `PacketCircle-v0.6.6-macOS-universal` folder, or from a clone:

```bash
cd PacketCircle/installer/macos-universal    # clone only
chmod +x install.sh
./install.sh
```

The installer also lets you choose the install location: **personal** (`~/.local/lib/wireshark/…`) or **app bundle** (`/Applications/Wireshark.app/…`), and clears the download quarantine flag.

### Manual Install

Find your exact plugin path in Wireshark under **Help → About Wireshark → Folders → Personal Plugins**.

```bash
# Wireshark 4.6.x (macOS uses dashes: 4-6):
mkdir -p ~/.local/lib/wireshark/plugins/4-6/epan/
cp installer/macos-universal/v.0.6.6/packetcircle.so \
   ~/.local/lib/wireshark/plugins/4-6/epan/packetcircle.so

# Wireshark 5.0.x (UI plugin):
mkdir -p ~/.local/lib/wireshark/plugins/5-0/ui/
cp installer/macos-universal/v.0.6.6/packetcircle-ws50.so \
   ~/.local/lib/wireshark/plugins/5-0/ui/packetcircle.so

# Or v.0.4.7 (legacy, Wireshark 4.6.x only):
cp installer/macos-universal/v.0.4.7/packetcircle.so \
   ~/.local/lib/wireshark/plugins/4-6/epan/packetcircle.so
```

Restart Wireshark after installing.

---

## Linux (x86_64) — Wireshark 4.0.x / 4.2.x / 4.4.x / 4.6.x / 5.0.x

### Installer (recommended)

From the unzipped `PacketCircle-v0.6.6-Linux-x86_64` folder, or from a clone:

```bash
cd PacketCircle/installer/linux-x86_64    # clone only
chmod +x install.sh
./install.sh
```

The installer detects the Wireshark version via `tshark`, `wireshark`, `dpkg`, `rpm` or `pacman`, finds the plugin directory (dots vs dashes) and checks the Qt6 runtime, offering to install it if missing.

> **Note:** Run with `bash install.sh` or `chmod +x install.sh && ./install.sh`. Do not use `sh install.sh` — the script requires bash.

### Qt6 on Wireshark 4.0.x

Wireshark 4.0.x does not bundle Qt6. If Qt6 is not on your system the installer detects this and offers:

```bash
sudo apt-get install -y libqt6widgets6    # Debian / Ubuntu
sudo dnf install qt6-qtbase              # Fedora / RHEL
sudo pacman -S qt6-base                  # Arch
sudo zypper install libQt6Widgets6       # openSUSE
```

### Manual Install

```bash
# Pick the binary matching your Wireshark version (see the matrix below).

# Example: Wireshark 4.6.x, v.0.6.6:
mkdir -p ~/.local/lib/wireshark/plugins/4.6/epan/
cp installer/linux-x86_64/v.0.6.6/packetcircle-ws46.so \
   ~/.local/lib/wireshark/plugins/4.6/epan/packetcircle.so

# Example: Wireshark 5.0.x, v.0.6.6 (UI plugin):
mkdir -p ~/.local/lib/wireshark/plugins/5.0/ui/
cp installer/linux-x86_64/v.0.6.6/packetcircle-ws50.so \
   ~/.local/lib/wireshark/plugins/5.0/ui/packetcircle.so
```

### Supported Wireshark × Plugin Version Matrix (Linux)

| Wireshark | Folder | v.0.6.6 binary | v.0.4.7 binary |
|---|---|---|---|
| 4.0.x | `4.0/epan/` | `packetcircle-ws40.so` | `packetcircle-ws40.so` |
| 4.2.x | `4.2/epan/` | `packetcircle-ws42.so` | `packetcircle-ws42.so` |
| 4.4.x | `4.4/epan/` | `packetcircle-ws44.so` | `packetcircle-ws44.so` |
| 4.6.x | `4.6/epan/` | `packetcircle-ws46.so` | `packetcircle-ws46.so` |
| 5.0.x | `5.0/ui/` | `packetcircle-ws50.so` | — |

> **Why separate binaries?** Wireshark uses a versioned plugin ABI per minor release series. A binary built for 4.6.x will not load in 4.4.x, and vice versa.

---

## Windows (x86_64) — Wireshark 4.6.x / 5.0.x

### Installer (recommended)

**Double-click `install.bat`** in the unzipped `PacketCircle-v0.6.6-Windows-x86_64` folder, or run from a Command Prompt in a clone:

```cmd
cd installer\windows-x86_64
install.bat
```

The `.bat` file launches the PowerShell installer with `-ExecutionPolicy Bypass` for the current process only — it does **not** change your system policy. The installer also checks the VC++ runtime and unblocks the DLL. If detection fails, pass `-WiresharkVersion 5.0.0` or `-WiresharkDir <folder>` to `install.ps1`.

<details>
<summary>Run the PowerShell script directly</summary>

```powershell
cd installer\windows-x86_64
.\install.ps1
```

If you see an execution policy error, use `install.bat` instead, or run:
```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```
</details>

### Manual Install

```powershell
# Check your exact path: Help → About Wireshark → Folders → Personal Plugins
# The file must be named packetcircle.dll in the plugin folder.

# Wireshark 4.6.x, v.0.6.6:
New-Item -ItemType Directory -Force "$env:APPDATA\Wireshark\plugins\4.6\epan" | Out-Null
Copy-Item installer\windows-x86_64\v.0.6.6\packetcircle-ws46.dll `
          "$env:APPDATA\Wireshark\plugins\4.6\epan\packetcircle.dll"

# Wireshark 5.0.x, v.0.6.6 (UI plugin):
New-Item -ItemType Directory -Force "$env:APPDATA\Wireshark\plugins\5.0\ui" | Out-Null
Copy-Item installer\windows-x86_64\v.0.6.6\packetcircle-ws50.dll `
          "$env:APPDATA\Wireshark\plugins\5.0\ui\packetcircle.dll"

# Or v.0.4.7 (legacy, Wireshark 4.6.x only):
Copy-Item installer\windows-x86_64\v.0.4.7\packetcircle.dll `
          "$env:APPDATA\Wireshark\plugins\4.6\epan\"
```

### Windows 10 Notes

- **Unblock the DLL**: If downloaded from GitHub, right-click the DLL → Properties → **Unblock** → Apply. The installer does this automatically via `Unblock-File`.
- **VC++ 2022 Runtime**: Required. Download: [vc_redist.x64.exe](https://aka.ms/vs/17/release/vc_redist.x64.exe)

---

## Uninstalling

Re-run the installer and choose **u) Uninstall** at the menu, or remove the file manually:

```bash
# macOS
rm -f ~/.local/lib/wireshark/plugins/4-6/epan/packetcircle.so ~/.local/lib/wireshark/plugins/5-0/ui/packetcircle.so

# Linux (all version dirs)
rm -f ~/.local/lib/wireshark/plugins/*/epan/packetcircle.so ~/.local/lib/wireshark/plugins/*/ui/packetcircle.so

# Saved settings (optional, macOS/Linux)
rm -rf ~/.PacketCircle
```

```powershell
# Windows
Remove-Item "$env:APPDATA\Wireshark\plugins\4.6\epan\packetcircle.dll", "$env:APPDATA\Wireshark\plugins\5.0\ui\packetcircle.dll" -ErrorAction SilentlyContinue
# Saved settings (optional)
Remove-Item -Recurse "$env:USERPROFILE\.PacketCircle" -ErrorAction SilentlyContinue
```

Restart Wireshark after uninstalling.

---

## Building from Source

For unsupported platforms or Wireshark versions, or to develop PacketCircle itself.

**Prerequisites:**
- Wireshark source code matching your installed version
- CMake 3.10+
- Qt6 (Core, Widgets, Gui) — must match the Qt version bundled by Wireshark exactly
- GLib 2.54+
- C/C++ compiler (Clang recommended on macOS)

> **Critical:** Do not use Homebrew's `qt@6` — even a minor version mismatch causes ABI errors at runtime. Use `aqtinstall` to get the exact matching version. See `tools/build-tools/BUILD-MACOS-HOST.md`.

```bash
# Place src/ contents into the Wireshark plugin directory
cp -r src/* /path/to/wireshark-source/plugins/epan/packetcircle/

cd /path/to/wireshark-source
mkdir build && cd build
cmake -DCUSTOM_PLUGIN_SRC_DIR=plugins/epan/packetcircle ..
make packetcircle
```

Full build guides: `tools/build-tools/BUILD-MACOS-HOST.md`, `BUILD-LINUX-LOCAL.md`, `BUILD-WINDOWS-HOST.md`.

---

*→ Stuck? See [TROUBLESHOOTING.md](TROUBLESHOOTING.md)*
