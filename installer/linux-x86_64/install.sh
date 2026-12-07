#!/bin/bash
# =============================================================================
# PacketCircle Installer for Linux (x86_64)
# =============================================================================
#
#   1. Detects Wireshark and its version (4.0, 4.2, 4.4, 4.6 load PacketCircle
#      as an epan plugin, 5.0 as a UI plugin) and picks the matching build.
#   2. Lists every plugin of ours it finds (PacketCircle, WS-PluginManager,
#      PacketSanitizer Pro, PacketReporter Pro and our Lua plugins) in all
#      Wireshark version folders, and offers to remove any or all of them.
#      An ASK (our Lua plugin) older than 0.2.8 cannot load in Wireshark 5: the
#      installer offers to update it from ask/ask.lua, or else to remove it.
#   3. Installs / upgrades PacketCircle for the detected Wireshark version, or
#      uninstalls it (optionally with its saved preferences in ~/.PacketCircle).
#
# Plugin folders:
#   ~/.local/lib/wireshark/plugins/<4.6>/epan/   Wireshark 4.x
#   ~/.local/lib/wireshark/plugins/<5.0>/ui/     Wireshark 5.x
#
# Binaries per release folder (v.X.Y.Z/):  packetcircle-wsNN.so  (ws40 ws42 ws44 ws46 ws50)
#
# Usage:  chmod +x install.sh && ./install.sh
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLUGIN_NAME="packetcircle.so"
LATEST_VERSION="0.6.2"
LEGACY_VERSION="0.4.7"
PREFS_DIR="$HOME/.PacketCircle"
SETTINGS_FILE="$PREFS_DIR/settings.ini"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'
CYAN='\033[0;36m'; GRAY='\033[0;90m'; BOLD='\033[1m'; NC='\033[0m'

# ask "<prompt>" "<default>"  ->  $REPLY (default on empty input or EOF)
ask() {
    printf "%s" "$1"
    if ! read -r REPLY; then REPLY=""; printf "\n"; fi
    [ -z "$REPLY" ] && REPLY="$2"
    return 0
}
yes_no() {   # yes_no "<prompt>" "<Y|N>"  -> 0 for yes
    ask "$1" "$2"
    case "$REPLY" in y|Y|yes|YES|Yes) return 0 ;; *) return 1 ;; esac
}
lc() { printf "%s" "$1" | tr '[:upper:]' '[:lower:]'; }
pretty() { case "$1" in "$HOME"/*) printf "~%s" "${1#"$HOME"}" ;; *) printf "%s" "$1" ;; esac; }

# ASK (Analyst's Shark Knife, our Lua plugin): versions before 0.2.8 fail to load in Wireshark 5
ASK_MIN="0.2.8"
ask_version() { grep -m1 -oE 'version = "[0-9]+\.[0-9]+\.[0-9]+"' "$1" 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+'; }
ver_lt() {   # ver_lt A B -> 0 when version A < B
    awk -v a="$1" -v b="$2" 'BEGIN { n = split(a, x, "."); m = split(b, y, "."); if (m > n) n = m
        for (i = 1; i <= n; i++) { if (x[i] + 0 < y[i] + 0) exit 0; if (x[i] + 0 > y[i] + 0) exit 1 } exit 1 }'
}

printf "\n"
printf "${BLUE}╔══════════════════════════════════════════════════╗${NC}\n"
printf "${BLUE}║   PacketCircle Installer for Linux               ║${NC}\n"
printf "${BLUE}║   x86_64, Wireshark 4.0 / 4.2 / 4.4 / 4.6 / 5.0  ║${NC}\n"
printf "${BLUE}║   %-47s║${NC}\n" "Available: v.$LATEST_VERSION (latest), v.$LEGACY_VERSION"
printf "${BLUE}╚══════════════════════════════════════════════════╝${NC}\n\n"

if [ "$(uname -m)" != "x86_64" ]; then
    printf "${YELLOW}These binaries are for x86_64; this machine is %s.${NC}\n" "$(uname -m)"
    yes_no "Continue anyway? [y/N]: " "N" || exit 1
fi

# =============================================================================
# Wireshark
# =============================================================================
extract_pkg_version() { sed 's/^[0-9]*://' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1; }
WS_VERSION=""; WS_SOURCE=""
for cmd in tshark wireshark; do
    [ -n "$WS_VERSION" ] && break
    if command -v "$cmd" >/dev/null 2>&1; then
        WS_VERSION=$("$cmd" --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
        WS_SOURCE="$(command -v "$cmd")"
    fi
done
if [ -z "$WS_VERSION" ] && command -v dpkg-query >/dev/null 2>&1; then
    for pkg in wireshark-common wireshark wireshark-qt libwireshark-data; do
        if dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed"; then
            WS_VERSION=$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null | extract_pkg_version)
            [ -n "$WS_VERSION" ] && { WS_SOURCE="dpkg $pkg"; break; }
        fi
    done
fi
if [ -z "$WS_VERSION" ] && command -v rpm >/dev/null 2>&1; then
    for pkg in wireshark wireshark-qt wireshark-cli; do
        WS_VERSION=$(rpm -q "$pkg" 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
        [ -n "$WS_VERSION" ] && { WS_SOURCE="rpm $pkg"; break; }
    done
fi
if [ -z "$WS_VERSION" ] && command -v pacman >/dev/null 2>&1; then
    WS_VERSION=$(pacman -Q wireshark-qt 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    [ -n "$WS_VERSION" ] && WS_SOURCE="pacman wireshark-qt"
fi
if [ -z "$WS_VERSION" ]; then
    for lib in /usr/lib/x86_64-linux-gnu/libwireshark.so /usr/lib64/libwireshark.so /usr/lib/libwireshark.so; do
        [ -e "$lib" ] || continue
        case "$(readlink -f "$lib" | grep -oE 'libwireshark\.so\.[0-9]+' | grep -oE '[0-9]+$')" in
            16) WS_VERSION="4.0.0" ;; 17) WS_VERSION="4.2.0" ;; 18) WS_VERSION="4.4.0" ;;
            19) WS_VERSION="4.6.0" ;; 20) WS_VERSION="5.0.0" ;;
        esac
        [ -n "$WS_VERSION" ] && { WS_SOURCE="$lib"; break; }
    done
fi
if [ -z "$WS_VERSION" ]; then
    printf "${YELLOW}Could not detect the Wireshark version.${NC}\n"
    ask "Enter Wireshark major.minor version (e.g. 4.6 or 5.0): " ""
    WS_VERSION="${REPLY}.0"; WS_SOURCE="entered"
fi
WS_MAJOR=$(printf "%s" "$WS_VERSION" | cut -d. -f1)
WS_MINOR=$(printf "%s" "$WS_VERSION" | cut -d. -f2)
case "$WS_MAJOR$WS_MINOR" in *[!0-9]*|"") printf "${RED}Invalid Wireshark version '%s'.${NC}\n" "$WS_VERSION"; exit 1 ;; esac
printf "${GREEN}✓${NC} Wireshark %s  (%s)\n" "$WS_VERSION" "$WS_SOURCE"

# Matching build
WS_TAG=""
case "$WS_MAJOR.$WS_MINOR" in
    4.0) WS_TAG=ws40 ;; 4.2) WS_TAG=ws42 ;; 4.4) WS_TAG=ws44 ;; 4.6) WS_TAG=ws46 ;; 5.0) WS_TAG=ws50 ;;
esac
if [ -z "$WS_TAG" ]; then
    printf "${YELLOW}No build for Wireshark %s.%s (builds: 4.0, 4.2, 4.4, 4.6, 5.0).${NC}\n" "$WS_MAJOR" "$WS_MINOR"
    printf "  Pick the nearest build to try anyway: 1) 4.0  2) 4.2  3) 4.4  4) 4.6  5) 5.0  Enter) none\n"
    ask "Build: " ""
    case "$REPLY" in 1) WS_TAG=ws40 ;; 2) WS_TAG=ws42 ;; 3) WS_TAG=ws44 ;; 4) WS_TAG=ws46 ;; 5) WS_TAG=ws50 ;; esac
    [ -n "$WS_TAG" ] && printf "  ${YELLOW}Using the %s build; it may not load.${NC}\n" "$WS_TAG"
fi
if [ "$WS_MAJOR" -ge 5 ]; then PLUGIN_TYPE="ui"; else PLUGIN_TYPE="epan"; fi
SOURCE_BINARY="packetcircle-${WS_TAG:-none}.so"

# Plugin folder name ("4.6", "5.0"), as on disk if it already exists
PLUGIN_PATH_ID=""
for base in /usr/lib/x86_64-linux-gnu/wireshark/plugins /usr/lib64/wireshark/plugins /usr/lib/wireshark/plugins "$HOME/.local/lib/wireshark/plugins"; do
    [ -d "$base" ] || continue
    for dir in "$base"/*/; do
        b=$(basename "$dir")
        if printf "%s" "$b" | grep -qE "^${WS_MAJOR}[.-]${WS_MINOR}$"; then PLUGIN_PATH_ID="$b"; break 2; fi
    done
done
[ -z "$PLUGIN_PATH_ID" ] && PLUGIN_PATH_ID="${WS_MAJOR}.${WS_MINOR}"
PERSONAL_PLUGIN_DIR="$HOME/.local/lib/wireshark/plugins/$PLUGIN_PATH_ID/$PLUGIN_TYPE"
printf "  Plugin type ${CYAN}%s${NC}, folder ${CYAN}%s${NC}\n" "$PLUGIN_TYPE" "$(pretty "$PERSONAL_PLUGIN_DIR")"

# Qt 6 runtime
QT6_OK=0
for libdir in /usr/lib/x86_64-linux-gnu /usr/lib64 /usr/lib; do
    [ -e "$libdir/libQt6Widgets.so.6" ] && { QT6_OK=1; break; }
done

# =============================================================================
# Our plugins already on this machine
# =============================================================================
SCAN_ROOTS=(
    "$HOME/.local/lib/wireshark/plugins"
    "$HOME/.config/wireshark/plugins"
    /usr/lib/x86_64-linux-gnu/wireshark/plugins
    /usr/lib64/wireshark/plugins
    /usr/lib/wireshark/plugins
    /usr/local/lib/wireshark/plugins
    /usr/local/lib/x86_64-linux-gnu/wireshark/plugins
)

# product name for a file name, empty if it is not one of ours
product_of() {
    case "$(lc "$1")" in
        packetcircle*.so|packetcircle*.so.*|packetcircle*.dylib*) echo "PacketCircle" ;;
        ws_pluginmgr*.so|ws_pluginmgr*.so.*)                       echo "WS-PluginManager" ;;
        packetsanitizer*.so|packetsanitizer*.so.*)                 echo "PacketSanitizer Pro" ;;
        packetreporterpro*.so|packetreporterpro*.so.*)             echo "PacketReporter Pro" ;;
        packet_reporter.lua*)                                      echo "PacketReporter (Lua)" ;;
        wifi_reporter.lua*)                                        echo "Wi-Fi Reporter (Lua)" ;;
        comm_matrix*.lua*)                                         echo "Communication Matrix (Lua)" ;;
        wireshark_reporter*.lua*)                                  echo "Wireshark Reporter (Lua)" ;;
        vulners_correlator*.lua*)                                  echo "Vulners Correlator (Lua)" ;;
        packetsanitizer*.lua*)                                     echo "PacketSanitizer (Lua)" ;;
        ask.lua*)                                                  echo "ASK (Lua)" ;;
        scan_detector.lua*)                                        echo "ASK Scan Detector (Lua)" ;;
        *) echo "" ;;
    esac
}

# Wireshark version folder in a path ("4-6", "5.0"), empty for version-independent folders
ver_dir_of() { printf "%s" "$1" | tr '/' '\n' | grep -E '^[0-9]+[.-][0-9]+$' | tail -1; }

FOUND_PATH=(); FOUND_PROD=(); FOUND_KIND=(); FOUND_NOTE=()
scan_ours() {
    FOUND_PATH=(); FOUND_PROD=(); FOUND_KIND=(); FOUND_NOTE=()
    local root f name prod kind vd vmaj vmin note seen
    seen="|"
    for root in "${SCAN_ROOTS[@]}"; do
        [ -d "$root" ] || continue
        while IFS= read -r f; do
            name=$(basename "$f")
            prod=$(product_of "$name")
            [ -n "$prod" ] || continue
            case "$seen" in *"|$f|"*) continue ;; esac
            seen="$seen$f|"
            case "$(lc "$name")" in *.lua|*.lua.*) kind="lua" ;; *) kind="bin" ;; esac
            vd=$(ver_dir_of "${f#$root}")
            vmaj=$(printf "%s" "$vd" | sed 's/[^0-9]/ /g' | awk '{print $1}')
            vmin=$(printf "%s" "$vd" | sed 's/[^0-9]/ /g' | awk '{print $2}')
            case "$(lc "$name")" in
                *.so|*.dylib|*.lua) note="" ;;
                *) note="inactive copy (${name##*.}), not loaded" ;;
            esac
            if [ -z "$note" ]; then
                if [ "$kind" = "lua" ]; then
                    note="Lua plugin"
                    if [ "$prod" = "ASK (Lua)" ] && [ "$(lc "$name")" = "ask.lua" ]; then
                        local av; av=$(ask_version "$f")
                        note="${av:+v$av, }Lua plugin"
                        if [ "$WS_MAJOR" -ge 5 ] && { [ -z "$av" ] || ver_lt "$av" "$ASK_MIN"; }; then
                            note="$note; fails to load in Wireshark 5 (needs ASK $ASK_MIN or newer)"
                        fi
                    fi
                elif [ -n "$vd" ] && { [ "$vmaj" != "$WS_MAJOR" ] || [ "$vmin" != "$WS_MINOR" ]; }; then
                    note="for Wireshark $vmaj.$vmin, not loaded by your $WS_MAJOR.$WS_MINOR"
                elif [ "$prod" = "PacketCircle" ] && [ "$WS_MAJOR" -ge 5 ] && printf "%s" "$f" | grep -q "/epan/"; then
                    note="wrong folder: Wireshark 5 fails to load it from epan/"
                elif [ "$prod" = "PacketCircle" ] && [ "$WS_MAJOR" -lt 5 ] && printf "%s" "$f" | grep -q "/ui/"; then
                    note="wrong folder: Wireshark 4 does not load it from ui/"
                else
                    note="loaded by your Wireshark"
                fi
                if [ "$prod" = "PacketCircle" ]; then
                    local v
                    v=$(grep -a -oE 'v\.[0-9]+\.[0-9]+\.[0-9]+' "$f" 2>/dev/null | head -1)
                    [ -n "$v" ] && note="$v, $note"
                fi
            fi
            FOUND_PATH+=("$f"); FOUND_PROD+=("$prod"); FOUND_KIND+=("$kind"); FOUND_NOTE+=("$note")
        done < <(find "$root" -maxdepth 4 \( -type f -o -type l \) 2>/dev/null | sort)
    done
}

show_found() {
    local i
    if [ ${#FOUND_PATH[@]} -eq 0 ]; then
        printf "  ${GRAY}none found${NC}\n"; return
    fi
    for i in "${!FOUND_PATH[@]}"; do
        local col="$NC"
        case "${FOUND_NOTE[$i]}" in *"fails to load"*) col="$RED" ;; *"wrong folder"*) col="$RED" ;; *"not loaded"*) col="$GRAY" ;; *"loaded by"*) col="$GREEN" ;; esac
        printf "  ${BOLD}%2d${NC}) %-28s %s\n" $((i + 1)) "${FOUND_PROD[$i]}" "$(pretty "${FOUND_PATH[$i]}")"
        printf "      ${col}%s${NC}\n" "${FOUND_NOTE[$i]}"
    done
}

# remove a plugin file, using sudo when the folder is not writable (system folders)
remove_path() {
    local p="$1"
    if rm -f "$p" 2>/dev/null && [ ! -e "$p" ]; then return 0; fi
    printf "  ${YELLOW}%s needs admin rights.${NC}\n" "$p"
    sudo rm -f "$p" && [ ! -e "$p" ]
}

pc_count() {
    local i n=0
    for i in "${!FOUND_PROD[@]}"; do
        [ "${FOUND_PROD[$i]}" = "PacketCircle" ] && [ "${FOUND_KIND[$i]}" = "bin" ] && n=$((n + 1))
    done
    echo $n
}

printf "\n${BOLD}Our plugins found on this machine:${NC}\n"
scan_ours
show_found

if [ ${#FOUND_PATH[@]} -gt 0 ]; then
    printf "\nRemove any of them?\n"
    printf "  numbers (e.g. ${BOLD}1 3${NC}), ${BOLD}b${NC} = all binary plugins, ${BOLD}a${NC} = all, Enter = keep all\n"
    ask "Remove: " ""
    SEL=""
    case "$REPLY" in
        a|A) for i in "${!FOUND_PATH[@]}"; do SEL="$SEL $i"; done ;;
        b|B) for i in "${!FOUND_PATH[@]}"; do [ "${FOUND_KIND[$i]}" = "bin" ] && SEL="$SEL $i"; done ;;
        *)   for n in $(printf "%s" "$REPLY" | tr ',' ' '); do
                 case "$n" in *[!0-9]*|"") printf "  ${YELLOW}ignored '%s'${NC}\n" "$n"; continue ;; esac
                 if [ "$n" -ge 1 ] && [ "$n" -le ${#FOUND_PATH[@]} ]; then SEL="$SEL $((n - 1))"; else printf "  ${YELLOW}no entry %s${NC}\n" "$n"; fi
             done ;;
    esac
    if [ -n "$SEL" ]; then
        for i in $SEL; do
            if remove_path "${FOUND_PATH[$i]}"; then
                printf "  ${GREEN}✓${NC} removed %s\n" "$(pretty "${FOUND_PATH[$i]}")"
            else
                printf "  ${RED}✗ could not remove %s${NC}\n" "${FOUND_PATH[$i]}"
            fi
        done
        scan_ours
    fi
fi

# =============================================================================
# ASK: update an old copy, or remove it where Wireshark 5 cannot load it
# =============================================================================
ASK_BUNDLED=""
for c in "$SCRIPT_DIR/ask/ask.lua" "$SCRIPT_DIR/../common/ask/ask.lua"; do
    [ -f "$c" ] && { ASK_BUNDLED="$c"; break; }
done
ASK_BUNDLED_VER=""; [ -n "$ASK_BUNDLED" ] && ASK_BUNDLED_VER=$(ask_version "$ASK_BUNDLED")
ASK_CHANGED=false
for i in "${!FOUND_PATH[@]}"; do
    f="${FOUND_PATH[$i]}"
    [ "${FOUND_PROD[$i]}" = "ASK (Lua)" ] && [ "$(lc "$(basename "$f")")" = "ask.lua" ] || continue
    v=$(ask_version "$f")
    old=false; { [ -z "$v" ] || ver_lt "$v" "$ASK_MIN"; } && old=true
    newer=false; [ -n "$ASK_BUNDLED_VER" ] && { [ -z "$v" ] || ver_lt "$v" "$ASK_BUNDLED_VER"; } && newer=true
    [ "$old" = true ] || [ "$newer" = true ] || continue
    printf "\n${BOLD}ASK${NC} (Analyst's Shark Knife) %s is version %s.\n" "$(pretty "$f")" "${v:-unknown}"
    if [ "$old" = true ] && [ "$WS_MAJOR" -ge 5 ]; then
        printf "  ${YELLOW}ASK before %s does not load in Wireshark 5. Wireshark 5 runs its Lua plugins on Lua 5.5,\n" "$ASK_MIN"
        printf "  which ASK %s and older stop on (\"attempt to assign to const variable 'line'\"), and\n" "${v:-0.2.7}"
        printf "  Wireshark shows that error at every start.${NC}\n"
    fi
    if [ "$newer" = true ]; then
        printf "  This installer includes ASK %s, which runs on Wireshark 4 and 5. Only ask.lua is\n" "$ASK_BUNDLED_VER"
        printf "  replaced: your API keys (~/.ask/) stay, the old file is saved in ~/.ask/.\n"
        if yes_no "  Update ASK to $ASK_BUNDLED_VER? [Y/n]: " "Y"; then
            mkdir -p "$HOME/.ask" && cp -p "$f" "$HOME/.ask/ask.lua.${v:-old}.bak" 2>/dev/null
            if cp "$ASK_BUNDLED" "$f" 2>/dev/null || { printf "  ${YELLOW}%s needs admin rights.${NC}\n" "$f"; sudo cp "$ASK_BUNDLED" "$f"; }; then
                printf "  ${GREEN}✓${NC} ASK updated to %s (old file: ~/.ask/ask.lua.%s.bak)\n" "$ASK_BUNDLED_VER" "${v:-old}"
                ASK_CHANGED=true; continue
            fi
            printf "  ${RED}✗ could not update %s${NC}\n" "$f"
        fi
    fi
    if [ "$old" = true ] && [ "$WS_MAJOR" -ge 5 ]; then
        if yes_no "  Remove this ASK so Wireshark 5 starts without the error? [Y/n]: " "Y"; then
            if remove_path "$f"; then
                printf "  ${GREEN}✓${NC} removed %s. Reinstall ASK %s or newer from https://github.com/netwho/ask\n" "$(pretty "$f")" "$ASK_MIN"
                ASK_CHANGED=true
            else
                printf "  ${RED}✗ could not remove %s${NC}\n" "$f"
            fi
        else
            printf "  Kept. Wireshark 5 keeps showing the Lua error until ASK is updated or removed.\n"
        fi
    fi
done
[ "$ASK_CHANGED" = true ] && scan_ours

# =============================================================================
# Main menu
# =============================================================================
PC_FOUND=$(pc_count)
printf "\nWhat would you like to do?\n\n"
printf "  ${GREEN}i${NC}) Install / upgrade PacketCircle for Wireshark %s.%s\n" "$WS_MAJOR" "$WS_MINOR"
[ "$PC_FOUND" -gt 0 ] && printf "  ${RED}u${NC}) Uninstall PacketCircle (all copies, optionally its preferences)\n"
printf "  ${YELLOW}q${NC}) Quit\n\n"
ask "Choice [i]: " "i"
ACTION=$(lc "$REPLY")

uninstall_pc() {
    local i removed=0
    printf "\nPacketCircle files to remove:\n"
    for i in "${!FOUND_PATH[@]}"; do
        [ "${FOUND_PROD[$i]}" = "PacketCircle" ] && [ "${FOUND_KIND[$i]}" = "bin" ] && printf "  %s\n" "$(pretty "${FOUND_PATH[$i]}")"
    done
    if ! yes_no "Remove them? [y/N]: " "N"; then printf "Uninstall cancelled.\n"; return 1; fi
    for i in "${!FOUND_PATH[@]}"; do
        [ "${FOUND_PROD[$i]}" = "PacketCircle" ] && [ "${FOUND_KIND[$i]}" = "bin" ] || continue
        if remove_path "${FOUND_PATH[$i]}"; then removed=$((removed + 1)); else printf "  ${RED}✗ could not remove %s${NC}\n" "${FOUND_PATH[$i]}"; fi
    done
    printf "${GREEN}✓${NC} Removed %d PacketCircle file(s).\n" "$removed"
    if [ -d "$PREFS_DIR" ]; then
        printf "\nSaved preferences: %s\n" "$(pretty "${PREFS_DIR}")"
        printf "  (window layout, thresholds, report configuration, Graph View opt-in)\n"
        if yes_no "Delete the saved preferences too? [y/N]: " "N"; then
            rm -rf "$PREFS_DIR" && printf "${GREEN}✓${NC} Preferences deleted.\n"
        else
            printf "  Preferences kept.\n"
        fi
    fi
    printf "\n${GREEN}PacketCircle uninstalled.${NC} Restart Wireshark if it is running.\n\n"
}

case "$ACTION" in
    u)
        if [ "$PC_FOUND" -eq 0 ]; then printf "\n${YELLOW}PacketCircle is not installed.${NC}\n\n"; exit 0; fi
        uninstall_pc; exit 0 ;;
    q) printf "Bye.\n"; exit 0 ;;
    i) ;;
    *) printf "Invalid choice.\n"; exit 1 ;;
esac

# =============================================================================
# Install
# =============================================================================
INSTALLED_VERSION=""
for i in "${!FOUND_PATH[@]}"; do
    [ "${FOUND_PROD[$i]}" = "PacketCircle" ] || continue
    case "${FOUND_NOTE[$i]}" in *"loaded by your Wireshark"*)
        INSTALLED_VERSION=$(printf "%s" "${FOUND_NOTE[$i]}" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1) ;;
    esac
done

# versions that have a binary for this Wireshark
VERSIONS=()
for v in "$LATEST_VERSION" "$LEGACY_VERSION"; do
    [ -f "$SCRIPT_DIR/v.$v/$SOURCE_BINARY" ] && VERSIONS+=("$v")
done
if [ ${#VERSIONS[@]} -eq 0 ]; then
    printf "\n${RED}This installer has no PacketCircle build for Wireshark %s.%s (%s missing).${NC}\n\n" "$WS_MAJOR" "$WS_MINOR" "$SOURCE_BINARY"
    exit 1
fi
printf "\nSelect the version to install:\n\n"
for idx in "${!VERSIONS[@]}"; do
    v="${VERSIONS[$idx]}"
    label=""
    if [ "$v" = "$LATEST_VERSION" ]; then
        label="latest: Wireshark 5.0, native-style circle view, TCP quality score, compare conversations"
    else
        label="legacy: table view, protocol info dialogs, Wi-Fi mode"
    fi
    [ "$v" = "$INSTALLED_VERSION" ] && label="$label (installed, reinstall)"
    printf "  ${GREEN}%d${NC}) v.%s  %s\n" $((idx + 1)) "$v" "$label"
done
[ "$WS_MAJOR" -ge 5 ] && [ ! -f "$SCRIPT_DIR/v.$LEGACY_VERSION/$SOURCE_BINARY" ] && \
    printf "  ${GRAY}(v.%s has no Wireshark 5 build)${NC}\n" "$LEGACY_VERSION"
printf "\n"; ask "Choice [1]: " "1"
case "$REPLY" in *[!0-9]*|"") printf "Invalid choice.\n"; exit 1 ;; esac
if [ "$REPLY" -lt 1 ] || [ "$REPLY" -gt ${#VERSIONS[@]} ]; then printf "Invalid choice.\n"; exit 1; fi
SELECTED_VERSION="${VERSIONS[$((REPLY - 1))]}"
PLUGIN_FILE="$SCRIPT_DIR/v.$SELECTED_VERSION/$SOURCE_BINARY"
printf "${GREEN}✓${NC} PacketCircle v.%s  (%s, %s)\n" "$SELECTED_VERSION" "$SOURCE_BINARY" "$(ls -lh "$PLUGIN_FILE" | awk '{print $5}')"

# Feature set (latest only)
ENABLE_EXPERIMENTAL=""
if [ "$SELECTED_VERSION" = "$LATEST_VERSION" ]; then
    printf "\nFeature set:\n\n"
    printf "  ${GREEN}1${NC}) ${BOLD}Full${NC} (recommended): Circle view, Table view, Wi-Fi mode, protocol analyses,\n"
    printf "     PDF reports, ntopng/Malcolm integration and the Graph View (beta): topology with\n"
    printf "     8 layouts and TCP Quality / Expert Info / Anomaly / High Risk edge colours\n"
    printf "  ${CYAN}2${NC}) ${BOLD}Without Graph View${NC}: everything above except the Graph View\n"
    ask "Choice [1]: " "1"
    case "$REPLY" in 1) ENABLE_EXPERIMENTAL=true ;; 2) ENABLE_EXPERIMENTAL=false ;; *) printf "Invalid choice.\n"; exit 1 ;; esac
fi

# Qt 6 runtime
if [ "$QT6_OK" = "0" ]; then
    printf "\n${YELLOW}Qt 6 runtime libraries (libQt6Widgets) not found; Wireshark's Qt 6 build needs them.${NC}\n"
    if command -v apt-get >/dev/null 2>&1; then
        yes_no "Install them now with 'sudo apt-get install -y libqt6widgets6'? [Y/n]: " "Y" && sudo apt-get install -y libqt6widgets6
    else
        printf "  Fedora/RHEL: sudo dnf install qt6-qtbase   Arch: sudo pacman -S qt6-base   openSUSE: sudo zypper install libQt6Widgets6\n"
    fi
fi

INSTALL_DIR="$PERSONAL_PLUGIN_DIR"
TARGET="$INSTALL_DIR/$PLUGIN_NAME"

# Other PacketCircle copies this Wireshark would also load (or fail on) — remove them
for i in "${!FOUND_PATH[@]}"; do
    [ "${FOUND_PROD[$i]}" = "PacketCircle" ] && [ "${FOUND_KIND[$i]}" = "bin" ] || continue
    [ "${FOUND_PATH[$i]}" = "$TARGET" ] && continue
    case "${FOUND_NOTE[$i]}" in
        *"loaded by your Wireshark"*|*"wrong folder"*)
            printf "\n${YELLOW}Another copy for this Wireshark:${NC} %s\n  (%s)\n" "$(pretty "${FOUND_PATH[$i]}")" "${FOUND_NOTE[$i]}"
            if yes_no "Remove it so only the new one is loaded? [Y/n]: " "Y"; then
                remove_path "${FOUND_PATH[$i]}" && printf "  ${GREEN}✓${NC} removed\n"
            fi ;;
    esac
done

printf "\n${BLUE}Installing to %s${NC}\n" "$INSTALL_DIR"
mkdir -p "$INSTALL_DIR" && cp "$PLUGIN_FILE" "$TARGET" && chmod 644 "$TARGET"
if [ ! -f "$TARGET" ]; then printf "${RED}Installation failed.${NC}\n"; exit 1; fi

# Graph View ([Beta] EnableGraphView in settings.ini): on with Full, removed with "Without Graph View"
if [ "$ENABLE_EXPERIMENTAL" = true ]; then
    mkdir -p "$PREFS_DIR"
    touch "$SETTINGS_FILE"
    awk 'BEGIN{done=0} /^EnableGraphView=/{next} {print} /^\[Beta\]$/{print "EnableGraphView=true"; done=1}
         END{if(!done){print ""; print "[Beta]"; print "EnableGraphView=true"}}' "$SETTINGS_FILE" > "$SETTINGS_FILE.tmp" \
        && mv "$SETTINGS_FILE.tmp" "$SETTINGS_FILE"
    printf "${CYAN}✓${NC} Graph View (beta) enabled in %s\n" "$(pretty "${SETTINGS_FILE}")"
elif [ "$ENABLE_EXPERIMENTAL" = false ] && [ -f "$SETTINGS_FILE" ] && grep -q '^EnableGraphView=' "$SETTINGS_FILE"; then
    grep -v '^EnableGraphView=' "$SETTINGS_FILE" > "$SETTINGS_FILE.tmp" && mv "$SETTINGS_FILE.tmp" "$SETTINGS_FILE"
    printf "${CYAN}✓${NC} Graph View (beta) opt-in removed\n"
fi

printf "\n${GREEN}╔══════════════════════════════════════════════════╗${NC}\n"
printf "${GREEN}║      Installation successful!                    ║${NC}\n"
printf "${GREEN}╚══════════════════════════════════════════════════╝${NC}\n\n"
printf "  PacketCircle ${CYAN}v.%s${NC} for Wireshark %s.%s (%s plugin)" "$SELECTED_VERSION" "$WS_MAJOR" "$WS_MINOR" "$PLUGIN_TYPE"
[ "$ENABLE_EXPERIMENTAL" = true ] && printf " ${CYAN}[Graph View enabled]${NC}"
printf "\n  %s\n\n" "$TARGET"
printf "  1. Restart Wireshark\n  2. Open a capture\n  3. Tools → PacketCircle\n\n"
printf "  Not in the menu? Help → About Wireshark → Plugins, and:\n  wireshark -o log.level:debug 2>&1 | grep -i packetcircle\n\n"
printf "  Run this script again to uninstall (u) or to change the feature set.\n\n"
