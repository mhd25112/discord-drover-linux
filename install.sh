#!/usr/bin/env bash
# Install libdrover.so (discord-drover for Linux) into Flathub Discord.
#   ./install.sh                  keep the current drover.ini (Direct mode if there is none yet)
#   ./install.sh --direct         Direct mode: voice tweak only, no proxy
#   ./install.sh --proxy URL      proxy mode: http://host:port, http://login:password@host:port or socks5://host:port
# Add an app ID to target another Discord Flatpak, e.g. com.discordapp.DiscordCanary
set -euo pipefail

APP=com.discordapp.Discord
SET_PROXY=no
PROXY=
while [ $# -gt 0 ]; do
    case "$1" in
        --direct) SET_PROXY=yes; PROXY=; shift ;;
        --proxy) [ $# -ge 2 ] || { echo "--proxy needs a URL" >&2; exit 1; }; SET_PROXY=yes; PROXY="$2"; shift 2 ;;
        --proxy=*) SET_PROXY=yes; PROXY="${1#--proxy=}"; shift ;;
        -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
        -*) echo "Unknown option: $1 (see --help)" >&2; exit 1 ;;
        *) APP="$1"; shift ;;
    esac
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="$HOME/.var/app/$APP/drover"   # visible inside the Flatpak sandbox at the same path
INI="$DEST/drover.ini"

flatpak info "$APP" >/dev/null 2>&1 || { echo "Flatpak app $APP is not installed." >&2; exit 1; }
command -v gcc >/dev/null || { echo "gcc is needed: sudo apt install gcc" >&2; exit 1; }

mkdir -p "$DEST"
# Build to a temp file and rename, so a running Discord never sees a half-written library.
tmp="$(mktemp "$DEST/.libdrover.XXXXXX.so")"
gcc -O2 -fPIC -shared -Wall -Wextra -fvisibility=hidden -o "$tmp" "$HERE/drover.c"
chmod 755 "$tmp"
mv -f "$tmp" "$DEST/libdrover.so"

# drover.ini may hold a proxy password: readable by you only.
if [ "$SET_PROXY" = yes ] || [ ! -e "$INI" ]; then
    (umask 077; printf '[drover]\n; Proxy for Discord: http://host:port, http://login:password@host:port or socks5://host:port\n; Empty = Direct mode (voice tweak only, no proxy). Restart Discord after changing it.\nproxy = %s\n' "$PROXY" > "$INI")
fi
chmod 600 "$INI"

# The Flatpak starts Discord through zypak, which replaces LD_PRELOAD; ZYPAK_LD_PRELOAD is zypak's
# own way to add a library. libdrover then carries itself into Discord's child processes.
# The override survives Discord and Flatpak updates.
# DROVER_LOG=1 writes a line to $DEST/drover.log for each thing it does (never the password).
flatpak override --user --env=ZYPAK_LD_PRELOAD="$DEST/libdrover.so" --env=DROVER_LOG=1 "$APP"

proxy_line="$(sed -nE 's/^[[:space:]]*proxy[[:space:]]*=[[:space:]]*//p' "$INI" | tail -1)"
if [ -n "$proxy_line" ]; then
    echo "Installed in proxy mode: $(printf '%s' "$proxy_line" | sed -E 's#(//[^:/@]+:)[^@]*@#\1****@#')"
else
    echo "Installed in Direct mode (voice tweak only, no proxy)."
fi
echo "Library: $DEST/libdrover.so   Config: $INI"
echo "Optional extra voice packet: $DEST/drover-packet.bin"
if pgrep -f "^/app/discord/Discord" >/dev/null 2>&1; then
    echo "Discord is running: quit it fully (tray icon > Quit, or: flatpak kill $APP) and start it again."
fi
