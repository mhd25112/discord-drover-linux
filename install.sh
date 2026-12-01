#!/usr/bin/env bash
# Install libdrover.so (discord-drover "Direct mode" for Linux) into Flathub Discord.
# Usage: ./install.sh [com.discordapp.Discord | com.discordapp.DiscordCanary | ...]
set -euo pipefail

APP="${1:-com.discordapp.Discord}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="$HOME/.var/app/$APP/drover"   # visible inside the Flatpak sandbox at the same path

flatpak info "$APP" >/dev/null 2>&1 || { echo "Flatpak app $APP is not installed." >&2; exit 1; }
command -v gcc >/dev/null || { echo "gcc is needed: sudo apt install gcc" >&2; exit 1; }

mkdir -p "$DEST"
# Build to a temp file and rename, so a running Discord never sees a half-written library.
tmp="$(mktemp "$DEST/.libdrover.XXXXXX.so")"
gcc -O2 -fPIC -shared -Wall -Wextra -fvisibility=hidden -o "$tmp" "$HERE/drover.c"
chmod 755 "$tmp"
mv -f "$tmp" "$DEST/libdrover.so"

# The Flatpak starts Discord through zypak, which replaces LD_PRELOAD; ZYPAK_LD_PRELOAD is zypak's
# own way to add a library. libdrover then carries itself into Discord's child processes (the
# renderer runs voice). The override survives Discord and Flatpak updates.
# DROVER_LOG=1 writes one line to $DEST/drover.log each time a voice connection is tweaked.
flatpak override --user --env=ZYPAK_LD_PRELOAD="$DEST/libdrover.so" --env=DROVER_LOG=1 "$APP"

echo "Installed: $DEST/libdrover.so"
echo "Optional extra packet: put it at $DEST/drover-packet.bin"
if pgrep -f "^/app/discord/Discord" >/dev/null 2>&1; then
    echo "Discord is running: quit it fully (tray icon > Quit, or: flatpak kill $APP) and start it again."
fi
