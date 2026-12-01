#!/usr/bin/env bash
# Remove libdrover.so from Flathub Discord.
set -euo pipefail

APP="${1:-com.discordapp.Discord}"
DEST="$HOME/.var/app/$APP/drover"

# If our two variables are the only override, clear it completely; otherwise remove just ours.
others="$(flatpak override --user --show "$APP" | grep -v -E '^\[Environment\]$|^ZYPAK_LD_PRELOAD=|^DROVER_LOG=|^\s*$' || true)"
if [ -z "$others" ]; then
    flatpak override --user --reset "$APP"
else
    flatpak override --user --unset-env=ZYPAK_LD_PRELOAD --unset-env=DROVER_LOG "$APP"
fi
rm -f "$DEST/libdrover.so" "$DEST/drover.log" "$DEST/drover.ini"
rmdir "$DEST" 2>/dev/null || echo "Left $DEST in place (it still has other files, e.g. drover-packet.bin)."

echo "Uninstalled. Restart Discord for it to take effect."
