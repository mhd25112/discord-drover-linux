# discord-drover for Linux (Direct mode)

A Linux port of the "Direct mode" of [discord-drover](https://github.com/hdrover/discord-drover):
no proxy, only the UDP tweak that gets Discord voice past networks that block it.
Unofficial: not affiliated with Discord or with the discord-drover author.

**When to use it.** This is drover's *Direct mode*, for places like the UAE where Discord
itself works but voice chat is blocked. It gets voice calls connecting again without a
proxy or VPN. drover's proxy mode, for places where Discord is blocked entirely, is not
part of this port.

Requirements: the Flathub Discord (`com.discordapp.Discord`), `gcc` (`sudo apt install gcc`).

**What it does.** When Discord opens a new UDP socket and its first datagram is 74 bytes
(Discord's voice IP-discovery packet), the library first sends the optional
`drover-packet.bin`, then a 1-byte `0x00`, then a 1-byte `0x01`, waits 50 ms, then lets the
real packet go. Nothing else is touched: no TCP, no later packets, no other sizes.
This matches drover's `WSASendTo` hook.

**How it gets in.** On Windows, drover is loaded as a fake `version.dll`. Here it is an
`LD_PRELOAD` library. Flathub Discord starts through zypak, which clears `LD_PRELOAD`, so
the installer sets `ZYPAK_LD_PRELOAD` (zypak's own hook for this) with `flatpak override`.
When Discord re-launches its own binary (the renderer that runs voice, GPU, utilities),
the library adds itself back to `LD_PRELOAD`. This is the counterpart of drover's
`CreateProcessW` hook.

## Files

| File | Purpose |
|---|---|
| `drover.c` | the library source |
| `install.sh` | builds `libdrover.so` into `~/.var/app/com.discordapp.Discord/drover/` and sets the Flatpak override |
| `uninstall.sh` | removes the override and the library |

Installed state (outside the repo folder, so it keeps working if you delete the clone):

- `~/.var/app/com.discordapp.Discord/drover/libdrover.so`
- Flatpak override: `ZYPAK_LD_PRELOAD=…/libdrover.so`, `DROVER_LOG=1`
  (check with `flatpak override --user --show com.discordapp.Discord`)

## Use

```bash
./install.sh          # then fully quit Discord (tray > Quit) and start it again
./uninstall.sh        # undo
```

Check that it's working:

```bash
cat ~/.var/app/com.discordapp.Discord/drover/drover.log
```

Each voice connection, and each of Discord's background voice-server latency pings, adds a
line like `voice IP discovery via sendmsg: sent 0x00 + 0x01, waited 50 ms`.

Optional extra packet: put it at
`~/.var/app/com.discordapp.Discord/drover/drover-packet.bin`. It is re-read for every new
connection, so you can swap it without restarting Discord.

Logging: `DROVER_LOG=0` turns it off and `2` also logs first UDP packets that were left
alone. To change it:
`flatpak override --user --env=DROVER_LOG=0 com.discordapp.Discord`.

## Non-Flatpak Discord (deb / tar.gz)

Build it (`gcc -O2 -fPIC -shared -fvisibility=hidden -o libdrover.so drover.c`) and
start Discord with `LD_PRELOAD=/path/to/libdrover.so discord`.

## Re-run install.sh after

- moving the library or editing `drover.c`. It is safe while Discord is running: the new
  file is swapped in atomically, and Discord picks it up on its next start.
- Flatpak/Discord updates don't need anything: the override and the library live outside
  the app.

## License

MIT, see [LICENSE](LICENSE). The behaviour is modelled on
[hdrover/discord-drover](https://github.com/hdrover/discord-drover); no code was copied from it.
