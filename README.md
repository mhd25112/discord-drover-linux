# discord-drover for Linux

A Linux port of [discord-drover](https://github.com/hdrover/discord-drover): run Discord
through an HTTP or SOCKS5 proxy without a system-wide VPN, and tweak Discord's voice
traffic so calls get through networks that block them.
Unofficial: not affiliated with Discord or with the discord-drover author.

It has drover's two modes:

- **Direct mode** is for places like the UAE, where Discord itself works but voice chat
  is blocked. There's no proxy; only the voice tweak runs, and voice calls connect again
  without a VPN.
- **Proxy mode** is for places where Discord is blocked entirely. Discord's chat,
  API, gateway, updates and media go through your HTTP or SOCKS5 proxy, and the voice
  tweak still runs. Voice itself (UDP) goes direct, as in drover.

Requirements: the Flathub Discord (`com.discordapp.Discord`), `gcc` (`sudo apt install gcc`).

## Install

```bash
git clone https://github.com/mhd25112/discord-drover-linux.git
cd discord-drover-linux

./install.sh --direct                                  # Direct mode
./install.sh --proxy http://127.0.0.1:8080             # HTTP proxy
./install.sh --proxy http://login:password@host:3128   # HTTP proxy with a login
./install.sh --proxy socks5://127.0.0.1:1080           # SOCKS5 proxy
```

Then fully quit Discord (tray icon > Quit) and start it again. Run `./uninstall.sh` to undo.
Running `./install.sh` with no options keeps your current settings and creates a Direct-mode
config if there is none yet.

To change modes later, re-run `install.sh` with the new option, or edit `drover.ini`
(same format as drover's on Windows) and restart Discord:

```ini
[drover]
; Proxy can use http or socks5 protocols. Empty = Direct mode.
proxy = http://127.0.0.1:1080
```

Files it installs, all outside the app and the repo, so they survive Discord updates and
deleting the clone:

| Path | What |
|---|---|
| `~/.var/app/com.discordapp.Discord/drover/libdrover.so` | the library |
| `~/.var/app/com.discordapp.Discord/drover/drover.ini` | config. It may hold the proxy password, so it is readable by you only (mode 600) |
| `~/.var/app/com.discordapp.Discord/drover/drover.log` | what it did (never contains the password) |
| `~/.var/app/com.discordapp.Discord/drover/drover-packet.bin` | optional, see below |
| Flatpak override `ZYPAK_LD_PRELOAD`, `DROVER_LOG=1` | loads it (`flatpak override --user --show com.discordapp.Discord`) |

## Check that it works

```bash
cat ~/.var/app/com.discordapp.Discord/drover/drover.log
```

- Voice: each voice connection, and each of Discord's background voice-server latency
  pings, logs `voice IP discovery via sendmsg: sent 0x00 + 0x01, waited 50 ms`.
- Proxy: at start-up it logs `main process: added --proxy-server=…`. With an HTTP proxy
  login it also logs one `added Proxy-Authorization to "CONNECT …"` line per connection.

## What it does (drover's hooks, mapped to Linux)

| drover on Windows | This port |
|---|---|
| Loaded as a fake `version.dll` next to `Discord.exe` | `LD_PRELOAD` library. Flathub Discord starts through zypak, which clears `LD_PRELOAD`, so the installer uses zypak's own `ZYPAK_LD_PRELOAD`. |
| `CreateProcessW` hook: copies itself into new Discord folders | `exec*` hooks: when Discord re-launches its own binary (renderer, GPU, utility processes), the library adds itself back to `LD_PRELOAD`. They chain to zypak's own `execvp` override. Nothing has to be copied after updates. |
| `WSASendTo` hook: before a new UDP socket's first 74-byte datagram (voice IP discovery), send `drover-packet.bin` (if present), `0x00`, `0x01`, wait 50 ms | Same, on `sendto`/`sendmsg`/`send`/`write`. |
| `GetCommandLineW` hook: adds `--proxy-server=` | `__libc_start_main` hook: adds `--proxy-server=<protocol>://host:port` to the main Discord process's arguments. |
| `GetEnvironmentVariableW` hook: `http_proxy`/`https_proxy` | Sets `http_proxy`/`https_proxy` in every Discord process, for code that reads them instead (Discord's fallback network code does). |
| `WSASend` hook: HTTP proxy login | Same trick. Chromium can't take proxy credentials on the command line, so in each request to the proxy the `User-Agent` header is overwritten in place with `Proxy-Authorization` plus a filler header of the same length. It only touches proxy-form requests (`CONNECT …`, `GET http://…`) sent to the proxy's address. |
| `send`/`recv` hooks: SOCKS5 proxy, an HTTP `CONNECT` becomes a SOCKS5 handshake, and the reply becomes `HTTP/1.1 200` | Same. Unlike drover, it reads the whole SOCKS5 reply and hands the HTTP answer out across reads of any size, so clients that read it byte by byte (like curl) work too. A SOCKS5 failure becomes `HTTP/1.1 502`. |
| GUI installer `drover.exe` | `install.sh` / `uninstall.sh` |

Limits, the same as drover's:

- No login for SOCKS5 proxies (Chromium doesn't support one).
- The HTTP proxy login only fits into requests with a long enough `User-Agent`. Discord's
  always is.
- The proxy password is stored in plain text in `drover.ini` (mode 600) and passed to Discord
  in `http_proxy`.

## Optional `drover-packet.bin`

If `~/.var/app/com.discordapp.Discord/drover/drover-packet.bin` exists, its contents are
sent at the start of each new outgoing voice connection, before the built-in `0x00`/`0x01`.
It is re-read for every new connection, so you can swap it without restarting Discord.

## Settings

Environment variables, set with `flatpak override --user --env=NAME=value com.discordapp.Discord`:

| Variable | Default | Meaning |
|---|---|---|
| `DROVER_LOG` | `1` (set by install.sh) | `0` off, `1` log what it does, `2` also log first UDP packets left alone |
| `DROVER_INI` | `drover.ini` next to the library | config path |
| `DROVER_PACKET` | `drover-packet.bin` next to the library | extra voice packet path |
| `DROVER_LOG_FILE` | `drover.log` next to the library | log path |

## Other Discord builds

- Discord Canary/PTB from Flathub: pass the app ID, for example
  `./install.sh --direct com.discordapp.DiscordCanary`.
- deb / tar.gz Discord: build the library
  (`gcc -O2 -fPIC -shared -fvisibility=hidden -o libdrover.so drover.c`), put `drover.ini`
  next to it, and start Discord with `LD_PRELOAD=/path/to/libdrover.so discord`.

## Tested

On Flathub Discord 1.0.168:

- Direct mode: voice calls connect on a network that blocks them otherwise.
- Proxy mode, against local test proxies (an HTTP proxy that requires a login, and a SOCKS5
  proxy): Discord's connections to `discord.com` and `cdn.discordapp.com` went through the
  proxy, with the login added to every request to the HTTP proxy. The CONNECT-to-SOCKS5
  translation and the login were also checked with curl.

## License

MIT, see [LICENSE](LICENSE). The behaviour is modelled on
[hdrover/discord-drover](https://github.com/hdrover/discord-drover); no code was copied from it.
