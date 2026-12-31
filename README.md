# AmiWG: a WireGuard® VPN client for AmigaOS 3.x

AmiWG connects an Amiga to a WireGuard VPN server. It reads the same
`.conf` file a server hands out for a phone or laptop.

- **wg.device**: a SANA-II point-to-point network driver whose "wire" is
  the encrypted tunnel. It is built into the AmiWG program, so there is
  nothing to install in DEVS:.
- **AmiWG**: one program, a window when started from Workbench and a
  command in the Shell. It brings tunnels up and down; with Roadshow or
  AmiNetXDuo it adds the interface, routes and name servers by itself.

Requirements: AmigaOS 3.x, a 68020 or better (68040/68060 recommended), and
a TCP/IP stack. Automatic setup needs Roadshow or
[AmiNetXDuo](https://github.com/tinic/AmiNetXDuo); wg.device itself works with
any SANA-II stack. AmiSSL 5.1+ is used for the data packets when installed.

**Download:** `AmiWG-PROTO.lha`, under **Releases** on the
[project page](https://github.com/ChuckyGang/AmiWG),
built automatically from the newest commit. Prototype: tested on an A1200
with a 68060 (Warp 1260) and Roadshow 1.15, against the Linux kernel's
WireGuard, including a full tunnel with DNS. About 400-470 KB/s through
the tunnel on a 100 MHz 68060 (the CPU is the limit).

## The window

Double-click the AmiWG icon. The window lists your tunnels: the `.conf`
files in `ENVARC:AmiWG/Tunnels` (another drawer with the `TUNNELS` tooltype).

- **Connect / Disconnect**, or double-click a tunnel. The status on the right
  (handshake, endpoint, traffic, crypto) updates every second.
- **New...** makes a key pair and a tunnel file to fill in; the public key
  (for the server) is copied to the clipboard and the file opens in the
  editor (`EDITOR` variable, otherwise `C:Ed`).
- **Import...** copies a `.conf` from the server into the tunnels drawer.
- **Copy key** puts the selected tunnel's public key in the clipboard.
- Tunnels stay up when the window is closed; they live in wg.device and
  the TCP/IP stack, not in the program.

Tooltypes of the AmiWG icon (remove the brackets to switch one on):

| Tooltype | |
|---|---|
| `TUNNELS=<drawer>` | where the `.conf` files are |
| `CONFIG=<file>` | connect this tunnel when AmiWG starts |
| `NOWINDOW` | with `CONFIG`: connect and quit, no window |
| `DONOTWAIT` | needed in `WBStartup` (Workbench does not wait for AmiWG) |
| `DEBUG`, `NOAMISSL` | as the Shell switches |

**Connect at boot:** put AmiWG (with its icon) in `SYS:WBStartup` and switch
on `CONFIG=...`, `NOWINDOW` and `DONOTWAIT`. Problems show in a requester.

A `.conf` file with an icon whose default tool is AmiWG connects that
tunnel when double-clicked.

## Shell usage

```
AmiWG UP Work:VPN/home.conf     ; connect (UP is the default with a file)
AmiWG STATUS                    ; handshake, endpoint, traffic
AmiWG DOWN                      ; disconnect, remove routes and DNS
AmiWG GENKEY                    ; new key pair
AmiWG PUBKEY=<private key>      ; public key for a private key
AmiWG SELFTEST                  ; crypto + protocol self-test
AmiWG BENCH                     ; crypto speed on this machine
```

`UP` options: `INTERFACE=wg0`, `UNIT=0` (several tunnels use different
units and interface names), `NOROUTES`, `NODNS`, `WAIT=10` (seconds to wait
for the first handshake, 0 = do not wait), `DEBUG` (log to the serial port),
`NOAMISSL` (see below).

## AmiSSL

If AmiSSL 5.1 or newer is installed, wg.device lets it encrypt and decrypt
the data packets (ChaCha20-Poly1305); otherwise it uses its own 68k code.
Before it is used, AmiSSL's output is checked against the built-in code.
`AmiWG STATUS` shows which one is in use; `AmiWG BENCH` measures both.

## The configuration file

The standard format; Linux-only settings (PostUp, Table, ...) are ignored.

```
[Interface]
PrivateKey = <Amiga private key>
Address = 10.8.0.2/24
DNS = 10.8.0.1
MTU = 1420                 # optional
ListenPort = 51820         # optional, default: any free port

[Peer]
PublicKey = <server public key>
PresharedKey = <optional>
Endpoint = vpn.example.com:51820
AllowedIPs = 10.8.0.0/24   # or 0.0.0.0/0 to send everything through the tunnel
PersistentKeepalive = 25   # optional, keeps NAT mappings alive
```

Limits: one `[Peer]`, IPv4 only (IPv6 entries are skipped), endpoint by name
or IPv4 address. The endpoint name is looked up once, at `UP`.

## What UP does with Roadshow or AmiNetXDuo

1. Loads wg.device (if it isn't in memory yet) and hands it the configuration.
2. Adds the interface (`wg0`) as point-to-point, with `Address` from the file.
3. For each `AllowedIPs` entry it adds a route through the tunnel. For
   `0.0.0.0/0` it adds `0.0.0.0/1` and `128.0.0.0/1` rather than replacing
   your default route. If the server is not on your local network, its
   address keeps a host route through your normal gateway.
   AmiNetXDuo holds four routes at the same time; `UP` says so when the
   table is full.
4. Adds the `DNS` servers.
5. Writes everything it changed to `ENV:AmiWG/wg0.state`. `DOWN` undoes it.

## Server side

Any WireGuard server works. On Linux, for example:

```
# /etc/wireguard/wg0.conf on the server
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = <server private key>

[Peer]  # the Amiga
PublicKey = <Amiga public key, from AmiWG GENKEY>
AllowedIPs = 10.8.0.2/32
```

## Notes

- The handshake's timestamp must grow from one connection to the next.
  Amiga clocks are often wrong, so AmiWG keeps a mark in
  `ENVARC:AmiWG/tai64n.mark` and never goes below it. If the server ignores
  every handshake, the key was probably used on another device whose clock
  was ahead: give the Amiga its own key pair (one key per device).
- Random numbers come from timer and beam-position jitter, packet timing and
  a seed kept in `ENVARC:AmiWG/random.seed` between runs.
- The Amiga starts the connection, so an `Endpoint` is required.

## Translations

All texts (Shell and window) are in `catalogs/AmiWG.cd`; see
`catalogs/README.txt` for making `LOCALE:Catalogs/<language>/AmiWG.catalog`.

## Testing against a Linux box

- `test/realserver.py test/amiga/server.conf`: the Linux kernel's WireGuard
  in a private network namespace, no root needed. Behind the tunnel
  (10.8.0.1) it answers ping and has speed-test ports (TCP 5001 sink,
  5002 source, 8080 HTTP).
- `sudo bash test/fullserver.sh up|down`: a full-tunnel server with
  forwarding and NAT, to test `AllowedIPs = 0.0.0.0/0` and DNS.

## Building

Bartman's m68k-amiga-elf toolchain (VS Code amiga-debug extension):

```
make            # out/AmiWG (wg.device inside) and out/wg.device
make test       # Linux: self-test, crypto vectors, and interop with the
                # Linux kernel's WireGuard in a network namespace (no root)
```

The protocol and crypto core (`src/core`) is plain C shared by both builds.
The crypto is written for 68k: X25519 uses 16x16-bit multiplies, so it never
needs the 64-bit `mulu.l` that the 68060 traps.

"WireGuard" is a registered trademark of Jason A. Donenfeld. AmiWG is an
independent implementation of the protocol.

## License

MIT, see [LICENSE](LICENSE).
