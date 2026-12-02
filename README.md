# gost-rdp: work PC over RDP from Arch Linux

> [!NOTE]
>
> | [![AI:X EXECUTE](https://img.shields.io/badge/AI-EXECUTE-grey?style=flat&logoSize=auto&labelColor=13171f)](https://0rwx.com) | AI:X I have used an LLM for implementing and testing the code. I don't understand the implementation myself. I use and rely on this in my daily work. |
> | ----------------------- | ------------------------------------------------------------------------------------------------ |

Native Linux RDP to your work PC through an RD Gateway that uses GOST TLS and GOST client certificates.
You don't need a Windows VM, or CryptoPro CSP on Linux.

## What this is

It's FreeRDP 3.34.1 with a patch, installed under `/opt/gost-rdp` (the system `freerdp`
package is left alone). The patch adds:

- **GOST TLS to the gateway.** Such gateways may only speak `GOST2012-KUZNYECHIK-KUZNYECHIKOMAC`;
  this uses OpenSSL 3 (Arch's `openssl-3` package) with
  [gost-engine](https://github.com/gost-engine/engine), built into the package. OpenSSL 4 can't
  be used: it removed engines, and gost-engine's provider can't do the TLS 1.2 key exchange.
- **RD Gateway smart card authentication** (`RDG-Auth-Scheme: SMARTCARD`, which mstsc uses).
  After the WebSocket upgrade there is a second TLS handshake inside the gateway protocol,
  where you present your GOST client certificate. It's followed by a channel-binding token
  (`{RDG-Connection-Id}:b48ab399-022e-47b7-9492-7765d9699199`, a constant from mstscax.dll).
  Upstream FreeRDP doesn't implement this.
- **Channel bindings for GOST server certificates.**

The gateway only checks your certificate. The work PC then logs you in with NLA using your
domain password (NTLM), so you go straight to your desktop.

The package installs:

| Path | What |
|---|---|
| `/usr/bin/gost-rdp` | the launcher you run |
| `/usr/bin/gost-rdp-setup` | the profile wizard, run as `gost-rdp setup` |
| `/usr/bin/gost-rdp-import-pfx` | turns a CryptoPro PFX into the key files the launcher uses |
| `/opt/gost-rdp/bin/xfreerdp`, `sdl-freerdp` | patched FreeRDP clients |
| `/opt/gost-rdp/bin/gost-pfx2pem` | PFX decoder used by `gost-rdp-import-pfx` |
| `/opt/gost-rdp/lib/gost/` | gost-engine (`gost.so`, `gostprov.so`) |
| `/opt/gost-rdp/share/config.example` | annotated config |

## 1. Build and install

```sh
sudo pacman -S --needed base-devel git
git clone https://github.com/danya02/gost-rdp.git
cd gost-rdp
makepkg -si
```

`makepkg` downloads FreeRDP and gost-engine from GitHub, builds them (a few minutes), and
installs the package. `-s` installs missing dependencies with pacman.

## 2. Export your certificate and key from Windows

Do this on the Windows machine where mstsc already works with your certificate
(it needs CryptoPro CSP):

1. Run `certmgr.msc` and go to *Personal → Certificates*. Find your certificate: issued to
   you, *Smart Card Logon* in its purposes.
2. Choose *All Tasks → Export…*, then **Yes, export the private key**, the PFX format, and
   a password.
   - If "export the private key" is greyed out, the key container isn't exportable. Ask IT.
   - CryptoPro may ask for the container's password or PIN.
3. Copy the `.pfx` file to the Linux machine.

## 3. Set up the profile

The package contains no gateway address or CA. Get these from your IT department:

- the gateway's host name
- the gateway's CA certificate file (PEM or DER), and its SHA-256 fingerprint by some other way
  than the file itself

```sh
gost-rdp setup
```

It asks for the gateway, the CA file, your PFX, the work PC's name (as in mstsc), the domain and
your login. Everything can also be given as options, see `gost-rdp setup --help`:

```sh
gost-rdp setup --gateway gateway.example.com --ca vpn-ca.cer --ca-sha256 AB:CD:... \
  --pfx ~/Downloads/mycert.pfx
rm ~/Downloads/mycert.pfx
```

Without `--ca-sha256` it shows the CA's fingerprint and asks whether to trust it. Check it:
whoever holds that CA's key can impersonate the gateway.

The files end up in `~/.config/gost-rdp/`: `config`, `certs/` (CAs), `client.crt`, `client.key`.
Run `gost-rdp setup` again to change something; it keeps your other settings and leaves the
previous config as `config.bak`.

> The key is stored **without a passphrase** (file mode 600). Only do this on a machine with
> full-disk encryption, and treat `client.key` like the token itself.

## 4. More settings (optional)

Edit `~/.config/gost-rdp/config`; `/opt/gost-rdp/share/config.example` describes every setting.

## 5. Store the domain password (optional)

`gost-rdp setup` offers this. Without it, `gost-rdp` asks for your password each time. With it, the password comes from
your desktop's keyring (Secret Service):

```sh
secret-tool store --label='RDP EXAMPLE\ivanov' rdp-user 'EXAMPLE\ivanov'
```

`secret-tool` is in the `libsecret` package. Which keyring answers depends on your desktop:

- **GNOME:** gnome-keyring, nothing to do.
- **KDE Plasma:** KWallet, nothing to do.
- **Hyprland, Sway and other non-Plasma sessions with KWallet 6:** `secret-tool` fails with
  *"The name is not activatable"*. Let D-Bus start KWallet's Secret Service on demand:
  ```sh
  mkdir -p ~/.local/share/dbus-1/services
  printf '[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/usr/bin/ksecretd\n' \
    > ~/.local/share/dbus-1/services/org.freedesktop.secrets.service
  ```
- **No keyring at all:** install `gnome-keyring` (works outside GNOME too) or KeePassXC with
  Secret Service integration enabled.

## 6. First connection

```sh
gost-rdp
```

The work PC has a self-signed RDP certificate, so on the first connection xfreerdp shows it
and asks `Do you trust the above certificate? (Y/T/N)`.

- Answer `Y` to remember it in `~/.config/freerdp/server/known_hosts2`.
- Or pin it: copy the `Thumbprint` into the config as
  `HOST_FINGERPRINT=sha256:<thumbprint>`. Then the connection is refused, without asking, if
  the certificate ever changes.

You should land on your desktop as `DOMAIN\<you>`.

## Daily use

```sh
gost-rdp                       # connect
gost-rdp /f                    # extra xfreerdp options are passed through
```

Always on: resizing the window resizes the remote desktop (`/dynamic-resolution`), sound
plays locally (`/sound`), dropped connections reconnect (`/auto-reconnect`), and the clipboard
is shared.

For options you want on every connection, set `EXTRA_ARGS` in the config, for example
`EXTRA_ARGS=(/microphone "/drive:Downloads,$HOME/Downloads")`. Useful ones:

| Option | Effect |
|---|---|
| `/microphone` | send your microphone to the PC |
| `/drive:name,/path` | share a folder (shows up in Explorer as *name on <laptop>*) |
| `/printer` | share the default CUPS printer |
| `/f`, `/multimon` | fullscreen, all monitors |
| `/scale-desktop:150` | HiDPI scaling inside the session |

`CLIENT=sdl-freerdp` in the config switches to the SDL3 client (native Wayland). The
xfreerdp default runs through XWayland.

For network quality, open `perfmon` in the session and add *RemoteFX Network → Current TCP
RTT* and *RemoteFX Graphics → Output Frames/Second*.

## Updating and removing

- **Arch updates:** the package records the versions of the ffmpeg, ICU and OpenSSL 3 libraries
  it was built against. If an upgrade would break it, `pacman -Syu` stops with
  *"breaks dependency 'libavcodec.so=…' required by gost-rdp"*. Then run
  `sudo pacman -R gost-rdp && sudo pacman -Syu`, and `makepkg -Csi` in this directory. Your
  config and keys in `~/.config/gost-rdp/` are not touched.
- **`error while loading shared libraries` anyway:** a library without a recorded version
  changed. Run `makepkg -Csfi` in this directory.
- **Certificate renewal:** export a new PFX and run `gost-rdp setup --pfx FILE`. The old files
  stay as `client.crt.old` and `client.key.old`; delete them when the new ones work.
- **Upgrading from 0.1.0:** the gateway and CA are no longer built in. Run
  `gost-rdp setup --gateway HOST --ca FILE` once.
- **Removing:** `sudo pacman -R gost-rdp`, then delete `~/.config/gost-rdp/`.

## Troubleshooting

Debug log for the gateway:
`WLOG_FILTER='com.freerdp.core.gateway.rdg:DEBUG' gost-rdp`

| Symptom | Cause |
|---|---|
| `EXTAUTH_SC failed with error 0x80070005` | the gateway rejected your certificate: wrong or expired certificate, or your account isn't allowed through the gateway |
| `E_PROXY_INTERNALERROR` right after "Channel response received" | the PC got a TLS 1.3 ClientHello; gost-rdp forces TLS 1.2, so check that no extra `/tls:` option overrides it |
| TLS handshake errors with the gateway | gost-engine not loaded: run `gost-rdp` itself, not `/opt/gost-rdp/bin/xfreerdp` directly (the launcher sets `OPENSSL_CONF`) |
| connection hangs before the gateway answers | an `HTTP(S)_PROXY` is in the way; gost-rdp unsets these on purpose, so check VPN or firewall |
| `secret-tool: The name is not activatable` | no Secret Service running, see step 5 |
| login screen instead of the desktop | wrong password or `USER_NAME`/`DOMAIN` in the config |

## More

- [docs/protocol.md](docs/protocol.md): the RD Gateway smart card authentication, as implemented
  by the FreeRDP patch
- [docs/openssl4-migration.md](docs/openssl4-migration.md): why this needs OpenSSL 3

Licensed under Apache-2.0, like FreeRDP. A personal project, not an official product of CryptoPro,
Microsoft or FreeRDP.
