# gost-rdp: work PC over RDP from Arch Linux

> [!NOTE]
>
> | [![AI:X EXECUTE](https://img.shields.io/badge/AI-EXECUTE-grey?style=flat&logoSize=auto&labelColor=13171f)](https://0rwx.com) | AI:X I have used an LLM for implementing and testing the code. I don't understand the implementation myself. I use and rely on this in my daily work. |
> | ----------------------- | ------------------------------------------------------------------------------------------------ |

Native Linux RDP to your work PC through an RD Gateway that uses GOST TLS and GOST client certificates.
You don't need a Windows VM, or CryptoPro CSP on Linux.

## What this is

It's FreeRDP 3.34.1 with patches, installed under `/opt/gost-rdp` (the system `freerdp`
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
- **A resizable sdl-freerdp window from the start**, so tiling window managers (Hyprland, Sway)
  tile it instead of floating it at a fixed size.
- **No sdl-freerdp error dialog for a rejected password** when gost-rdp asks for it again
  anyway (it sets `FREERDP_LAUNCHER_RETRIES_LOGON`), so its prompt follows without a click.

The gateway only checks your certificate. The work PC then logs you in with NLA using your
domain password (NTLM), so you go straight to your desktop.

The certificate and key come either from files (exported from Windows as a PFX) or straight
from a **Rutoken S**: the launcher reads the CryptoPro key container off the token, decrypts it
in memory after you enter the PIN, and hands it to FreeRDP through anonymous memory files. The
key never touches the disk, and the token can stay in your pocket between connections.

The package installs:

| Path | What |
|---|---|
| `/usr/bin/gost-rdp` | the launcher and setup wizard (source in `launcher/`) |
| `/usr/bin/gost-rdp-import-pfx` | turns a CryptoPro PFX into the key files the launcher uses |
| `/opt/gost-rdp/bin/xfreerdp`, `sdl-freerdp` | patched FreeRDP clients |
| `/opt/gost-rdp/bin/gost-pfx2pem` | PFX decoder used by `gost-rdp-import-pfx` |
| `/opt/gost-rdp/lib/gost/` | gost-engine (`gost.so`, `gostprov.so`) |

## 1. Build and install

```sh
sudo pacman -S --needed base-devel git
git clone https://github.com/danya02/gost-rdp.git
cd gost-rdp
makepkg -si
```

`makepkg` downloads FreeRDP and gost-engine from GitHub, builds them and the launcher (a few
minutes), and installs the package. `-s` installs missing dependencies with pacman.

## 2. Your certificate

Either keep it on a Rutoken S (2a), or export it from Windows into files (2b).

### 2a. On a Rutoken S

This is the token you get at the signing desk, with the key in a CryptoPro container. Only
the **Rutoken S** is supported (not Rutoken ЭЦП / ECP, whose keys can't leave the chip), and only
GOST R 34.10-2012 256-bit keys.

1. Install Aktiv's driver, `ifd-rutokens`, from the AUR. Its PKGBUILD currently has an empty
   `groups=('')` line that makepkg rejects (*"groups does not allow empty values"*), so remove
   that line before building:
   ```sh
   git clone https://aur.archlinux.org/ifd-rutokens.git
   cd ifd-rutokens
   sed -i "/^groups=('')/d" PKGBUILD
   makepkg -si
   ```
   (With yay: `yay -S --editmenu ifd-rutokens` and delete the line in the editor.)
2. Enable the smart card service and restart it, so it picks up the driver:
   ```sh
   sudo systemctl enable --now pcscd.socket
   sudo systemctl restart pcscd.service
   ```
3. Unplug the token and plug it back in.

`gost-rdp tokens` should now list your certificate. The PIN is asked for on every connection;
a container with its own password (unusual for tokens from a signing desk) asks for that too.

### 2b. Exported from Windows

Do this on the Windows machine where mstsc already works with your certificate
(it needs CryptoPro CSP):

1. Run `certmgr.msc` and go to *Personal → Certificates*. Find your certificate: issued to
   you, *Smart Card Logon* in its purposes.
2. Choose *All Tasks → Export…*, then **Yes, export the private key**, the PFX format, and
   a password.
   - If "export the private key" is greyed out, the key container isn't exportable. Ask IT.
   - CryptoPro may ask for the container's password or PIN.
3. Copy the `.pfx` file to the Linux machine.

## 3. Set up

The package contains no gateway address or CA. Get these from your IT department:

- the gateway's host name
- the gateway's CA certificate file (PEM or DER), and its SHA-256 fingerprint by some other way
  than the file itself

Then run `gost-rdp` in a terminal. The first time, it asks:

- **which certificate:** one found on a plugged-in Rutoken S, a PFX file to import, or PEM files
- **the gateway** and **its CA file**: it shows the CA's fingerprint and asks whether to trust
  it. Check it: whoever holds that CA's key can impersonate the gateway.
- **your Windows login and domain:** the defaults come from the certificate
- **the work PC**, as in mstsc
- **a profile name**, and whether to save your Windows password in the keyring (step 5), or
  else who should ask for it on each connection

Then it connects. Everything can also be given as options, see `gost-rdp setup --help`:

```sh
gost-rdp setup --gateway gateway.example.com --ca vpn-ca.cer --ca-sha256 AB:CD:... \
  --pfx ~/Downloads/mycert.pfx --host ivanov-pc --user ivanov --domain EXAMPLE
rm ~/Downloads/mycert.pfx
```

Everything is in `~/.config/gost-rdp/`: `profiles/NAME.toml`, `certs/` (trusted CAs) and
`keys/` (keys imported from PFX files). `gost-rdp setup` changes your profile (Enter keeps
the current answers); `gost-rdp setup --profile NAME` changes or adds the profile NAME.

> An imported key is stored **without a passphrase** (file mode 600). Only do this on a machine
> with full-disk encryption, and treat `client.key` like the token itself. Keys on a Rutoken S
> stay on the token.

## 4. More settings (optional)

Edit the profile in `~/.config/gost-rdp/profiles/`:

```toml
gateway = "gateway.example.com"
host = "ivanov-pc"
user = "ivanov"
domain = "EXAMPLE"
# Pin the PC's RDP certificate (step 6)
host_fingerprint = "sha256:c0:34:47:..."
# Try Kerberos before NTLM (only useful where a KDC is reachable)
kerberos = false
# xfreerdp (X11/XWayland) or sdl-freerdp (SDL3, native Wayland); set with grab_keyboard by
# setup's Windows-key question, see "Daily use"
client = "xfreerdp"
# Never grab the keyboard, so the desktop keeps its shortcuts (omitted: the client's default)
grab_keyboard = false
# More xfreerdp options for every connection, see "Daily use"
extra_args = ["/microphone", "/drive:Downloads,/home/ivanov/Downloads"]

[cert.token]   # or [cert.files] with cert = "..." and key = "..."
sha256 = "5e2b9c41..."
subject = "Иванов Иван Иванович"
```

## 5. Store the domain password (optional)

The setup offers this. The work PC needs the password before the session starts (NLA), also
when the certificate is on a token. Without the keyring, it is asked for on each connection, by
whichever of the two the profile's `ask_password` names (setup asks you which):

- `"gost-rdp"` (the default): gost-rdp asks, like it asks for the token PIN: in the terminal, or
  with `pinentry` when started without one (e.g. from a desktop launcher). Same with either client.
- `"freerdp"`: the client asks. xfreerdp asks in the terminal and can't without one; sdl-freerdp
  (what "send Windows-key shortcuts" picks) opens a login window of its own, even in a terminal.

Either way the password is only kept in memory and is not visible in `ps`. When Windows rejects
it (also a stale one from the keyring), gost-rdp asks again and reconnects, without asking for the
token PIN again; with `"freerdp"`, sdl-freerdp asks again itself. Only a password you gave on
the command line (`/p:`) ends the connection.

With the keyring, the password comes from your desktop's Secret Service and nothing asks:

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

- Answer `Y` to remember it (in `~/.config/freerdp/server/`).
- Or pin it: copy the `Thumbprint` into the profile as
  `host_fingerprint = "sha256:<thumbprint>"`. Then the connection is refused, without asking,
  if the certificate ever changes.

Connecting by the PC's full name (`ivanov-pc.example.com`, as in the certificate) avoids a
name mismatch warning there.

You should land on your desktop as `DOMAIN\<you>`.

## Daily use

```sh
gost-rdp                       # connect
gost-rdp /f                    # extra xfreerdp options are passed through
gost-rdp --profile NAME        # a particular profile
gost-rdp profiles              # list them
gost-rdp tokens                # certificates on plugged-in tokens
```

Without `--profile`, `gost-rdp` uses the profile of the certificate on the plugged-in token, or
otherwise your only profile with key files (and asks if there are several). A token with a
certificate no profile uses yet gets an offer to set one up (or to never ask again about it).
Started from a desktop launcher without a terminal, the PIN (and the Windows password, see step 5)
is asked for with `pinentry`, and errors are shown with it (or `notify-send`). A wrong PIN asks
again, showing the attempts left.

Always on: resizing the window resizes the remote desktop (`/dynamic-resolution`), sound
plays locally (`/sound`), dropped connections reconnect (`/auto-reconnect`), and the clipboard
is shared.

For options you want on every connection, set `extra_args` in the profile, for example
`extra_args = ["/microphone", "/drive:Downloads,/home/ivanov/Downloads"]`. Useful ones:

| Option | Effect |
|---|---|
| `/microphone` | send your microphone to the PC |
| `/drive:name,/path` | share a folder (shows up in Explorer as *name on <laptop>*) |
| `/printer` | share the default CUPS printer |
| `/f`, `/multimon` | fullscreen, all monitors |
| `/scale-desktop:150` | HiDPI scaling inside the session |

**Windows-key shortcuts.** Setup asks *"Send Windows-key shortcuts (Win+1…9, Win+E, …) to the
work PC?"*. This only matters for shortcuts your desktop uses itself, such as Win+1…9 for
workspaces in tiling compositors; keys it doesn't use reach Windows either way.

- **Yes** sets `client = "sdl-freerdp"`. The SDL3 client grabs the keyboard while the pointer is
  over the session (on Wayland through the shortcuts-inhibit protocol; some desktops, e.g.
  GNOME, ask you to allow it first), so your desktop's shortcuts pause and Windows gets them.
  **Right Shift+G** switches the grab off and on (useful in fullscreen, where the pointer can't
  leave the window), and moving the pointer out of the window releases it. Nothing on screen
  shows the grab state.
- **No** sets `client = "xfreerdp"` and `grab_keyboard = false` (the `-grab-keyboard` option),
  so your desktop keeps its shortcuts. Without that line xfreerdp grabs as well, but only on X11
  and on Wayland desktops that let XWayland grab (e.g. GNOME, not Hyprland).

To change the answer later, run `gost-rdp setup` again (with `--profile NAME` if you have
several); it starts from the current answers, so Enter keeps everything else.

To keep one desktop shortcut working during the grab, mark it in your compositor, e.g. in
Hyprland's Lua config `hl.bind(mainMod .. " + X", hl.dsp.window.close(), { dont_inhibit = true })`.

For network quality, open `perfmon` in the session and add *RemoteFX Network → Current TCP
RTT* and *RemoteFX Graphics → Output Frames/Second*.

## Updating and removing

- **Arch updates:** the package records the versions of the ffmpeg, ICU and OpenSSL 3 libraries
  it was built against. If an upgrade would break it, `pacman -Syu` stops with
  *"breaks dependency 'libavcodec.so=…' required by gost-rdp"*. Then run
  `sudo pacman -R gost-rdp && sudo pacman -Syu`, and `makepkg -Csi` in this directory. Your
  profiles and keys in `~/.config/gost-rdp/` are not touched.
- **`error while loading shared libraries` anyway:** a library without a recorded version
  changed. Run `makepkg -Csfi` in this directory.
- **Certificate renewal:** on a token, plug it in, run `gost-rdp setup` and pick the new
  certificate (Enter keeps the other answers). With files, export a new PFX and run
  `gost-rdp setup --pfx FILE`. Add `--profile NAME` if you have several profiles. The old key stays in `keys/`; delete it when the new
  one works.
- **Upgrading from 0.3:** the first run turns `~/.config/gost-rdp/config` into the profile
  `default` and keeps the old file as `config.0.3`. `client.crt` and `client.key` stay where
  they are.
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
| login screen instead of the desktop | wrong password, or wrong `user`/`domain` in the profile |
| `pcscd is not running` | `sudo systemctl enable --now pcscd.socket` |
| `no token plugged in, or its driver is missing` | install `ifd-rutokens` (step 2a), restart `pcscd.service` and replug the token |
| `the token's PIN is blocked` | unblock it with the admin PIN (the Rutoken control panel on Windows, or ask whoever issued it) |
| `HYBRID_REQUIRED_BY_SERVER` | you passed `/sec:tls`, but the PC requires NLA; leave it out |

## More

- [docs/protocol.md](docs/protocol.md): the RD Gateway smart card authentication, as implemented
  by the FreeRDP patch
- [docs/openssl4-migration.md](docs/openssl4-migration.md): why this needs OpenSSL 3
- [launcher/src/container.rs](launcher/src/container.rs) and [token.rs](launcher/src/token.rs):
  the CryptoPro container format and the Rutoken S file layout

Licensed under Apache-2.0, like FreeRDP. A personal project, not an official product of CryptoPro,
Microsoft or FreeRDP.
