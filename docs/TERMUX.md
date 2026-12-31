# 📱 HLN on Termux — two phones, one horizon

Run a whole HLN network from an Android phone. No root, no app store, no
central server: one phone **hosts**, the other **joins**, and the host only
ever forwards sealed, end-to-end encrypted frames it cannot read. 🦊💌

This guide walks two Termux users — **Alice (host)** and **Bob (joiner)** —
from a fresh install to their first encrypted room, a VerseCipher poem, and
a photo sent as plain text.

> **Honest status:** HLN v1.0.0 is young, unaudited software. Great for
> learning and self-hosting with people you trust; not yet a Signal
> replacement. The transport framing below is *DPI-resistant*, never
> *DPI-proof* — see [Honest DPI limits](#-honest-dpi-limits).

---

## 0. What you need

- Two Android phones (ARM64 works best) with [Termux](https://termux.dev)
  installed — from F-Droid or the Termux site, **not** the outdated Play
  Store build.
- A way for Bob's phone to reach Alice's phone over TCP:
  - **Same Wi-Fi** — easiest, perfect for a first test.
  - **Alice has a public IP / port forwarding** on her router.
  - **A small VPS or home server** hosts instead, and both phones join it.
  - If Alice is behind carrier-grade NAT (CGNAT) with no forwarding, Bob
    cannot dial her phone directly from the internet — use a VPS host or a
    tunnel you trust. HLN does not magically punch through NAT (yet).

Both phones run the same steps in §1. Only Alice runs §2; Bob runs §3.

---

## 1. Install (both phones)

Open Termux and update its packages first:

```bash
pkg update && pkg upgrade
pkg install git rust
```

> The Rust install is the big one — give it a few minutes and a decent
> connection. You only do this once.

Then get HLN and build it. With the installer script:

```bash
git clone <hln-repo-url> hln
cd hln
./install.sh
```

`install.sh` detects Termux, installs Rust via `pkg` if it is missing,
builds `crates/hln-terminal` in release mode, and prints a quickstart.
Prefer doing it by hand? That is all it does:

```bash
cargo install --path crates/hln-terminal
# binary lands in ~/.cargo/bin/hln — Termux already has that on PATH
```

Check it works:

```bash
hln --version
hln diagnostics     # crypto self-test: AEAD, Double Ratchet, identity
hln                 # first-boot menu: ↑/↓ (or j/k) + Enter, q to quit
```

If `hln: command not found`, use the full path `~/.cargo/bin/hln` or add
`~/.cargo/bin` to your `PATH` in `~/.bashrc`.

---

## 2. Alice hosts a network

Pick a transport (see [§5](#5-choosing-a-transport) — `ws` is a fine
default, `tls` if the network is filtered), then:

```bash
hln host --name alice-horizon --port 7331 --transport ws
```

Alice's phone is now the relay. It prints something like:

```text
🌐 HLN HOST 'alice-horizon' listening on 0.0.0.0:7331 (transport: ws)
   host fingerprint: 9f2c…a41b   (peers pin this)
   join string:      hln://join?addr=192.168.1.42:7331&pin=9f2c…a41b&transport=ws
   relay forwards opaque E2E frames only — plaintext never reaches the host.
```

**Send Bob the whole join string** over a channel you already trust
(in person is best). It carries two things:

- `addr=` — where to dial (`ip:port`). On the same Wi-Fi this is Alice's
  LAN address (`ip addr` in Termux shows it). Over the internet it must be
  her public address with port `7331` forwarded to the phone.
- `pin=` — Alice's host identity fingerprint. Bob's client checks the
  host it actually reached against this pin, so a man-in-the-middle
  relaying the connection gets caught. **If Bob ever sees a pin-mismatch
  warning, stop** and re-exchange the string — do not just accept it.

Leave this Termux session running. Alice can also join her own network
from a second Termux session (swipe from the left edge → *New session*):

```bash
hln join 'hln://join?addr=127.0.0.1:7331&pin=<alice-pin>&transport=ws' \
  --name alice --room general
```

---

## 3. Bob joins

Bob pastes Alice's join string exactly as received (quotes matter — the
`&` would otherwise split the shell command):

```bash
hln join 'hln://join?addr=192.168.1.42:7331&pin=9f2c…a41b&transport=ws' \
  --name bob --room general
```

No join string handy? The plain form still works, but then Bob is trusting
the first host that answers (trust-on-first-use) instead of a pinned
fingerprint:

```bash
hln join 192.168.1.42:7331 --name bob --room general
```

Once connected, Bob is in the `general` room. Messages are sealed
end-to-end (Noise XX transport, Double Ratchet / room keys inside); Alice's
host forwards ciphertext only. One-shot sending without staying joined:

```bash
hln send 192.168.1.42:7331 general "salam from bob 🦊" --name bob
hln rooms 192.168.1.42:7331     # list rooms on the host
hln peers 192.168.1.42:7331     # mesh peer directory
```

If Bob is offline when Alice writes, the host queues the sealed frames and
flushes them on his next join (store-and-forward). The queue holds
ciphertext, never plaintext.

---

## 4. VerseCipher poems + media-to-text

### 🪶 VerseCipher — a message that reads like a poem

VerseCipher seals a message so the *outside* looks like verses of a poem.
Underneath the poetry it is ordinary authenticated encryption (AEAD): the
poem is an encoding of ciphertext, not a substitute for cryptography, and
tampering with a verse makes decryption fail loudly instead of silently.

```bash
hln verse --help                       # exact flags for your build
hln verse encode "meet at the horizon at dawn"     # -> prints a poem block
hln verse decode                           # paste a poem block, get the message
```

Share the poem anywhere text can go — another chat app, a note, paper.
Only someone with the right key/room context can open it; everyone else
sees verses. (Poetry is camouflage and charm, not extra secrecy — the AEAD
underneath is what protects you.)

### 🖼️ Media-to-text — photos and files as plain text

Media-to-text turns a file into a block of shareable text (and back), so a
photo can travel through any text-only channel, including an HLN room:

```bash
hln media --help
hln media encode ~/storage/pictures/cat.jpg > cat.hln.txt
# …send cat.hln.txt through the room, or paste it anywhere…
hln media decode cat.hln.txt > cat.jpg
```

Notes for phones:

- Run `termux-setup-storage` once so Termux can read `~/storage/…`
  (shared Android storage). Keep private files in Termux's own home
  (`~`) instead — other apps cannot see them there.
- Text encoding inflates size (roughly +⅓ or more). Shrink big photos
  first; a 4 MB photo makes a very long message.
- The text block is an encoding, not encryption by itself — send it
  inside an E2E room (or VerseCipher-seal it) if it is private.

---

## 5. Choosing a transport

The encryption is identical on every transport; only the *outer framing*
changes. Host and joiner must agree — the join string carries it.

| Transport | Framing | Pick it when… |
|---|---|---|
| `tls` | TLS-shaped, looks like HTTPS | The network filters non-web traffic. Try this first on filtered networks. |
| `ws` | WebSocket-style frames | Default choice; proxy- and CDN-friendly, low overhead. |
| `http` | HTTP request/response-shaped | Strict portals / captive networks. Slowest, most camouflaged. |
| `raw` | Plain length-prefixed frames | Same Wi-Fi / LAN / trusted network. Fastest, easiest to spot. |

```bash
hln host --port 7331 --transport tls
hln join 'hln://join?addr=<ip>:7331&pin=<pin>&transport=tls' --name bob
```

If a connection is refused or hangs, the usual suspects are: wrong `addr`,
Alice's phone asleep (see §6), port not forwarded, or the network blocking
that framing — switch transport and retry before debugging anything else.

---

## 6. Battery & background tips (the host phone especially)

Android *will* try to kill a background Termux. Help it not to:

- **Wake lock:** run `termux-wake-lock` before hosting; release it later
  with `termux-wake-unlock`. This is the single biggest reliability win.
- **Battery optimisation:** Android Settings → Apps → Termux → Battery →
  **Unrestricted** (wording varies by vendor). Do the same for any vendor
  "app freezer" / autostart manager.
- **Keep the session alive:** host inside `tmux` (`pkg install tmux`) so
  an accidental swipe or closed window does not end the network:
  `tmux new -s hln`, run `hln host …`, detach with `Ctrl-b d`, reattach
  with `tmux attach -t hln`.
- **Plug in** for long hosting sessions; a wake-locked phone relaying
  traffic drains noticeably faster, and cover traffic / batching add to it.
- **Wi-Fi sleep:** set Wi-Fi to stay on during sleep (Settings → Wi-Fi →
  Advanced, if your vendor exposes it), or the host vanishes when the
  screen turns off.
- Expect interruptions anyway: Android may still reclaim Termux under
  memory pressure. The offline queue means messages wait for peers rather
  than being lost, but a dead host means nobody connects until Alice
  restarts it. For an always-on horizon, host on a VPS/Pi and let both
  phones be joiners.

---

## 7. Honest DPI limits

HLN's transports are **DPI-resistant, not DPI-proof**, and nothing here is
guaranteed to get through a censor:

- `tls` / `ws` / `http` framing makes traffic *resemble* ordinary web
  traffic to a casual inspector. A determined censor with active probing,
  TLS fingerprinting, traffic-shape analysis, or an allow-list can still
  recognise and block it — including by simply blocking Alice's IP.
- Framing hides *what protocol this is*; it does not hide *that* Bob is
  talking to Alice's address, when, or roughly how much. Padding and cover
  frames blur sizes, they do not erase metadata.
- If your safety depends on reaching the network, treat HLN transports as
  one layer among several (e.g. a reputable VPN/Tor where appropriate),
  test before you rely on it, and have a fallback plan.
- The cryptography claims are separate from the transport claims: even on
  `raw`, message content is E2E-encrypted and the host cannot read it.
  What `raw` gives up is only camouflage.

---

## 8. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `hln: command not found` | Use `~/.cargo/bin/hln`, or add `~/.cargo/bin` to `PATH`. |
| Connection refused | Host not running, wrong port, or Alice's phone asleep — wake lock + battery settings (§6). |
| Hangs, then times out | Wrong `addr`, CGNAT/no port forwarding, or blocked framing — verify the IP, forward `7331`, try `tls`. |
| Pin mismatch warning | **Stop.** The host reached is not the pinned one. Re-exchange the join string over a trusted channel. |
| Works on Wi-Fi, not on mobile data | Alice has no reachable public address — port-forward, or move the host to a VPS. |
| Build runs out of memory | Close other apps, plug in, retry; release builds on low-RAM phones are slow but usually finish. |
| `verse` / `media` flags differ | Run `hln verse --help` / `hln media --help` — your build's help is authoritative. |

---

🦊 *Hori carries sealed letters across the horizon — and never opens them.*
