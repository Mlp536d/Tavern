# Changelog

What changed in each version of tavern. From 1.0 on, every 1.x version opens the data folders
of earlier 1.x versions and talks with contacts on any 1.x version. Versions before 1.0 are not
compatible with each other, nor with 1.x (identities, data folder, protocol).

Only the latest release keeps its downloadable archives. Every version stays available as a
git tag (`git checkout v0.12.0`, for example), and its archives can be rebuilt from it (see
"Reproducible builds" in the README).

## 1.0.0-rc.1 (2026-12-18)

First release candidate of 1.0: the formats and the protocol are frozen, and every 1.x will
stay compatible with them. A data folder or an identity from 0.20 cannot be opened: start a
new one.

- New SPECIFICATION.md: every format and protocol, byte by byte (keys, handshake, ratchet,
  envelopes, groups, peer protocol, invitation codes, WebTunnel, data folder)
- Cryptographic dependencies moved to the current RustCrypto generation: ml-kem 0.3,
  chacha20poly1305 0.11, hkdf 0.13, sha2 0.11, argon2 0.6, rand 0.10 (and base64 0.23).
  Same algorithms; 10 duplicate crates fewer in the dependency tree
- ML-KEM private keys are stored as their 64-byte seed instead of the 2400-byte expanded form
  (deprecated by ml-kem 0.3)
- All randomness (keys, nonces, invitation codes, cover traffic timing) comes from the
  system's generator through a single function
- New CRYPTO-REVIEW.md: a review of every construction against the published analyses of
  the designs they come from, written by an AI model (not an independent audit). No break
  found; six small changes are planned before the formats freeze
- Threat model: a group's member list, signed by its owner, proves to a third party who created
  the group and with whom (messages stay deniable)
- Envelope block nonces start with the hash of the envelope header: a session restored from an
  old copy of the data folder no longer reuses a nonce (review, finding 1)
- The handshake binds the prekey's ML-KEM public key, as PQXDH revision 2 does (finding 2)
- The identity file (`TVK5`) stores its Argon2id settings, authenticated, and new files use
  256 MiB and 3 passes instead of 64 MiB: about half a second to unlock (finding 3)
- Skipped message keys are forgotten 5 ratchet steps after their chain, as in libsignal; the
  session state becomes version 5 (finding 4)
- Data folder: one domain-separation string per use (queue keys and their associated data,
  arrival names), and one magic per kind of file: `reglages.tvg` becomes `TVP1`,
  `confirmees.tvc` becomes `TVE1` (finding 5)
- The data folder holds a `format` file (a number, in clear, `1`), read before the passphrase:
  a folder written by a newer version, or by a version before 1.0, is refused with a clear
  message instead of a decryption error
- Peer channel: each connection starts with a version announcement in each direction (major
  version and capability bits). A contact on another major version is named in a warning in
  the window, the room and the CLI; unknown capabilities are ignored
- Invitation codes: both messages start with the same announcement (2585 bytes each). With
  another major version, the host still answers, and both sides say why the exchange stopped
- Restarting all conversations (`/reset`, "Restart all conversations…" in the window settings,
  `tavern-cli reset-sessions`): needed once after opening an older copy of the data folder,
  whose sessions no longer match the contacts'. The next message to each contact opens a new
  session, which they accept on their own
- Fix: deleting a contact now destroys your sessions with them, as its confirmation said
  (unless they are still in one of your groups, whose messages use them)
- README: a Backup section (copy the data folder while tavern is closed, an old copy holds old
  keys, restart the conversations once after opening one, never two copies at once) and an
  Updating section with the compatibility promise: every 1.x opens the data folders of earlier
  1.x versions and talks with any 1.x contact. Threat model: what an old copy exposes, one
  device at a time

## 0.20.0 (2026-12-18)

Invitation codes.

- Adding a contact no longer needs their 3,400-character key: one side draws a one-time code
  such as `4127-amber-nylon` (4 digits, 2 words), valid 10 minutes, and gives it to the other,
  out loud or by message. Both derive a temporary onion service from it (Argon2id, then HKDF)
  and swap their public keys over Tor, encrypted; each saves the other under the name it
  chose. The code serves once, then the temporary service stops
- Window: "+ contact" offers "Invite with a code", "Accept a code" and "Paste their key"
- Room and window input line: `/invite <name>` and `/accept <name> <code>`
- CLI: `tavern-cli contact invite <name>` and `tavern-cli contact accept <name> <code>`
- New `invitation` fuzzing target (code as typed, both messages of the exchange)
- Window: copy and paste use the system clipboard ("Copy key", Ctrl+C, Ctrl+V); they only
  worked inside the window before. On Linux, through X11 (or XWayland)

## 0.19.0 (2026-12-17)

Visual review.

- Window: the ASCII logo is aligned as in the room
- Window: text and titles in the terminal font of the system (Cascadia Mono or Consolas on
  Windows, Menlo on macOS, DejaVu Sans Mono and others on Linux); the "tavern" title in
  Minecraft Standard Bold
- Colors of contacts and groups: green by default, 12 terminal colors chosen with `/color` or
  in the `contact` and `members` dialogs; only the name is colored, in the window and in the
  room alike; stored encrypted with the settings. In a group, an author is recognized by their
  key, never by a nickname

## 0.18.0 (2026-12-16)

English interface.

- Window, room, CLI, commands and documentation in English (`/msg`, `/who`, `/fetch`,
  `/wipe`...); the messages exchanged stay UTF-8 (accents, any script)
- Programs renamed `tavern-cli` and `tavern-gui`

## 0.17.0 (2026-12-16)

Post-quantum network peer (TVT2).

- Each connection between peers is authenticated both ways by the long-term keys of the
  fingerprint, then encrypted: hybrid handshake (ML-KEM-768 and X25519), forward secrecy
- Frames and receipts travel encrypted; fake messages keep the size of a short message
- Arrival queue shared per sender: 1,000 places each, on top of the overall bound

## 0.16.0 (2026-12-16)

Post-quantum authentication.

- A long-term ML-KEM-768 key in the fingerprint; the first ratchet step is encapsulated to
  it, in each direction
- A message from a session not yet confirmed shows a "?", which disappears after the next
  round trip (exchanged automatically)

## 0.15.0 (2026-12-16)

Before the first version.

- Immediate removal: a removed correspondent makes the onion service restart with new
  introduction points
- Complete window: `members`, `contact` and `settings` dialogs; `/add`, `/remove`, `/leave`,
  `/delete`, each destructive action confirmed
- History kept encrypted, in fixed 64 KiB slices; duration adjustable (`/history`),
  `/forget` per conversation
- Post-quantum ratchet: a fresh ML-KEM-768 key at each Diffie-Hellman step

## 0.14.0 (2026-12-15)

Towards a usable version.

- Legacy formats and migrations removed
- Full security review: `fsync` after a rename, group identifier bound to its owner,
  timeouts on incoming connections, ML-KEM key checks, data folder lock between programs
- A paste runs nothing and keeps its lines; fetch in a background thread
- Release chain: GPL-3.0-or-later license, dependency audit (`cargo-deny`), reproducible
  builds, provenance attestations (Sigstore)
- Written threat model

## 0.13.0 (2026-12-14)

Restricted discovery (includes 0.12, never released).

- Discovery key per pair of contacts, derived from the identity keys
- Restricted onion service: only your contacts and the members of your groups can find it;
  your presence is no longer visible to someone who only has your public key

## 0.11.0 (2026-12-14)

- Sends padded in steps (Padmé, at most 12 % overhead), always on

## 0.10.0 (2026-12-13)

- WebTunnel bridges in pure Rust, for networks that block Tor (`/bridges`)
- Reading of padded sends (first stage of 0.11)

## 0.9.1 (2026-12-13)

- Project renamed "tavern"
- A group send spreads over several ticks of the cover clock; arrival queue cleaned up

## 0.9.0 (2026-12-13)

Cover traffic.

- Padding frame, random clock (Poisson process): fake messages to random contacts, real
  messages leave in their place
- Level adjustable (`/cover`): off, low, high

## 0.8.0 (2026-12-13)

Delivery.

- Delivery receipts (`…`, `✓`, `✓ 2/3`)
- Large files in 1 MiB chunks, resume of an interrupted send
- Portable mode on a FAT or exFAT USB stick

## 0.7.0 (2026-12-13)

Peer to peer over Tor.

- Built-in Tor (arti, pure Rust): each identity is an onion service, derived from its key
- A message for an offline contact waits, encrypted, and leaves as soon as both are online,
  without any relay; the shared mailbox is removed

## 0.6.0 (2026-12-13)

Complete interface (0.5 was never released).

- Graphical window (`tavern-gui`) next to the terminal room, shared commands, local time,
  network badge
- The whole data folder is encrypted (contacts, received files); emergency wipe
- Sending folders

## 0.4.0 (2026-12-12)

- Terminal interface (room), on top of a `client` module shared with the CLI

## 0.3.0 (2026-12-12)

- Groups: member list signed by the owner
- Large files encrypted only once; only their key goes through the sessions

## 0.2.0 (2026-12-12)

- Prekeys and Double Ratchet with encrypted headers: forward secrecy
- Envelope v2: deniable messages, constant-size header

## 0.1.0 (2026-12-12)

- First version: hybrid post-quantum encryption (X25519 and ML-KEM), fixed-size blocks,
  fuzzing of the envelope parser
