<p align="center"><img src="assets/logo.png" alt="Tavern"></p>

# Tavern

**Asynchronous**, **end-to-end encrypted**, **serverless** messaging, written in Rust.

## How it works

No server: each person has their own Tor **onion service**, whose address is computed from
their public key. Messages, already end-to-end encrypted in fixed-size envelopes, go straight
from one computer to the other through Tor. A message for an offline contact waits, encrypted,
on the sender's computer, and leaves as soon as both are online. No envelope names its
recipient or its sender.

## What is implemented (v1.0)

| Component | Choice |
|---|---|
| First contact | **Hybrid X25519 + ML-KEM-768 handshake** (inspired by PQXDH) on a signed prekey, no server |
| Conversation | **Double Ratchet** with encrypted headers, **post-quantum at every step** (a fresh ML-KEM-768 key and an ML-KEM ciphertext mixed into the root key along with X25519): one key per message, erased after use |
| Encryption | XChaCha20-Poly1305 |
| Message size | Constant-size header and **fixed-size** blocks (4 KiB): every short text, first message included, is 7584 bytes |
| Integrity | Each block is authenticated and bound to the header; reordering and truncation are detected |
| Authenticity | Implicit and **post-quantum**: Diffie-Hellman with the X25519 identity keys, and the first ratchet step encapsulated to each side's long-term ML-KEM-768 key; **no signature**, messages are deniable. Messages from a new session carry a "?" until the round trip that confirms it, which happens on its own |
| Lost or out-of-order messages | Skipped keys set aside (1000 per chain, 2000 in all, forgotten after 5 ratchet steps), replays refused |
| Prekeys | Renewed every 30 days, erased 90 days after being replaced |
| Data at rest | Identity: Argon2id (256 MiB, 3 passes) + XChaCha20-Poly1305; sessions encrypted with a key derived from the identity |
| History | Kept encrypted on disk, in fixed-size slices (64 KiB); unlimited by default, adjustable duration (1 year to 1 day, or nothing), a conversation can be forgotten |
| Contact verification | 20-byte fingerprint to compare out of band, covering all three long-term keys (X25519, Ed25519, ML-KEM-768); stable when the prekey rotates |
| Adding a contact | By **one-time code** (`4127-amber-nylon`, valid 10 minutes, read out loud or sent by message): both sides derive a temporary onion service from it (Argon2id, then HKDF) and swap their public keys over Tor, encrypted; or by pasting the `taverne2:` key |
| Robustness | Received texts sanitized (terminal escape sequences, "Trojan Source" bidi controls, invisible characters, line separators, bounded "Zalgo"), received file names sanitized (Windows reserved names, 200 bytes at most) and never overwritten, files read without following links, read sizes bounded |
| Interface | Graphical window (`tavern-gui`, double-click), CLI and IRC-like terminal room (`tavern-cli room`), on top of a shared `client` module; atomic writes forced to disk (`fsync`). The interface is in English, in the terminal font of your system, with contacts and groups in the color of your choice; the messages you exchange are UTF-8 (accents, any script) |
| Groups | Member list signed by the owner and accepted from them alone, through a confirmed session; group identifier bound to the owner's key (a member cannot make a copy under the same identifier), one envelope per member (no group key), large files encrypted only once |
| Folders | Sent as a tar archive (pure Rust) encrypted like a file; checked extraction: no `..`, no absolute path, no link, no duplicate, bounded sizes |
| Fuzzing | 14 `cargo-fuzz` targets (envelope, ratchet header, blocks, plaintext stream, public key, group list, received file, history, received folder, network frame, peer channel, chunk manifest, WebTunnel bridge, invitation code) + mutation tests on stable |
| Network | Built-in Tor (arti): one onion service per identity, direct peer-to-peer delivery, encrypted send queue for offline contacts; **restricted discovery**: the service can only be found by your contacts and the members of your groups, with a key unique to each pair, computed on both sides; a deleted contact loses access at once |
| Peer channel | **TVT2** protocol: each connection starts with a **hybrid post-quantum** handshake (ML-KEM-768 and X25519, long-term and ephemeral) that authenticates both sides without a signature; frames and receipts then travel encrypted (XChaCha20-Poly1305, one key per direction). A `✓` can only come from the real recipient; the sender's identity can only be read by the recipient, and each sender only gets its share of the arrival queue |
| Delivery | Delivery receipts (`…`, `✓`), large files in 1 MiB chunks with resume, objects on the network bounded to about 1 MiB, queue cleanup |
| Cover traffic | Sends at random intervals (Poisson process), fake messages the size of a short message when nothing is waiting; adjustable level, stored encrypted |
| Bridges | WebTunnel in pure Rust, in-process: where Tor is blocked, the connection looks like a visit to an HTTPS site |
| Releases | Reproducible builds (checked by CI), Sigstore provenance attestations, audited dependencies (`cargo-deny`), pure Rust except the embedded SQLite |

tavern is not ready for use yet: until it is finished, no compatibility is kept from one
version to the next, and all correspondents must run the same one.

Every format and protocol is described byte by byte in the [specification](SPECIFICATION.md):
keys, handshake, ratchet, envelopes, groups, peer protocol, invitation codes and data folder.
A [cryptographic review](CRYPTO-REVIEW.md) compares each construction with the published
analyses of the design it comes from. It was written by an AI model, not by an independent
cryptographer.

The project was called **taverne** until v0.9. The format identifiers keep that name (public
keys `taverne2:`, cryptographic contexts `taverne-v2/...`): changing them would change
identities and onion addresses. Source code comments, test names and commit messages are in
French, as are the file names in the data folder.

## What it protects, and what it does not protect yet

Adversary by adversary: what they get, what they don't. The assumptions (healthy device,
strong passphrase, fingerprints compared in person) are in the [threat model](THREAT-MODEL.md).

### Someone watching your network (Wi-Fi, ISP, employer)

- **Does not get**: the content, file names, the sender or the recipient (no plaintext field,
  not even one that would link two messages of the same conversation); your IP address or
  your contacts' (Tor, no server); when or how much you write (cover traffic and random
  delays).
- **Gets**: that you use Tor, and the total volume of your traffic. Cover traffic only protects
  while tavern is open.
- **Limit, file size**: every send is padded in steps (Padmé, at most 12 % more). A file of
  1 MiB or less only reveals the order of magnitude of its size; beyond that, it leaves as
  identical 1 MiB chunks, and only their number shows (to the nearest MiB). Padding does not
  hide that a file is leaving, only its exact size.
- **Limit, envelopes**: the X25519 key in their header is not indistinguishable from random
  (no Elligator). No consequence today: envelopes only travel inside Tor and are only stored
  encrypted a second time; only the recipient sees them. It would matter if an envelope ever
  left Tor.

### A censor blocking Tor

- **Does not get**: to block tavern through WebTunnel bridges, where the connection looks like
  a visit to an HTTPS site.
- **Limit**: the TLS handshake is rustls's, not a browser's (the official Go client does not
  imitate a browser either): a censor who classifies TLS fingerprints (JA3/JA4) can tell it
  apart. The site name goes in the clear in the DNS request and the SNI, as for any visit.

### An adversary who sees the whole network

- **May get**: who talks to whom, by correlating connections at both ends (no mixnet). Cover
  traffic blurs this signal without erasing it.
- **Group sends**: with cover traffic, a single recipient is served per tick; the members'
  envelopes leave one by one, mixed with fake messages, not in a burst. With cover traffic
  off, everything leaves at once and the size of the group can be guessed.

### A stranger who has your public key

- **Does not get**: a way to reach you (**restricted discovery**). Your onion service publishes
  its introduction points only encrypted for your contacts and the members of your groups: a
  stranger who has your public key, and thus your onion address, can neither reach you, nor
  drop objects on your computer, nor fill your arrival queue. You must have **added each
  other**: a message to someone who has not added you yet waits, encrypted, in the send queue,
  and leaves once they have.
- **Gets**: that your descriptor is published (to within a few hours), so that tavern ran
  recently. Give your `taverne2:` key to your contacts only.
- **Good to know**: a message from someone who is not in your contacts is invisible (counted
  among the envelopes "for other recipients").

### Someone who reads your invitation code

- **Gets**, if they use it before your contact, within its 10 minutes: their own key saved
  under your contact's name on your side (or, by publishing the same temporary service before
  you, under your name on your contact's side). The code only serves **once**: your real
  contact then gets an error, which gives the swap away. The code is worth what the channel it
  travels through is worth: read out loud, it is safe; sent by message, whoever runs that
  messaging service could read it in time.
- **Does not get**: anything after the 10 minutes, or once the code was used. Guessing a code
  (about 33 bits) means trying its candidates one by one through Tor, each one behind Argon2id
  (256 MiB); and a Tor directory, which sees the temporary service, would have to try them
  all within the 10 minutes, with nothing computable in advance.
- **Good to know**: compare the fingerprint out loud after an invitation, as after pasting a
  key: it is what proves that no key was swapped.

### A contact, or a group member

- **Does not get**: proof, for a third party, that you wrote a message (**deniability**: no
  signature); to replace, at another member's, an attachment sent by a third member
  (attachments and chunks are named after their hash: the arrival queue refuses an attachment
  whose name does not match); to block your arrival queue (each sender only has its share of
  it, 1,000 objects: beyond that, they wait until your fetch empties it, and others still
  deliver).
- **Gets**, from a group's member list, which its owner signs: a proof, for a third party, that
  the owner created that group with those members. Messages themselves stay deniable.
- **Immediate removal**: deleting a contact closes your door to them at once. Your onion
  service is restarted with new introduction points, which only your other correspondents
  learn: the descriptor they kept leads nowhere anymore. Same for a member who no longer
  shares any group with you. You are unreachable while the new descriptor is published (a few
  tens of seconds); what is sent to you meanwhile waits at the sender's.
- **Limit**: 160 correspondents at most (contacts and members of your groups): beyond that, the
  descriptor would exceed the size Tor allows. Adding one more contact is refused; someone
  else's group that would push past this number can make your service unreachable.

### Someone who steals your keys, or a session's state

- **Does not get**: the messages already fetched (**forward secrecy**: their keys are erased),
  nor the rest of the conversation from the next round trip on (**healing** after compromise,
  post-quantum too).
- **Limit**: what history keeps is encrypted with a key derived from your identity: whoever
  has your passphrase and the data folder can read it (adjustable duration, down to `off`).
- **Limit**: an old copy of the data folder keeps the keys and the history of its day: whoever
  gets it with your passphrase reads what it had kept, even if you erased it since.
- **Limit**: the very first message only gets forward secrecy once the prekey it used is
  erased (90 days after being replaced), as in Signal without one-time prekeys.

### A future quantum attacker ("store now, decrypt later")

- **Does not get**: the content recorded today: each session's root key depends on ML-KEM, at
  the start and then at every ratchet step. Even with a session's stolen state, they lose it
  at the next step (post-quantum healing).
- **Does not get** either, on the day such an attacker exists, to pose as a contact: each
  identity has a long-term ML-KEM-768 key, covered by the fingerprint, and the first ratchet
  step, in each direction, is encapsulated to it. By breaking X25519, they can open a session
  in a contact's name, but not **confirm** it: the reply is unreadable to them, and nothing
  they write afterwards is accepted. Such a session does not push out the real ones, and it is
  written to only when there is no other ([details](#post-quantum-authentication)).
- **Limit**: messages from a session not yet confirmed are only authenticated by X25519: they
  carry a **"?"** until the next round trip, exchanged on its own at fetch time. A session
  that is never confirmed keeps its "?".
- **Does not get**, by posing as a contact's onion service, your envelopes or a false `✓`:
  each connection goes through the [TVT2 channel](#peer-channel-tvt2), whose handshake
  encapsulates to the recipient's long-term ML-KEM-768 key. The message stays in your send
  queue.
- **Limit**: Tor itself remains classical. A quantum attacker could get past restricted
  discovery, or, if they record traffic today, later find out which onion service you were
  connecting to. The content, and the identity presented in the channel, stay out of reach.

### Whoever steals your powered-off device (or your USB stick)

- **Does not get**: the content of the data folder, entirely encrypted (contacts and their
  names, sessions, groups, received files and their names, history, envelopes already
  fetched, pending and arrived messages), except your public key `identite.pub`, which is
  meant to be given out. A single passphrase opens everything: it unlocks `identite.key`
  (Argon2), from which the keys of each file are derived.
- **Gets**: the number of contacts and groups, the approximate size of received files, the
  number of conversations kept in history and their volume (in 64 KiB steps).

### Mistakes

- **Protected**: several programs can open the same data folder (the window and
  `tavern-cli send`, for example): a lock (the `verrou` file) makes one wait while the other
  advances a session or renews the prekey. No message key is ever used twice.
- **Limit**: restoring an old copy of the data folder brings back old message keys, and its
  sessions no longer match your contacts': restart them once with `/reset` (see
  [Backup](#backup)). Two copies of the folder must never run at the same time.

## Usage

Step-by-step guides (window, terminal room, command line), command examples and
troubleshooting are in the [wiki](https://github.com/Mlp536d/Tavern/wiki).

On Windows, open PowerShell in the unpacked folder and type `.\tavern-cli.exe` instead of
`tavern-cli`: PowerShell does not run a program from the current folder without `.\`. The
window and the CLI share the same `tavern-data` folder: the identity the window creates on
first launch also serves the CLI (`tavern-cli init` is then not needed).

```sh
tavern-cli init                              # create your identity (passphrase of 12 characters min.)
tavern-cli me                                # your fingerprint and public key
tavern-cli contact invite bob                # invite bob with a one-time code (10 min): give bob the code it shows
tavern-cli contact accept alice 4127-amber-nylon   # accept alice's code: she is saved as "alice"
tavern-cli contact add bob bob.pub           # or add (or update) a contact from their key (file or text "taverne2:..."); contacts are encrypted: passphrase asked
tavern-cli contact list
tavern-cli contact delete bob                # delete a contact, your history and the messages still waiting for them
tavern-cli online                            # stay online over Tor: deliver and show what arrives (Ctrl+C)
tavern-cli cover high                        # cover traffic: off, low (default) or high
tavern-cli bridges add webtunnel [2001:db8::1]:443 FINGERPRINT url=https://... ver=0.0.1   # if Tor is blocked
tavern-cli send --to bob --text "hi"         # over Tor; leaves as soon as bob is online
tavern-cli send --to bob --file photo.jpg
tavern-cli send --to bob --file holidays/    # a whole folder
tavern-cli fetch                             # read what arrived while tavern was online
tavern-cli history read bob                  # end of the conversation with bob (#group for a group), -n 200
tavern-cli history keep 30d                  # how long history is kept: unlimited (default), 1y, 30d, 7d, 1d or off
tavern-cli history forget '#cave'            # destroy the history of a conversation
tavern-cli network                           # test Tor: connection, publishing your onion service, reachability
tavern-cli reset-sessions                    # once, after opening an older copy of your data folder (see Backup)
```

No server: messages go **straight from one computer to the other** over Tor, from onion
service to onion service. To receive, tavern must be open: the window, the room or
`tavern-cli online`. A message for an offline contact waits, encrypted, in
`tavern-data/sortants/`, and leaves on its own as soon as you are both online at the same time
(new attempt every 30 s to 10 min). It goes through no one else. `tavern-cli send` stays online
up to 4 minutes to deliver, without publishing your service (sending does not announce your
presence).

Tor is **built in** (arti, in Rust): nothing to install. Its state and directory cache (about
10 MB) are in `tavern-data/tor/`, destroyed with the rest by the emergency wipe; no key is
written there.

Each identity has its **onion service**, whose address is derived from the public key
(`tavern-cli me` shows it): a contact computes it from your `taverne2:` key, there is nothing
more to exchange. Its private key is recomputed at each launch from your identity and never
leaves memory. `tavern-cli network` publishes the service then connects to it through Tor, as a
contact would.

The send and arrival queues (`sortants/`, `arrivees/`) are encrypted like everything else: on
disk, nothing says whom a message is for or what arrived. Between peers, each connection goes
through the [TVT2 channel](#peer-channel-tvt2), authenticated both ways and encrypted; it only
carries objects already end-to-end encrypted, and the recipient bounds everything (names,
sizes, number of objects and connections, each sender's share).

**Cover traffic.** While open (window, room, `online`), tavern sends at random intervals
(2 minutes on average): the real messages waiting for one recipient if there are any,
otherwise a **fake message** to one of your contacts picked at random, the exact size of a
short message, which the recipient throws away without writing anything. Seen from outside,
your traffic keeps the same rhythm whether you write or not, and the send time no longer
gives away when you wrote. A group message leaves towards one member at each send, not all at
once. The price: a message leaves after a random delay (2 minutes on average; in a group of 5,
the last member gets it about 10 minutes later), and about 6 MB of traffic per day.
`tavern-cli send` delivers right away, without cover traffic: to benefit from the protection,
write from the window or the room. The level is set with `/cover` (room, window), the window's
`settings` button or `tavern-cli cover`: `off` (nothing), `low` (default) or `high` (20 seconds
on average, about 35 MB per day).

**Bridges (if Tor is blocked where you are).** A bridge is an unpublished entry into Tor. With
a **WebTunnel** bridge, tavern only contacts the website that hides it: the connection looks
like an HTTPS visit to that site (certificate checked, then a "WebSocket"), and Tor runs
inside. Ask for WebTunnel bridges at
[bridges.torproject.org](https://bridges.torproject.org/options) (or by email to
bridges@torproject.org), then paste each line:

```sh
tavern-cli bridges add webtunnel [2001:db8:...]:443 FINGERPRINT url=https://site/path ver=0.0.1
tavern-cli bridges              # the list
tavern-cli bridges remove 1     # by number
tavern-cli bridges none         # back to a direct connection
```

In the room and the window: `/bridges`, same arguments (or the window's `settings` button);
the connection to Tor is made again at once. Bridges are stored encrypted (`reglages.tvg`).
With bridges, Tor goes in **only** through them: if they are all unreachable, tavern stays
offline rather than connecting directly. The WebTunnel client is written in Rust
(`src/webtunnel.rs`) and runs inside tavern: no program to install. Only `https://` lines are
accepted.

A file over 1 MiB leaves in 1 MiB **chunks** (256 MiB at most), each encrypted with its own
key; only a manifest (key, size, hash of each chunk) goes through the session. If the send is
cut off, it resumes where it was: chunks already delivered do not leave again. No exchanged
object exceeds about 1 MiB, which bounds the recipient's memory.

### Groups

```sh
tavern-cli group create workshop --members bob,carol --nick alice
tavern-cli send --group workshop --text "hi everyone"
tavern-cli group add workshop dan      # owner only
tavern-cli group remove workshop bob   # by nickname, owner only
tavern-cli group list                  # members and fingerprints
tavern-cli group leave workshop
```

A group has **no shared key**: each message leaves as one envelope per member, through the
Double Ratchet session linking the sender to that member. Forward secrecy, healing and
deniability are thus those of one-to-one conversations, and removing a member requires no key
change: you simply stop writing to them.

What is authoritative is the **member list**, a complete state (not a change) signed by the
owner, with an epoch that only grows:

- only the owner can add or remove someone; a list older than the one you know is ignored (a
  removed member cannot be brought back);
- an invitation is only accepted if the owner is one of your contacts;
- a list is only accepted from the owner themselves, through a **confirmed** session (see
  [post-quantum authentication](#post-quantum-authentication)). At the very first contact, it
  is first set aside silently; the owner sends it again on their own after the round trip, at
  their next fetch and then at yours;
- the list contains the members' public keys: two members who do not know each other can read
  each other, the owner vouching for them. Check the fingerprints with `group list` if needed;
- nicknames are unique within a group (no one can pose as someone else);
- a message received before the list that adds its sender is put on hold, then read as soon as
  the list arrives; a message from a non-member is refused;
- a new member does not see the messages sent before they joined;
- a file sent to several members is encrypted **only once** with a random key and dropped
  separately; through their session, each member only receives the reference (name, key and
  SHA-256 hash of the file, which keeps a member from replacing it). If the attachment has not
  arrived yet, the message is put on hold. It is removed with its message once read (each
  member received their own copy, over Tor).

### Room (terminal interface)

```sh
tavern-cli room
```

The passphrase is asked, then the room opens and goes online over Tor: an IRC-like column,
with the current target at the top (`#cave` for a group, `@alice` for a contact), the message
feed and the input line at the bottom (`[#cave] > `). All received messages arrive in the same
feed, prefixed by where they come from (`#cave <bob> hi`, `@alice <alice> hey`). Names take
the **color** of their contact or group (green by default, see `/color`); the text stays
green. Arrived messages are read every 5 seconds, in the background: the room stays responsive during a long
fetch (large file to assemble).

A sent message carries a **delivery mark**: `…` while it waits for its recipient, `✓` once it
has reached them (`✓ 2/3` in a group: delivered to 2 members out of 3). It is the transport's
receipt, given when the recipient's computer accepted the envelope: nothing more travels over
the network, and nothing says whether the message was read. These marks only live in memory: a
message reloaded from history no longer has one.

A received message can carry a **"?"** right after the time (`09:41 ? @alice <alice> hi`): it
comes from a new session, not yet confirmed, that only a classical key authenticates (see
[post-quantum authentication](#post-quantum-authentication)). The "?" disappears after the
next round trip, which tavern exchanges on its own at each side's fetch; it stays in history
as long as the session is not confirmed.

| Input | Effect |
|---|---|
| `text` | sends the text to the current target (`//text` for a text that starts with `/`) |
| `/j <group>` | picks a group (name or start of identifier) as the target |
| `/msg <contact> [text]` | picks a contact as the target, and sends them the text if given |
| `/r [text]` | like `/msg`, to the last contact who wrote to you privately |
| `/who` | members of the current group, or fingerprint of the current contact |
| `/add <contact> [nickname]` | (owner) brings a contact into the current group, under their name or the given nickname |
| `/remove <member>` | (owner) removes a member from the current group, by nickname |
| `/leave` | leaves the current group: its messages will be ignored |
| `/delete <contact>` | deletes a contact: their session and the messages waiting for them are destroyed, and they lose access to your onion service at once |
| `/invite <name>` | invites a new contact with a [one-time code](#invitation-codes), valid 10 minutes; they will be saved as `<name>` |
| `/accept <name> <code>` | accepts a contact's invitation code (`4127-amber-nylon`); they are saved as `<name>` |
| `/file <path>` | sends a file or a folder to the current target |
| `/files` | numbered list of received files (kept encrypted) |
| `/save <n> <path>` | **plaintext** copy of received file n to an existing folder or a new file |
| `/fetch` | reads the arrived messages right now |
| `/forget` | destroys the history of the current conversation (kept on this disk) |
| `/history [duration]` | shows or changes how long it is kept: `unlimited` (default), `1y`, `30d`, `7d`, `1d` or `off` |
| `/color [color]` | shows or changes the color of the current contact or group: `green` (default), `red`, `orange`, `yellow`, `lime`, `teal`, `cyan`, `blue`, `purple`, `magenta`, `pink`, `white` |
| `/cover [level]` | shows or changes cover traffic: `off`, `low` (default) or `high` |
| `/bridges [add <line> \| remove <n> \| none]` | WebTunnel bridges, if Tor is blocked (the connection to Tor is made again at once) |
| `/reset` | restarts all conversations: needed once after opening an [older copy](#backup) of your data folder |
| `/wipe` | [emergency wipe](#emergency-wipe) |
| `/help`, `/quit` | help, exit (also Esc or Ctrl+C) |
| Tab | completes a command, a contact (after `/msg`, `/add`, `/delete`), a group (after `/j`), a member (after `/remove`), a duration (after `/history`) or a color (after `/color`) |
| Ctrl+J | line break in the message (also Shift+Enter on Windows) |
| PageUp / PageDown | scrolls the feed; PageUp at the very top reloads the previous 500 lines from history |

`/remove`, `/leave`, `/delete`, `/forget`, `/reset` and a shorter `/history` ask for confirmation: type
`yes` then Enter; any other line cancels. An impossible action (removing someone from a group
you do not own, for example) is refused before the question.

A **paste** keeps its lines and runs nothing: it lands in the input, which grows up to 5
lines, and leaves as a single message when you confirm. A multi-line input is never a command
(refused if it starts with `/`): a booby-trapped pasted text, like "`/wipe` ⏎ `WIPE` ⏎",
cannot trigger anything. Linux and macOS receive the paste in one block (the terminal's
"bracketed paste" mode); on Windows, an Enter followed by keys that have already arrived
counts as a line break.

**History** is kept encrypted in the data folder (see below). On opening, the room reloads the
last 2000 lines, all conversations mixed in date order; PageUp, once at the top of the feed,
goes further back. Times are shown in **local time** (the system's time zone, or the `TZ`
variable; UTC if none is found). A send or read error shows in yellow in the feed, without
closing the room. On the right of the header, the same badge as in the window shows the network
state (yellow background on a problem, reduced to `●` if space is short). Quitting the room
cuts the connection to Tor: your contacts can no longer reach you.

### Window (graphical interface)

`tavern-gui` (`tavern-gui.exe` on Windows) starts with a **double-click**, without a console.
It uses the same data folder as the CLI: placed side by side, the two programs share identity,
contacts and groups. It writes like a terminal, in the **terminal font of your system**, read
from disk at launch: Cascadia Mono or Consolas on Windows, Menlo on macOS, DejaVu Sans Mono
(or Noto Sans Mono, Liberation Mono, Ubuntu Mono) on Linux; titles in its bold. The "tavern"
title is in Minecraft Standard Bold (public domain, built into the program).

1. On first launch, it creates your identity (passphrase); afterwards, it unlocks it.
2. It connects to Tor and publishes your onion service (a few seconds); its address shows in
   the header.
3. On the left: your groups (`#cave`) and contacts (`@alice`), with the number of unread
   messages, each in its color (green by default; set in the `contact` and `members`
   dialogs, or with `/color`); on the right: the chosen conversation. Arrived messages are read every 5 seconds,
   in the background (the window does not freeze during a long fetch); your messages carry the
   same delivery mark as in the room (`…`, `✓`, `✓ 2/3`, explained on hover), and a received
   message the same "?" as long as its session is not confirmed.
4. Under the title, a badge shows the network state: `● connecting to Tor…` in grey,
   `● online · 2 pending` in green (2 messages are waiting for their recipient to be online),
   `● offline since 07:40` in yellow (the error shows on hover).

| Button | Effect |
|---|---|
| `+ contact` | adds a contact: "Invite with a code" draws a [one-time code](#invitation-codes) to give them, "Accept a code" enters theirs, "Paste their key" takes their `taverne2:...` key; shows the fingerprint to check |
| `+ group` | creates a group you own, ticking the contacts to invite |
| `my key` | your public key ("Copy key" button) and your fingerprint, to give to your contacts |
| `received files` | list of received files (kept encrypted), with "Save as…" for each |
| `fetch` | reads the arrived messages right now |
| `settings` | cover traffic (off, low, high), history duration, WebTunnel bridges (paste a line, remove one), "Restart all conversations…" (after opening an [older copy](#backup)), emergency wipe |
| `help` | list of the input line commands (like `/help`), in a separate window that can stay open |
| `file…` | sends a file or a folder; you can also **drop** it on the window |
| `members` | (group header) members and fingerprints; the owner brings in one of your contacts or removes a member, the others can leave the group; the group's color; "Forget history…" |
| `contact` | (contact header) their fingerprint, their color, "Delete this contact…" and "Forget history…" |
| `older…` | (top of a conversation) reloads the previous 500 messages from history |

Removing a member, leaving a group, deleting a contact, forgetting a history, shortening its
duration or restarting all conversations first opens a confirmation that says what will be lost. The conversation of a deleted
contact disappears from the list; a group you left stays, struck through.

The input line (`>`) also accepts **the same commands as the room** (`/j`, `/msg`, `/r`,
`/who`, `/add`, `/remove`, `/leave`, `/delete`, `/forget`, `/history`, `/color`, `/cover`,
`/bridges`, `/reset`, `/file`...), with **Tab** completion (commands, contacts, groups, members,
durations, colors). `/j` and
`/msg` open the conversation like a click in the list; `/who` opens the `members` or `contact`
dialog, and destructive actions go through the same confirmation as the buttons. **Enter**
sends, **Shift+Enter** adds a line break; a paste keeps its lines (the area grows up to 5
lines, then scrolls) and, as in the room, a multi-line input is never a command. A command
that is not understood stays in the input, to be fixed.

Each conversation opens on its last 2000 messages, reloaded from history; times are in local
time, as in the room.

### History

What you send and receive is kept **encrypted** in `historique/`, one conversation per folder
(secret name), in 64 KiB slices padded with zeros: only the last one is rewritten. The CLI,
the room and the window all write it, and read it back going backwards.

| Where | Duration | Forget a conversation |
|---|---|---|
| Window | `settings`, "History" section | "Forget history…" in `contact` or `members`, or `/forget` |
| Room | `/history [duration]` | `/forget` |
| CLI | `tavern-cli history keep <duration>` | `tavern-cli history forget <conversation>` |

- **Unlimited** by default; `1y`, `30d`, `7d` or `1d`: anything older is destroyed (at each
  change, then at most once an hour while fetching); `off`: nothing is kept, and what was is
  destroyed. Shortening the duration asks for confirmation.
- **Deleting a contact** also destroys your history with them; leaving a group does not.
- A private message from a group member who is not in your contacts is not kept.
- A tampered slice is skipped (and reported), without losing the others.
- A line received through a session not yet confirmed keeps its "?"; `confirmees.tvc`
  (encrypted, fixed size) remembers the sessions confirmed since. Damaged or lost, it gives
  some lines their "?" back, never the reverse.
- A slice emptied by the duration is overwritten with random bytes before being deleted; on an
  SSD, blocks may survive: encryption is what protects.

### Received files

A received file is **never written in plaintext**: it is stored encrypted in `recus/`, under a
random name (its original name, its sender and its date are encrypted with it). To use it, you
take a **plaintext** copy out to a place of your choice:

| Where | How |
|---|---|
| Window | `received files` button, then "Save as…" |
| Room | `/files`, then `/save <n> <path>` |
| CLI | `tavern-cli files list`, then `tavern-cli files save <n> <path>` |

The path is an existing folder (the original name is reused there, `1_name` if already taken)
or the path of a file that does not exist yet: nothing is ever overwritten. Decryption is done
block by block; a tampered file is refused and no partial copy remains. **This copy is no
longer protected by tavern**, and the emergency wipe does not touch it.

**Folders.** `/file`, `--file` or a drag-and-drop also accept a folder: it leaves as a tar
archive (written in pure Rust, dates and owners zeroed, symbolic links ignored), encrypted and
split like any file; its name ends with `/` in the encrypted stream. On receipt, the archive
is checked in full before being stored (and again before being saved): only files and folders
are accepted, no absolute path, no `..`, no `\` or `:`, each name sanitized like a received
file name, no two entries at the same path (ignoring case), 10,000 entries and 32 levels at
most. "Save as" recreates the folder under a new name, without overwriting anything, and
erases it if it fails along the way: the recipient never has an archive to open themselves.

### Emergency wipe

Destroys identity, contacts, sessions, groups and received files at once, **without asking for
the passphrase**:

| Where | How |
|---|---|
| Window | **Esc three times** (within 2 seconds, on any screen), `/wipe`, or `settings` then "Emergency wipe…" |
| Room | `/wipe` |
| CLI | `tavern-cli wipe` |

You then have to type `WIPE` to confirm; any other answer cancels. `identite.key` is destroyed
first (without it, everything else is unreadable), then each file is overwritten with random
data before being deleted. The window and the room close at once.

The connection to Tor is cut first; pending (`sortants/`) and arrived (`arrivees/`) messages
are destroyed with the rest.

**Limit**: on an SSD (and with some file systems or backups), overwriting a file does not
guarantee that the old blocks physically disappear. The main protection remains the encryption
by your passphrase; the wipe makes recovery much harder.

### Portable mode

By default, everything is stored in `tavern-data/` **next to the executable**: nothing is
written to the system. For another location: `--data <folder>` or the `TAVERN_DATA` variable.

```
tavern-data/
  format         data folder format (a number, in clear)
  identite.key   encrypted private keys
  identite.pub   public key to give out
  contacts/      contacts (name and public key), encrypted: <secret name>.tvc
  groupes/       member lists of your groups, encrypted
  sessions/      conversation state (Double Ratchet), encrypted
  recus/         received files, encrypted (content and name): <random>.tvr
  historique/    conversation history, encrypted: <secret name>/<n>.tvh, 64 KiB slices,
                 and confirmees.tvc (sessions confirmed since)
  vus.tvv        envelopes already fetched, encrypted
  reglages.tvg   settings (cover traffic, bridges, history duration, colors), encrypted
  tor/           Tor's state and directory cache (public, no key)
  sortants/      messages waiting for their recipient, encrypted (recipient included)
  arrivees/      arrived messages, not read yet, encrypted
```

### Backup

Your whole identity is the data folder: copying it, **with tavern closed**, is the backup. To
restore it, put the copy back in place of the folder (or open it with `--data`) and type the
passphrase it had.

- **An old copy holds old keys.** Each message moves the conversation's keys forward: after a
  couple of exchanges, the sessions in a copy no longer match your contacts', and nothing
  passes any more, in either direction. So after opening an older copy, restart all
  conversations **once**: `/reset` (room or window), "Restart all conversations…" in the
  window's `settings`, or `tavern-cli reset-sessions`. Your next message to each contact opens
  a new session, which they accept on their own; what they write to you before that round trip
  is done may be lost. Contacts, groups, history and received files stay as they were in the
  copy.
- **Never run two copies at once**, on one computer or two: each would move the same sessions
  forward on its own, and messages would be lost. Tavern runs on one device at a time; to change
  computers, close it, move the folder, and open it on the other one.
- **Keep the copy as safe as the folder.** It is encrypted by your passphrase like the
  original, but whoever gets it and your passphrase reads what its history had kept, even after
  you erased it from the folder.

### Updating

Replace the programs and keep `tavern-data/`. From 1.0 on, every 1.x version:

- opens a data folder written by any earlier 1.x (the `format` file says which format it is;
  a folder written by a newer version is refused, with a message asking you to update);
- talks with contacts on any 1.x version: each side announces its major version and its
  capabilities when connecting, and a feature added in a later 1.x is only used when both
  sides have it.

A change that cannot keep this promise will be called 2.0. With a contact on another major
version, tavern names them in a warning and says which of you must update; nothing passes
between you until then. Data folders from versions before 1.0 cannot be opened: start a new
one.

## Platforms

Each archive is **portable** and contains both programs: `tavern-cli` (CLI and terminal room)
and `tavern-gui` (graphical interface). Nothing to install: unpack, run.

| System | CLI `tavern-cli` | Window `tavern-gui` |
|---|---|---|
| Windows x86_64 | static CRT, no installer | same, without a console |
| Linux x86_64 / aarch64 | **static musl**: runs on Arch, Debian/Ubuntu, RHEL/Fedora | glibc 2.28 or later (RHEL/Rocky/Alma 8 and 9, Debian 10+, Ubuntu 20.04+, Fedora, Arch); X11 (or XWayland) and OpenGL, present on any desktop |
| macOS | **universal** (Apple Silicon + Intel) | universal |

**Full Rust**: no dependency compiles or links C code; only bindings to the system (kernel,
Windows API, Apple frameworks) are allowed. **One exception**: SQLite, which Tor (arti)
requires for its directory cache. It is compiled into the binary, never taken from the system,
and the script refuses any other C code, even pulled in the same way. TLS goes through rustls
with RustCrypto's cryptography (no `ring` or `aws-lc`). CI checks it for each target
(`outils/verifier-rust-pur.sh`).

The window cannot be static on Linux: it loads X11 and OpenGL at launch, which a static musl
binary cannot do. It still needs no C code at build time (X11 only, no native Wayland: its
crate compiles a C file).

The archives are built by GitHub Actions (`.github/workflows/build.yml`) at each push; pushing
a tag (`v0.19.0`, for example) creates a release with the archives, their SHA-256 hashes, and
the notes of this version taken from [CHANGELOG.md](CHANGELOG.md). Until the project is
complete, only the latest release keeps its archives: older versions are incompatible and
less safe. Each one stays available as a git tag, and the changelog tells what each brought.

On macOS, an unsigned downloaded binary is blocked by Gatekeeper:
`xattr -d com.apple.quarantine ./tavern-cli ./tavern-gui`

### Building it yourself

```sh
cargo test --release --features fenetre
cargo build --release                       # CLI only
cargo build --release --features fenetre    # CLI + window
# Static Linux (CLI):
rustup target add x86_64-unknown-linux-musl && cargo build --release --target x86_64-unknown-linux-musl
cargo deny check                            # dependency audit (cargo install cargo-deny)
```

The Rust version is pinned by `rust-toolchain.toml` (rustup installs it by itself): the same
for everyone, a condition for a reproducible build. `cargo deny check` (`deny.toml`) refuses a
dependency with a known vulnerability (RustSec database), a license incompatible with the GPL
or a source other than crates.io; each exception there is justified. CI checks it before any
published build, with GitHub actions pinned by their commit hash.

### Reproducible builds

A published binary rebuilds identically, byte for byte: same commit, same Rust version
(`rust-toolchain.toml`), same target, and same build system as CI (its linker matters: GitHub
images `ubuntu-latest`, `windows-latest` and `macos-latest` at release time, AlmaLinux 8
container for the Linux window).

```sh
git checkout v0.19.0                                       # the version to check
outils/compiler-publication.sh x86_64-unknown-linux-musl   # Linux CLI
outils/compiler-publication.sh x86_64-unknown-linux-gnu --features fenetre --bin tavern-gui
sha256sum target/x86_64-unknown-linux-musl/release/tavern-cli  # compare with the binary in the archive
```

The machine's paths (cargo folder, repository folder) are stripped from the binary
(`--remap-path-prefix`), Windows linking is deterministic (`/Brepro`), and the archives have
fixed permissions, owners, dates (the commit's) and file order. CI checks it at each build:
each binary is rebuilt in another folder, with another `CARGO_HOME`, and must be identical
(`outils/verifier-reproductible.sh`). The published macOS binary is universal: it joins both
architectures (`lipo`), each of which can be checked on its own.

### Verifying a release

Each published archive carries a **provenance attestation** (Sigstore, public transparency
log): it proves that the archive comes from a given commit of the repository, built by CI,
with no key to keep or to hand out.

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing                      # the archive is intact
gh attestation verify tavern-linux-x86_64.tar.gz --repo Mlp536d/Tavern   # and comes from CI
```

The attestation does not protect against a compromised repository (booby-trapped code would be
attested like the rest): rebuilding a reviewed commit yourself and comparing the hashes (above)
does.

## Fuzzing

A random envelope is rejected at the first block by Poly1305: a naive fuzzer would never reach
the inner parser. Each layer thus has its own target, and the inner layers receive data
encrypted with a known key (`envelope::fuzzing`, compiled only under `cfg(fuzzing)` or in
tests).

| Target | What is attacked |
|---|---|
| `enveloppe` | a whole arrived object: size, header, trying the sessions then the handshake (ML-KEM, X25519) |
| `en_tete` | a plaintext ratchet header that a contact would forge: X25519 and ML-KEM keys (coefficients out of range), ML-KEM ciphertext, counters, presented to a real session |
| `blocs` | splitting into blocks and the "payload length" field |
| `flux` | plaintext stream: type, name, u16/u64 lengths |
| `cle_publique` | import of a `taverne2:...` key received from a third party |
| `liste_groupe` | member list of a group: nicknames, embedded bundles, epoch, signature |
| `fichier_recu` | encrypted received file read back from `recus/`, and its metadata |
| `historique` | encrypted history slice read back from `historique/`, and its plaintext (entries, session to confirm, padding); file of confirmed sessions |
| `trame` | peer protocol: frames (objects, padding) received from a stranger by the onion service |
| `canal` | peer channel (TVT2): opening read by the service, reply read by the client, records; what is accepted is the original |
| `manifeste` | manifest of a large file sent in chunks (size, key, names and hashes) |
| `dossier` | tar archive of a received folder: booby-trapped paths (`..`, absolute, `\`), entry types, sizes |
| `webtunnel` | pasted bridge line (often copied from elsewhere) and HTTP response of the site that hides the bridge |
| `invitation` | invitation code as typed, the invitee's message read by the host and the host's reply read by the invitee (anyone with the code can send them); what is accepted is the original |

```sh
# Linux / macOS, nightly toolchain:
cargo install cargo-fuzz
cargo +nightly fuzz run flux -- -max_total_time=300
```

Without nightly (Windows included), `cargo test` runs fixed-seed mutation tests: tens of
thousands of altered inputs, with two properties checked: no panic, and no alteration accepted
as a valid message. CI runs each `cargo-fuzz` target for 3 minutes at each push.

**First bug found**: a content length of `u64::MAX` in the plaintext stream caused an integer
overflow (`p + n`) and a panic in debug. Fixed with `checked_add`; the test
`regression_longueur_u64_max` keeps it from coming back.

## Envelope format

A summary; every field is detailed in the [specification](SPECIFICATION.md#6-envelopes).

```
header (3472 bytes, constant size, no identifier at all):
  ephemeral X25519 key (32) | ML-KEM-768 ciphertext (1088) | encrypted ratchet header (2352)
  (the first 1120 bytes carry the session initiation until the contact's first
   reply, then random bytes)
ratchet header, encrypted with the chain's header key:
  nonce (24) | [ratchet X25519 key (32) | ML-KEM-768 key (1184) | ML-KEM-768 ciphertext (1088)
              | previous chain no. (4) | no. (4)] | tag (16)
  (keys and ciphertext stay the same for a whole chain: they change at each ratchet step,
   where the root key advances by KDF_RK(rk, DH || ML-KEM secret))
N encrypted blocks of 4112 bytes (4096 + 16-byte Poly1305 tag), key = ratchet message key:
  [payload length u16][data][padding]
  payload lengths: 4094 (full blocks), then at most one partial block, then empty blocks
  (padding in steps: N rounded by Padmé, capped at the size of a 1 MiB chunk)
  nonce = start of SHA-256(header) || block number;
  associated data = context || SHA-256(header) || number || "last block?"

plaintext stream (spread over the blocks):
  type | group? | [group id | epoch] | name length | name | length | content
```

Message types: text, file, group list, attachment reference, chunk manifest, and nudge: an
empty control message, never shown, which lets the contact confirm a new session (see
[post-quantum authentication](#post-quantum-authentication)). An attachment has the structure
of an envelope (random header, blocks encrypted with its own key): it cannot be told apart
from a message meant for someone else.

The recipient recognizes an envelope by first trying the header keys of its sessions (fast),
then its prekeys with the identity key of each of its contacts.

## Post-quantum authentication

Each identity has three long-term keys, all covered by the fingerprint: X25519 (handshake),
Ed25519 (signature of the prekey and of group lists, onion address) and **ML-KEM-768**. The
`taverne2:` public key is about 3,400 characters long.

The handshake mixes X25519 and ML-KEM, but only authenticates the initiator by X25519: whoever
could break it could open a session in a contact's name. The first Double Ratchet step, in
each direction, closes this gap without a signature:

- the initiator announces, in the headers of its first chain, its **long-term** ML-KEM key
  (not a fresh one), and encapsulates to the responder's: only the real responder can read the
  session;
- the responder checks that the announced key is indeed their contact's, and encapsulates its
  reply to it: only the real contact can read it, and thus write the next chain;
- when the responder receives that next chain, the session is **confirmed** on its side
  (`Ratchet::confirmee`). On the initiator's side, it is confirmed from the start.

What arrives before that, on the first chain, is only authenticated by X25519: these messages
carry a "?" in the room, the window, the CLI and history, until the confirmation. So as not to
wait for each side to write, the round trip happens **on its own**: at the end of a fetch, on
each session waiting for our message, tavern sends a **nudge** (an empty control message, the
size of a short text, never shown). A group owner sends its group lists again instead, which
the contact had set aside for lack of confirmation. At most two control messages per new
session.

A session awaiting confirmation takes no one's place: each contact keeps its 3 most recent
confirmed sessions, plus 2 awaiting confirmation. Messages are written on a confirmed session,
and on a session awaiting confirmation only when there is no other. No envelope size changes,
and messages stay deniable: there is still no signature.

## Peer channel (TVT2)

Each connection from a peer (the client) to another's onion service (the service) starts with
a fixed-size handshake (`src/canal.rs`), without a signature:

- **opening** (2,352 bytes, after `TVT2`): the client sends an ephemeral X25519 key, an
  ML-KEM-768 ciphertext to the service's **long-term** key, and an ephemeral ML-KEM-768 key;
  then its own Ed25519 key, encrypted under a key drawn from that ciphertext and from a
  Diffie-Hellman with the service's X25519 key. Only the real service can read who is calling;
- **reply** (2,208 bytes): the service sends its ephemeral X25519 key, a ciphertext to the
  client's **long-term** ML-KEM key, and a ciphertext to the ephemeral key;
- the channel keys (one per direction) mix the three ML-KEM secrets and three Diffie-Hellmans
  (ephemeral-static, ephemeral-ephemeral, static-static), bound to the fingerprints of both
  sides and to the whole exchange.

Only the two real peers have these keys: the client knows it is talking to the real recipient
(a `✓` can only come from them), the service knows who is calling, even against someone who
could break X25519 or pose as an onion service. The ephemeral keys give the channel **forward
secrecy**. A caller who is not a correspondent receives a reply of the same shape, drawn at
random: nothing tells them whether they are a contact, and nothing they send is stored.

Each side first announces its **version** in the channel: tavern's major version and one bit
per optional feature. Every 1.x talks with every 1.x, a feature is only used if both sides
announced it, and a contact on another major version is named in a clear warning on both sides.

Then each frame (object, padding or end) travels in a **record**: length (4 bytes) and
XChaCha20-Poly1305, with a counter per direction as the nonce (replay, reordering and
reflection refused); so does each receipt. A fake message keeps, in each direction, the exact
size of a short message. The service stores each object in the name of the authenticated
client: a single sender only has 1,000 places in the arrival queue.

## Invitation codes

Pasting a 3,400-character key is a chore: an invitation code replaces it (`src/invitation.rs`).
The host draws a code of 16 characters, 4 digits and 2 words of 5 letters (`4127-amber-nylon`,
the 927 five-letter words of the EFF's long wordlist: about 33 bits), valid **10 minutes** and
for **one use**. Both sides derive the same keys from it:

```text
slot      = unix time / 600                                  (10 minutes)
seed      = Argon2id(code, salt = "taverne-v2/invitation" || slot)   256 MiB, 2 passes
onion     = HKDF(seed, "taverne-v2/invitation/onion")        key of the temporary onion service
access    = HKDF(seed, "taverne-v2/invitation/decouverte")   its discovery key (restricted)
k_invitee = HKDF(seed, "taverne-v2/invitation/cle-invite")   invitee -> host
k_host    = HKDF(seed, "taverne-v2/invitation/cle-hote")     host -> invitee
```

The host publishes a **temporary onion service** under `onion`, restricted to `access`. The
invitee computes the same address and connects (it tries its slot, the previous one and the
next one, since the code may have been drawn in the previous slot and clocks differ a little;
for 5 minutes, while the host publishes). Then, in two messages of the same fixed size:

```text
invitee -> host:    nonce (24) | XChaCha20-Poly1305(k_invitee, version | invitee's taverne2 key)
host -> invitee:    nonce (24) | XChaCha20-Poly1305(k_host, version | host's taverne2 key),
                    AAD bound to the SHA-256 of the invitee's message
```

Each message starts with the same version announcement as the peer channel; with another major
version, the host still answers, and both sides say why the exchange stopped.

Each side saves the other under the name it chose, then the temporary service stops: the code
is burnt, whether the exchange succeeded or not. The slot is in Argon2's salt: nothing can be
computed in advance, and a Tor directory, which sees the temporary service, would have to try
every code through Argon2 within the 10 minutes to find it. The window and the room use the
Tor connection already open; `tavern-cli contact invite` makes its own, and only draws the code
once connected, so that the 10 minutes are not spent on it.

## Roadmap

1. ✅ Security: fuzzing the envelope parser (`cargo-fuzz`)
2. ✅ Hybrid post-quantum encryption, fixed-size blocks
3. ✅ Link between contacts: prekeys + Double Ratchet (forward secrecy, missing messages)
   - Double Ratchet with encrypted headers (`src/ratchet.rs`)
   - Hybrid X25519 + ML-KEM handshake, signed prekey in the `taverne2:` bundle (`src/handshake.rs`)
   - Per-contact sessions, simultaneous first messages, initiation replay, encrypted storage (`src/session.rs`, `src/storage.rs`)
   - Envelope v2: deniable messages, constant-size header (`src/envelope.rs`)
4. ✅ Groups: shared discussions and files; only the owner adds or removes members
   - Member list signed by the owner, increasing epochs (`src/group.rs`)
   - Group messages in the encrypted stream, one envelope per member
   - Group storage, CLI, fetch with messages put on hold
   - Large files encrypted only once, only the key goes through the sessions
5. ✅ Terminal interface (TUI): rooms and private messages, sober terminal look inspired by bitchat
   - ✅ `client` module shared by the CLI and the TUI: the fetch passes on events already sanitized, before advancing the ratchet (`src/client.rs`)
   - ✅ `tavern-gui` window (egui): conversation list and conversation, double-click, same data folder (`src/fenetre/`)
   - ✅ `tavern-cli room`: an IRC-like column, `/j` `/msg` `/r` `/who` `/file` commands, automatic fetch (`src/salon/`)
   - ✅ Shared commands and completion (`src/commande.rs`), local time, network badge (`src/statut.rs`)
   - ✅ Emergency wipe (`src/effacement.rs`); received files and `vus` encrypted, "Save as" (`src/recus.rs`)
   - ✅ Encrypted contacts: the whole data folder is encrypted (`src/storage.rs`)
   - ✅ Sending folders: pure Rust tar archive, checked extraction, fuzzing target (`src/dossier.rs`)
6. ✅ Peer to peer over Tor (arti, pure Rust): each peer is an onion service, no public DHT, transport behind a `Transport` trait
   - ✅ `Transport` trait: two local queues (send, arrival), never any network in the call (`src/transport.rs`)
   - ✅ Built-in Tor (arti): embedded SQLite as the only exception to full Rust, TLS by RustCrypto, onion keys in memory only, `tavern-cli network` (`src/tor.rs`)
   - ✅ Onion service per identity: address derived from the Ed25519 key by blinding (`taverne-v2/onion`), bundle unchanged, private key in memory only; end-to-end reachability test
   - ✅ Sending over Tor: peer protocol (`src/protocole.rs`, `trame` fuzzing target), encrypted queues and network engine (`src/reseau.rs`), `tavern-cli online`; a message for an offline contact waits, encrypted, and leaves as soon as both are online, without any relay
   - ✅ Room and window online over Tor (badge: connecting, online, pending messages); mailbox removed
7. ✅ Delivery: receipts, large files, cleanup (the "rotating-label mailboxes" planned here
   were meant for the mailbox, removed in step 6)
   - ✅ Delivery receipts (`…`, `✓`, `✓ 2/3`) in the room and the window, taken from the send queue: nothing more on the network (`src/statut.rs`)
   - ✅ Deleting a contact destroys what still waits for them in the send queue, unless they are a member of one of your groups; when the network starts, what waits for someone no longer known is destroyed too
   - ✅ Portable mode on a FAT or exFAT USB stick: arti's permission check is lifted when the file system has no permissions (nothing secret in `tor/`)
   - ✅ Large files in 1 MiB chunks, each encrypted with its own key (HKDF, `taverne-v2/morceau`), resume of an interrupted send; no object of more than about 1 MiB on the network (`src/morceaux.rs`, `manifeste` fuzzing target)
   - ✅ Attachments and chunks removed with their message; any arrived object that no fetch opens (orphan piece, message from a stranger, replayed or damaged) is destroyed after 7 days
8. ✅ Stronger anonymity on Tor: cover traffic and random delays before sending (mixnet ruled out: gateways, heavy dependencies, end of peer to peer)
   - ✅ Padding frame in the peer protocol: the exact size of a short message, acknowledged then thrown away without writing anything (`src/protocole.rs`, `trame` fuzzing target)
   - ✅ Random clock (Poisson process, 2 min on average): at each tick, the real messages waiting for one recipient leave (the one that has waited longest: a group send spreads over several ticks), otherwise a fake one to a random contact; real messages replace fake ones (`src/reseau.rs`)
   - ✅ Level adjustable on the fly (`/cover`, `tavern-cli cover`): off, low (2 min), high (20 s); stored encrypted (`reglages.tvg`), "low" by default
9. ✅ Network camouflage: WebTunnel bridges, padding in steps
   - ✅ WebTunnel bridges in pure Rust (`src/webtunnel.rs`, `webtunnel` fuzzing target): local SOCKS server for arti ("unmanaged" transport), TLS by RustCrypto with Mozilla's authorities (`webpki-roots`) or the `cert=` fingerprint, same request as the Go client; `tavern-cli bridges`, `/bridges`; Tor only goes in through the bridges
   - ✅ File padding in steps (Padmé, at most 12 % overhead, capped at one 1 MiB chunk) (`envelope::blocs_remplis`)
   - Later: obfs4, once a Rust implementation has matured (today a single recent fork, not audited); Elligator, only if an envelope ever leaves Tor
10. ✅ Restricted discovery: the onion service can only be reached by contacts
    (Tor client authorization keys), so that your presence is no longer visible
    to someone who only has your public key
    - ✅ Discovery key per pair and per direction, derived from the X25519 identity keys
      (HKDF, `taverne-v2/decouverte`): each side computes it, the bundle does not change
      (`Identity::secret_decouverte`); the engine hands it to Tor, in memory, before reaching
      a contact or a group member (`tor::joindre`). No effect on a service that is still open
    - ✅ Restricted service (0.13, `restricted-discovery` option of `tor-hsservice`): only
      contacts and the members of your groups (160 at most) can read your descriptor; list
      reloaded on the fly at each fetch (`tor::restreindre`), throwaway key if it is empty;
      adding each other is required, a message to someone who has not added you yet waits in
      the send queue; test on the real network (`--ignored restreint`): refused without a key
      and with another key. Limit: the publication of the descriptor stays visible (removing a
      contact, first deferred until the introduction points were renewed, is immediate since
      step 12)
11. ✅ Towards a usable version (v0.14): no compatibility between versions until then
    - ✅ Legacy cleanup (migrations and old formats removed)
    - ✅ Full security review: `fsync` of the folder after a rename, group identifier bound to
      the owner's key, pieces named after their hash, refused envelope destroyed after a
      warning, timeouts on incoming connections, range check of ML-KEM keys (FIPS 203), data
      folder lock between programs
    - ✅ Interfaces: a paste runs nothing and keeps its lines (room and window), fetch in a
      background thread (`releve::Releveur`)
    - ✅ Release chain: GPL-3.0-or-later license, blocking dependency audit (`cargo-deny`,
      exceptions justified in `deny.toml`), Rust and GitHub actions pinned, reproducible
      builds checked by CI, provenance attestations (Sigstore)
    - ✅ Written threat model ([THREAT-MODEL.md](THREAT-MODEL.md)); "What it protects" section
      laid out adversary by adversary
12. ✅ Before the first version (v0.15): immediate removal, complete window, encrypted
    history, post-quantum ratchet
    - ✅ Immediate removal: a removed correspondent (contact deleted, no group in common
      anymore) makes the onion service restart with new introduction points (fresh local
      nickname at each launch, old state forgotten); an addition is still allowed on the fly.
      Test on the real network (`--ignored revocation`): the removed peer is refused after the
      restart, even with the old descriptor. The service of a session that ended (failure, new
      bridges) stops with it
    - ✅ Complete window: `members` (add, remove, leave), `contact` (delete) and `settings`
      (cover traffic, bridges, emergency wipe) dialogs; commands shared by the room and the
      window, `/add`, `/remove`, `/leave`, `/delete`, each destructive action confirmed,
      checked before the question (`Client::verifier`) and carried out in one place
      (`Client::detruire`); member completion after `/remove`
    - ✅ Encrypted history (`src/historique.rs`): fixed-size 64 KiB slices per conversation,
      bound to their folder and rank (AAD), only the last slice rewritten; written by the
      client (CLI, room, window); adjustable duration (unlimited by default, 1 year to 1 day,
      off), shortened after confirmation; `/forget` and "Forget history…"; contact deleted
      with its history; reloaded at startup (2000 lines) then going backwards (PageUp,
      "older…"); `historique` fuzzing target
    - ✅ Post-quantum ratchet: at each DH ratchet step, a fresh ML-KEM-768 key and an ML-KEM
      ciphertext (to the last key received; at the first step, the prekey's) in the encrypted
      header, `KDF_RK(rk, DH || ML-KEM secret)`; post-quantum healing. 3472-byte header
      (short text: 7584). Received ML-KEM key checked (coefficients < q) before any
      computation; ML-KEM private keys erased from memory (`zeroize` option of `ml-kem`);
      `en_tete` fuzzing target
13. ✅ Post-quantum authentication (v0.16), without signatures: messages still deniable,
    envelope sizes unchanged
    - ✅ Long-term ML-KEM-768 key in the identity and the fingerprint; first ratchet step
      encapsulated to it in each direction, key announced by the initiator checked; session
      confirmed at the second step on the responder's side (`Ratchet::confirmee`)
    - ✅ Confirmed sessions first (3 confirmed and 2 awaiting confirmation per contact);
      automatic nudge (empty control message, or group lists sent again by the owner); group
      lists accepted from the owner alone, through a confirmed session
    - ✅ "?" mark on messages from a session awaiting confirmation, removed on confirmation:
      room, window, CLI and history (`confirmees.tvc`, covered by the `historique` fuzzing
      target)
14. ✅ Post-quantum network peer (TVT2 protocol, v0.17): each connection between peers
    authenticated, both ways, by the long-term keys of the fingerprint, then encrypted
    - ✅ Channel (`src/canal.rs`, `canal` fuzzing target): hybrid handshake without signature
      (ML-KEM-768 to each side's long-term key and to an ephemeral key, ephemeral and
      long-term X25519); client identity readable by the service alone; unknown client
      treated as a fake client (nothing tells whoever tries whether they are a contact);
      XChaCha20-Poly1305 records, one key and one counter per direction
    - ✅ Network engine on TVT2 (`src/reseau.rs`, `src/protocole.rs`): each connection (real
      message or fake) opens the channel; frames and receipts travel encrypted inside it, an
      object only leaves the send queue on the real recipient's receipt; the service stores
      nothing before authenticating the client, nor anything from a peer who is not a
      correspondent; a fake message keeps, in each direction, the exact size of a short
      message; test on the real network (`--ignored tvt2`): object and fake message delivered
      to a restricted service
    - ✅ Share of the arrival queue per sender: each object is stored in the name of the
      authenticated peer (in the encrypted header of the file), 1,000 places per sender on
      top of the overall bound of 20,000; a correspondent who fills the queue only blocks
      themselves
15. ✅ English interface (v0.18): window, room, CLI and documentation in English; the messages
    exchanged stay UTF-8 (accents, any script)
    - ✅ Library and room: messages and errors, IRC-style `/` commands (`/msg`, `/who`,
      `/fetch`, `/wipe`...), confirmations `yes` and `WIPE`, durations `unlimited` to `off`,
      cover levels `off`, `low`, `high`
    - ✅ Window: buttons, dialogs, network badge and help
    - ✅ CLI: subcommands (`me`, `send`, `fetch`, `room`, `history keep`...) and clap's help
    - ✅ Documentation: README and [threat model](THREAT-MODEL.md)
16. ✅ Visual review (v0.19): terminal font and colors
    - ✅ Window: ASCII logo aligned as in the room; text and titles in the terminal font of the
      system (Cascadia Mono or Consolas, Menlo, DejaVu Sans Mono...), the "tavern" title in
      Minecraft Standard Bold
    - ✅ Colors of contacts and groups: green by default, 12 terminal colors chosen with
      `/color` or in the `contact` and `members` dialogs; only the name is colored (`@alice`,
      `#cave`, `<alice>`), in the window and in the room alike; stored encrypted with the
      settings (`reglages.tvg`); in a group, an author is recognized by their key, never by
      a nickname
17. ✅ [Invitation codes](#invitation-codes): adding a contact without exchanging keys
    - ✅ One-time code `4127-amber-nylon` (4 digits, 2 words of the EFF's list), valid 10
      minutes; Argon2id with a 10-minute slot in the salt, then HKDF: temporary onion service
      in restricted discovery, and two fixed-size encrypted messages that swap the public keys
    - ✅ Window ("+ contact": "Invite with a code", "Accept a code", "Paste their key"), room
      (`/invite`, `/accept`), CLI (`contact invite`, `contact accept`); the window and the room
      use the engine's Tor connection
    - ✅ `invitation` fuzzing target and mutation test; tested on the real Tor network
18. ✅ Toward 1.0 (v1.0.0-rc.1): freeze the formats, then keep every 1.x compatible with the older ones
    - ✅ [Specification](SPECIFICATION.md): every format and protocol, byte by byte
    - ✅ Dependencies: current RustCrypto generation (ml-kem 0.3, chacha20poly1305 0.11,
      hkdf 0.13, sha2 0.11, argon2 0.6, rand 0.10); ML-KEM private keys stored as 64-byte seeds
    - ✅ [Cryptographic review](CRYPTO-REVIEW.md) of every construction, against the published
      analyses of the designs they come from (not an independent audit): no break, six small
      changes to make before the formats freeze
    - ✅ Review fixes and format cleanup: block nonces bound to the header, prekey ML-KEM key in
      the handshake, Argon2id settings in the identity file (256 MiB), skipped keys forgotten
      after 5 chains, one magic per kind of file
    - ✅ Versions: a `format` file in the data folder, version and capabilities announced in the
      peer channel and in invitation codes
    - ✅ Documentation: [backup](#backup) by copying the data folder, restarting the conversations
      after opening an older copy (`/reset`), [compatibility promise](#updating) for every 1.x

## License

Copyright © 2026 the tavern authors.

tavern is free software, under the **GNU GPL version 3 or later** (`GPL-3.0-or-later`, full
text in [LICENSE](LICENSE)): you can use, study, modify and redistribute it. Whoever
redistributes tavern, modified or not, must do so under the same license and provide its
source code: a derived binary stays verifiable. tavern comes **without any warranty**, to the
extent permitted by law.

Words of the invitation codes: the five-letter words of the EFF's long wordlist, by Joseph
Bonneau and the Electronic Frontier Foundation, under CC BY 3.0 US (see
[assets/mots-invitation.txt](assets/mots-invitation.txt)).

Font built into the window: Minecraft Standard Bold, by Polda18,
dedicated to the public domain (CC0, see [assets/polices/README.md](assets/polices/README.md));
and egui's own fonts (crate `epaint_default_fonts`), under their free licenses (see
`deny.toml`).
