# tavern threat model

This document says **whom** tavern protects against, **what it protects**, which
**assumptions** it relies on, and **what it does not protect**. It describes the current
version; the README details the mechanisms. tavern has not been audited by a third party yet.

## What is protected

| Asset | Example |
|---|---|
| The content | texts, files, folders, file names, group names and members |
| The metadata | who writes to whom, when, how much, how large; that a conversation exists |
| The network identity | your IP address and your contacts' |
| Presence | the fact that you use tavern, or that it is running right now |
| Data at rest | the data folder on your disk (USB stick included) |
| Integrity | a received message is the one your contact wrote, neither modified nor replayed |

## Assumptions

tavern only protects if they hold:

1. **Your device is healthy while tavern runs**: no spyware, no third-party access to your
   open session. A compromised system reads everything you read.
2. **Your passphrase is strong** (at least 12 characters, enforced; a phrase of several words
   is better): it is what protects the data folder (Argon2id, 256 MiB).
3. **You compared your fingerprints out of band** (in person, ideally) at first contact.
   Without this comparison, whoever passed the public key along, or read the invitation code
   in time, may have swapped it. The fingerprint covers all three long-term keys (X25519,
   Ed25519, ML-KEM-768).
4. **The system's randomness** (the operating system's generator) is sound.
5. **Tor** does what it promises: circuits hide the IP addresses of both sides.
6. **The primitives** hold: X25519, ML-KEM-768, Ed25519, XChaCha20-Poly1305, SHA-256, HKDF,
   Argon2id, and their implementations (RustCrypto, dalek, arti).

## Adversaries

For each one: what they get, what they don't.

### Someone watching your network (Wi-Fi, ISP, employer)

- **Does not get**: the content, your correspondents, their addresses, the time or the size of
  your messages. Everything goes through Tor; cover traffic (sends at random intervals, fake
  messages the size of a real one) hides when and how much you write.
- **Gets**: that you use Tor (or, with a WebTunnel bridge, an HTTPS connection to a site), and
  the total amount of traffic. Cover traffic only protects while tavern is open.

### A censor blocking Tor

- **WebTunnel** bridges make the connection look like a visit to an HTTPS site.
- **Limit**: the TLS handshake is rustls's, not a browser's; a censor who classifies TLS
  fingerprints (JA3/JA4) can tell it apart. The site name goes in the clear (DNS, SNI), as for
  any visit. obfs4 is not available in pure Rust yet.

### An adversary who sees the whole network (global, passive)

- **May get**: who talks to whom, by correlating over time the connections at both ends of the
  Tor network. Tor is not designed against this adversary, and tavern uses no mixnet. Cover
  traffic blurs the signal without erasing it.

### A stranger who has your public key

Your public key gives your onion address.

- **Does not get**: a way to reach you (restricted discovery: your service publishes its
  introduction points only encrypted for your contacts and the members of your groups). They
  can neither write to you, nor drop objects on your computer, nor fill your arrival queue.
- **Gets**: that your descriptor is published, so that tavern ran recently (to within a few
  hours). Only give your `taverne2:` key to your contacts.

### Someone who reads your invitation code

An invitation code (`4127-amber-nylon`) replaces the exchange of public keys: whoever holds it
during its 10 minutes can do what your contact would do.

- **Gets**, by using it before your contact: their own key saved under your contact's name on
  your side; or, by publishing the same temporary service in your place, their key saved
  under your name on your contact's side. A code only serves once: your real contact then gets
  an error, which gives the swap away. The code is worth what its channel is worth: read out
  loud, it is safe; sent by message, the operator of that messaging service could read it in
  time.
- **Does not get**: anything once the code was used, or after its 10 minutes. Guessing it
  (about 33 bits) means trying each candidate over Tor, through Argon2id (256 MiB) first.
- **A Tor directory** (HSDir) sees the temporary service's blinded key. To find the code from
  it, it would have to try every code through Argon2id within the 10 minutes; the 10-minute
  slot is part of Argon2's salt, so nothing can be computed in advance.
- **Defence**: compare the fingerprint out loud afterwards, as after pasting a key.

### A malicious contact, or group member

- **Does not get**: proof, for a third party, that you wrote a message (deniability, no
  signature); to impersonate another member; to replace an attachment sent by someone else
  (attachments named after their hash); to copy a group under the same identifier (identifier
  bound to the owner's key); to spread a group list in the owner's place (a list is only
  accepted from the owner, through a confirmed session); to run anything on your computer
  (texts cleaned of escape sequences and bidi controls, file names sanitized, archives checked
  before extraction, received files never opened automatically, nothing run from a paste).
- **Gets**: everything you write to them, of course, and the ability to disclose it (without
  cryptographic proof). They also know when you are online: they can reach your service, and
  the TVT2 channel tells it who is calling (your fake cover messages reach them in your name,
  like the real ones). They can send you a lot, without blocking others: they only have their
  share of the arrival queue (1,000 objects, stored in their name as authenticated by the
  channel), objects of about 1 MiB at most, files of 256 MiB at most, connections cut if too
  slow. Limit: a group owner who adds fake members to it multiplies their shares, up to the
  bound of the whole queue (20,000 objects, destroyed after 7 days without a fetch).
- **Gets**, from a group's member list: a proof, transferable to a third party, that its owner
  created a group with that name and those members. The list is signed by the owner (members
  must not be able to forge it); messages, the handshake and the channel are not.
- **Removal**: deleting a contact (or no longer sharing any group with a member) restarts your
  onion service with new introduction points: their access is cut at once, even with the
  descriptor they kept.

### Malicious Tor relays

- **Do not get**: the content (end-to-end encrypted, on top of Tor's encryption), or the IP
  address of either end (rendezvous circuits).
- They can delay, cut or refuse connections: a message then waits, encrypted, and leaves again
  later; delivery receipts say what has arrived.

### Whoever steals a powered-off device (or a USB stick)

- **Does not get**: anything from the data folder without the passphrase (contacts and their
  names, sessions, groups, received files and their names, pending messages, history,
  everything is encrypted), except your public key `identite.pub`, which is meant to be given
  out.
- **Gets**: the number of contacts and groups, the approximate size of received files, the
  number of conversations kept in history and their volume (in 64 KiB steps), the dates of the
  files (including the last write in each conversation). With your passphrase, they get
  everything still in there, **history included**: a short duration (`/history 7d`) or `off`
  limits what they find.
- **Emergency wipe** (Esc three times, `/wipe`, `tavern-cli wipe`): destroys the identity key
  first. On an SSD or a journaling file system, blocks may survive: encryption is what really
  protects.

### Whoever steals a running device, or gets your keys later

- **Forward secrecy**: messages already fetched stay unreadable (their keys are erased),
  **except what history keeps**: it is encrypted with a key derived from your identity, so
  readable by whoever gets your passphrase. Its duration is adjustable, down to keeping
  nothing (`off`). The very first message of a conversation only gets forward secrecy once
  the prekey it used is erased (90 days after being replaced).
- **Healing**: whoever stole a session's state loses it at the next round trip, even if they
  can break X25519: each step also mixes in a fresh ML-KEM secret.
- **Limit**: an old copy of the data folder keeps the keys and the history of its day. Whoever
  gets it with your passphrase reads what its history had kept, even if you erased it since.
  Restored, it brings back old session keys: its sessions no longer match your contacts' until
  you restart them once (`/reset`, `tavern-cli reset-sessions`). A message key used again after
  a restore never meets the same nonce twice (the nonces depend on the encrypted header, which
  starts with a random value).
- **Limit**: one device at a time. Two copies of the folder running at once would advance the
  same sessions separately, and messages would be lost.

### A quantum attacker ("store now, decrypt later", or active tomorrow)

- **Does not get** the content recorded today: each session's root key depends on ML-KEM-768,
  at the start (handshake) and then at every ratchet step (a fresh ML-KEM key per step). With a
  session's stolen state, they lose it at the next step.
- **Does not get** to pose as a contact: each identity has a long-term ML-KEM-768 key, covered
  by the fingerprint, and the first ratchet step, in each direction, is encapsulated to it. By
  breaking X25519, they can open a session in a contact's name, but not **confirm** it: the
  reply is unreadable to them, and nothing they write afterwards is accepted. A session
  awaiting confirmation does not push out the real ones, and it is written to only when there
  is no other.
- **Limit**: messages from a session not yet confirmed are only authenticated by X25519. They
  carry a "?" until the next round trip, exchanged on its own (an empty nudge on each side, at
  fetch time); a session that is never confirmed keeps its "?". A group list is only accepted
  through a confirmed session of its owner.
- **Does not get**, by posing as a contact's onion service, your envelopes or a misleading
  delivery receipt `✓`: each connection between peers goes through the TVT2 channel, whose
  handshake encapsulates to each side's long-term ML-KEM-768 key. The message stays in your
  send queue. Likewise, they cannot drop anything on your computer in a contact's name.
- **Limit**: Tor itself remains classical (X25519, Ed25519). A quantum attacker could get past
  restricted discovery, or, if they record traffic today, later find out which onion service
  you were connecting to. The content, and the identity presented in the channel, stay out of
  reach.

### The supply chain

- Dependencies: pure Rust (except SQLite, required by Tor, embedded), crates.io only,
  blocking audit of known vulnerabilities and licenses (`cargo-deny`), fuzzing of the parsers.
- Releases: Rust version and CI actions pinned, reproducible builds checked in CI, provenance
  attestations (Sigstore): you can check that a binary comes from a given commit, and rebuild
  it yourself identically.
