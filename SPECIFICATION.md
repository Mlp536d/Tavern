# tavern specification

This document describes every format and protocol of tavern, byte by byte: what goes over
the network, and what is written in the data folder. It describes the code **as it is**
(version 0.20). Each change to a format updates this document in the same commit. At 1.0,
it becomes the reference that every 1.x version keeps to.

The [README](README.md) explains the design choices and the [threat model](THREAT-MODEL.md)
what they protect against. This document says how things are encoded, not why, except where
the reason decides the encoding.

**Identifiers.** The project was called "taverne" until version 0.9. Domain-separation
strings (`taverne-v2/...`) and the public key prefix (`taverne2:`) keep that name for good:
renaming them would change every key and address. Names of files in the data folder are
French (`identite.key`, `recus/`...) and are part of the format too.

## Contents

1. [Conventions](#1-conventions)
2. [Primitives](#2-primitives)
3. [Identity](#3-identity)
4. [Session establishment](#4-session-establishment)
5. [Double Ratchet](#5-double-ratchet)
6. [Envelopes](#6-envelopes)
7. [Attachments, chunks and folders](#7-attachments-chunks-and-folders)
8. [Groups](#8-groups)
9. [Onion addresses and restricted discovery](#9-onion-addresses-and-restricted-discovery)
10. [Peer protocol (TVT2)](#10-peer-protocol-tvt2)
11. [Invitation codes](#11-invitation-codes)
12. [WebTunnel bridges](#12-webtunnel-bridges)
13. [Data folder](#13-data-folder)
14. [Limits](#14-limits)
15. [Domain separation](#15-domain-separation)
16. [Versions](#16-versions)

## 1. Conventions

- `a || b` is concatenation. `[n]` after a field is its size in bytes.
- All integers are unsigned and **big-endian**: `u8`, `u16`, `u32`, `u64`.
- A string is UTF-8, preceded by its length when the field says so (`len u8 | bytes`).
- `H(x)` is SHA-256. `x[..n]` is the first `n` bytes of `x`.
- `HKDF(salt, ikm, info, L)` is HKDF-SHA256 (RFC 5869), extract then expand. `salt = none`
  is the RFC's default (32 zero bytes). `HKDF-Expand(prk, info, L)` is the expand step alone.
- `AEAD(k, nonce, aad, pt)` is XChaCha20-Poly1305: 32-byte key, 24-byte nonce, output
  `ciphertext || tag[16]`, as long as `pt` plus 16.
- `DH(a, B)` is X25519. **A result of all zeros is refused** (small-order point): the
  operation fails, and the message, connection or file is rejected.
- `hex` is lowercase hexadecimal, unless stated otherwise.
- Every parser is strict: a length that runs past the end, a byte left over, an unknown
  version, flag or type is an error. Data from the network or from the data folder is hostile
  until authenticated, and lengths are checked before any allocation.

## 2. Primitives

| Use | Primitive | Sizes |
|---|---|---|
| Key agreement | X25519 (RFC 7748) | public 32, secret 32 |
| Signature | Ed25519 (RFC 8032), strict verification (`verify_strict`: no small-order or non-canonical keys and signatures) | public 32, seed 32, signature 64 |
| Post-quantum KEM | ML-KEM-768 (FIPS 203) | `ek` 1184, private key stored as its seed (64), ciphertext 1088, secret 32 |
| Authenticated encryption | XChaCha20-Poly1305 | key 32, nonce 24, tag 16 |
| Hash | SHA-256 | 32 |
| Key derivation | HKDF-SHA256 | |
| Passphrase | Argon2id, version 0x13 | |

An ML-KEM public key read from outside passes the FIPS 203 modulus check before use: each of
its 768 12-bit coefficients (the first 1152 bytes) must be below q = 3329. The last 32 bytes
(the seed ρ) are not checked.

An ML-KEM private key is always stored as its 64-byte seed `d || z` (FIPS 203, `KeyGen`), from
which the whole key pair is computed again when it is read; the 2400-byte expanded form is never
used.

## 3. Identity

Source: `src/identity.rs`.

### Keys

An identity holds three long-term key pairs and between 1 and 16 prekeys:

```
long-term:  X25519 (x), Ed25519 (ed), ML-KEM-768 (kem)
prekey:     creation date (u64, Unix seconds) | X25519 | ML-KEM-768
```

The first prekey is the current one; the others are kept to read first messages sent to an
older public key. When the data folder is opened:

- if the current prekey is 30 days old or more, a new one is drawn and put first
  (at most 16 are kept);
- a prekey **replaced** more than 90 days ago is deleted (counted from the creation date of
  the prekey that replaced it). The current prekey is never deleted.

### Public key (bundle)

```
core    = x_pub[32] | ed_pub[32] | kem_ek[1184]                      (1248 bytes)
prekey  = created u64 | prekey_x_pub[32] | prekey_kem_ek[1184]       (1224 bytes)
sig     = Ed25519(ed, "taverne-v2/bundle" || core || prekey)         (64 bytes)
bundle  = core | prekey | sig                                        (2536 bytes)
export  = "taverne2:" || base64url(bundle), without padding
```

Reading a bundle checks its size, the strict signature, and both ML-KEM keys (modulus check).
Two bundles belong to **the same person** when their `core` is equal; the one with the more
recent `created` replaces the other.

**Fingerprint**: `hex_upper(H(core)[..20])`, in 10 groups of 4 characters separated by
spaces. It covers the three long-term keys, never the prekey: it does not change when the
prekey does.

### Identity file (`identite.key`)

```
header = "TVK5" | memory_kib u32 | passes u32 | lanes u32 | salt[16] | nonce[24]   (56 bytes)
file   = header | AEAD(k, nonce, aad = "taverne-v2/fichier-identite" || header, secrets)
k      = Argon2id(passphrase, salt, memory_kib, passes, lanes, output 32 bytes)

secrets = x_secret[32] | ed_seed[32] | kem_seed[64] | n u8
          | n × (created u64 | prekey_x_secret[32] | prekey_kem_seed[64])
```

`n` is between 1 and 16, and the length must match exactly. Salt and nonce are drawn again at
each write. The Argon2id settings are read from the file and authenticated with it: a reader
accepts 64 MiB to 4 GiB of memory, 1 to 16 passes and 1 to 16 lanes, and refuses anything else
before running Argon2. Every write uses the current settings, today 256 MiB, 3 passes and
1 lane (about half a second on a recent PC), so an older file takes the new settings the next
time it is written. A new passphrase is at least 12 characters long.

`identite.pub` holds the `export` form, in plain text, to give to contacts.

## 4. Session establishment

Source: `src/handshake.rs`. Inspired by X3DH and PQXDH, without one-time prekeys (there is no
server to distribute them). Alice (A) writes to Bob (B) for the first time, with Bob's bundle.

```
EK         = fresh X25519 key pair
DH1        = DH(x_A, prekey_x_B)
DH2        = DH(EK, x_B)
DH3        = DH(EK, prekey_x_B)
(ct, SS)   = ML-KEM.Encaps(prekey_kem_ek_B)
initiation = EK_pub[32] | ct[1088]                                   (1120 bytes)

ikm  = DH1 || DH2 || DH3 || SS
info = H(core_A) || H(core_B) || prekey_x_B || H(prekey_kem_ek_B) || EK_pub || H(ct)
SK[32] | HK[32] | NHK[32] = HKDF(salt = "taverne-v2/handshake", ikm, info, 96)
```

Alice then initializes the Double Ratchet as initiator (section 5), and attaches the
initiation to every message of this session (section 6) until a reply arrives.

Nothing is signed: either side could have computed the transcript alone (deniability).
`info` holds both public keys of the prekey: ML-KEM does not always bind the shared secret to
the public key, and the re-encapsulation attack on PQXDH (Bhargavan et al., 2024) comes from
leaving it out.

**Bob's side.** The initiation does not say who wrote. Bob computes `DH2` once, then, for each
of Bob's prekeys, `SS` and `DH3`, and for each contact `DH1` and the keys; the first
combination whose header key `HK` opens the message's ratchet header is kept. No match: the
envelope is not for Bob. An initiation whose `EK` gives an all-zero `DH2` is dropped. An
initiation already accepted (same `H(EK_pub || ct)` for this contact, see `seen` in
section 13) is a replay.

## 5. Double Ratchet

Source: `src/ratchet.rs`, `src/session.rs`. The Double Ratchet of Signal with encrypted
headers (section 4 of its specification), where each DH ratchet step also mixes in an
ML-KEM-768 secret.

### Key derivation

```
KDF_RK(rk, dh, kem_ss):
    rk'[32] | ck[32] | nhk[32] = HKDF(salt = rk, ikm = dh || kem_ss, info = "taverne-v2/ratchet-rk", 96)

KDF_CK(ck):
    ck'[32] | mk[32] = HKDF-Expand(prk = ck, info = "taverne-v2/ratchet-ck", 64)
```

`mk` is the message key, used once by the envelope (section 6).

### Header

```
plaintext header = dh_pub[32] | kem_ek[1184] | kem_ct[1088] | pn u32 | n u32     (2312 bytes)
encrypted header = nonce[24] | AEAD(hk, nonce, aad = "taverne-v2/ratchet-header", plaintext)
                                                                               (2352 bytes)
```

The nonce is random. `kem_ek` is the sender's current ML-KEM public key; `kem_ct` encapsulates
a secret to the last ML-KEM key received from the other side. Both change at each DH ratchet
step and stay the same for a whole sending chain. `pn` is the length of the previous sending
chain and `n` the message number in the current one.

### Initialization

Initiator (Alice), with `SK, HK, NHK` from section 4:

```
dhs            = fresh X25519 key pair
(ct, ss)       = ML-KEM.Encaps(kem_ek_B)                (Bob's LONG-TERM ML-KEM key)
rk, cks, nhks  = KDF_RK(SK, DH(dhs, prekey_x_B), ss)
dhr = prekey_x_B,  hks = HK,  nhkr = NHK
kem = Alice's long-term ML-KEM key pair,  kem_ct = ct
```

Responder (Bob): `rk = SK`, `dhs` = the matching prekey's X25519 pair, `kem` = Bob's long-term
ML-KEM pair, `nhkr = HK`, `nhks = NHK`, `expected = kem_ek_A` (Alice's long-term ML-KEM key).
The responder cannot send before receiving.

### Sending

```
ck', mk = KDF_CK(cks);  cks = ck'
header  = encrypt(hks, dhs_pub | kem_ek(kem) | kem_ct | pn | ns);  ns = ns + 1
```

The session state is written to disk **before** the envelope is handed to the network.

### Receiving

The recipient tries, in order:

1. the header keys of skipped message keys: on a match `(hk, n)`, the stored `mk` is used
   and removed;
2. `hkr` (current receiving chain): `dh` must equal `dhr`, and `n ≥ nr` (otherwise a
   replay, refused);
3. `nhkr` (new chain): first skip the keys of the current chain up to `pn`, then a DH ratchet
   step.

Then the keys are skipped up to `n`, and `ck', mk = KDF_CK(ckr)`; `nr = n + 1`.

**DH ratchet step**, on a header `h` that opened with `nhkr`:

```
if expected is set: h.kem_ek must equal it (then expected is cleared)
check h.kem_ek (modulus);  step = step + 1
pn = ns;  ns = nr = 0;  hks = nhks;  hkr = nhkr;  dhr = h.dh
rk, ckr, nhkr = KDF_RK(rk, DH(dhs, h.dh), ML-KEM.Decaps(kem, h.kem_ct))
dhs = fresh X25519 pair;  kem = fresh ML-KEM pair
(kem_ct, ss)  = ML-KEM.Encaps(h.kem_ek)
rk, cks, nhks = KDF_RK(rk, DH(dhs, h.dh), ss)
```

Each attempt works on a copy of the state: a message that fails leaves the session unchanged.
At most 1000 keys are skipped at once (`n` further than `nr + 1000` is refused). Each skipped
key remembers the step at which its chain was the receiving chain, and is dropped once the
session is 5 steps further (it survives the current receiving chain and the 4 before it, as in
libsignal); at most 2000 skipped keys are kept per session (the oldest are dropped first).

### Confirmation

The first step in each direction encapsulates to the other's long-term ML-KEM key, covered
by the fingerprint. A session is **confirmed** (its other end authenticated against a
quantum attacker) when `initiator` is true, or when `step ≥ 2` for the responder: a chain
computed after the responder's reply, which only the holder of Alice's long-term ML-KEM key
could read.

A session **asks for a nudge** when `step == 1` and `ns == 0`: the client then sends an empty
`Nudge` message (type 6, section 6), so that confirmation does not wait for someone to write.

### Sessions with a contact

Each contact has up to 3 confirmed sessions plus up to 2 sessions waiting for confirmation.
Two first messages crossing each other create two sessions; both are kept. The list is kept
in order: confirmed sessions first, and within each kind the one that received last first;
beyond the places of each kind, the oldest are forgotten. A message is sent on the first
session of the list; with no session at all, a new one is opened (section 4).

## 6. Envelopes

Source: `src/envelope.rs`. An envelope is one message, end-to-end encrypted, with no
identifier in clear.

### Layout

```
envelope   = initiation[1120] | encrypted ratchet header[2352] | N × block[4112]
header     = the first 3472 bytes
initiation = EK_pub[32] | ct[1088]           while the session waits for a first reply
           = random bytes, byte 31 & 0x7f    otherwise (like a real X25519 public key)
block      = AEAD(mk, nonce(i), aad(i), [len u16 | data[len] | zeros])     (4096 + 16 bytes)
nonce(i)   = H(header)[..16] || i as u64
aad(i)     = "taverne-v2/bloc" || H(header) || i as u32 || last u8 (1 for the last block, else 0)
```

The message key `mk` is new for each envelope, so a counter alone would do. The nonce also
takes the start of `H(header)` so that a session restored from an old copy of the data folder,
which sends a second envelope with an `mk` already used, does not reuse a (key, nonce) pair:
the header, whose nonce is random, differs.

Blocks carry the plaintext stream in order: full blocks (`len = 4094`), then at most one
partial block, then padding blocks with `len = 0`. The stream is never empty, so `N ≥ 1`.
The size is valid when `N ≥ 1`, `N ≤ 65536` and the body is a whole number of blocks.

**Padding.** For a stream of `u` useful blocks, the envelope has `N = blocks(u)`:

```
padme(n)  = n                                       if n ≤ 2
          = (n + m) & ~m,  m = 2^(e − s) − 1,  e = ⌊log2 n⌋, s = ⌊log2 e⌋ + 1   otherwise
blocks(u) = u                                       if u ≥ 257
          = min(padme(u), 257)                      otherwise
```

257 is the number of blocks of a 1 MiB chunk (section 7): no object grows beyond the network
limit.

**Envelope identifier**: `H(header)`. It is only used locally, to skip envelopes already read.

### Plaintext stream

```
stream = type u8 | has_group u8 | [group_id[16] | epoch u64] | name_len u16 | name
         | content_len u64 | content
```

`has_group` is 0 or 1; the group fields are present only when it is 1. `name` is UTF-8, at most
255 bytes. Nothing may follow `content`.

| Type | Name | Content |
|---|---|---|
| 1 Text | empty | UTF-8 text, at most 1 MiB |
| 2 File | file name; ends with `/` for a folder | the file (or the tar archive of the folder) |
| 3 Group list | empty | a signed group list (section 8); `has_group` must be 1 |
| 4 Attachment | file name | `file[16] \| key[32] \| digest[32]` (section 7) |
| 5 Chunks | file name | a chunk manifest (section 7) |
| 6 Nudge | empty | empty; `has_group` must be 0 |

A file name received is sanitized before it is shown or saved (no path, no control
characters).

## 7. Attachments, chunks and folders

Source: `src/envelope.rs`, `src/morceaux.rs`, `src/dossier.rs`.

**Objects.** The network carries named objects. An envelope is named `hex(random[16]) + ".tvn"`.
An attachment or chunk is named `hex(H(object)[..16]) + ".tvp"`. A valid name is 1 to 64
lowercase hexadecimal digits followed by `.tvn` or `.tvp`; a received `.tvp` object whose name
does not match its own digest is refused.

**Sealed piece.** Attachments and chunks share one form: an envelope with a random 3472-byte
header (the initiation part with byte 31 & 0x7f), whose blocks are encrypted with the piece's
own key instead of a message key. Its stream is of type File, without group or name.

**Attachment** (type 4). A file of 1 MiB or less sent to several group members is encrypted
once with a random key and dropped as a separate object; each member receives, through their
own session:

```
reference = file[16] | key[32] | digest[32]
file      = H(object)[..16]   (object name: hex(file) + ".tvp")
digest    = H(object)
```

The recipient checks `digest` before opening the object.

**Chunks** (type 5). A file larger than 1 MiB (1,048,576 bytes) is cut into chunks of exactly
1 MiB, the last one padded with zeros. Each chunk is a sealed piece:

```
master key  = random[32]
key(i)      = HKDF-Expand(prk = master key, info = "taverne-v2/morceau" || i as u32, 32)
manifest    = size u64 | master key[32] | n u16 | n × (name[16] | digest[32])
name        = digest[..16],  digest = H(chunk object),  n = ⌈size / 2^20⌉, 1 ≤ n ≤ 256
```

The chunks are dropped before the manifest, which travels through the session. The digest
of each chunk is checked: in a group, every member knows the master key.

**Folders.** A folder is sent as a File whose name ends with `/`. Its content is an
uncompressed tar archive (ustar headers), without dates or owners (permissions 0644 for
files, 0755 for folders). A received archive is checked in full before anything is written: only regular files and folders; relative paths
without `..`, `.`, empty components, `\` or `:`; each name sanitized like a received file
name; no duplicate path, even ignoring case; at most 10,000 entries, a depth of 32, paths of
1024 bytes, and a total of 65536 × 4094 bytes. It is extracted into a new folder.

## 8. Groups

Source: `src/group.rs`. A group has no shared key: each message goes to each member through
the pairwise session.

### Group list

```
body = version u8 (= 2) | seed[16] | epoch u64 | name_len u8 | name
       | owner_core[1248] | n u8 | n × (nick_len u8 | nick | bundle[2536])
list = body | Ed25519(owner ed, "taverne-v2/liste-groupe" || body)
group id = H("taverne-v2/groupe" || owner_core || seed)[..16]
```

The id is computed, never read. Rules for a valid list: name of 1 to 64 bytes and nicknames
of 1 to 32 bytes, without control characters; 1 to 50 members, no member twice, no nickname
twice; the owner is a member; every bundle valid; and the strict signature by the Ed25519 key
inside `owner_core`.

### Accepting a list

A list arrives as a type 3 message. It is accepted only if:

- it was sent by the owner, through the owner's own session, and that session is confirmed;
- for a group not known yet (an invitation): the owner is one of our direct contacts;
- for a known group: same id, same owner, and an epoch **strictly** greater than the one
  known (otherwise it is ignored).

A list is saved before the session advances. A group the user has left ignores all its
messages and lists.

### Group messages

A message of a group carries `has_group = 1`, the group id and the sender's epoch. It is shown
if the sender and the recipient are both members of the list held by the recipient. If the
group is unknown, or the sender knows a more recent epoch, the message is put on hold without
advancing the session, and read again later. Otherwise it is dropped.

## 9. Onion addresses and restricted discovery

Source: `src/tor.rs`, `src/identity.rs`.

**Address.** Each identity publishes a Tor v3 onion service whose key is derived from its
Ed25519 identity key by blinding (Tor's `rend-spec-v3`, appendix A.2):

```
h            = H("taverne-v2/onion" || ed_pub)      (clamped as in Tor's blinding)
onion public = h · ed_pub          onion secret = h · ed_secret
address      = Tor v3 address of the onion public key
```

Anyone with the bundle computes the address; only the owner has the secret. The onion keys
live in memory only. Virtual port: **1**.

**Restricted discovery** (Tor client authorization). The service publishes its introduction
points only for the X25519 keys it allows: one per correspondent (each contact, each member of
a shared group), at most 160. The key of the pair (client C, service S):

```
secret = HKDF(salt = none, ikm = DH(x_C, x_S),
              info = "taverne-v2/decouverte" || x_C_pub || x_S_pub, 32)
public = X25519 public key of secret
```

Both sides compute the same `secret`; the service puts `public` in its list, the client gives
`secret` to Tor. When a correspondent is removed, the service restarts with new introduction
points.

## 10. Peer protocol (TVT2)

Source: `src/protocole.rs`, `src/canal.rs`, `src/reseau.rs`. A client C delivers objects to the
service S of a correspondent, over a Tor connection to S's onion service.

### Channel handshake

C knows S's bundle. C sends `"TVT2" || opening`, S replies with `response`.

```
C:  e_C = fresh X25519;  (ct1, ss1) = ML-KEM.Encaps(kem_ek_S);  es = DH(e_C, x_S)
    (dk_e, ek_e) = fresh ML-KEM-768 pair
    start = e_C_pub[32] | ct1[1088] | ek_e[1184]
    k1 = HKDF(salt = "taverne-v2/canal", ikm = ss1 || es,
              info = "taverne-v2/canal/ouverture" || H(core_S) || H(start), 32)
    opening = start | AEAD(k1, 24 zero bytes, aad = "taverne-v2/canal/identite", ed_C_pub)
                                                                          (2352 bytes)

S:  checks ek_e (modulus), recovers ss1 and es, opens ed_C_pub, looks for a correspondent
    with that Ed25519 key
    e_S = fresh X25519
    (ct2, ss2) = ML-KEM.Encaps(kem_ek_C);  (ct3, ss3) = ML-KEM.Encaps(ek_e)
    ee = DH(e_S, e_C);  xx = DH(x_S, x_C)
    response = e_S_pub[32] | ct2[1088] | ct3[1088]                         (2208 bytes)

both:
    ikm = ss1 || es || ss2 || ss3 || ee || xx
    th  = H(core_C) || H(core_S) || H(opening || response)
    K_cs = HKDF(salt = "taverne-v2/canal", ikm, info = "taverne-v2/canal/client"  || th, 32)
    K_sc = HKDF(salt = "taverne-v2/canal", ikm, info = "taverne-v2/canal/serveur" || th, 32)
```

**Unknown client.** If no correspondent has that Ed25519 key, S answers exactly the same way,
with C's place taken by its own keys (same computations, same cost), and keeps random channel
keys: the failure shows only at the first record, as for a forged client. Nothing reveals
whether S knows C.

S keeps nothing from C before it has opened a first record from C, which proves that C holds
the keys.

### Records

Each direction has its key (`K_cs` from C to S, `K_sc` from S to C) and a counter starting at 0.

```
record = len u32 | AEAD(K, nonce(counter), aad = "taverne-v2/canal/enregistrement", plaintext)
nonce(counter) = 16 zero bytes || counter as u64
```

`len` is the size of the AEAD output, between 16 and `MAX_FRAME + 16`; it is checked before the
record is read. A record that does not open closes the connection.

### Frames

Each record carries one frame (C to S) or one acknowledgement byte (S to C), except the first
record in each direction, which carries an announcement.

```
announce = 0x03 | major u8 | capabilities u64              (first record, both directions)
object   = 0x01 | name_len u8 | name | size u32 | bytes     (valid name, 1 to 68 bytes;
                                                              size ≤ MAX_OBJECT)
padding  = 0x02 | size u32 | random bytes                  (size ≤ MAX_OBJECT)
end      = 0x00
ack      = 0x00 accepted | 0x01 refused (the connection closes) | 0x02 queue full (retry later)
```

**Announcements.** C sends its announcement as soon as the channel keys are known, then waits
for S's. S sends its own only once C's has opened, so only a known correspondent learns it. If
the majors differ, S still answers with its announcement before closing, so that C can say why,
and each side tells the user which correspondent uses which major (section 16). A second
announcement is refused.

S answers each object and each padding frame with one ack. At most 1000 objects per connection.
An object is stored under the Ed25519 key of the authenticated client; each sender has at most
1000 places in the arrival queue, out of 20,000.

**Cover traffic.** The padding frame is exactly the size of an object frame carrying a
one-block envelope under a 36-character name: `size = 7621`, 7626 bytes in all. Unless cover is
`off`, the engine sends at the ticks of a Poisson clock (mean 120 s for `low`, 20 s for
`high`): the waiting messages, or else one padding frame to a correspondent drawn at random.

**Timeouts.** 120 s without receiving anything, 300 s per frame, 3600 s per connection. At most
8 connections at once. An unreachable correspondent is retried after 30 s, the delay doubling
at each failure up to 10 min.

## 11. Invitation codes

Source: `src/invitation.rs`. Two people swap their bundles with a one-time code instead of
copying keys.

**Code.** `dddd-wwwww-wwwww`: 4 decimal digits and two words drawn from a list of 927 five-letter
words (`assets/mots-invitation.txt`, from the EFF large wordlist), lowercase, 16 characters,
about 33 bits. What the user types is normalized to this form before use: spaces and dashes
are dropped, letters lowercased, then 4 digits and two known words are required.

```
slot  = ⌊Unix time / 600⌋
seed  = Argon2id(code, salt = "taverne-v2/invitation" || slot as u64,
                 memory = 256 MiB, passes = 2, lanes = 1, output 32 bytes)
onion       = HKDF(salt = none, seed, info = "taverne-v2/invitation/onion", 32)
discovery   = HKDF(salt = none, seed, info = "taverne-v2/invitation/decouverte", 32)
k_guest     = HKDF(salt = none, seed, info = "taverne-v2/invitation/cle-invite", 32)
k_host      = HKDF(salt = none, seed, info = "taverne-v2/invitation/cle-hote", 32)
```

The host publishes a temporary onion service whose Ed25519 seed is `onion` (address derived as
in section 9), in restricted discovery to the X25519 public key of `discovery`. The guest, who
does not know the slot, tries the current one, the previous and the next, in parallel, every
10 s for 5 minutes. Then:

```
guest → host: m1 = nonce[24] | AEAD(k_guest, nonce,
                                    aad = "taverne-v2/invitation/message-invite",
                                    announcement || guest bundle)
host → guest: m2 = nonce[24] | AEAD(k_host, nonce,
                                    aad = "taverne-v2/invitation/message-hote" || H(m1),
                                    announcement || host bundle)
```

`announcement` is the one of the peer channel (section 16). Both messages are 2585 bytes, with
random nonces, and keep that size in every 1.x: a feature that needs more would exchange further
messages after `m2`, when both announcements carry it. The announcement is read before the
bundle: with another major, the host still sends `m2` (so the guest learns why), then both stop
with a clear message. The service serves a single connection,
successful or not, then stops. The exchange must end within 60 s. Each side saves the other's
bundle under the name it chose; fingerprints are still to be compared in person.

## 12. WebTunnel bridges

Source: `src/webtunnel.rs`. Where Tor is blocked, tavern enters it through WebTunnel bridges,
with its own client (compatible with the Tor Project's Go client).

**Bridge line**, as given by bridges.torproject.org (a leading `Bridge` is accepted):

```
webtunnel <IP:port> <FINGERPRINT> url=https://host[:port]/path
          [ver=x.y.z] [servername=name] [cert=base64]
```

The IP address is never contacted. `FINGERPRINT` is 40 hexadecimal digits. `servername`
replaces the name presented in TLS and `Host:`. `cert` pins the certificate chain (32 bytes,
base64) instead of Mozilla's authorities. Unknown options are ignored; a repeated option is
refused.

**Connection**: TCP to `host:port` (the only DNS request tavern makes), TLS with certificate
verification, then this request (each line ends with CR LF, and an empty line closes it):

```
GET /path HTTP/1.1
Host: <name>
User-Agent: Go-http-client/1.1
Connection: upgrade
Upgrade: websocket
```

After `HTTP/1.1 101`, the TLS stream carries Tor's raw bytes (no WebSocket framing). Response
headers are limited to 8192 bytes. arti reaches the bridge through a SOCKS5 server on
`127.0.0.1` inside tavern, which only serves the configured bridges.

## 13. Data folder

Sources: `src/client.rs`, `src/storage.rs`, `src/historique.rs`, `src/recus.rs`, `src/reseau.rs`.

### Location and layout

The data folder is `tavern-data` next to the executable (portable mode), or the folder given by
`--data` or `TAVERN_DATA`.

```
format                  data folder format, plain text: a decimal number (section 16)
identite.key            identity, encrypted by the passphrase (section 3)
identite.pub            own public key, plain text ("taverne2:...")
verrou                  empty lock file (one process at a time writes)
contacts/<32 hex>.tvc   contacts
sessions/<32 hex>.ses   sessions with a contact
groupes/<32 hex>.grp    groups
historique/<32 hex>/<n>.tvh       conversation history, slices n = 0, 1, 2...
historique/confirmees.tvc         sessions confirmed since their messages were stored
recus/<32 hex>.tvr      received files
vus.tvv                 envelopes already read
reglages.tvg            settings
sortants/<32 hex>.tvs   outgoing queue
arrivees/<32 hex>.tva   arrival queue
tor/etat, tor/cache     Tor state and directory cache (arti's formats)
```

Every file is written atomically: a temporary file `.<16 hex>.tmp-tavern`, created exclusively,
written, synced, then renamed (and the folder synced, on Unix).

### Storage keys and secret names

Each kind of file has its own key, derived from the identity secrets (no second Argon2):

```
key(info) = HKDF(salt = none, ikm = x_secret[32] || ed_seed[32], info, 32)
secret_name(k, info, public) = HKDF(salt = k, ikm = public, info, 16), in hex
```

The `<32 hex>` names are secret names: without the passphrase, nobody can check whether a file
belongs to a given contact or group.

| File | Key info | Name | AAD |
|---|---|---|---|
| `.ses` | `taverne-v2/stockage-sessions` | `secret_name(k, "taverne-v2/nom-fichier-session", core)` | `"taverne-v2/fichier-sessions" \|\| "TVS1" \|\| core` |
| `.grp` | `taverne-v2/stockage-groupes` | `secret_name(k, "taverne-v2/nom-fichier-groupe", group id)` | `"taverne-v2/fichier-groupe" \|\| "TVG1" \|\| name[16]` |
| `.tvc` | `taverne-v2/stockage-contacts` | `secret_name(k, "taverne-v2/nom-fichier-contact", core)` | `"taverne-v2/fichier-contact" \|\| "TVC1" \|\| name[16]` |
| `vus.tvv` | `taverne-v2/stockage-vus` | | `"taverne-v2/fichier-vus" \|\| "TVV1"` |
| `reglages.tvg` | `taverne-v2/stockage-reglages` | | `"taverne-v2/fichier-reglages" \|\| "TVP1"` |
| `.tvh` | `taverne-v2/stockage-historique` | folder: `secret_name(k, "taverne-v2/nom-dossier-historique", core or group id)` | `"taverne-v2/fichier-historique" \|\| name[16] \|\| n u64` |
| `confirmees.tvc` | `taverne-v2/stockage-historique` | | `"taverne-v2/fichier-confirmees"` |
| `.tvr` | `taverne-v2/stockage-recus` | random | see below |
| `.tvs` | `taverne-v2/stockage-sortants` | random | see below |
| `.tva` | `taverne-v2/stockage-arrivees` | `secret_name(key("taverne-v2/stockage-noms-arrivees"), "taverne-v2/nom-fichier-arrivee", object name)` | see below |

### Small files

`.ses`, `.grp`, `.tvc`, `vus.tvv` and `reglages.tvg` share one container, with a random nonce
at each write:

```
magic[4] | nonce[24] | AEAD(key, nonce, aad, plaintext)
```

| File | Plaintext |
|---|---|
| `.ses` | sessions (below) |
| `.grp` | `left u8 \| list`: `left` is 1 if the group was left, `list` the signed group list (section 8), checked again at each read |
| `.tvc` | `name_len u8 \| name \| export form of the bundle` |
| `vus.tvv` | envelope identifiers, `hex(H(header))`, one per line, sorted |
| `reglages.tvg` | `key=value` lines: `couverture` (`off`, `low`, `high`), `historique` (`unlimited`, `1y`, `30d`, `7d`, `1d`, `off`), `ponts` (bridge lines separated by tabs), `couleurs` |

A file name must match its content (a `.tvc` or `.grp` moved under another name is refused).
Files are limited to 4 MiB.

**Sessions** (`FORMAT_VERSION = 2`):

```
sessions = version u8 (= 2) | n u8 (≤ 5)
           | n × (pending u8 | [EK_pub[32] | ct[1088]] | label u64 | state_len u32 | state)
           | seen_count u16 (≤ 256) | seen_count × initiation_digest[32]
```

`pending` is 1 while the initiation must still be attached to outgoing envelopes (until a
first message arrives on that session). `label` is a random non-zero number that names the
session on this disk only (never sent). The `initiation_digest` values, `H(EK_pub || ct)`, are
the initiations already accepted, to detect replays.

**Ratchet state** (`STATE_VERSION = 5`; `opt` is `present u8 | value[32]`, zeros when absent):

```
state = version u8 (= 5) | dhs_secret[32] | kem_seed[64] | has_kem_ct u8 | kem_ct[1088]
        | initiator u8 | step u32 | has_expected u8 | [expected_ek[1184]]
        | opt dhr | rk[32] | opt cks | opt ckr | opt hks | opt hkr | nhks[32] | nhkr[32]
        | ns u32 | nr u32 | pn u32 | skipped u32 | skipped × (hk[32] | n u32 | mk[32] | step u32)
```

### History

```
historique/<folder>/<n>.tvh = "TVH1" | nonce[24] | AEAD(key, nonce, aad, k × 65536 bytes)
entries, then zeros up to the end:
  entry = len u32 (length of what follows, never 0) | date u64 | kind u8
          | author_len u8 | author | text_len u32 | text | number u64 | session u64
```

| Kind | Meaning | author | text | number |
|---|---|---|---|---|
| 1 | message received | sender | text | 0 |
| 2 | message sent | empty | text | 0 |
| 3 | file received | sender | file name | 0, or 1 + number of files of a folder |
| 4 | file sent | empty | file name | 1 for a folder, else 0 |
| 5 | added to the group | by whom | empty | 0 |
| 6 | removed from the group | by whom | empty | 0 |
| 7 | new group list | by whom | empty | epoch |

`session` is the label of the session that received a line not yet confirmed, 0 otherwise.
Slices are 64 KiB of plaintext; an entry larger than one slice gets a slice of its own, rounded
up to a multiple of 64 KiB. Only the last slice is rewritten when a line is added.

`confirmees.tvc` = `"TVE1" | nonce[24] | AEAD(key, nonce, aad, 32768 bytes)`: the labels of
confirmed sessions (u64, never 0), oldest first, then zeros. It keeps the last 4096.

### Received files

```
recus/<hex(id)>.tvr = "TVR1" | id[16] | AEAD(key, nonce(0), aad(0, 0), meta[1024])
                      | blocks: AEAD(key, nonce(c), aad(c, last), up to 65536 bytes), c = 1, 2...
nonce(c)      = id || c as u64
aad(c, last)  = "taverne-v2/fichier-recu" || "TVR1" || id || c as u64 || last u8
meta          = date u64 | size u64 | name (u16 len, ≤ 255) | from (u16 len, ≤ 128)
                | has_group u8 | [group (u16 len, ≤ 128)] | has_folder u8 | [files u32] | zeros
```

`id` is random. Only the last block has `last = 1` (an empty content is one empty block): a
file cut at a block boundary is refused.

### Network queues

```
file    = "TVF1" | nonce1[24] | AEAD(key, nonce1, aad("entete"), header[112])
          | nonce2[24] | AEAD(key, nonce2, aad("corps"), object)
header  = peer Ed25519 key[32] | name_len u8 | object name | zeros
aad(p)  = context || "|" || file name without extension || "|" || p
```

`context` is `taverne-v2/fichier-sortant` in `sortants/` (peer = recipient) and
`taverne-v2/fichier-arrivee` in `arrivees/` (peer = authenticated sender). Both queues share the
magic `TVF1`: same layout, different keys and associated data. The header can be read without decrypting the
object. Arrivals that no message claims after 7 days are deleted.

## 14. Limits

| Limit | Value |
|---|---|
| Prekeys kept | 16 |
| Sessions per contact | 3 confirmed + 2 waiting |
| Initiations remembered per contact | 256 |
| Skipped keys | 1000 at once, 2000 per session, kept for 5 receiving chains |
| Blocks per envelope | 65,536 (about 256 MiB of content) |
| Text message | 1 MiB |
| File in one envelope | 1 MiB; beyond, chunks of 1 MiB, at most 256 (256 MiB) |
| Network object (`MAX_OBJECT`) | 3472 + 257 × 4112 = 1,060,256 bytes |
| Frame (`MAX_FRAME`) | 1 + 1 + 68 + 4 + `MAX_OBJECT` |
| Objects per connection | 1000 |
| Arrival queue | 20,000 objects, 1000 per sender |
| Group | 50 members, name 64 bytes, nickname 32 bytes |
| Correspondents allowed by the onion service | 160 |
| File name | 255 bytes |
| Folder | 10,000 entries, depth 32, paths of 1024 bytes |

## 15. Domain separation

Each derivation, signature and associated data has its own string. Storage follows one naming
scheme: `stockage-*` derives a file kind's key, `nom-fichier-*` (or `nom-dossier-*`) its
secret names, and `fichier-*` starts its associated data.

| String | Use |
|---|---|
| `taverne-v2/bundle` | bundle signature |
| `taverne-v2/handshake` | handshake HKDF salt |
| `taverne-v2/ratchet-rk`, `taverne-v2/ratchet-ck` | ratchet KDFs (info) |
| `taverne-v2/ratchet-header` | ratchet header AAD |
| `taverne-v2/bloc` | envelope block AAD |
| `taverne-v2/morceau` | chunk keys (info) |
| `taverne-v2/groupe`, `taverne-v2/liste-groupe` | group id, group list signature |
| `taverne-v2/onion` | onion blinding factor |
| `taverne-v2/decouverte` | restricted discovery keys (info) |
| `taverne-v2/canal` | channel HKDF salt |
| `taverne-v2/canal/ouverture`, `/client`, `/serveur` | channel keys (info) |
| `taverne-v2/canal/identite`, `/enregistrement` | channel AAD |
| `taverne-v2/invitation` | invitation Argon2 salt prefix |
| `taverne-v2/invitation/onion`, `/decouverte`, `/cle-invite`, `/cle-hote` | invitation keys (info) |
| `taverne-v2/invitation/message-invite`, `/message-hote` | invitation AAD |
| `taverne-v2/stockage-*` | storage keys (info) |
| `taverne-v2/nom-fichier-*`, `taverne-v2/nom-dossier-historique` | secret names (info) |
| `taverne-v2/fichier-*` | storage, queue and identity file AAD |

## 16. Versions

Today, versions show in these places:

| Where | Value |
|---|---|
| Identity file | magic `TVK5` |
| Public key | prefix `taverne2:` |
| Sessions file | version byte 2 |
| Ratchet state | version byte 5 |
| Group list | version byte 2 |
| Peer protocol | magic `TVT2` |
| Other files | magics `TVS1` (sessions), `TVG1` (groups), `TVC1` (contacts), `TVV1` (`vus.tvv`), `TVP1` (`reglages.tvg`), `TVH1` (history), `TVE1` (`confirmees.tvc`), `TVR1` (received files), `TVF1` (queues) |

Before 1.0, no version is compatible with another: always use the latest one. From 1.0, every
1.x version reads the data folders of older 1.x versions and talks with any 1.x contact; a
breaking change makes a 2.0.

### Data folder format

`format`, at the root of the data folder, holds the format number in decimal, followed by a
line feed: `1` today. It is written when the identity is created, and read before the
passphrase is asked:

- no `format` but an `identite.key`: a folder from before 1.0, refused;
- a number above the one the version knows: a folder written by a newer version, refused
  (update tavern);
- the number the version knows: opened;
- anything else (empty, not a number, 0): refused.

A 1.x version that changes the format of a file raises the number and migrates older folders
when it opens them; the magics and version bytes of each file stay, to tell the formats apart.

### Peer versions

Peers announce their version at the start of every TVT2 connection (section 10) and in both
messages of an invitation (section 11):

```
announcement = major u8 | capabilities u64               (9 bytes; 1.0: major 1, capabilities 0)
```

- **major**: tavern's major version. Every 1.x talks with every 1.x; with another major nothing
  passes, and both sides tell the user.
- **capabilities**: one bit per optional feature added during 1.x. A side uses a feature only
  if the other announced its bit; an unknown bit is ignored.

Envelopes carry no version (they must look random). A 1.x version that changes an envelope
format will remember, for each contact, what that contact announced, and keep the older format
for the others.
