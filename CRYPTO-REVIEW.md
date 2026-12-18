# Cryptographic review

**This is not an independent audit.** It was written by Claude, an AI model by Anthropic, at the
request of tavern's maintainer, who asked for a review backed by research into the published
analyses of each construction. Its author also helped write the code it reviews. It contains
no formal proof and no machine-checked model. It is meant to find mistakes before the formats
are frozen for 1.0. It does not replace a review by an independent cryptographer, which the
project would still welcome.

- **Version reviewed**: commit `8323b61` (after step 18.2), described byte by byte in
  [SPECIFICATION.md](SPECIFICATION.md).
- **Date**: 2026-12-18.
- **Scope**: every construction of the specification: identity and bundle, session
  establishment, Double Ratchet, envelopes, attachments and chunks, groups, onion address and
  restricted discovery, TVT2 channel, invitation codes, data folder encryption. Out of scope:
  Tor itself (arti), the TLS of WebTunnel, the implementations of the primitives (RustCrypto,
  dalek), side channels, and the user interfaces.

## Method

For each construction: compare it with the design it comes from (X3DH and PQXDH, the Double
Ratchet with header encryption, Noise-style handshakes, Tor's key blinding), and look for what
the published analyses found in those designs. Then check, in the code, five things everywhere:
domain separation of every derivation, uniqueness of every (key, nonce) pair, reuse of
long-term keys across protocols, validation of every key received, and which binding
properties the KEM must provide for the protocol to hold.

## Summary

No finding allows an attacker to read or forge messages under the assumptions of the
[threat model](THREAT-MODEL.md). Six findings call for a change before the formats are frozen,
all of them small; the seventh calls for a sentence in the threat model.

| # | Finding | Severity | Changes a format | Status |
|---|---|---|---|---|
| 1 | Restoring an old copy of the data folder reuses block nonces | Low | Envelope | Fixed (18.4) |
| 2 | The handshake does not bind the prekey's ML-KEM public key | Low | Handshake | Fixed (18.4) |
| 3 | Argon2id parameters of the identity file are fixed, and modest | Low | Identity file | Fixed (18.4) |
| 4 | Skipped message keys never expire | Low | Session state | Fixed (18.4) |
| 5 | A few domain-separation strings serve two uses | Info | Data folder | Fixed (18.4) |
| 6 | Invitations and envelopes carry no version | Info | Invitation (and 18.5) | Fixed (18.5) |
| 7 | Group lists are signed: membership is not deniable | Info | None | Documented |

Severity: **High** breaks a stated guarantee; **Medium** breaks one under realistic
conditions; **Low** only under unusual conditions, or as defense in depth; **Info** neither,
but worth fixing or documenting.

## Findings

### 1. Restoring an old copy of the data folder reuses block nonces (Low)

The blocks of an envelope are encrypted with the message key `mk` and the nonce
`16 zero bytes || block number`. This is safe as long as each `mk` encrypts a single envelope,
which the ratchet guarantees, **except after a rollback**. Step 18.6 will document backup as
copying the data folder. Someone who restores an older copy and then writes again derives the
same `mk` a second time, with the same nonces, for a different text. XChaCha20 then produces the
same keystream twice, and the Poly1305 one-time keys repeat, which allows forgeries for whoever
holds both envelopes.

In practice the exposure is small. Envelopes travel only inside Tor and the TVT2 channel, and
only the recipient sees them, and the recipient already holds `mk`. On disk, queues are
encrypted. But the property "a nonce is never reused under the same key" should not depend on
the user never restoring a backup.

**Recommendation**: derive the nonce prefix from the header instead of zeros:
`nonce(i) = H(header)[..16] || i`. The encrypted ratchet header starts with a random 24-byte
nonce, so two envelopes never share a header, even with the same `mk`. Same size, no cost.
Sealed pieces (attachments and chunks) already have a random header and a single-use key; the
change applies to them as well, harmlessly.

**Resolution (18.4)**: done as recommended. A test restores a session from an old copy, sends
twice with the same `mk`, and checks that the two ciphertexts share no keystream.

### 2. The handshake does not bind the prekey's ML-KEM public key (Low)

The handshake derives `SK, HK, NHK` with
`info = H(core_A) || H(core_B) || prekey_x_B || EK_pub || H(ct)`. The X25519 prekey is in
`info`; its ML-KEM key `prekey_kem_ek_B` is not.

This is the gap that Bhargavan, Jacomme, Kiefer and Schmidt found in PQXDH revision 1
(USENIX Security 2024): without binding the KEM public key, a "re-encapsulation" attack can
make two parties agree on a key without agreeing on which KEM key was used. It is not
exploitable here, for two independent reasons: ML-KEM mixes `H(ek)` into its shared secret,
which gives the binding property the analyses require (shown for Kyber and ML-KEM by
Bhargavan et al. and by Fiedler and Günther); and the prekey is signed with the identity key,
so it cannot be swapped. Signal's revision 2 nevertheless adds the KEM public key to the
associated data, so that security does not rest on a property of the KEM.

**Recommendation**: add `H(prekey_kem_ek_B)` to `info`. One hash, no change in sizes.

**Resolution (18.4)**: done, right after `prekey_x_B`.

### 3. Argon2id parameters of the identity file are fixed, and modest (Low)

`identite.key` is protected by Argon2id with 64 MiB, 3 passes and 1 lane. These values are in
the code, not in the file. RFC 9106 recommends 2 GiB and 1 pass as a default, or, where memory
is short, 64 MiB with 3 passes and **4 lanes**. The passphrase is the only protection of a
stolen data folder, and it is also the one a user is likely to choose too short.

From 1.0, every 1.x version must open the identity files of older ones: with parameters fixed
in the code, they could never be raised again without a new file version.

**Recommendation**: write `m`, `t` and `p` in the header of `identite.key` (authenticated as
associated data), and accept, on reading, any values within sane bounds. Raise the default for
new identities as far as the slowest supported machine allows (for example 256 MiB, as
invitation codes already use), after measuring the unlock time on modest hardware.

**Resolution (18.4)**: the header of `identite.key` (magic `TVK5`) now holds the memory, the
passes and the lanes, and the associated data covers a context string and the whole header. A
reader accepts 64 MiB to 4 GiB, 1 to 16 passes and 1 to 16 lanes, and refuses anything else
before running Argon2. New files use 256 MiB and 3 passes (0.48 s on the development machine;
64 MiB with 3 passes took 0.10 s), with 1 lane, since the Argon2 crate is built without
threads and extra lanes would only add work. An older file takes the current settings the next
time it is written.

### 4. Skipped message keys never expire (Low)

A session keeps up to 2000 skipped message keys, until the late message arrives or newer
skipped keys push them out. The Double Ratchet specification (section 8.4) recommends deleting
them after some time or some number of events: whoever recorded a lost message and later
compromises the recipient can decrypt it with the kept key.

Here, an envelope only exists on the sender's and the recipient's machines, so a "lost"
message is mostly one the recipient's device refused or never fetched. The risk is low.

**Recommendation**: drop the skipped keys of a chain once the session has made a few more DH
ratchet steps since that chain; libsignal keeps the keys of the last 5 receiving chains. Base
it on events rather than on time, as section 8.4 of the same specification allows. The ratchet
state then stores the step at which each skipped key was created.

**Resolution (18.4)**: each skipped key stores the step of its chain, and keys whose chain is 5
steps old or more are dropped, as in libsignal (the current receiving chain and the 4 before
it). The limit of 2000 keys per session stays.

### 5. A few domain-separation strings serve two uses (Info)

The project's rule is one string per use. Three places break it, without any attack (the keys
or the inputs differ in each use):

- `taverne-v2/sortants` and `taverne-v2/arrivees` derive the queue keys **and** start the
  associated data of the queue files;
- `taverne-v2/arrivees/noms` derives a key **and** is the HKDF info of the secret names
  computed with that key;
- the associated data of `identite.key` is the bare magic `TVK4`, without a `taverne-v2/...`
  context.

Two magics also name two kinds of file: `TVG1` (groups and settings) and `TVC1` (contacts and
confirmed sessions). Their associated data differ, so a file of one kind cannot be read as the
other.

**Recommendation**: fix both in step 18.4 (format cleanup).

**Resolution (18.4)**: each use now has its own string, named like the rest of the data
folder: `taverne-v2/stockage-sortants` and `taverne-v2/stockage-arrivees` derive the queue
keys, `taverne-v2/fichier-sortant` and `taverne-v2/fichier-arrivee` start their associated
data, `taverne-v2/stockage-noms-arrivees` derives the key of the arrival names and
`taverne-v2/nom-fichier-arrivee` is the info of each name. The identity file's associated
data starts with `taverne-v2/fichier-identite` (with finding 3). `reglages.tvg` takes the
magic `TVP1` and `confirmees.tvc` the magic `TVE1`, whose associated data becomes
`taverne-v2/fichier-confirmees`.

### 6. Invitations and envelopes carry no version (Info)

The 1.x promise means a 1.3 must still invite a 1.0 and write to it. TVT2 starts with a magic,
and step 18.5 will add versions and capabilities to the channel. But the invitation exchange
has no version at all, and an envelope cannot carry one (it must look random).

**Recommendation**: in 18.5, put a version byte at the start of the invitation plaintext
(covered by the AEAD); for envelopes, have the sender keep, for each contact, the version last
announced by that contact in the TVT2 channel, and only use a newer envelope format with
contacts known to support it.

**Resolution (18.5)**: both invitation messages start, under the AEAD, with the announcement the
TVT2 channel now exchanges first in each direction: tavern's major version and capability
bits. The guest's announcement is read before its bundle, and with another major the host
still answers, so both sides can say why the exchange stopped. Envelopes stay as they are: the
first 1.x that changes them will remember each contact's announcement, as recommended. The data
folder also holds a plain `format` file, read before the passphrase.

### 7. Group lists are signed: membership is not deniable (Info)

Messages, the handshake and the channel carry no signature: a conversation proves nothing to a
third party. The group list, however, is signed with the owner's Ed25519 key. Anyone who
receives it holds a transferable proof that the owner created a group with that name and
those members. The signature is needed (members must not be able to forge a list), so this is
a trade-off, not a mistake.

**Recommendation**: say it in the threat model, next to deniability. Done with this review
(THREAT-MODEL.md and README).

## What was checked and found sound

**Primitives and validation.** X25519 refuses all-zero results everywhere (`was_contributory`).
Ed25519 uses strict verification. ML-KEM public keys pass the FIPS 203 modulus check, done by
`ml-kem` 0.3 itself. Since 18.2, ML-KEM private keys are stored as their 64-byte seed: with
seeds, ML-KEM is MAL-BIND-K-CT, which it is not with the expanded 2400-byte form (Schmieg,
"Unbindable Kemmy Schmidt"; RFC 9935). All randomness comes from the system's generator.

**Session establishment.** The structure is PQXDH's: three X25519 agreements plus one ML-KEM
encapsulation to a signed prekey, combined by HKDF with both identities, the prekey, the
ephemeral key and the ciphertext in the context (finding 2 aside). There are no one-time
prekeys, as there is no server: the first message gets forward secrecy only once its prekey is
erased (at most 120 days), and replays are caught by the list of accepted initiations, and by
the fact that only an authenticated contact can deliver anything at all.

**Post-quantum authentication.** PQXDH authenticates the initiator only classically. tavern
goes further: the first ratchet step in each direction is encapsulated to the other side's
long-term ML-KEM key, covered by the fingerprint. The initiator is authenticated against a
quantum attacker once the session is confirmed (a chain computed after the reply). Until then
the interfaces mark messages with "?", group lists are refused, and a nudge message gets the
confirmation without waiting.

**Double Ratchet.** It follows Signal's specification with header encryption. Each DH step also
encapsulates to the ML-KEM key the other side last sent, and puts a fresh one in the header:
this is the KEM-based "continuous key agreement" of Alwen, Coretti and Dodis (Eurocrypt 2019),
run in parallel with the DH one. Post-quantum healing therefore comes at every round trip,
faster than Signal's SPQR, which spreads the ML-KEM material over many messages to save
bandwidth; tavern can afford full keys because every envelope has a fixed size anyway. Header
nonces are random (192 bits), message keys are used once (finding 1 aside), state changes are
applied only after the content is authenticated, and the state is written before the envelope
leaves.

**Envelopes.** Every block's associated data binds the header digest, the block number and the
"last block" flag: blocks cannot be reordered, moved between envelopes or truncated. Padding
follows Padmé (Nikitin et al., PoPETs 2019). The initiation field is random when unused, with
the top bit cleared like a real X25519 key. The same initiation is repeated in every envelope
of a session until the reply, which would link them; only the recipient ever sees them.

**Attachments and chunks.** Each piece has its own key (random, or derived per chunk number
from a random master key), its digest travels through the authenticated session, and its name
is its digest, checked on arrival. The AEAD is not key-committing, but this gives a malicious
group member nothing: each member already receives their own reference.

**Groups.** The group identifier is computed from the owner's keys, never read, so a member
cannot sign a competing list for the same group. Lists are accepted only from the owner,
through the owner's own confirmed session, with a strictly increasing epoch.

**TVT2 channel.** A mutually authenticated, hybrid handshake in the style of KEM-based Noise
patterns (Angel et al., "Post Quantum Noise", CCS 2022): the client is authenticated by an
encapsulation to its long-term ML-KEM key and by the static X25519 agreement, the service by an
encapsulation to its own and by an ephemeral-static agreement, and forward secrecy comes from
an ephemeral ML-KEM key and an ephemeral X25519 agreement. The transcript and both identities
enter the key derivation. An unknown client gets a response computed the same way, with
throwaway keys, so the service does not reveal whom it knows. The client's identity is hidden
from everyone but the service, though not with forward secrecy (it is encrypted under the
service's long-term keys); since these bytes only exist inside Tor's end-to-end circuit to the
service, this is acceptable. Records use per-direction keys and counters.

**Onion address.** The onion key is the identity key multiplied by a public factor, as in Tor's
own blinding. arti derives a new nonce prefix for the blinded key
(`"Derive temporary signing key hash input"`), so Ed25519 signatures made by the identity key
and by the onion keys never share deterministic nonces. The onion secret key is equivalent to
the identity key; both live only in memory.

**Restricted discovery.** Each pair of correspondents derives its client key from their static
X25519 agreement, with both public keys in the context and a refusal of small-order points.

**Invitation codes.** About 33 bits, but each guess costs one Argon2id evaluation with 256 MiB
and only works for one 10-minute slot (the slot is in the salt); guessing online means looking
up, through Tor, the temporary service of each candidate code. The two messages are bound together (the host's message authenticates a hash
of the guest's). Whoever learns the code in time can swap keys, which the fingerprint
comparison then reveals: this is the documented limit.

**Data folder.** One key per kind of file, derived from the identity secrets; file names that
reveal nothing without the passphrase; associated data that ties each file to its name, its
position or its conversation; random nonces for files rewritten in place, and (random
identifier, counter) nonces for received files.

**Key reuse across protocols.** The long-term X25519 key serves the handshake, the channel,
restricted discovery and the derivation of storage keys; the long-term ML-KEM key serves the
channel and the first ratchet step. Every use goes through its own HKDF context, and storage
keys are derived from the secret keys, which never leave the device. Signal reuses its identity
key in the same way.

## Dependencies

- `ml-kem` (RustCrypto) is not formally verified. `libcrux-ml-kem` (Cryspen), in pure Rust, is,
  and could replace it; a new cryptographic dependency is to be discussed first.
- `rustls-rustcrypto`, the TLS provider of Tor's links and of WebTunnel, is still a pre-release
  (`0.1.0-pre.0`). Tor circuits have their own end-to-end encryption, and tavern encrypts again
  inside the TVT2 channel, so a TLS flaw would mostly affect what a censor can see.
- Onion services in arti still require its `experimental-api`; tavern pins arti's exact
  version for that reason.

## References

- K. Bhargavan, C. Jacomme, F. Kiefer, R. Schmidt, *Formal verification of the PQXDH
  Post-Quantum key agreement protocol for end-to-end secure messaging*, USENIX Security 2024.
- R. Fiedler, F. Günther, *Security Analysis of Signal's PQXDH Handshake*, ePrint 2024/702.
- S. Schmieg, *Unbindable Kemmy Schmidt: ML-KEM is neither MAL-BIND-K-CT nor MAL-BIND-K-PK*,
  ePrint 2024/523; RFC 9935, security considerations on the seed format.
- T. Perrin, M. Marlinspike, *The Double Ratchet Algorithm*, Signal, sections 4 and 8.
- J. Alwen, S. Coretti, Y. Dodis, *The Double Ratchet: Security Notions, Proofs, and
  Modularization for the Signal Protocol*, Eurocrypt 2019 (ePrint 2018/1037).
- Signal, *Signal Protocol and Post-Quantum Ratchets* (SPQR and the ML-KEM Braid), 2025.
- Y. Angel, B. Dowling, A. Hülsing, P. Schwabe, F. Weber, *Post Quantum Noise*, CCS 2022
  (ePrint 2022/539).
- RFC 9106, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work
  Applications*, sections 4 and 7.4.
- Tor Project, *rend-spec-v3*, appendix A.2 (key blinding).
- K. Nikitin, L. Barman, W. Lueks, M. Underwood, J.-P. Hubaux, B. Ford, *Reducing Metadata
  Leakage from Encrypted Files and Communication with PURBs*, PoPETs 2019 (Padmé).
- NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*.
