# taverne

Messagerie **asynchrone**, **chiffrée de bout en bout** et **sans serveur**, écrite en Rust.
C'est un projet d'apprentissage : chaque mécanisme est volontairement simple et commenté dans le code.

> ⚠️ Projet de labo, non audité. Ne l'utilise pas pour protéger quelque chose d'important.

## Principe

La « boîte aux lettres » est un **simple dossier** : clé USB, partage réseau, dossier synchronisé...
Chacun y dépose des enveloppes chiffrées (`*.tvn`) et relève celles qu'il arrive à ouvrir.
Aucune enveloppe ne désigne son destinataire : on essaie de toutes les ouvrir, et celles qui
résistent sont pour quelqu'un d'autre.

## Ce qui est implémenté (v0.1)

| Brique | Choix |
|---|---|
| Échange de clés | **Hybride X25519 + ML-KEM-768** (post-quantique), combinés par HKDF-SHA256 |
| Chiffrement | XChaCha20-Poly1305, clé unique par message (clé X25519 éphémère) |
| Taille des messages | Blocs **de taille fixe** (4 Kio) : tous les textes courts ont la même taille sur disque |
| Intégrité | Chaque bloc est authentifié ; réordonnancement et troncature détectés |
| Authenticité | Signature Ed25519 de l'expéditeur, liée au destinataire, **à l'intérieur** du chiffré |
| Identité au repos | Clés privées chiffrées par Argon2id (64 Mio) + XChaCha20-Poly1305 |
| Vérification des contacts | Empreinte de 20 octets à comparer hors bande |
| Robustesse | Textes reçus nettoyés des séquences d'échappement terminal, noms de fichiers reçus assainis, taille lue bornée |
| Fuzzing | 4 cibles `cargo-fuzz` (enveloppe, blocs, flux en clair, clé publique) + tests de mutation sur stable |

## Ce que ça protège, et ce que ça ne protège pas encore

✅ Le contenu, le nom des fichiers, l'identité de l'expéditeur (invisibles sans la clé du destinataire).
✅ Le chiffrement résiste à un futur ordinateur quantique (« stocker maintenant, déchiffrer plus tard »).
❌ **Pas de forward secrecy** : si ta clé privée fuit, les anciennes enveloppes encore stockées sont lisibles. Ce sera le rôle du Double Ratchet (module 3).
❌ **Signature non répudiable** : ton contact peut prouver à un tiers que tu as écrit un message.
❌ La clé X25519 éphémère de l'en-tête n'est pas indistinguable de l'aléatoire (pas d'Elligator) : un observateur peut reconnaître le format.
❌ La taille des fichiers reste visible au bloc près (pas de remplissage par paliers).
❌ Pas d'anonymat réseau : ça dépend de la façon dont le dossier est partagé (modules 8 et 9).

## Utilisation

```sh
taverne init                                  # crée ton identité (phrase de passe de 12 caractères min.)
taverne moi                                   # ton empreinte et ta clé publique
taverne contact ajouter bob bob.pub           # ajoute un contact (fichier ou texte "taverne2:...")
taverne contact liste
taverne envoyer --a bob --boite /media/cle/boite --texte "salut"
taverne envoyer --a bob --boite /media/cle/boite --fichier photo.jpg
taverne relever --boite /media/cle/boite      # --supprimer pour vider ce qui a été ouvert
```

### Mode portable

Par défaut, tout est stocké dans `taverne-data/` **à côté de l'exécutable** : rien n'est écrit dans le
système. Pour un autre emplacement : `--data <dossier>` ou la variable `TAVERNE_DATA`.

```
taverne-data/
  identite.key   clés privées chiffrées
  identite.pub   clé publique à donner
  contacts/      clés publiques des contacts
  recus/         fichiers reçus
  vus.txt        messages déjà relevés
```

## Plateformes

| Système | Binaire |
|---|---|
| Windows x86_64 | `taverne.exe`, CRT statique, aucun installateur |
| Linux x86_64 / aarch64 | binaire **statique musl** : le même fichier tourne sur Arch, Debian/Ubuntu, RHEL/Fedora |
| macOS | binaire **universel** (Apple Silicon + Intel) |

Les archives sont produites par GitHub Actions (`.github/workflows/build.yml`) à chaque push ;
pousser un tag `v0.1.0` crée une release avec les archives et leurs empreintes SHA-256.

Sur macOS, un binaire téléchargé non signé est bloqué par Gatekeeper :
`xattr -d com.apple.quarantine ./taverne`

### Compiler soi-même

```sh
cargo test --release
cargo build --release
# Linux statique :
rustup target add x86_64-unknown-linux-musl && cargo build --release --target x86_64-unknown-linux-musl
```

## Fuzzing

Une enveloppe aléatoire est rejetée dès le premier bloc par Poly1305 : un fuzzer naïf
ne verrait jamais le parseur interne. Chaque couche a donc sa propre cible, et les
couches internes reçoivent des données chiffrées avec une clé connue
(`envelope::fuzzing`, compilé seulement sous `cfg(fuzzing)` ou en test).

| Cible | Ce qui est attaqué |
|---|---|
| `enveloppe` | fichier entier trouvé dans la boîte (taille, en-tête, décapsulation) |
| `blocs` | découpage en blocs et champ « longueur utile » |
| `flux` | flux en clair : type, nom, clé d'expéditeur, signature, longueurs u16/u64 |
| `cle_publique` | import d'une clé `taverne2:...` reçue d'un tiers |

```sh
# Linux / macOS, toolchain nightly :
cargo install cargo-fuzz
cargo +nightly fuzz run flux -- -max_total_time=300
```

Sans nightly (Windows compris), `cargo test` lance des tests de mutation à graine fixe :
des dizaines de milliers d'entrées altérées, avec deux propriétés vérifiées : aucune
panique, et aucune altération acceptée comme un message valide. La CI fait tourner
chaque cible `cargo-fuzz` 3 minutes à chaque push.

**Premier bug trouvé** : une longueur de contenu `u64::MAX` dans le flux en clair
provoquait un débordement d'entier (`p + n`) et une panique en debug. Corrigé par
`checked_add` ; le test `regression_longueur_u64_max` empêche son retour.

## Format d'une enveloppe

```
en-tête (1136 octets, sans aucun identifiant) :
  id aléatoire (16) | clé X25519 éphémère (32) | chiffré ML-KEM-768 (1088)
N blocs chiffrés de 4112 octets (4096 + tag Poly1305 de 16) :
  [longueur utile u16][données][remplissage]
  nonce = id || numéro de bloc ; données associées = contexte || id || numéro || "dernier bloc ?"

flux en clair (réparti dans les blocs) :
  type | longueur du nom | nom | clé Ed25519 expéditeur | signature | longueur | contenu
```

## Feuille de route

1. ✅ Sécurité : fuzzing du parseur d'enveloppes (`cargo-fuzz`)
2. ✅ Chiffrement hybride post-quantique, blocs de taille fixe
3. Liaison entre contacts : prekeys + Double Ratchet (forward secrecy, messages manquants), en cours
   - ✅ 3.1 Double Ratchet à en-têtes chiffrés (`src/ratchet.rs`)
   - ✅ 3.2 Poignée de main hybride X25519 + ML-KEM (inspirée de PQXDH), prekey signée dans le bundle `taverne2:` (`src/handshake.rs`)
   - ✅ 3.3 Sessions par contact (premiers messages simultanés, rejeu de l'initiation) et stockage chiffré (`src/session.rs`, `src/storage.rs`)
   - 3.4 Enveloppe v2 (messages niables, en-tête de taille constante), CLI, fuzzing
4. Groupes : discussions et fichiers partagés ; seul le propriétaire ajoute ou retire des membres
   (liste des membres signée par lui, messages distribués par les sessions deux à deux)
5. Interface terminal (TUI) : salons et messages privés, esthétique terminal sobre inspirée de bitchat
6. Sans serveur : découverte de pairs et réplication des boîtes (libp2p / iroh)
7. Texte et fichiers : boîtes à étiquettes tournantes, accusés de réception, reprise
8. Anonymat : transport via Tor (arti) puis mixnet (Nym), trafic de couverture
9. Camouflage réseau : transports obfusqués, Elligator, remplissage par paliers
