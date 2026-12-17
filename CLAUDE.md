# tavern : notes pour Claude

Le projet s'appelait « taverne » jusqu'à la v0.9 (dossier local `c:/Dev/taverne`).
Les identifiants de format gardent l'ancien nom et ne doivent **jamais** être renommés :
contextes `taverne-v2/...` (HKDF, AAD, adresse onion), préfixes de clé `taverne2:` et
`taverne1:`. Les renommer casserait les identités, les données et les adresses existantes.

Messagerie asynchrone chiffrée sans serveur, en Rust (édition 2024). C'est un projet
d'apprentissage : le code doit rester simple, lisible et commenté. Le README décrit le
format et la feuille de route, à tenir à jour à chaque étape. CHANGELOG.md (en anglais)
a une section `## x.y.z (date)` par version : la CI en tire les notes de la release et
refuse de publier sans elle. Seule la dernière release garde ses archives : à chaque
nouvelle version publiée, supprimer la précédente (`gh release delete`, sans toucher au tag).
Le wiki GitHub (dépôt à part `https://github.com/Mlp536d/Tavern.wiki.git`, en anglais) donne
les guides pas à pas et les exemples de commandes : le mettre à jour dans la même étape
quand une commande, un bouton ou un message cité change.

## Langue

- **En anglais** (depuis l'étape 15, v0.18) : tout ce que voit l'utilisateur. Cela couvre
  l'interface (fenêtre, salon, CLI), les messages d'erreur, les sous-commandes et les
  commandes `/`, l'aide, le README et THREAT-MODEL.md. Les messages échangés restent en
  UTF-8 (accents, toute écriture).
- **En français** : les commentaires, les noms de tests (`alteration_detectee`), les messages
  de commit et ce fichier. Les identifiants Rust mêlent les deux langues (`seal`, `Identity`,
  `Couverture`). Les noms de fichiers du dossier de données (`identite.key`, `recus/`...)
  font partie du format : ils restent en français.
- Valeurs des réglages : historique `unlimited`, `1y`, `30d`, `7d`, `1d`, `off` ; couverture
  `off`, `low`, `high`. Confirmations : `yes`, et `WIPE` pour l'effacement d'urgence.

## Commandes

```sh
cargo test --release            # comme la CI (Linux, Windows, macOS)
cargo build --release
cargo deny check                # audit des dépendances (deny.toml), bloquant en CI
cargo +nightly fuzz run flux -- -max_total_time=300   # Linux/macOS uniquement
gh run list --limit 5           # vérifier la CI après un push
```

Sous Windows (poste de dev), pas de cargo-fuzz : les tests de mutation à graine fixe
dans `cargo test` en tiennent lieu.

## Structure

- `src/lib.rs` : bibliothèque (`crypto`, `identity`, `envelope`), appelée par les cibles de fuzzing.
- `src/main.rs` : CLI clap seulement, sans logique crypto.
- `fuzz/` : crate cargo-fuzz **indépendante** (son propre `[workspace]` et son `Cargo.lock`).
  Chaque cible vise une couche ; les couches derrière l'AEAD passent par
  `envelope::fuzzing` (`#[cfg(any(fuzzing, test))]`). Une nouvelle cible doit aussi
  être ajoutée à la matrice `fuzz` de `.github/workflows/build.yml`.

## Règles de sécurité à respecter

- Toute donnée venant de la boîte ou d'un contact est hostile. Toute arithmétique sur
  une longueur reçue utilise `checked_add` ou `get(..)`, jamais d'indexation directe
  qui pourrait paniquer.
- Tout nouveau parseur d'entrée externe a une cible de fuzzing **et** un test de mutation.
  Un bug trouvé reçoit un test `regression_*`.
- Les secrets sont dans des `Zeroizing<_>` (ou des types qui s'effacent au drop).
- On chiffre tout : rien de ce qui vient d'un contact (texte, fichier, nom) n'est écrit en clair
  dans le dossier de données. Une copie en clair ne sort que sur demande explicite
  (« Enregistrer sous »), vers un chemin choisi.
- Aucun identifiant de destinataire en clair, et toutes les enveloppes d'une même
  catégorie gardent la même taille. Un champ visible qui permettrait de relier deux
  messages entre eux est un bug.
- Les contextes de domaine (`taverne-vN/...`) sont distincts pour chaque usage de HKDF,
  de signature ou d'AAD.
- Les fichiers sont écrits de façon atomique (`write_atomic` : fichier temporaire puis renommage).
  Un état cryptographique (ratchet) est persisté **avant** que l'enveloppe ne soit déposée.
- Rust est figé par `rust-toolchain.toml` (1.100.1) : le changer est un commit à part. Les
  actions GitHub sont figées par leur SHA de commit. Une exception de `deny.toml` (faille,
  licence) se motive et se date.
- Pas de nouvelle dépendance crypto sans en discuter. On reste sur RustCrypto et dalek.
  Validés (2026-12-13) : `rustls-rustcrypto` (pré-version, TLS de Tor) et les crates
  `tor-*` d'arti en dépendance directe, toutes figées à la même version qu'`arti-client`.
  Validé (2026-12-13, étape 9) : `webpki-roots` (autorités de Mozilla, ponts WebTunnel),
  l'option `pt-client` d'arti. obfs4 attend une implémentation Rust mûre.

## Full Rust

- Le projet est **full Rust** : aucune dépendance ne compile de C (`cc`, `cmake`, `bindgen`)
  ni ne lie une bibliothèque C (`ring`, `aws-lc-rs`, `openssl`, `rusqlite`...). Seules les
  liaisons vers le système sont permises (`linux-raw-sys`, `windows-sys`,
  `core-foundation-sys`, `objc-sys`, `dirs-sys`, `inotify-sys`, `kqueue-sys`), ainsi que
  X11/OpenGL chargés au lancement par la fenêtre.
- **Seule exception : SQLite**, exigé par Tor (arti, `tor-dirmgr`, impossible à retirer).
  Il est embarqué (`static-sqlite`, option `bundled`), jamais pris au système. Le script
  n'accepte `rusqlite`, `libsqlite3-sys`, `cc` et `vcpkg` que tirés par cette seule chaîne.
- TLS de Tor : `rustls` avec le fournisseur `rustls-rustcrypto` (RustCrypto), jamais
  `ring` ni `aws-lc`. Le fournisseur est installé au démarrage du runtime (`src/tor.rs`).
- `outils/verifier-rust-pur.sh` le vérifie pour chaque cible publiée (job CI `rust-pur`) :
  le lancer avant d'ajouter une dépendance. Élargir la liste blanche se discute d'abord.
- Conséquence pour le réseau : pas de QUIC tant qu'il impose `ring` (rustls par défaut).
- Option cargo `tor` (par défaut) : la crate de fuzzing la désactive (`default-features = false`).

## Façon de travailler

- L'utilisateur veut avancer **ensemble**, étape par étape, et on demande son avis sur
  les choix de conception avant de coder.
- Quand il s'absente et le demande, on avance seul : choix prudents et réversibles,
  notés dans les commits ; un changement de format ou de protocole attend son avis.
  Les questions sont gardées pour le rapport de fin. Les agents sont permis s'ils
  font gagner du temps.
- Tant que le projet n'est pas abouti, **personne ne l'utilise** : aucune compatibilité entre
  versions (ni migration, ni passage en deux temps). Le but est l'excellence avant d'être
  exploitable. Les identifiants de format `taverne-v2/...` et `taverne2:` restent intouchables.
- Un commit par sous-étape, avec la liste des changements dans le corps du message.
- Binaires : Linux musl statique, Windows CRT statique, macOS universel. Ne rien
  ajouter qui casserait la compilation croisée (pas de dépendance C).
