#!/usr/bin/env bash
# Compilation de publication, reproductible : les chemins propres à la
# machine (dossier de cargo, dossier du dépôt) sont retirés du binaire.
# Deux compilations du même commit, avec la même version de Rust
# (rust-toolchain.toml) et la même cible, donnent alors le même binaire,
# quel que soit le dossier où elles ont lieu.
#
#   outils/compiler-publication.sh <cible> [options de cargo build...]
#   outils/compiler-publication.sh x86_64-unknown-linux-musl
#   outils/compiler-publication.sh x86_64-pc-windows-msvc --features fenetre --bin tavern-fenetre
#
# Les drapeaux passent par --config target.'cfg(all())'.rustflags : cargo
# les ajoute à ceux de .cargo/config.toml (CRT statique, /Brepro sous
# Windows), alors que RUSTFLAGS les remplacerait.
set -euo pipefail
cible=${1:?usage : $0 <cible> [options de cargo build...]}
shift
racine=$(pwd)
maison=${CARGO_HOME:-$HOME/.cargo}
# Sources de la bibliothèque standard : si le composant rust-src est installé,
# rustc remplace leur chemin virtuel (/rustc/<commit>/) par leur chemin local ;
# on le ramène au chemin virtuel, celui d'une installation sans rust-src.
sysroot=$(rustc --print sysroot)
commit=$(rustc -vV | sed -n 's/^commit-hash: //p')
sources="$sysroot/lib/rustlib/src/rust"
# Windows (Git Bash) : rustc voit les chemins sous leur forme Windows.
if command -v cygpath >/dev/null 2>&1; then
    racine=$(cygpath -w "$racine")
    maison=$(cygpath -w "$maison")
    sources=$(cygpath -w "$sources")
fi
# macOS : l'éditeur de liens (ld64) écrit une « debug map » (stabs N_OSO :
# chemin absolu et date de chaque fichier objet qui porte du DWARF) et calcule
# l'UUID du binaire (LC_UUID) sur tout le contenu. Le strip qui suit retire la
# debug map mais garde l'UUID, qui change alors d'un dossier à l'autre.
# -Wl,-S : pas de debug map du tout (strip = true la retirerait de toute façon).
lien=""
case "$cible" in *apple-darwin) lien=", '-C', 'link-arg=-Wl,-S'" ;; esac
# Chaînes TOML littérales ('...') : les « \ » des chemins Windows passent tels quels.
cargo build --release --locked --target "$cible" "$@" \
    --config "target.'cfg(all())'.rustflags = ['--remap-path-prefix=$maison=/cargo', '--remap-path-prefix=$racine=/tavern', '--remap-path-prefix=$sources=/rustc/$commit/'$lien]"
