#!/usr/bin/env bash
# Vérifie qu'une compilation de publication est reproductible : recompile le
# même arbre dans un autre dossier, avec un autre CARGO_HOME, et compare au
# binaire déjà compilé ici par outils/compiler-publication.sh.
#
#   outils/verifier-reproductible.sh <cible> <binaire> [options de cargo build...]
#   outils/verifier-reproductible.sh x86_64-unknown-linux-musl tavern
set -euo pipefail
cible=${1:?usage : $0 <cible> <binaire> [options de cargo build...]}
bin=${2:?usage : $0 <cible> <binaire> [options de cargo build...]}
shift 2
ext=""
case "$cible" in *windows*) ext=".exe" ;; esac
base=${RUNNER_TEMP:-${TMPDIR:-/tmp}}
command -v cygpath >/dev/null 2>&1 && base=$(cygpath -u "$base")
premier="$(pwd)/target/$cible/release/$bin$ext"
[ -f "$premier" ] || { echo "pas de $premier : compiler d'abord" >&2; exit 1; }
# Un autre dossier (avec une espace), une copie sans target/.
autre="$base/un autre dossier/tavern"
rm -rf "$autre"
mkdir -p "$autre"
tar --exclude=./target -cf - . | tar -xf - -C "$autre"
(cd "$autre" && CARGO_HOME="$base/cargo-bis" bash outils/compiler-publication.sh "$cible" "$@")
second="$autre/target/$cible/release/$bin$ext"
empreinte() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi; }
empreinte "$premier"
empreinte "$second"
if cmp -s "$premier" "$second"; then
    echo "reproductible : $bin ($cible)"
else
    echo "NON REPRODUCTIBLE : $bin ($cible), les deux compilations diffèrent" >&2
    # Indices pour trouver la cause : où les octets diffèrent, et les chaînes
    # propres à l'un des deux (un chemin qui a échappé au remappage, en général).
    echo "tailles : $(wc -c <"$premier") et $(wc -c <"$second") octets ; octets différents : $(cmp -l "$premier" "$second" | wc -l)" >&2
    echo "premiers écarts (position en décimal, octets en octal) :" >&2
    cmp -l "$premier" "$second" | head -20 >&2 || true
    if command -v strings >/dev/null 2>&1; then
        strings -a -n 6 "$premier" | sort -u >"$base/chaines-1"
        strings -a -n 6 "$second" | sort -u >"$base/chaines-2"
        echo "chaînes propres à l'un des deux (< premier, > second) :" >&2
        diff "$base/chaines-1" "$base/chaines-2" | grep '^[<>]' | head -40 >&2 || true
    fi
    # Les deux binaires, que la CI publie pour les comparer ailleurs.
    mkdir -p target/non-reproductible
    cp "$premier" "target/non-reproductible/premier-$bin$ext"
    cp "$second" "target/non-reproductible/second-$bin$ext"
    exit 1
fi
