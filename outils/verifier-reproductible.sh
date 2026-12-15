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
    exit 1
fi
