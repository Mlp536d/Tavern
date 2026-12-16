#!/usr/bin/env bash
# Vérifie qu'une compilation de publication est reproductible : recompile le
# même arbre dans un autre dossier, avec un autre CARGO_HOME, et compare au
# binaire déjà compilé ici par outils/compiler-publication.sh.
#
#   outils/verifier-reproductible.sh <cible> <binaire> [options de cargo build...]
#   outils/verifier-reproductible.sh x86_64-unknown-linux-musl tavern-cli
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
# Le verdict repose sur les empreintes SHA-256 (coreutils, ou shasum sous
# macOS) : un outil absent arrête le script en erreur, jamais sur un faux
# verdict. (Le conteneur AlmaLinux n'a pas `cmp` : `cmp -s` y échouait, et
# cet échec passait pour un écart entre deux binaires pourtant identiques.)
empreinte() {
    local e
    if command -v sha256sum >/dev/null 2>&1; then e=$(sha256sum "$1"); else e=$(shasum -a 256 "$1"); fi
    e=${e%% *}
    [ ${#e} -eq 64 ] || { echo "empreinte de $1 impossible" >&2; exit 2; }
    echo "$e"
}
e1=$(empreinte "$premier")
e2=$(empreinte "$second")
echo "$e1  $premier"
echo "$e2  $second"
if [ "$e1" = "$e2" ]; then
    echo "reproductible : $bin ($cible)"
else
    echo "NON REPRODUCTIBLE : $bin ($cible), les deux compilations diffèrent" >&2
    # Indices pour trouver la cause : où les octets diffèrent, et les chaînes
    # propres à l'un des deux (un chemin qui a échappé au remappage, en général).
    echo "tailles : $(wc -c <"$premier") et $(wc -c <"$second") octets" >&2
    if command -v cmp >/dev/null 2>&1; then
        echo "octets différents : $(cmp -l "$premier" "$second" | wc -l) ; premiers écarts (position en décimal, octets en octal) :" >&2
        cmp -l "$premier" "$second" | head -20 >&2 || true
    fi
    if command -v strings >/dev/null 2>&1 && command -v diff >/dev/null 2>&1; then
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
