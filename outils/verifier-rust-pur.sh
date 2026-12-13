#!/usr/bin/env bash
# Vérifie que taverne reste « full Rust » : aucune dépendance ne compile de
# code C ou ne lie une bibliothèque C, en dehors du système lui-même.
#
# Usage : outils/verifier-rust-pur.sh   (lancé par la CI, job « rust-pur »)
#
# On parcourt l'arbre des dépendances (normales et de construction, toutes
# options activées) pour chaque cible publiée. Est refusé :
#   - tout crate qui sert à compiler ou lier du C : cc, cmake, bindgen, ring...
#   - tout crate `*-sys` absent de la liste blanche ci-dessous.
# La liste blanche ne contient que des liaisons vers le système d'exploitation
# (noyau Linux, API Windows, frameworks Apple), qui ne compilent rien en C.
#
# Une seule exception, étroite : SQLite, exigé par Tor (arti, crate
# tor-dirmgr, sans option pour s'en passer). Il est compilé dans le binaire
# (option « bundled » : aucune bibliothèque du système, mode portable
# préservé). Ses crates ne sont acceptés que s'ils sont tirés par lui seul :
#   rusqlite        seulement par tor-dirmgr
#   libsqlite3-sys  seulement par rusqlite, et avec l'option « bundled »
#   cc, vcpkg       seulement par libsqlite3-sys (outils de sa construction)
# Si une dépendance future tire cc (ou rusqlite) pour autre chose, la
# vérification échoue comme avant.
set -euo pipefail

CIBLES=(
  x86_64-unknown-linux-musl
  aarch64-unknown-linux-musl
  x86_64-unknown-linux-gnu
  aarch64-unknown-linux-gnu
  x86_64-pc-windows-msvc
  aarch64-apple-darwin
  x86_64-apple-darwin
)

# Crates qui compilent ou embarquent du C (ou de l'assembleur hors Rust).
# pkg-config reste permis : il ne fait que chercher une bibliothèque système
# (x11-dl, chargée au lancement de la fenêtre, jamais compilée).
INTERDITS='^(cc|cmake|bindgen|ring|aws-lc-rs|aws-lc-sys|openssl|openssl-sys|native-tls|rusqlite|zstd|zstd-sys|vcpkg)$'

# Liaisons `*-sys` autorisées : système seulement, aucun code C compilé.
#   linux-raw-sys        appels système Linux écrits en Rust
#   windows-sys          API Windows (import, pas de C)
#   core-foundation-sys  framework CoreFoundation de macOS
#   objc-sys             runtime Objective-C de macOS (fourni par le système)
#   dirs-sys             dossiers de l'utilisateur via libc / windows-sys (arti)
#   inotify-sys          surveillance de fichiers du noyau Linux (arti)
#   kqueue-sys           surveillance de fichiers du noyau macOS (arti)
SYS_AUTORISES='^(linux-raw-sys|windows-sys|core-foundation-sys|objc-sys|dirs-sys|inotify-sys|kqueue-sys)$'

# Exception SQLite : crate => seuls crates qui ont le droit de le tirer.
declare -A SQLITE=(
  [rusqlite]='tor-dirmgr'
  [libsqlite3-sys]='rusqlite'
  [cc]='libsqlite3-sys'
  [vcpkg]='libsqlite3-sys'
)

# Crates qui dépendent directement de $2 pour la cible $1.
parents() {
  cargo tree --locked --all-features -e normal,build --target "$1" -i "$2" \
    --depth 1 --prefix none --format '{p}' | awk 'NR > 1 {print $1}' | sort -u
}

echec=0
for cible in "${CIBLES[@]}"; do
  ko=0
  crates=$(cargo tree --locked --all-features -e normal,build --target "$cible" \
             --prefix none --format '{p}' | awk '{print $1}' | sort -u)
  mauvais=$( { grep -E "$INTERDITS" <<<"$crates" || true
               grep -E -- '-sys$' <<<"$crates" | grep -vE "$SYS_AUTORISES" || true; } | sort -u )
  # Retire de la liste ce que couvre l'exception SQLite, après vérification.
  for c in "${!SQLITE[@]}"; do
    grep -qx "$c" <<<"$mauvais" || continue
    autres=$(parents "$cible" "$c" | grep -vx "${SQLITE[$c]}" || true)
    if [ -n "$autres" ]; then
      echo "✗ $cible : $c tiré par autre chose que ${SQLITE[$c]} : $autres"
      ko=1
    fi
    mauvais=$(grep -vx "$c" <<<"$mauvais" || true)
  done
  if grep -qx 'libsqlite3-sys' <<<"$crates" &&
     ! cargo tree --locked --all-features -e features --target "$cible" -i libsqlite3-sys \
         --prefix none 2>/dev/null | grep -q 'libsqlite3-sys feature "bundled"'; then
    echo "✗ $cible : SQLite n'est pas embarqué (option « bundled » absente)"
    ko=1
  fi
  if [ -n "$mauvais" ]; then
    echo "✗ $cible : dépendances non Rust :"
    sed 's/^/    /' <<<"$mauvais"
    echo "  (voir : cargo tree --all-features -e normal,build --target $cible -i <crate>)"
    ko=1
  fi
  if [ "$ko" -eq 0 ]; then echo "✓ $cible"; else echec=1; fi
done

if [ "$echec" -ne 0 ]; then
  echo "Le projet doit rester full Rust, SQLite de Tor excepté (voir CLAUDE.md)."
  exit 1
fi
