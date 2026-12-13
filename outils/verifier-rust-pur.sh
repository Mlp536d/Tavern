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
INTERDITS='^(cc|cmake|bindgen|ring|aws-lc-rs|openssl|native-tls|rusqlite|zstd|vcpkg)$'

# Liaisons `*-sys` autorisées : système seulement, aucun code C compilé.
#   linux-raw-sys        appels système Linux écrits en Rust
#   windows-sys          API Windows (import, pas de C)
#   core-foundation-sys  framework CoreFoundation de macOS
#   objc-sys             runtime Objective-C de macOS (fourni par le système)
SYS_AUTORISES='^(linux-raw-sys|windows-sys|core-foundation-sys|objc-sys)$'

echec=0
for cible in "${CIBLES[@]}"; do
  crates=$(cargo tree --locked --all-features -e normal,build --target "$cible" \
             --prefix none --format '{p}' | awk '{print $1}' | sort -u)
  mauvais=$( { grep -E "$INTERDITS" <<<"$crates" || true
               grep -E -- '-sys$' <<<"$crates" | grep -vE "$SYS_AUTORISES" || true; } )
  if [ -n "$mauvais" ]; then
    echo "✗ $cible : dépendances non Rust :"
    sed 's/^/    /' <<<"$mauvais"
    echo "  (voir : cargo tree --all-features -e normal,build --target $cible -i <crate>)"
    echec=1
  else
    echo "✓ $cible"
  fi
done

if [ "$echec" -ne 0 ]; then
  echo "Le projet doit rester full Rust (voir CLAUDE.md)."
  exit 1
fi
