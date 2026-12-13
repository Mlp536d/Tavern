"""Génère assets/logo.svg à partir de assets/logo.txt : le logo ASCII en
police à chasse fixe, dégradé du vert (gauche) au blanc (droite), sur fond
noir. Usage : python outils/logo-svg.py (depuis la racine du dépôt)."""
from html import escape

lignes = open("assets/logo.txt", encoding="utf-8").read().rstrip("\n").split("\n")
largeur = max(len(l) for l in lignes)
# Taille d'un caractère (police à chasse fixe de 16 px).
cw, ch, marge = 9.6, 19, 20
W = round(largeur * cw + 2 * marge)
H = round(len(lignes) * ch + 2 * marge)
o = [
    f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-label="taverne">',
    "<defs>",
    f'<linearGradient id="d" gradientUnits="userSpaceOnUse" x1="{marge}" y1="0" x2="{W - marge}" y2="0">',
    '<stop offset="0" stop-color="#22c55e"/><stop offset="0.55" stop-color="#86efac"/><stop offset="1" stop-color="#f0fdf4"/>',
    "</linearGradient>",
    "</defs>",
    f'<rect width="{W}" height="{H}" rx="6" fill="#0b0b0b"/>',
    f'<g fill="url(#d)" font-family="Consolas, \'DejaVu Sans Mono\', Menlo, monospace" font-size="16" xml:space="preserve">',
]
for i, l in enumerate(lignes):
    o.append(f'<text x="{marge}" y="{marge + (i + 1) * ch - 4}" textLength="{len(l) * cw:.1f}" lengthAdjust="spacingAndGlyphs">{escape(l)}</text>' if l else "")
o.append("</g></svg>")
open("assets/logo.svg", "w", encoding="utf-8", newline="\n").write("\n".join(x for x in o if x) + "\n")
print(f"assets/logo.svg : {W}x{H}")
