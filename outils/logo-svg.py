"""Génère assets/logo.svg à partir de assets/logo.txt : le logo pixel (demi-blocs
« ▀ ▄ █ », deux rangées de pixels par ligne), dessiné en carrés, dégradé du
vert (gauche) au blanc (droite), sur fond noir.
Usage : python outils/logo-svg.py (depuis la racine du dépôt)."""

lignes = open("assets/logo.txt", encoding="utf-8").read().rstrip("\n").split("\n")
largeur = max(len(l) for l in lignes)
# Pixels allumés : (colonne, rangée).
pixels = []
for y, l in enumerate(lignes):
    for x, c in enumerate(l):
        if c in "█▀":
            pixels.append((x, 2 * y))
        if c in "█▄":
            pixels.append((x, 2 * y + 1))
p, marge = 10, 24  # côté d'un pixel, marge
W = largeur * p + 2 * marge
H = 2 * len(lignes) * p + 2 * marge
o = [
    f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-label="Tavern">',
    "<defs>",
    f'<linearGradient id="d" gradientUnits="userSpaceOnUse" x1="{marge}" y1="0" x2="{W - marge}" y2="0">',
    '<stop offset="0" stop-color="#22c55e"/><stop offset="0.55" stop-color="#86efac"/><stop offset="1" stop-color="#f0fdf4"/>',
    "</linearGradient>",
    "</defs>",
    f'<rect width="{W}" height="{H}" rx="6" fill="#0b0b0b"/>',
    '<g fill="url(#d)" shape-rendering="crispEdges">',
]
o += [f'<rect x="{marge + x * p}" y="{marge + y * p}" width="{p}" height="{p}"/>' for x, y in pixels]
o.append("</g></svg>")
open("assets/logo.svg", "w", encoding="utf-8", newline="\n").write("\n".join(o) + "\n")
print(f"assets/logo.svg : {W}x{H}, {len(pixels)} pixels")
