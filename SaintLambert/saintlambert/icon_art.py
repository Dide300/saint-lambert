"""Dessin du bouclier à la crosse d'évêque (saint Lambert, évêque de Liège).

Dessiné en grand puis réduit (suréchantillonnage) pour rester net de 16 à 256 px.
Utilisé pour le fichier .ico et pour l'icône de la barre des tâches.
"""
from __future__ import annotations

from PIL import Image, ImageDraw

RED = (200, 16, 46)
YELLOW = (242, 194, 0)
WHITE = (255, 255, 255)

_SHIELD = [(128, 8), (236, 46), (224, 150), (128, 248), (32, 150), (20, 46)]


def _scaled(points, k, factor=1.0):
    return [((x - 128) * factor * k + 128 * k, (y - 128) * factor * k + 128 * k) for x, y in points]


def draw_shield(size: int = 256, fill=RED, border=YELLOW, symbol=YELLOW) -> Image.Image:
    k = 4                       # suréchantillonnage : dessin en 1024 px
    S = 256 * k
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    if border:
        d.polygon(_scaled(_SHIELD, k), fill=border)
        d.polygon(_scaled(_SHIELD, k, 0.86), fill=fill)
    else:
        d.polygon(_scaled(_SHIELD, k), fill=fill)

    w = 17 * k                  # épaisseur du trait
    # Hampe
    x = 104 * k                 # ensemble centré : hampe à gauche, volute à droite
    d.rectangle([x - w // 2, 84 * k, x + w // 2, 208 * k], fill=symbol)                  # haut droit : se soude à la volute
    d.ellipse([x - w // 2, 208 * k - w // 2, x + w // 2, 208 * k + w // 2], fill=symbol)  # pied arrondi
    # Crosseron : la hampe monte, s'enroule vers la droite et redescend vers l'intérieur
    cx, cy, r = 133 * k, 84 * k, 29 * k
    d.arc([cx - r - w // 2, cy - r - w // 2, cx + r + w // 2, cy + r + w // 2],
          start=175, end=415, fill=symbol, width=w)
    # Bouton à l'extrémité de la volute
    import math
    ex, ey = cx + r * math.cos(math.radians(55)), cy + r * math.sin(math.radians(55))
    kr = 11 * k
    d.ellipse([ex - kr, ey - kr, ex + kr, ey + kr], fill=symbol)
    # Nœud sous le crosseron
    d.ellipse([x - 17 * k, 118 * k, x + 17 * k, 134 * k], fill=symbol)
    return img.resize((size, size), Image.LANCZOS)


def save_ico(path) -> None:
    img = draw_shield(256)
    img.save(path, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])


if __name__ == "__main__":   # python -m saintlambert.icon_art assets\saintlambert.ico
    import sys
    save_ico(sys.argv[1] if len(sys.argv) > 1 else "saintlambert.ico")
