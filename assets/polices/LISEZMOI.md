# Polices de la fenêtre (tavern-gui)

| Fichier | Police | Auteur | Licence |
|---|---|---|---|
| `MinecraftStandard.otf` | Minecraft Standard (Regular) : le texte | Polda18, sur [FontStruct](https://fontstruct.com/fontstructions/show/2247902/minecraft-standard-1) | [CC0 1.0](http://creativecommons.org/publicdomain/zero/1.0/) (domaine public) |
| `MinecraftStandardBold.otf` | Minecraft Standard (Bold) : les titres | Polda18, sur [FontStruct](https://fontstruct.com/fontstructions/show/2250009/minecraft-standard-1-2) | [CC0 1.0](http://creativecommons.org/publicdomain/zero/1.0/) (domaine public) |

La licence est celle qu'indiquent les fichiers eux-mêmes (table `name` des polices).
Elles sont intégrées à `tavern-gui` à la compilation (`include_bytes!`, `src/fenetre/app.rs`).
Le logo ASCII reste dans la police à chasse fixe d'egui (Hack), seule à garder son dessin ;
les polices d'egui servent aussi de secours pour les caractères absents (✓, emoji).
