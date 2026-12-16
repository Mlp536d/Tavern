# Window fonts (tavern-gui)

| File | Font | Author | License |
|---|---|---|---|
| `MinecraftStandard.otf` | Minecraft Standard (Regular): body text | Polda18, on [FontStruct](https://fontstruct.com/fontstructions/show/2247902/minecraft-standard-1) | [CC0 1.0](http://creativecommons.org/publicdomain/zero/1.0/) (public domain) |
| `MinecraftStandardBold.otf` | Minecraft Standard (Bold): titles | Polda18, on [FontStruct](https://fontstruct.com/fontstructions/show/2250009/minecraft-standard-1-2) | [CC0 1.0](http://creativecommons.org/publicdomain/zero/1.0/) (public domain) |

The license is the one stated by the files themselves (the fonts' `name` table).
They are built into `tavern-gui` at compile time (`include_bytes!`, `src/fenetre/app.rs`).
The ASCII logo stays in egui's fixed-width font (Hack), the only one that keeps its drawing;
egui's fonts also serve as a fallback for missing characters (✓, emoji).
