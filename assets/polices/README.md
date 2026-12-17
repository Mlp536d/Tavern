# Window fonts (tavern-gui)

| File | Font | Author | License |
|---|---|---|---|
| `MinecraftStandardBold.otf` | Minecraft Standard (Bold): the "tavern" title | Polda18, on [FontStruct](https://fontstruct.com/fontstructions/show/2250009/minecraft-standard-1-2) | [CC0 1.0](http://creativecommons.org/publicdomain/zero/1.0/) (public domain) |

The license is the one stated by the file itself (the font's `name` table).
It is built into `tavern-gui` at compile time (`include_bytes!`, `src/fenetre/app.rs`).
Everything else, ASCII logo included, uses the terminal font of the system, read from disk at
launch (`src/fenetre/polices.rs`): Cascadia Mono or Consolas on Windows, Menlo on macOS,
DejaVu Sans Mono, Noto Sans Mono, Liberation Mono or Ubuntu Mono on Linux. Without any of
them, egui's fixed-width font (Hack); egui's fonts also serve as a fallback for missing
characters (✓, emoji).
