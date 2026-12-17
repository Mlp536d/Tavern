//! La police du terminal de chaque système, lue sur le disque au lancement.
//!
//! La fenêtre écrit comme un terminal : Cascadia Mono (Terminal Windows) ou
//! Consolas sous Windows, Menlo sous macOS, DejaVu Sans Mono (ou une autre
//! chasse fixe courante) sous Linux. Rien n'est intégré au programme : sans
//! aucune de ces polices, la fenêtre garde la chasse fixe d'egui (Hack).
//!
//! Sans fontconfig (bibliothèque C), on cherche les fichiers par leur nom
//! dans les dossiers de polices habituels. Un fichier illisible est ignoré.

use eframe::egui::FontData;
use eframe::egui::epaint::text::{FontTweak, VariationCoords};
use skrifa::raw::FileRef;
use skrifa::string::StringId;
use skrifa::{FontRef, MetadataProvider, Tag};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Une police candidate : le fichier du texte, et celui du gras s'il est à
/// part. Sans fichier gras, le gras est cherché dans le même fichier (face
/// « Bold » d'une collection, ou axe de graisse d'une police variable).
struct Candidat {
    texte: &'static str,
    gras: Option<&'static str>,
}

const fn c(texte: &'static str, gras: Option<&'static str>) -> Candidat {
    Candidat { texte, gras }
}

/// Par ordre de préférence.
#[cfg(windows)]
const CANDIDATS: &[Candidat] = &[c("CascadiaMono.ttf", None), c("consola.ttf", Some("consolab.ttf"))];
#[cfg(target_os = "macos")]
const CANDIDATS: &[Candidat] = &[c("Menlo.ttc", None), c("Monaco.ttf", None)];
#[cfg(not(any(windows, target_os = "macos")))]
const CANDIDATS: &[Candidat] = &[
    c("DejaVuSansMono.ttf", Some("DejaVuSansMono-Bold.ttf")),
    c("NotoSansMono-Regular.ttf", Some("NotoSansMono-Bold.ttf")),
    c("LiberationMono-Regular.ttf", Some("LiberationMono-Bold.ttf")),
    c("UbuntuMono-R.ttf", Some("UbuntuMono-B.ttf")),
];

/// Dossiers de polices du système, puis de l'utilisateur.
fn dossiers() -> Vec<PathBuf> {
    let env = |v: &str| std::env::var_os(v).map(PathBuf::from);
    let mut d = Vec::new();
    if cfg!(windows) {
        d.extend(env("WINDIR").map(|w| w.join("Fonts")));
        d.extend(env("LOCALAPPDATA").map(|l| l.join("Microsoft").join("Windows").join("Fonts")));
    } else if cfg!(target_os = "macos") {
        d.extend(["/System/Library/Fonts", "/Library/Fonts"].map(PathBuf::from));
        d.extend(env("HOME").map(|h| h.join("Library").join("Fonts")));
    } else {
        d.extend(["/usr/share/fonts", "/usr/local/share/fonts"].map(PathBuf::from));
        d.extend(env("HOME").into_iter().flat_map(|h| [h.join(".local").join("share").join("fonts"), h.join(".fonts")]));
    }
    d
}

/// Profondeur de recherche : `/usr/share/fonts/truetype/dejavu/x.ttf`.
const PROFONDEUR: usize = 4;
/// Borne du nombre d'entrées lues, pour un démarrage toujours rapide.
const MAX_ENTREES: usize = 50_000;

/// Les fichiers des dossiers de polices, par nom en minuscules (le premier
/// trouvé l'emporte). Les liens vers des dossiers ne sont pas suivis.
fn recenser(dossiers: &[PathBuf]) -> HashMap<String, PathBuf> {
    let mut trouves = HashMap::new();
    let mut a_voir: Vec<(PathBuf, usize)> = dossiers.iter().map(|d| (d.clone(), 0)).collect();
    let mut lues = 0;
    while let Some((dossier, profondeur)) = a_voir.pop() {
        let Ok(entrees) = std::fs::read_dir(&dossier) else { continue };
        for e in entrees.flatten() {
            lues += 1;
            if lues > MAX_ENTREES {
                return trouves;
            }
            let Ok(t) = e.file_type() else { continue };
            if t.is_dir() {
                if profondeur < PROFONDEUR {
                    a_voir.push((e.path(), profondeur + 1));
                }
            } else if let Some(nom) = e.file_name().to_str() {
                trouves.entry(nom.to_lowercase()).or_insert_with(|| e.path());
            }
        }
    }
    trouves
}

/// Le texte et le gras, prêts pour egui (`None` : rien de trouvé).
pub struct Polices {
    pub texte: Option<FontData>,
    pub gras: Option<FontData>,
}

/// Cherche la police du terminal du système.
pub fn du_terminal() -> Polices {
    choisir(CANDIDATS, &recenser(&dossiers()))
}

fn choisir(candidats: &[Candidat], fichiers: &HashMap<String, PathBuf>) -> Polices {
    for cand in candidats {
        let Some(octets) = lire(fichiers, cand.texte) else { continue };
        let Some(texte) = face(&octets, false) else { continue };
        let gras = match cand.gras {
            Some(f) => lire(fichiers, f).and_then(|g| face(&g, true).map(|x| (g, x))),
            None => face(&octets, true).map(|x| (Arc::clone(&octets), x)),
        };
        return Polices {
            texte: Some(donnees(octets, texte)),
            gras: gras.map(|(g, x)| donnees(g, x)),
        };
    }
    Polices { texte: None, gras: None }
}

fn lire(fichiers: &HashMap<String, PathBuf>, nom: &str) -> Option<Arc<Vec<u8>>> {
    let chemin: &Path = fichiers.get(&nom.to_lowercase())?;
    std::fs::read(chemin).ok().map(Arc::new)
}

/// Une face d'un fichier : son rang dans la collection, et la graisse à
/// demander pour une police variable.
#[derive(Debug, PartialEq)]
struct Face {
    index: u32,
    graisse: Option<f32>,
}

/// Graisse du gras (`wght`).
const GRAS: f32 = 700.0;

/// La face à utiliser : celle dont le style est « Regular » (ou la première)
/// pour le texte ; pour le gras, la face « Bold », sinon la graisse 700 d'une
/// police variable, sinon aucune. `None` aussi pour un fichier illisible.
fn face(octets: &[u8], gras: bool) -> Option<Face> {
    let faces: Vec<FontRef> = FileRef::new(octets).ok()?.fonts().flatten().collect();
    let style = |f: &FontRef| f.localized_strings(StringId::SUBFAMILY_NAME).english_or_first().map(|s| s.to_string()).unwrap_or_default();
    let voulu = if gras { "bold" } else { "regular" };
    if let Some(i) = faces.iter().position(|f| style(f).eq_ignore_ascii_case(voulu)) {
        return Some(Face { index: i as u32, graisse: None });
    }
    let premiere = faces.first()?;
    if !gras {
        return Some(Face { index: 0, graisse: None });
    }
    let axe = premiere.axes().get_by_tag(Tag::new(b"wght"))?;
    Some(Face { index: 0, graisse: Some(GRAS.min(axe.max_value())) })
}

fn donnees(octets: Arc<Vec<u8>>, f: Face) -> FontData {
    let d = FontData::from_blob(octets, f.index);
    match f.graisse {
        Some(g) => d.tweak(FontTweak { coords: VariationCoords::new([(b"wght", g)]), ..Default::default() }),
        None => d,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINECRAFT_GRAS: &[u8] = include_bytes!("../../assets/polices/MinecraftStandardBold.otf");

    /// La chasse fixe d'egui (Hack) : une face « Regular », sans gras ni axe.
    fn hack() -> Vec<u8> {
        let defaut = eframe::egui::FontDefinitions::default();
        defaut.font_data.get("Hack").expect("police Hack d'egui").bytes().to_vec()
    }

    #[test]
    fn face_reguliere_et_pas_de_gras_invente() {
        let h = hack();
        assert_eq!(face(&h, false), Some(Face { index: 0, graisse: None }));
        assert_eq!(face(&h, true), None, "une police sans gras ni axe de graisse n'en a pas");
    }

    #[test]
    fn face_grasse_reconnue_a_son_style() {
        assert_eq!(face(MINECRAFT_GRAS, true), Some(Face { index: 0, graisse: None }));
    }

    #[test]
    fn fichier_illisible_ignore() {
        assert_eq!(face(b"pas une police", false), None);
        assert_eq!(face(&[], true), None);
        let mut fichiers = HashMap::new();
        let dir = std::env::temp_dir().join(format!("tavern-polices-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let faux = dir.join("DejaVuSansMono.ttf");
        std::fs::write(&faux, b"abime").unwrap();
        fichiers.insert("dejavusansmono.ttf".to_string(), faux);
        let p = choisir(&[c("DejaVuSansMono.ttf", None)], &fichiers);
        assert!(p.texte.is_none() && p.gras.is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn recensement_par_nom_en_minuscules() {
        let dir = std::env::temp_dir().join(format!("tavern-recenser-{}", std::process::id()));
        let sous = dir.join("truetype").join("dejavu");
        std::fs::create_dir_all(&sous).unwrap();
        std::fs::write(sous.join("DejaVuSansMono.ttf"), hack()).unwrap();
        let f = recenser(std::slice::from_ref(&dir));
        assert_eq!(f.get("dejavusansmono.ttf"), Some(&sous.join("DejaVuSansMono.ttf")));
        let p = choisir(&[c("DejaVuSansMono.ttf", Some("DejaVuSansMono-Bold.ttf"))], &f);
        assert!(p.texte.is_some() && p.gras.is_none(), "gras absent : le texte reste");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Sur chaque système de la CI : si une police du terminal est trouvée,
    /// son texte se lit, et son gras aussi quand il existe.
    #[test]
    fn police_du_systeme() {
        let f = recenser(&dossiers());
        for cand in CANDIDATS {
            if lire(&f, cand.texte).is_some() {
                let p = choisir(std::slice::from_ref(cand), &f);
                assert!(p.texte.is_some(), "{} illisible", cand.texte);
                eprintln!("{} : gras {}", cand.texte, if p.gras.is_some() { "trouvé" } else { "absent" });
            }
        }
    }
}
