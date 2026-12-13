//! Envoi de dossiers : une archive tar (sans compression), envoyée et rangée
//! comme un fichier ; à l'enregistrement, taverne recrée le dossier lui-même.
//!
//! Sur le fil, rien ne change : le message est un fichier dont le nom finit
//! par « / ». (Un ancien taverne le reçoit comme un fichier tar ordinaire.)
//!
//! Une archive reçue est hostile. Elle est **entièrement vérifiée avant
//! d'écrire quoi que ce soit** ([`verifier`]) :
//! - seulement des fichiers ordinaires et des dossiers : ni lien symbolique,
//!   ni lien dur, ni fichier spécial, ni en-tête exotique ;
//! - chemins relatifs, sans `..`, `.`, composant vide, `\` ou `:` (chemins et
//!   flux Windows), chaque nom assaini comme un nom de fichier reçu ;
//! - pas deux fois le même chemin (même à la casse près : Windows et macOS) ;
//! - bornes : nombre d'entrées, profondeur, longueur des chemins, taille totale.
//!
//! L'extraction se fait dans un dossier **neuf** créé pour l'occasion : rien
//! d'existant n'est écrasé, et en cas d'erreur ce dossier est retiré.
//!
//! À l'envoi, l'archive ne garde ni dates, ni propriétaire, ni droits : rien
//! qui en dise plus que les noms et les contenus. Les liens symboliques et
//! fichiers spéciaux du dossier envoyé sont ignorés.

use crate::client::safe_file_name;
use anyhow::{Context, Result, anyhow, bail};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tar::{Archive, Builder, EntryType, Header};

/// Au plus tant d'entrées (fichiers et dossiers) dans une archive.
pub const MAX_ENTREES: usize = 10_000;
/// Au plus tant de niveaux de dossiers.
pub const MAX_PROFONDEUR: usize = 32;
/// Longueur maximale d'un chemin dans l'archive (octets).
const MAX_CHEMIN: usize = 1024;
/// Taille totale des contenus (comme un fichier : 256 Mio).
const MAX_TOTAL: u64 = (crate::envelope::MAX_CHUNKS * crate::envelope::CHUNK_DATA) as u64;

/// Un dossier prêt à partir.
pub struct Paquet {
    pub octets: Vec<u8>,
    /// Nombre de fichiers (hors dossiers).
    pub fichiers: u32,
}

/// Met le dossier `dir` en archive (chemins relatifs à `dir`).
pub fn empaqueter(dir: &Path) -> Result<Paquet> {
    let mut b = Builder::new(Vec::new());
    let (mut entrees, mut fichiers, mut total) = (0usize, 0u32, 0u64);
    ajouter(&mut b, dir, "", 0, &mut entrees, &mut fichiers, &mut total)?;
    let octets = b.into_inner().context("archive du dossier")?;
    Ok(Paquet { octets, fichiers })
}

/// En-tête neutre : ni date, ni propriétaire, droits fixes.
fn entete(genre: EntryType, taille: u64) -> Header {
    let mut h = Header::new_ustar();
    h.set_entry_type(genre);
    h.set_size(taille);
    h.set_mode(if genre == EntryType::Directory { 0o755 } else { 0o644 });
    h.set_mtime(0);
    h.set_uid(0);
    h.set_gid(0);
    h
}

fn ajouter(
    b: &mut Builder<Vec<u8>>,
    dir: &Path,
    prefixe: &str,
    profondeur: usize,
    entrees: &mut usize,
    fichiers: &mut u32,
    total: &mut u64,
) -> Result<()> {
    if profondeur >= MAX_PROFONDEUR {
        bail!("dossier trop profond ({MAX_PROFONDEUR} niveaux au plus)");
    }
    let mut liste: Vec<_> = fs::read_dir(dir).with_context(|| format!("lecture de {}", dir.display()))?.collect::<Result<_, _>>()?;
    liste.sort_by_key(|e| e.file_name());
    for e in liste {
        let nom = e.file_name();
        let nom = nom.to_str().ok_or_else(|| anyhow!("nom de fichier non UTF-8 dans {}", dir.display()))?;
        let chemin = format!("{prefixe}{nom}");
        // symlink_metadata : un lien n'est jamais suivi.
        let m = fs::symlink_metadata(e.path())?;
        *entrees += 1;
        if *entrees > MAX_ENTREES {
            bail!("trop de fichiers dans le dossier ({MAX_ENTREES} au plus)");
        }
        if m.is_dir() {
            b.append_data(&mut entete(EntryType::Directory, 0), format!("{chemin}/"), std::io::empty())?;
            ajouter(b, &e.path(), &format!("{chemin}/"), profondeur + 1, entrees, fichiers, total)?;
        } else if m.is_file() {
            let contenu = fs::read(e.path()).with_context(|| format!("lecture de {}", e.path().display()))?;
            *total = total.checked_add(contenu.len() as u64).filter(|&t| t <= MAX_TOTAL).ok_or_else(|| anyhow!("dossier trop gros (256 Mio au plus)"))?;
            b.append_data(&mut entete(EntryType::Regular, contenu.len() as u64), &chemin, contenu.as_slice())?;
            *fichiers = fichiers.saturating_add(1);
        }
        // Lien symbolique, tube, périphérique... : ignoré.
    }
    Ok(())
}

/// Une entrée vérifiée : chemin relatif (noms assainis) et, pour un
/// fichier, son contenu (une tranche de l'archive).
#[derive(Debug)]
pub enum Entree<'a> {
    Dossier(Vec<String>),
    Fichier(Vec<String>, &'a [u8]),
}

/// Découpe et vérifie un chemin d'archive ; renvoie ses noms assainis.
fn composants(brut: &[u8]) -> Result<Vec<String>> {
    if brut.len() > MAX_CHEMIN {
        bail!("chemin trop long dans l'archive");
    }
    let texte = std::str::from_utf8(brut).context("chemin non UTF-8 dans l'archive")?;
    // Un dossier peut finir par « / » ; tout autre composant vide est refusé
    // (chemin absolu « /etc », « a//b »).
    let texte = texte.strip_suffix('/').unwrap_or(texte);
    let mut v = Vec::new();
    for c in texte.split('/') {
        if c.is_empty() || c == "." || c == ".." || c.contains(['\\', ':', '\0']) {
            bail!("chemin piégé dans l'archive : {}", crate::client::sanitize_terminal(texte));
        }
        v.push(safe_file_name(c));
    }
    if v.len() > MAX_PROFONDEUR {
        bail!("archive trop profonde");
    }
    Ok(v)
}

/// Vérifie toute l'archive, sans rien écrire. Renvoie ses entrées dans l'ordre.
pub fn verifier(data: &[u8]) -> Result<Vec<Entree<'_>>> {
    let mut ar = Archive::new(data);
    let (mut v, mut vus, mut total) = (Vec::new(), HashSet::new(), 0u64);
    for e in ar.entries().context("archive illisible")? {
        let e = e.context("archive illisible")?;
        if v.len() >= MAX_ENTREES {
            bail!("trop d'entrées dans l'archive");
        }
        let chemin = composants(&e.path_bytes())?;
        // Deux entrées au même chemin (à la casse près) : la seconde écraserait la première.
        if !vus.insert(chemin.iter().map(|c| c.to_lowercase()).collect::<Vec<_>>()) {
            bail!("chemin en double dans l'archive");
        }
        match e.header().entry_type() {
            EntryType::Directory => v.push(Entree::Dossier(chemin)),
            EntryType::Regular => {
                let taille = e.size();
                total = total.checked_add(taille).filter(|&t| t <= MAX_TOTAL).ok_or_else(|| anyhow!("archive trop grosse"))?;
                let debut = usize::try_from(e.raw_file_position()).context("position invalide")?;
                let fin = debut.checked_add(usize::try_from(taille).context("taille invalide")?).ok_or_else(|| anyhow!("taille invalide"))?;
                let contenu = data.get(debut..fin).ok_or_else(|| anyhow!("archive tronquée"))?;
                v.push(Entree::Fichier(chemin, contenu));
            }
            autre => bail!("entrée refusée dans l'archive ({autre:?}) : seulement des fichiers et des dossiers"),
        }
    }
    Ok(v)
}

/// Nombre de fichiers d'une archive vérifiée.
pub fn nombre_de_fichiers(entrees: &[Entree]) -> u32 {
    entrees.iter().filter(|e| matches!(e, Entree::Fichier(..))).count().try_into().unwrap_or(u32::MAX)
}

/// Crée un dossier neuf `nom` (ou `1_nom`, `2_nom`...) dans `parent`.
fn dossier_neuf(parent: &Path, nom: &str) -> Result<PathBuf> {
    for i in 0..1000 {
        let p = if i == 0 { parent.join(nom) } else { parent.join(format!("{i}_{nom}")) };
        match fs::create_dir(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("création de {}", p.display())),
        }
    }
    bail!("trop de dossiers nommés « {nom} » dans {}", parent.display())
}

/// Recrée le dossier de l'archive. `dest` : un dossier existant (le dossier
/// `nom` y est créé, `1_nom` s'il est pris) ou un chemin qui n'existe pas
/// encore. Rien d'existant n'est écrasé. Renvoie le dossier créé.
pub fn extraire(data: &[u8], dest: &Path, nom: &str) -> Result<PathBuf> {
    let entrees = verifier(data)?;
    let racine = if dest.is_dir() {
        dossier_neuf(dest, &safe_file_name(nom))?
    } else {
        fs::create_dir(dest).with_context(|| format!("{} existe déjà ou ne peut pas être créé", dest.display()))?;
        dest.to_path_buf()
    };
    let ecrire = || -> Result<()> {
        for e in &entrees {
            match e {
                Entree::Dossier(c) => fs::create_dir_all(racine.join(c.iter().collect::<PathBuf>()))?,
                Entree::Fichier(c, contenu) => {
                    let p = racine.join(c.iter().collect::<PathBuf>());
                    if let Some(parent) = p.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    // create_new : jamais d'écrasement (deux noms devenus identiques après assainissement).
                    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&p).with_context(|| format!("création de {}", p.display()))?;
                    f.write_all(contenu)?;
                }
            }
        }
        Ok(())
    };
    if let Err(e) = ecrire() {
        // Le dossier est neuf et à nous : on le retire, rien de partiel ne reste.
        let _ = fs::remove_dir_all(&racine);
        return Err(e);
    }
    Ok(racine)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dossier_temp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("taverne-dossier-{}", rand::random::<u64>()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// Archive faite à la main (pour les cas hostiles).
    fn archive(entrees: &[(&[u8], EntryType, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (chemin, genre, contenu) in entrees {
            let mut h = Header::new_gnu();
            // Écrit le nom brut, sans les vérifications de la crate.
            h.as_old_mut().name[..chemin.len()].copy_from_slice(chemin);
            h.set_entry_type(*genre);
            h.set_size(contenu.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(contenu);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.extend_from_slice(&[0; 1024]);
        out
    }

    #[test]
    fn aller_retour_avec_sous_dossiers_et_dossier_vide() {
        let d = dossier_temp();
        let src = d.join("photos");
        fs::create_dir_all(src.join("été/plage")).unwrap();
        fs::create_dir_all(src.join("vide")).unwrap();
        fs::write(src.join("a.txt"), b"un").unwrap();
        fs::write(src.join("été/plage/b.jpg"), vec![7u8; 5000]).unwrap();
        let p = empaqueter(&src).unwrap();
        assert_eq!(p.fichiers, 2);

        let sortie = d.join("sortie");
        fs::create_dir(&sortie).unwrap();
        let r = extraire(&p.octets, &sortie, "photos").unwrap();
        assert_eq!(r, sortie.join("photos"));
        assert_eq!(fs::read(r.join("a.txt")).unwrap(), b"un");
        assert_eq!(fs::read(r.join("été/plage/b.jpg")).unwrap(), vec![7u8; 5000]);
        assert!(r.join("vide").is_dir());
        // Deuxième fois : nouveau dossier, rien d'écrasé.
        assert_eq!(extraire(&p.octets, &sortie, "photos").unwrap(), sortie.join("1_photos"));
        // Vers un chemin existant qui n'est pas un dossier : refusé.
        fs::write(d.join("pris"), b"x").unwrap();
        assert!(extraire(&p.octets, &d.join("pris"), "photos").is_err());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn archive_sans_dates_ni_proprietaire() {
        let d = dossier_temp();
        fs::write(d.join("a.txt"), b"un").unwrap();
        let p = empaqueter(&d).unwrap();
        let mut ar = Archive::new(p.octets.as_slice());
        for e in ar.entries().unwrap() {
            let h = e.unwrap().header().clone();
            assert_eq!((h.mtime().unwrap(), h.uid().unwrap(), h.gid().unwrap()), (0, 0, 0));
            assert!(h.username().unwrap().unwrap_or("").is_empty());
        }
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn chemins_pieges_refuses() {
        let r = EntryType::Regular;
        for chemin in [&b"../x"[..], b"a/../../x", b"/etc/passwd", b"a//b", b"./x", b"C:x", b"a\\..\\x", b"\xff"] {
            // (Un octet nul, lui, termine le nom dans un en-tête tar : « x\0y » se lit « x ».)
            let a = archive(&[(chemin, r, b"piege")]);
            assert!(verifier(&a).is_err(), "{:?} accepté", String::from_utf8_lossy(chemin));
        }
    }

    #[test]
    fn liens_et_speciaux_refuses() {
        for genre in [EntryType::Symlink, EntryType::Link, EntryType::Char, EntryType::Block, EntryType::Fifo, EntryType::GNUSparse] {
            assert!(verifier(&archive(&[(b"x", genre, b"")])).is_err(), "{genre:?} accepté");
        }
    }

    #[test]
    fn doublons_refuses_meme_a_la_casse_pres() {
        let r = EntryType::Regular;
        assert!(verifier(&archive(&[(b"a.txt", r, b"1"), (b"a.txt", r, b"2")])).is_err());
        assert!(verifier(&archive(&[(b"A.txt", r, b"1"), (b"a.txt", r, b"2")])).is_err());
    }

    #[test]
    fn noms_assainis() {
        let a = archive(&[(b"CON", EntryType::Regular, b"x")]);
        match &verifier(&a).unwrap()[..] {
            [Entree::Fichier(c, _)] => assert_eq!(c, &["_CON".to_string()]),
            autre => panic!("{autre:?}"),
        }
    }

    #[test]
    fn trop_profond_refuse() {
        let chemin = "d/".repeat(MAX_PROFONDEUR) + "x";
        assert!(verifier(&archive(&[(chemin.as_bytes(), EntryType::Regular, b"x")])).is_err());
    }

    #[test]
    fn extraction_ratee_ne_laisse_rien() {
        // Un fichier « a », puis « a/b » : impossible ; le dossier neuf est retiré.
        let d = dossier_temp();
        let a = archive(&[(b"a", EntryType::Regular, b"1"), (b"a/b", EntryType::Regular, b"2")]);
        assert!(extraire(&a, &d, "envoi").is_err());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        fs::remove_dir_all(d).unwrap();
    }

    /// Test de mutation à graine fixe : une archive valide altérée octet par
    /// octet ou tronquée est refusée ou acceptée, mais jamais de panique, et
    /// tout chemin accepté reste sûr.
    #[test]
    fn mutations_sans_panique() {
        let d = dossier_temp();
        fs::create_dir_all(d.join("s/t")).unwrap();
        fs::write(d.join("a.txt"), b"contenu a").unwrap();
        fs::write(d.join("s/t/b.bin"), vec![3u8; 700]).unwrap();
        let p = empaqueter(&d).unwrap().octets;
        let mut graine = 0x9e37_79b9_7f4a_7c15u64;
        for i in 0..2000 {
            graine ^= graine << 13;
            graine ^= graine >> 7;
            graine ^= graine << 17;
            let mut m = p.clone();
            if i % 10 == 0 {
                m.truncate((graine % m.len() as u64) as usize);
            } else {
                let k = (graine % m.len() as u64) as usize;
                m[k] = (graine >> 32) as u8;
            }
            if let Ok(entrees) = verifier(&m) {
                for e in entrees {
                    let (Entree::Dossier(c) | Entree::Fichier(c, _)) = e;
                    assert!(c.iter().all(|n| !n.is_empty() && n != ".." && !n.contains(['/', '\\', ':'])), "{c:?}");
                }
            }
        }
        fs::remove_dir_all(d).unwrap();
    }
}
