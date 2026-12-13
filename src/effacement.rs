//! Effacement d'urgence : détruit tout le dossier de données, sans phrase de passe.
//!
//! Ordre :
//! 1. `identite.key` d'abord : réécrit avec de l'aléa, puis supprimé. Sans
//!    lui, tout le reste (sessions, groupes...) est illisible, même si la
//!    suite échoue ou est interrompue.
//! 2. Chaque autre fichier : réécrit avec de l'aléa, puis supprimé.
//! 3. Les dossiers vides, puis le dossier de données lui-même.
//!
//! Tout y passe, y compris l'état de Tor (`tor/`) et les files d'envoi et
//! d'arrivée. Le réseau doit être arrêté avant : sous Windows, un fichier
//! ouvert par Tor résisterait (il serait listé dans le bilan).
//!
//! Limite : sur un SSD (ou un système de fichiers journalisé, ou avec des
//! copies de sauvegarde), réécrire un fichier ne garantit pas que les anciens
//! blocs disparaissent physiquement. La vraie protection reste le chiffrement
//! par la phrase de passe ; l'effacement rend la récupération bien plus dure.
//!
//! On ne s'arrête pas à la première erreur (fichier verrouillé sous Windows...) :
//! on détruit tout ce qui peut l'être, et le [`Bilan`] liste ce qui a résisté.

use rand::RngCore;
use rand::rngs::OsRng;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;

/// Mot à taper pour confirmer (dans toutes les interfaces).
pub const CONFIRMATION: &str = "EFFACER";

/// Ce que l'effacement a fait.
#[derive(Debug, Default)]
pub struct Bilan {
    /// Fichiers réécrits puis supprimés.
    pub fichiers: usize,
    /// Faux si `identite.key` existe encore (le plus grave).
    pub identite_detruite: bool,
    /// Ce qui n'a pas pu être détruit.
    pub erreurs: Vec<String>,
}

/// Détruit le dossier de données `data`.
pub fn effacer_tout(data: &Path) -> Bilan {
    let mut bilan = Bilan::default();

    let cle = data.join("identite.key");
    if cle.exists() {
        detruire_fichier(&cle, &mut bilan);
    }
    bilan.identite_detruite = !cle.exists();

    vider(data, &mut bilan);
    if let Err(e) = fs::remove_dir(data) {
        bilan.erreurs.push(format!("{} : {e}", data.display()));
    }
    bilan
}

/// Détruit le contenu du dossier `dir`, sans suivre les liens symboliques.
fn vider(dir: &Path, bilan: &mut Bilan) {
    let entrees = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => return bilan.erreurs.push(format!("{} : {e}", dir.display())),
    };
    for entree in entrees {
        let chemin = match entree {
            Ok(e) => e.path(),
            Err(e) => {
                bilan.erreurs.push(format!("{} : {e}", dir.display()));
                continue;
            }
        };
        let meta = match fs::symlink_metadata(&chemin) {
            Ok(m) => m,
            Err(e) => {
                bilan.erreurs.push(format!("{} : {e}", chemin.display()));
                continue;
            }
        };
        let r = if meta.is_symlink() {
            // Le lien seul disparaît, jamais ce qu'il désigne. (Sous Windows,
            // un lien vers un dossier se supprime comme un dossier.)
            fs::remove_file(&chemin).or_else(|_| fs::remove_dir(&chemin))
        } else if meta.is_dir() {
            vider(&chemin, bilan);
            fs::remove_dir(&chemin)
        } else {
            detruire_fichier(&chemin, bilan);
            continue;
        };
        if let Err(e) = r {
            bilan.erreurs.push(format!("{} : {e}", chemin.display()));
        }
    }
}

/// Réécrit le fichier avec de l'aléa (sur toute sa longueur), force
/// l'écriture sur le disque, puis le supprime. Sert aussi à faire disparaître
/// les anciens fichiers en clair (`vus.txt`, fichiers reçus d'avant le chiffrement).
pub(crate) fn ecraser_et_supprimer(chemin: &Path) -> std::io::Result<()> {
    let mut f = OpenOptions::new().write(true).open(chemin)?;
    let mut reste = f.metadata()?.len();
    let mut alea = vec![0u8; 64 * 1024];
    while reste > 0 {
        let n = usize::try_from(reste).unwrap_or(usize::MAX).min(alea.len());
        OsRng.fill_bytes(&mut alea[..n]);
        f.write_all(&alea[..n])?;
        reste -= n as u64;
    }
    f.sync_all()?;
    drop(f);
    fs::remove_file(chemin)
}

fn detruire_fichier(chemin: &Path, bilan: &mut Bilan) {
    match ecraser_et_supprimer(chemin) {
        Ok(()) => bilan.fichiers += 1,
        Err(e) => {
            // La réécriture a échoué : on tente au moins la suppression.
            if fs::remove_file(chemin).is_ok() {
                bilan.fichiers += 1;
            } else {
                bilan.erreurs.push(format!("{} : {e}", chemin.display()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Client;

    fn dossier() -> PathBuf {
        let d = std::env::temp_dir().join(format!("taverne-effacement-{}", rand::random::<u64>()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn tout_est_detruit() {
        let racine = dossier();
        let data = racine.join("taverne-data");
        Client::init(&data, b"phrase de test assez longue").unwrap();
        fs::create_dir_all(data.join("recus/sous")).unwrap();
        fs::write(data.join("recus/sous/photo.jpg"), vec![7u8; 200_000]).unwrap();
        fs::write(data.join("recus/vide.txt"), b"").unwrap();

        let b = effacer_tout(&data);
        assert!(b.erreurs.is_empty(), "{:?}", b.erreurs);
        assert!(b.identite_detruite);
        assert!(b.fichiers >= 4, "{b:?}");
        assert!(!data.exists(), "le dossier de données a disparu");
        fs::remove_dir_all(&racine).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn lien_symbolique_pas_suivi() {
        let racine = dossier();
        let (data, dehors) = (racine.join("taverne-data"), racine.join("dehors"));
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&dehors).unwrap();
        fs::write(dehors.join("garde.txt"), b"intact").unwrap();
        std::os::unix::fs::symlink(&dehors, data.join("lien")).unwrap();

        let b = effacer_tout(&data);
        assert!(b.erreurs.is_empty(), "{:?}", b.erreurs);
        assert!(!data.exists());
        assert_eq!(fs::read(dehors.join("garde.txt")).unwrap(), b"intact");
        fs::remove_dir_all(&racine).unwrap();
    }
}
