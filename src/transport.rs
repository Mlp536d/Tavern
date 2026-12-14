//! Transport : par où partent et d'où viennent les objets chiffrés
//! (enveloppes et pièces jointes).
//!
//! Le trait ne fait jamais de réseau lui-même : il manipule deux files
//! locales. `deposer` confie un objet à envoyer et rend la main tout de
//! suite ; `arrivees`, `lire` et `retirer` donnent accès à ce qui est arrivé.
//! Le transport réel est Tor ([`crate::reseau::FilesTor`]) : son moteur
//! livre la file d'envoi en tâche de fond et remplit la file d'arrivée ;
//! l'interface ne gèle jamais. Les tests utilisent un dossier partagé
//! ([`BoiteDossier`], compilé seulement pour eux), où chacun voit tout.
//!
//! Les objets sont déjà chiffrés de bout en bout par le client : un
//! transport ne voit que des octets opaques, de taille fixe pour les enveloppes.
//! Tout ce qu'il renvoie est hostile (une boîte partagée peut être modifiée
//! par n'importe qui) et doit être lu avec des tailles bornées.

use crate::identity::PublicBundle;
use anyhow::Result;
// Lecture des fichiers reçus : pour le transport Tor et la boîte des tests.
#[cfg(any(test, feature = "tor"))]
use {
    anyhow::bail,
    std::fs,
    std::io::{self, Read},
    std::path::Path,
};
#[cfg(test)]
use {crate::storage::write_atomic, std::path::PathBuf};

/// Extension des enveloppes (et des pièces jointes) déposées dans la boîte.
pub const ENVELOPE_EXT: &str = "tvn";

/// Où partent et d'où viennent les objets chiffrés.
pub trait Transport {
    /// Confie `octets` à envoyer à `dest`, sous le nom `nom` (aléatoire pour
    /// une enveloppe, dérivé du contenu pour une pièce jointe). Ne bloque
    /// jamais sur le réseau. Déposer deux fois le même nom et le même
    /// contenu est sans effet.
    fn deposer(&self, dest: &PublicBundle, nom: &str, octets: &[u8]) -> Result<()>;
    /// Noms des objets arrivés et pas encore retirés, triés.
    fn arrivees(&self) -> Result<Vec<String>>;
    /// Contenu d'un objet arrivé, au plus [`crate::morceaux::MAX_OBJET_LEN`]
    /// octets. `Ok(None)` : pas (encore) arrivé.
    fn lire(&self, nom: &str) -> Result<Option<Vec<u8>>>;
    /// Retire un objet traité. Sans gravité s'il a déjà disparu.
    fn retirer(&self, nom: &str);
}

/// Un nom d'objet sûr : uniquement `[0-9a-f]` puis `.tvn` (enveloppe) ou
/// `.tvp` (pièce jointe, morceau). Refuse tout ce qui pourrait sortir du
/// dossier (`..`, séparateurs) ou viser autre chose.
pub(crate) fn nom_valide(nom: &str) -> bool {
    nom.strip_suffix(ENVELOPE_EXT)
        .or_else(|| nom.strip_suffix(crate::morceaux::EXT))
        .and_then(|b| b.strip_suffix('.'))
        .is_some_and(|b| !b.is_empty() && b.len() <= 64 && b.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

/// Pour les tests : un dossier partagé (l'ancienne boîte aux lettres).
/// Chacun y dépose et y relève ; le destinataire n'est pas utilisé, tout le
/// monde voit tout et seul le bon destinataire ouvre.
#[cfg(test)]
pub struct BoiteDossier {
    dossier: PathBuf,
}

#[cfg(test)]
impl BoiteDossier {
    pub fn new(dossier: impl Into<PathBuf>) -> Self {
        BoiteDossier { dossier: dossier.into() }
    }
}

#[cfg(test)]
impl AsRef<Path> for BoiteDossier {
    fn as_ref(&self) -> &Path {
        &self.dossier
    }
}

#[cfg(test)]
impl Transport for BoiteDossier {
    fn deposer(&self, _dest: &PublicBundle, nom: &str, octets: &[u8]) -> Result<()> {
        if !nom_valide(nom) {
            bail!("nom d'objet invalide");
        }
        fs::create_dir_all(&self.dossier)?;
        write_atomic(&self.dossier.join(nom), octets)
    }

    fn arrivees(&self) -> Result<Vec<String>> {
        let entrees = fs::read_dir(&self.dossier).map_err(|e| anyhow::anyhow!("boîte {} illisible : {e}", self.dossier.display()))?;
        let mut v: Vec<String> = entrees.filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| nom_valide(n)).collect();
        v.sort();
        Ok(v)
    }

    fn lire(&self, nom: &str) -> Result<Option<Vec<u8>>> {
        if !nom_valide(nom) {
            bail!("nom d'objet invalide");
        }
        read_inbox(&self.dossier.join(nom), crate::morceaux::MAX_OBJET_LEN)
    }

    fn retirer(&self, nom: &str) {
        if nom_valide(nom) {
            let _ = fs::remove_file(self.dossier.join(nom));
        }
    }
}

/// Lit un fichier reçu (enveloppe ou pièce jointe) sans faire confiance à
/// ce qu'on y trouve :
/// - seulement un fichier ordinaire : `symlink_metadata` ne suit pas les
///   liens, donc un lien `x.tvn` vers `/dev/zero` (lecture sans fin) ou vers
///   un fichier hors de la boîte, un tube nommé (lecture bloquante) ou un
///   dossier sont refusés ;
/// - jamais plus de `max` octets en mémoire, même si le fichier grossit entre
///   la vérification de sa taille et sa lecture (`take`).
///
/// `Ok(None)` : le fichier n'existe pas (pas encore synchronisé).
/// Reste une course : un fichier remplacé par un lien entre la vérification
/// et l'ouverture est suivi, mais sa lecture reste bornée.
#[cfg(any(test, feature = "tor"))]
pub(crate) fn read_inbox(path: &Path, max: usize) -> Result<Option<Vec<u8>>> {
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !m.is_file() {
        bail!("{} n'est pas un fichier ordinaire", path.display());
    }
    let max = max as u64;
    if m.len() > max {
        bail!("{} est trop gros", path.display());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        bail!("{} est trop gros", path.display());
    }
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noms_d_objets_pieges_refuses() {
        assert!(nom_valide("00ff.tvn"));
        assert!(nom_valide("00ff.tvp"));
        assert!(nom_valide(&format!("{}.tvn", "a".repeat(64))));
        for n in ["", ".tvn", ".tvp", "ab.tvx", "ab.tvptvn", "../x.tvn", "a/b.tvn", "a\\b.tvn", "AB.tvn", "ab.tvn.tmp", "ab.txt", "ab", &format!("{}.tvn", "a".repeat(65))] {
            assert!(!nom_valide(n), "accepté : {n:?}");
        }
    }

    #[test]
    fn boite_refuse_de_lire_ou_ecrire_hors_du_dossier() {
        let d = std::env::temp_dir().join(format!("tavern-transport-{}", std::process::id()));
        let b = BoiteDossier::new(d.join("boite"));
        let moi = crate::identity::Identity::generate().public;
        assert!(b.deposer(&moi, "../evade.tvn", b"x").is_err());
        assert!(b.lire("../identite.key").is_err());
        b.deposer(&moi, "0a.tvn", b"bonjour").unwrap();
        fs::write(d.join("boite").join("notes.txt"), b"autre").unwrap();
        assert_eq!(b.arrivees().unwrap(), vec!["0a.tvn".to_string()], "seuls les objets tavern sont listés");
        assert_eq!(b.lire("0a.tvn").unwrap().unwrap(), b"bonjour");
        b.retirer("0a.tvn");
        assert!(b.lire("0a.tvn").unwrap().is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn regression_boite_lecture_bornee_et_fichiers_ordinaires() {
        let d = std::env::temp_dir().join(format!("tavern-lecture-{}", rand::random::<u64>()));
        fs::create_dir_all(&d).unwrap();
        let f = d.join("x.tvn");
        fs::write(&f, [0u8; 10]).unwrap();
        assert_eq!(read_inbox(&f, 10).unwrap().unwrap().len(), 10);
        assert!(read_inbox(&f, 9).is_err(), "fichier trop gros accepté");
        assert!(read_inbox(&d.join("absent.tvn"), 10).unwrap().is_none());
        let dir = d.join("dossier.tvn");
        fs::create_dir(&dir).unwrap();
        assert!(read_inbox(&dir, 10).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    /// Un lien `.tvn` dans la boîte n'est jamais suivi (vers `/dev/zero`,
    /// il épuisait la mémoire : la taille d'un périphérique vaut 0).
    #[cfg(unix)]
    #[test]
    fn regression_boite_lien_symbolique_refuse() {
        let d = std::env::temp_dir().join(format!("tavern-lien-{}", rand::random::<u64>()));
        fs::create_dir_all(&d).unwrap();
        let lien = d.join("zero.tvn");
        std::os::unix::fs::symlink("/dev/zero", &lien).unwrap();
        assert!(read_inbox(&lien, 10).is_err());
    }
}
