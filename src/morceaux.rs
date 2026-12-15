//! Gros fichiers : envoyés en morceaux de taille fixe.
//!
//! Un fichier de plus de [`TAILLE`] (1 Mio) ne part pas dans une seule
//! enveloppe. Il est coupé en morceaux de 1 Mio exactement (le dernier est
//! complété par des zéros), chacun chiffré à part avec sa propre clé, puis
//! déposé comme une pièce jointe. Seul un **manifeste** passe par la
//! session (Double Ratchet) : la clé maîtresse, la taille du fichier, et le
//! nom et l'empreinte de chaque morceau.
//!
//! Pourquoi :
//! - aucun objet sur le réseau ne dépasse [`MAX_OBJET_LEN`] (environ 1 Mio) :
//!   la mémoire du destinataire reste bornée, même face à un pair hostile ;
//! - un envoi coupé reprend où il en était : les morceaux livrés ont quitté
//!   la file d'envoi, seuls les autres repartent ;
//! - tous les morceaux ont la même taille : rien ne les distingue entre eux,
//!   ni d'une pièce jointe.
//!
//! ```text
//! manifeste : taille (u64 BE) | clé maîtresse (32) | n (u16 BE) | n × (nom (16) | empreinte (32))
//! clé du morceau i = HKDF-SHA256(clé maîtresse, info = "taverne-v2/morceau" | i (u32 BE))
//! ```
//!
//! L'empreinte de chaque morceau est indispensable : dans un groupe, tous
//! les membres connaissent la clé maîtresse, et l'un d'eux pourrait sinon
//! remplacer un morceau par un autre chiffré avec la même clé.
//!
//! Le **nom** d'un morceau (comme celui d'une pièce jointe) est tiré de son
//! empreinte : `nom = SHA-256(octets)[..16]`, en hexadécimal, puis « .tvp ».
//! La file d'arrivée refuse un objet `.tvp` dont le nom ne correspond pas à
//! son contenu ([`nom_conforme`]). Sinon, un membre d'un groupe, qui connaît
//! les noms, pourrait livrer des déchets sous ce nom chez un autre membre et
//! écraser le vrai morceau (illisible ensuite chez sa victime).

use crate::crypto;
use crate::envelope::{self, CHUNK_CT, CHUNK_DATA, HEADER_LEN, Kind, Plain};
use crate::ratchet::ENC_HEADER_LEN;
use crate::session::Outgoing;
use anyhow::{Result, anyhow, bail};
use hkdf::Hkdf;
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// Taille du contenu d'un morceau.
pub const TAILLE: usize = 1 << 20;
/// Morceaux au plus par fichier (256 Mio, la limite du labo : le fichier
/// est encore réassemblé en mémoire).
pub const MAX_MORCEAUX: usize = 256;
/// Extension des morceaux et des pièces jointes : la relève ne cherche pas
/// à les ouvrir comme des messages, seul leur manifeste les désigne.
pub const EXT: &str = "tvp";
/// Taille maximale d'un objet sur le réseau : une enveloppe dont le flux
/// tient en un morceau plus son en-tête interne (nom de 255 octets au plus).
pub const MAX_OBJET_LEN: usize = HEADER_LEN + MAX_BLOCS_OBJET * CHUNK_CT;
/// Blocs d'un objet de taille maximale ; le remplissage par paliers ne va
/// jamais au-delà (voir [`envelope::blocs_remplis`]).
pub const MAX_BLOCS_OBJET: usize = (TAILLE + 1024).div_ceil(CHUNK_DATA);

const CTX: &[u8] = b"taverne-v2/morceau";

/// Objets à déposer avant le message qui les désigne : (nom, octets).
pub type Pieces = Vec<(String, Vec<u8>)>;
const ENTREE: usize = 16 + 32;
const FIXE: usize = 8 + 32 + 2;

/// Le manifeste d'un fichier envoyé en morceaux.
pub struct Manifeste {
    pub taille: u64,
    cle: [u8; 32],
    /// Nom (début de l'empreinte) et empreinte de chaque morceau.
    morceaux: Vec<([u8; 16], [u8; 32])>,
}

impl Drop for Manifeste {
    fn drop(&mut self) {
        self.cle.zeroize();
    }
}

impl Manifeste {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(FIXE + self.morceaux.len() * ENTREE);
        v.extend_from_slice(&self.taille.to_be_bytes());
        v.extend_from_slice(&self.cle);
        v.extend_from_slice(&(self.morceaux.len() as u16).to_be_bytes());
        for (nom, h) in &self.morceaux {
            v.extend_from_slice(nom);
            v.extend_from_slice(h);
        }
        v
    }

    /// Lit un manifeste (venu d'un contact : hostile). Une seule écriture
    /// possible : le nombre de morceaux doit être exactement celui qu'il faut
    /// pour la taille annoncée.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let err = || anyhow!("manifeste de morceaux mal formé");
        let taille = u64::from_be_bytes(b.get(..8).ok_or_else(err)?.try_into()?);
        let cle: [u8; 32] = b.get(8..40).ok_or_else(err)?.try_into()?;
        let n = u16::from_be_bytes(b.get(40..42).ok_or_else(err)?.try_into()?) as usize;
        if n == 0 || n > MAX_MORCEAUX || b.len() != n.checked_mul(ENTREE).and_then(|x| x.checked_add(FIXE)).ok_or_else(err)? {
            bail!("manifeste de morceaux mal formé");
        }
        let taille_usize = usize::try_from(taille).map_err(|_| err())?;
        if taille_usize.div_ceil(TAILLE) != n {
            bail!("manifeste de morceaux incohérent");
        }
        let morceaux = b
            .get(FIXE..)
            .ok_or_else(err)?
            .as_chunks::<ENTREE>()
            .0
            .iter()
            .map(|e| Ok((e[..16].try_into()?, e[16..].try_into()?)))
            .collect::<Result<Vec<([u8; 16], [u8; 32])>>>()?;
        if morceaux.iter().any(|(nom, h)| nom[..] != h[..16]) {
            bail!("manifeste de morceaux : nom sans rapport avec l'empreinte");
        }
        Ok(Manifeste { taille, cle, morceaux })
    }

    /// Noms des morceaux, dans l'ordre.
    pub fn noms(&self) -> Vec<String> {
        self.morceaux.iter().map(|(n, _)| nom(n)).collect()
    }

    /// Ouvre le morceau `i` après avoir vérifié son empreinte.
    pub fn ouvrir(&self, i: usize, octets: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (_, h) = self.morceaux.get(i).ok_or_else(|| anyhow!("morceau inconnu"))?;
        if crypto::sha256(octets) != *h {
            bail!("morceau {i} remplacé ou abîmé (empreinte différente)");
        }
        let p = envelope::open_body(&*cle_morceau(&self.cle, i)?, octets)?;
        if p.kind != Kind::File || p.group.is_some() || !p.name.is_empty() || p.content.len() != TAILLE {
            bail!("morceau {i} mal formé");
        }
        Ok(Zeroizing::new(p.content))
    }

    /// Réassemble le fichier à partir de ses morceaux, lus dans l'ordre par
    /// `lire` (`Ok(None)` : pas encore arrivé). `Ok(None)` s'il en manque.
    pub fn assembler(&self, mut lire: impl FnMut(&str) -> Result<Option<Vec<u8>>>) -> Result<Option<Vec<u8>>> {
        let taille = usize::try_from(self.taille)?;
        // La taille annoncée vient d'un contact : la mémoire n'est réservée
        // qu'une fois le premier morceau là et vérifié, pas sur sa seule parole.
        let mut v = Vec::new();
        for (i, n) in self.noms().iter().enumerate() {
            let Some(octets) = lire(n)? else { return Ok(None) };
            let m = self.ouvrir(i, &octets)?;
            if i == 0 {
                v.reserve_exact(taille);
            }
            let reste = taille - v.len();
            v.extend_from_slice(m.get(..reste.min(TAILLE)).ok_or_else(|| anyhow!("morceau trop court"))?);
        }
        Ok(Some(v))
    }
}

/// Nom d'un morceau dans les files.
fn nom(n: &[u8; 16]) -> String {
    format!("{}.{EXT}", hex::encode(n))
}

/// Nom d'une pièce (morceau ou pièce jointe) tiré de son empreinte.
pub fn nom_de_piece(empreinte: &[u8; 32]) -> [u8; 16] {
    let mut n = [0u8; 16];
    n.copy_from_slice(&empreinte[..16]);
    n
}

/// Vrai si `nom` n'est pas celui d'une pièce, ou si c'est bien le nom que
/// donne l'empreinte de `octets` (voir l'en-tête du module).
pub fn nom_conforme(nom: &str, octets: &[u8]) -> bool {
    match nom.strip_suffix(EXT).and_then(|b| b.strip_suffix('.')) {
        Some(base) => base == hex::encode(nom_de_piece(&crypto::sha256(octets))),
        None => true,
    }
}

/// Clé du morceau `i` : chacun a la sienne (les nonces des blocs
/// recommencent à zéro dans chaque enveloppe).
fn cle_morceau(maitre: &[u8; 32], i: usize) -> Result<Zeroizing<[u8; 32]>> {
    let i = u32::try_from(i)?;
    let mut k = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::from_prk(maitre)
        .map_err(|_| anyhow!("clé maîtresse invalide"))?
        .expand(&[CTX, &i.to_be_bytes()].concat(), k.as_mut())
        .map_err(|_| anyhow!("dérivation impossible"))?;
    Ok(k)
}

/// Chiffre une pièce avec une clé donnée, sous la forme d'une enveloppe
/// (en-tête d'aléa, blocs de taille fixe) : elle ne se distingue pas d'un
/// message destiné à quelqu'un d'autre.
pub(crate) fn sceller_piece(cle: &[u8; 32], contenu: Vec<u8>) -> Result<Vec<u8>> {
    let mut header = [0u8; ENC_HEADER_LEN];
    OsRng.fill_bytes(&mut header);
    let out = Outgoing { init: None, sent: crate::ratchet::Sent { header, mk: Zeroizing::new(*cle) } };
    envelope::seal(&out, &Plain { kind: Kind::File, group: None, name: String::new(), content: contenu })
}

/// Coupe et chiffre un fichier. Renvoie les morceaux (nom, octets) à
/// déposer **avant** le manifeste, et le manifeste.
pub fn sceller(contenu: &[u8]) -> Result<(Pieces, Manifeste)> {
    let n = contenu.len().div_ceil(TAILLE);
    if n == 0 || n > MAX_MORCEAUX {
        bail!("fichier trop gros pour ce labo (max {} Mio)", MAX_MORCEAUX * TAILLE / (1024 * 1024));
    }
    let mut cle = [0u8; 32];
    OsRng.fill_bytes(&mut cle);
    let mut m = Manifeste { taille: contenu.len() as u64, cle, morceaux: Vec::with_capacity(n) };
    cle.zeroize();
    let mut pieces = Vec::with_capacity(n);
    for (i, part) in contenu.chunks(TAILLE).enumerate() {
        let mut clair = Zeroizing::new(vec![0u8; TAILLE]);
        clair[..part.len()].copy_from_slice(part);
        let octets = sceller_piece(&*cle_morceau(&m.cle, i)?, clair.to_vec())?;
        let h = crypto::sha256(&octets);
        let n = nom_de_piece(&h);
        m.morceaux.push((n, h));
        pieces.push((nom(&n), octets));
    }
    Ok((pieces, m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};

    #[test]
    fn noms_tires_de_l_empreinte() {
        let (pieces, m) = sceller(&vec![3u8; TAILLE + 10]).unwrap();
        assert!(pieces.iter().all(|(n, o)| nom_conforme(n, o)));
        assert!(!nom_conforme(&pieces[0].0, &pieces[1].1), "nom d'un morceau, contenu d'un autre");
        assert!(nom_conforme("00ff.tvn", b"une enveloppe n'est pas une piece"));
        // Un manifeste dont un nom ne suit pas l'empreinte est refusé.
        let mut b = m.to_bytes();
        b[FIXE] ^= 1;
        assert!(Manifeste::from_bytes(&b).is_err());
    }

    #[test]
    fn aller_retour_et_morceaux_de_meme_taille() {
        let contenu: Vec<u8> = (0..TAILLE * 2 + 1000).map(|i| (i % 251) as u8).collect();
        let (pieces, m) = sceller(&contenu).unwrap();
        assert_eq!(pieces.len(), 3);
        assert!(pieces.iter().all(|(n, o)| n.ends_with(".tvp") && o.len() == pieces[0].1.len()), "même taille");
        assert!(pieces[0].1.len() <= MAX_OBJET_LEN);
        let m = Manifeste::from_bytes(&m.to_bytes()).unwrap();
        let lu = m.assembler(|n| Ok(pieces.iter().find(|(p, _)| p == n).map(|(_, o)| o.clone()))).unwrap();
        assert_eq!(lu.unwrap(), contenu);
        // Un morceau manquant : à réessayer plus tard.
        assert!(m.assembler(|n| Ok(pieces.iter().skip(1).find(|(p, _)| p == n).map(|(_, o)| o.clone()))).unwrap().is_none());
    }

    #[test]
    fn morceau_remplace_ou_echange_refuse() {
        let contenu = vec![7u8; TAILLE + 1];
        let (pieces, m) = sceller(&contenu).unwrap();
        // Échangés : l'empreinte ne correspond pas.
        assert!(m.ouvrir(0, &pieces[1].1).is_err());
        // Rechiffré avec la bonne clé mais autre contenu : l'empreinte le refuse aussi.
        let faux = sceller_piece(&cle_morceau(&m.cle, 0).unwrap(), vec![0; TAILLE]).unwrap();
        assert!(m.ouvrir(0, &faux).is_err());
        assert!(m.ouvrir(0, &pieces[0].1).is_ok());
        assert!(m.ouvrir(2, &pieces[0].1).is_err(), "index hors du manifeste");
    }

    #[test]
    fn manifestes_incoherents_refuses() {
        let (_, m) = sceller(&[1u8; 10]).unwrap();
        let b = m.to_bytes();
        assert!(Manifeste::from_bytes(&b).is_ok());
        let mut t = b.clone();
        t[..8].copy_from_slice(&(TAILLE as u64 + 1).to_be_bytes());
        assert!(Manifeste::from_bytes(&t).is_err(), "taille qui demande 2 morceaux");
        let mut t = b.clone();
        t[..8].copy_from_slice(&0u64.to_be_bytes());
        assert!(Manifeste::from_bytes(&t).is_err(), "fichier vide");
        let mut t = b.clone();
        t[..8].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(Manifeste::from_bytes(&t).is_err());
        assert!(Manifeste::from_bytes(&b[..b.len() - 1]).is_err());
        assert!(Manifeste::from_bytes(&[b.as_slice(), &[0]].concat()).is_err());
        assert!(sceller(&[]).is_err());
    }

    /// Test de mutation à graine fixe (cible de fuzzing `manifeste` sous
    /// Linux) : aucune panique, et tout manifeste accepté se réécrit à
    /// l'identique.
    #[test]
    fn mutations_du_manifeste_sans_panique_et_canoniques() {
        let mut rng = StdRng::seed_from_u64(0x3a1f);
        let (_, m) = sceller(&vec![3u8; TAILLE * 2]).unwrap();
        let base = m.to_bytes();
        for _ in 0..20_000 {
            let mut v = base.clone();
            for _ in 0..rng.gen_range(1..4) {
                match rng.gen_range(0..3) {
                    0 if !v.is_empty() => {
                        let i = rng.gen_range(0..v.len());
                        v[i] = rng.r#gen();
                    }
                    1 => v.truncate(rng.gen_range(0..=v.len())),
                    _ => v.insert(rng.gen_range(0..=v.len()), rng.r#gen()),
                }
            }
            if let Ok(m) = Manifeste::from_bytes(&v) {
                assert_eq!(m.to_bytes(), v, "écriture non canonique");
            }
        }
    }
}
