//! Protocole entre deux pairs, sur une connexion Tor vers le service onion
//! du destinataire. Il ne transporte que des objets déjà chiffrés de bout en
//! bout (enveloppes, pièces jointes) : il n'a rien à protéger lui-même, Tor
//! chiffre et anonymise la connexion, et l'expéditeur ne se présente pas.
//!
//! ```text
//! expéditeur → destinataire : "TVT1"                    (version)
//!   puis, par objet :         0x01 | n (u8) | nom (n octets) | taille (u32 BE) | octets
//!   et pour finir :           0x00
//! destinataire → expéditeur : un octet par objet, ACCEPTE, REFUSE ou PLEIN
//! ```
//!
//! Le décodeur est une fonction pure ([`decoder`]) : elle ne fait aucune
//! entrée-sortie, ce qui la rend facile à fuzzer (cible `trame`). Tout ce qui
//! arrive est hostile : nom vérifié, taille bornée avant toute allocation.

use crate::morceaux::MAX_OBJET_LEN;
use crate::transport::nom_valide;
use anyhow::{Result, bail};

/// Annonce de version, envoyée par l'expéditeur en ouvrant la connexion.
pub const MAGIC: &[u8; 4] = b"TVT1";
/// Longueur maximale d'un nom d'objet (64 chiffres hexadécimaux et « .tvn » ou « .tvp »).
pub const MAX_NOM: usize = 68;
/// Nombre maximal d'objets par connexion.
pub const MAX_OBJETS: usize = 1000;

/// Réponses du destinataire, une par objet.
pub const ACCEPTE: u8 = 0;
/// Objet invalide : la connexion est fermée.
pub const REFUSE: u8 = 1;
/// File d'arrivée pleine : réessayer plus tard.
pub const PLEIN: u8 = 2;

const OBJET: u8 = 1;
const FIN: u8 = 0;

/// Une trame.
#[derive(Debug, PartialEq, Eq)]
pub enum Trame {
    Objet { nom: String, octets: Vec<u8> },
    Fin,
}

/// Encode une trame.
pub fn encoder(t: &Trame) -> Result<Vec<u8>> {
    match t {
        Trame::Fin => Ok(vec![FIN]),
        Trame::Objet { nom, octets } => {
            if !nom_valide(nom) || nom.len() > MAX_NOM {
                bail!("nom d'objet invalide");
            }
            if octets.len() > MAX_OBJET_LEN {
                bail!("objet trop gros");
            }
            let taille = u32::try_from(octets.len())?;
            let mut v = Vec::with_capacity(1 + 1 + nom.len() + 4 + octets.len());
            v.push(OBJET);
            v.push(nom.len() as u8);
            v.extend_from_slice(nom.as_bytes());
            v.extend_from_slice(&taille.to_be_bytes());
            v.extend_from_slice(octets);
            Ok(v)
        }
    }
}

/// Décode la première trame de `buf`. `Ok(None)` : il manque des octets
/// (lire la suite et recommencer). `Ok(Some((trame, n)))` : la trame occupe
/// les `n` premiers octets. Une erreur ferme la connexion.
///
/// Les en-têtes sont vérifiés dès qu'ils sont là : une taille annoncée trop
/// grande est refusée avant d'attendre le contenu.
pub fn decoder(buf: &[u8]) -> Result<Option<(Trame, usize)>> {
    let Some(&genre) = buf.first() else { return Ok(None) };
    match genre {
        FIN => return Ok(Some((Trame::Fin, 1))),
        OBJET => {}
        _ => bail!("trame inconnue"),
    }
    let Some(&n) = buf.get(1) else { return Ok(None) };
    let n = n as usize;
    if n == 0 || n > MAX_NOM {
        bail!("nom d'objet invalide");
    }
    let fin_nom = 2 + n;
    let Some(nom) = buf.get(2..fin_nom) else { return Ok(None) };
    let nom = std::str::from_utf8(nom).ok().filter(|s| nom_valide(s)).ok_or_else(|| anyhow::anyhow!("nom d'objet invalide"))?;
    let Some(t) = buf.get(fin_nom..fin_nom + 4) else { return Ok(None) };
    let taille = u32::from_be_bytes([t[0], t[1], t[2], t[3]]) as usize;
    if taille > MAX_OBJET_LEN {
        bail!("objet trop gros");
    }
    let debut = fin_nom + 4;
    let fin = debut.checked_add(taille).ok_or_else(|| anyhow::anyhow!("taille invalide"))?;
    let Some(octets) = buf.get(debut..fin) else { return Ok(None) };
    Ok(Some((Trame::Objet { nom: nom.to_string(), octets: octets.to_vec() }, fin)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};

    fn objet(nom: &str, octets: &[u8]) -> Trame {
        Trame::Objet { nom: nom.into(), octets: octets.to_vec() }
    }

    #[test]
    fn aller_retour_et_lecture_progressive() {
        let t = objet("0a1b.tvn", b"enveloppe chiffree");
        let mut flux = encoder(&t).unwrap();
        flux.extend(encoder(&Trame::Fin).unwrap());
        // Octet par octet : « il manque des octets » jusqu'à la trame complète.
        let n = encoder(&t).unwrap().len();
        for i in 0..n {
            assert_eq!(decoder(&flux[..i]).unwrap(), None, "à {i} octets");
        }
        assert_eq!(decoder(&flux).unwrap(), Some((t, n)));
        assert_eq!(decoder(&flux[n..]).unwrap(), Some((Trame::Fin, 1)));
    }

    #[test]
    fn noms_et_tailles_pieges_refuses() {
        for nom in ["../x.tvn", "a/b.tvn", "AB.tvn", "x.txt", ""] {
            let mut v = vec![OBJET, nom.len() as u8];
            v.extend_from_slice(nom.as_bytes());
            v.extend_from_slice(&0u32.to_be_bytes());
            assert!(decoder(&v).is_err(), "nom accepté : {nom:?}");
            assert!(encoder(&objet(nom, b"")).is_err());
        }
        // Taille annoncée trop grande : refusée avant d'attendre le contenu.
        let mut v = vec![OBJET, 6];
        v.extend_from_slice(b"ab.tvn");
        v.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(decoder(&v).is_err());
        assert!(decoder(&[7]).is_err(), "genre inconnu");
        assert!(decoder(&[OBJET, MAX_NOM as u8 + 1]).is_err());
    }

    /// Test de mutation à graine fixe (le fuzzing tourne sous Linux, cible
    /// `trame`) : aucune panique, et toute trame acceptée se réencode à
    /// l'identique (pas deux façons d'écrire le même objet).
    #[test]
    fn mutations_sans_panique_et_canoniques() {
        let mut rng = StdRng::seed_from_u64(0x7a7e);
        let base = [encoder(&objet("00ff.tvn", &[9; 40])).unwrap(), encoder(&Trame::Fin).unwrap()].concat();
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
            if let Ok(Some((t, n))) = decoder(&v) {
                assert!(n <= v.len());
                assert_eq!(encoder(&t).unwrap(), v[..n], "encodage non canonique");
            }
        }
    }
}
