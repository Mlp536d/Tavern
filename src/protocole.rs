//! Protocole entre deux pairs, sur une connexion Tor vers le service onion
//! du destinataire. Il transporte des objets déjà chiffrés de bout en bout
//! (enveloppes, pièces jointes), dans le canal de [`crate::canal`] : les
//! deux pairs s'y authentifient par leurs clés à long terme, puis chaque
//! trame et chaque accusé passe chiffré.
//!
//! ```text
//! expéditeur → destinataire : "TVT2" | ouverture du canal   (2352 octets)
//! destinataire → expéditeur : réponse du canal               (2208 octets)
//! puis, chacune dans un enregistrement du canal (longueur | chiffré) :
//!   d'abord, dans chaque sens : 0x03 | annonce (9 octets, voir [`crate::version`]) ;
//!     l'expéditeur annonce le premier, le destinataire répond par la sienne
//!   expéditeur, par objet :   0x01 | n (u8) | nom (n octets) | taille (u32 BE) | octets
//!   ou du bourrage :          0x02 | taille (u32 BE) | octets (aléa, jeté à l'arrivée)
//!   et pour finir :           0x00
//!   destinataire, en réponse à chaque objet ou bourrage : ACCEPTE, REFUSE ou PLEIN (un octet)
//! ```
//!
//! Le bourrage est le trafic de couverture : une connexion qui ne porte
//! qu'une trame de bourrage a exactement la taille d'une connexion qui porte
//! un message court (voir [`bourrage`]). Tor chiffre le tout, et le canal
//! encore à l'intérieur : même qui déchiffrerait Tor un jour ne
//! distinguerait pas un faux message d'un vrai.
//!
//! Le décodeur est une fonction pure ([`decoder`]) : elle ne fait aucune
//! entrée-sortie, ce qui la rend facile à fuzzer (cible `trame`). Tout ce qui
//! arrive est hostile : nom vérifié, taille bornée avant toute allocation.

use crate::morceaux::MAX_OBJET_LEN;
use crate::transport::nom_valide;
use crate::version::{ANNONCE_LEN, Annonce};
use anyhow::{Result, bail};

/// Protocole, envoyé en clair par l'expéditeur en ouvrant la connexion. Les
/// versions de tavern, elles, s'annoncent dans le canal chiffré.
pub const MAGIC: &[u8; 4] = b"TVT2";
/// Longueur maximale d'un nom d'objet (64 chiffres hexadécimaux et « .tvn » ou « .tvp »).
pub const MAX_NOM: usize = 68;
/// Nombre maximal d'objets par connexion.
pub const MAX_OBJETS: usize = 1000;
/// Taille maximale d'une trame encodée (un objet au nom le plus long).
pub const MAX_TRAME: usize = 1 + 1 + MAX_NOM + 4 + MAX_OBJET_LEN;

/// Réponses du destinataire, une par objet.
pub const ACCEPTE: u8 = 0;
/// Objet invalide : la connexion est fermée.
pub const REFUSE: u8 = 1;
/// File d'arrivée pleine : réessayer plus tard.
pub const PLEIN: u8 = 2;

const OBJET: u8 = 1;
const FIN: u8 = 0;
const BOURRAGE: u8 = 2;
const ANNONCE: u8 = 3;

/// Une trame.
#[derive(Debug, PartialEq, Eq)]
pub enum Trame {
    Objet { nom: String, octets: Vec<u8> },
    /// Faux message (trafic de couverture) : le destinataire le jette.
    Bourrage(Vec<u8>),
    Fin,
    /// Première trame de chaque sens : version majeure et capacités.
    Annonce(Annonce),
}

/// Une trame de bourrage de la taille exacte de la trame d'un message court :
/// une enveloppe d'un bloc ([`crate::envelope::HEADER_LEN`] + un bloc),
/// sous un nom aléatoire de 32 chiffres hexadécimaux et « .tvn ».
pub fn bourrage() -> Trame {
    let objet = 1 + 1 + (32 + 4) + 4 + crate::envelope::HEADER_LEN + crate::envelope::CHUNK_CT;
    let mut octets = vec![0u8; objet - (1 + 4)];
    crate::crypto::alea(&mut octets);
    Trame::Bourrage(octets)
}

/// Encode une trame.
pub fn encoder(t: &Trame) -> Result<Vec<u8>> {
    match t {
        Trame::Fin => Ok(vec![FIN]),
        Trame::Annonce(a) => Ok([&[ANNONCE][..], &a.encoder()].concat()),
        Trame::Bourrage(octets) => {
            if octets.len() > MAX_OBJET_LEN {
                bail!("padding too large");
            }
            let taille = u32::try_from(octets.len())?;
            Ok([&[BOURRAGE][..], &taille.to_be_bytes(), octets].concat())
        }
        Trame::Objet { nom, octets } => {
            if !nom_valide(nom) || nom.len() > MAX_NOM {
                bail!("invalid object name");
            }
            if octets.len() > MAX_OBJET_LEN {
                bail!("object too large");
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
        ANNONCE => {
            let Some(a) = buf.get(1..1 + ANNONCE_LEN) else { return Ok(None) };
            return Ok(Some((Trame::Annonce(Annonce::decoder(a)?), 1 + ANNONCE_LEN)));
        }
        OBJET => {}
        BOURRAGE => {
            let Some(t) = buf.get(1..5) else { return Ok(None) };
            let taille = u32::from_be_bytes([t[0], t[1], t[2], t[3]]) as usize;
            if taille > MAX_OBJET_LEN {
                bail!("padding too large");
            }
            let fin = 5usize.checked_add(taille).ok_or_else(|| anyhow::anyhow!("invalid size"))?;
            let Some(octets) = buf.get(5..fin) else { return Ok(None) };
            return Ok(Some((Trame::Bourrage(octets.to_vec()), fin)));
        }
        _ => bail!("unknown frame"),
    }
    let Some(&n) = buf.get(1) else { return Ok(None) };
    let n = n as usize;
    if n == 0 || n > MAX_NOM {
        bail!("invalid object name");
    }
    let fin_nom = 2 + n;
    let Some(nom) = buf.get(2..fin_nom) else { return Ok(None) };
    let nom = std::str::from_utf8(nom).ok().filter(|s| nom_valide(s)).ok_or_else(|| anyhow::anyhow!("invalid object name"))?;
    let Some(t) = buf.get(fin_nom..fin_nom + 4) else { return Ok(None) };
    let taille = u32::from_be_bytes([t[0], t[1], t[2], t[3]]) as usize;
    if taille > MAX_OBJET_LEN {
        bail!("object too large");
    }
    let debut = fin_nom + 4;
    let fin = debut.checked_add(taille).ok_or_else(|| anyhow::anyhow!("invalid size"))?;
    let Some(octets) = buf.get(debut..fin) else { return Ok(None) };
    Ok(Some((Trame::Objet { nom: nom.to_string(), octets: octets.to_vec() }, fin)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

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
    fn annonce_lue_progressivement() {
        let a = Trame::Annonce(Annonce::NOTRE);
        let b = encoder(&a).unwrap();
        assert_eq!(b.len(), 1 + ANNONCE_LEN);
        for i in 0..b.len() {
            assert_eq!(decoder(&b[..i]).unwrap(), None, "à {i} octets");
        }
        assert_eq!(decoder(&b).unwrap(), Some((a, b.len())));
    }

    #[test]
    fn bourrage_de_la_taille_d_un_message_court() {
        let b = encoder(&bourrage()).unwrap();
        let nom = format!("{}.tvn", "ab".repeat(16));
        let vrai = encoder(&objet(&nom, &[0; crate::envelope::HEADER_LEN + crate::envelope::CHUNK_CT])).unwrap();
        assert_eq!(b.len(), vrai.len(), "même taille sur le réseau");
        let (t, n) = decoder(&b).unwrap().unwrap();
        assert!(matches!(t, Trame::Bourrage(_)) && n == b.len());
        // Lecture progressive : rien avant la fin de la trame.
        assert_eq!(decoder(&b[..b.len() - 1]).unwrap(), None);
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
        let mut v = vec![BOURRAGE];
        v.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(decoder(&v).is_err(), "bourrage trop gros refusé avant son contenu");
        assert!(decoder(&[OBJET, MAX_NOM as u8 + 1]).is_err());
    }

    /// Test de mutation à graine fixe (le fuzzing tourne sous Linux, cible
    /// `trame`) : aucune panique, et toute trame acceptée se réencode à
    /// l'identique (pas deux façons d'écrire le même objet).
    #[test]
    fn mutations_sans_panique_et_canoniques() {
        let mut rng = StdRng::seed_from_u64(0x7a7e);
        let base = [
            encoder(&objet("00ff.tvn", &[9; 40])).unwrap(),
            encoder(&Trame::Bourrage(vec![5; 30])).unwrap(),
            encoder(&Trame::Annonce(Annonce { majeure: 1, capacites: 0x1234 })).unwrap(),
            encoder(&Trame::Fin).unwrap(),
        ]
        .concat();
        for _ in 0..20_000 {
            let mut v = base.clone();
            for _ in 0..rng.random_range(1..4) {
                match rng.random_range(0..3) {
                    0 if !v.is_empty() => {
                        let i = rng.random_range(0..v.len());
                        v[i] = rng.random();
                    }
                    1 => v.truncate(rng.random_range(0..=v.len())),
                    _ => v.insert(rng.random_range(0..=v.len()), rng.random()),
                }
            }
            if let Ok(Some((t, n))) = decoder(&v) {
                assert!(n <= v.len());
                assert_eq!(encoder(&t).unwrap(), v[..n], "encodage non canonique");
            }
        }
    }
}
