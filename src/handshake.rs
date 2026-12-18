//! Poignée de main hybride : ouvrir une session avec un contact hors ligne.
//!
//! Inspirée de X3DH et PQXDH (Signal), adaptée au fonctionnement sans serveur :
//! le bundle du destinataire (clé d'identité + prekey signée) a été échangé
//! hors bande ; il n'y a pas de prekeys à usage unique.
//!
//! Alice (A) écrit à Bob (B) pour la première fois. Elle tire une clé X25519
//! éphémère EK et calcule :
//!
//! ```text
//! DH1 = DH(IK_A, SPK_B)    authentifie Alice
//! DH2 = DH(EK,   IK_B)     authentifie Bob
//! DH3 = DH(EK,   SPK_B)    forward secrecy (une fois SPK_B effacée)
//! SS  = ML-KEM(PQSPK_B)    résistance quantique
//! SK, HK, NHK = HKDF(DH1 || DH2 || DH3 || SS, contexte)
//! ```
//!
//! Le contexte contient les deux clés publiques de la prekey (X25519 et
//! ML-KEM) : un ML-KEM ne lie pas toujours le secret à la clé publique, et
//! l'attaque par ré-encapsulation contre PQXDH (Bhargavan et al., 2024)
//! montre ce qu'il en coûte de l'oublier.
//!
//! Il faut casser X25519 ET ML-KEM pour retrouver SK. Aucune signature
//! n'intervient : chacun aurait pu calculer seul ce transcript avec la clé
//! publique de l'autre, donc rien ne prouve à un tiers qui a écrit (niabilité).
//!
//! Sans identifiant en clair, Bob ne sait pas qui écrit : il fait une fois
//! les calculs qui ne dépendent pas de l'expéditeur (SS, DH2, DH3), puis
//! essaie la clé d'identité de chacun de ses contacts pour DH1, jusqu'à ce
//! que l'en-tête du premier message s'ouvre.

use crate::crypto::{self, KEM_CT_LEN};
use crate::identity::{Identity, PublicBundle};
use crate::ratchet::{EncHeader, Ratchet, Received};
use anyhow::{Result, anyhow};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

const HS_SALT: &[u8] = b"taverne-v2/handshake";

/// Ce que l'initiateur joint à ses messages tant que le contact n'a pas
/// répondu (le premier message peut se perdre ou arriver après le second).
#[derive(Clone)]
pub struct Initiation {
    pub eph: [u8; 32],
    pub kem_ct: [u8; KEM_CT_LEN],
}

/// Session ouverte par un contact : `contact` est son indice dans la liste
/// fournie. Comme pour le ratchet, l'état n'est à conserver qu'une fois le
/// contenu du message authentifié.
pub struct Accepted {
    pub contact: usize,
    pub received: Received,
}

struct Keys {
    sk: Zeroizing<[u8; 32]>,
    hk: [u8; 32],
    nhk: [u8; 32],
}

#[allow(clippy::too_many_arguments)]
fn derive(
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    dh3: &[u8; 32],
    ss: &[u8; 32],
    initiator: &[u8],
    responder: &[u8],
    prekey_x: &[u8; 32],
    prekey_kem: &[u8],
    init: &Initiation,
) -> Keys {
    let mut ikm = Zeroizing::new([0u8; 128]);
    ikm[..32].copy_from_slice(dh1);
    ikm[32..64].copy_from_slice(dh2);
    ikm[64..96].copy_from_slice(dh3);
    ikm[96..].copy_from_slice(ss);
    // Le contexte lie les clés à tout le transcript : qui parle à qui, avec
    // quelle prekey et quels éléments éphémères.
    let mut info = Vec::with_capacity(32 * 6);
    info.extend_from_slice(&crypto::sha256(initiator));
    info.extend_from_slice(&crypto::sha256(responder));
    info.extend_from_slice(prekey_x);
    info.extend_from_slice(&crypto::sha256(prekey_kem));
    info.extend_from_slice(&init.eph);
    info.extend_from_slice(&crypto::sha256(&init.kem_ct));
    let hk = Hkdf::<Sha256>::new(Some(HS_SALT), ikm.as_ref());
    let mut out = Zeroizing::new([0u8; 96]);
    hk.expand(&info, out.as_mut()).expect("96 octets : longueur HKDF valide");
    let mut k = Keys { sk: Zeroizing::new([0u8; 32]), hk: [0u8; 32], nhk: [0u8; 32] };
    k.sk.copy_from_slice(&out[..32]);
    k.hk.copy_from_slice(&out[32..64]);
    k.nhk.copy_from_slice(&out[64..]);
    k
}

/// Côté Alice : ouvre une session vers `to` à partir de son bundle.
pub fn initiate(me: &Identity, to: &PublicBundle) -> Result<(Initiation, Ratchet)> {
    let eph = StaticSecret::random();
    let dh1 = crypto::x25519(&me.x, &to.prekey_x)?;
    let dh2 = crypto::x25519(&eph, &to.x)?;
    let dh3 = crypto::x25519(&eph, &to.prekey_x)?;
    let (kem_ct, ss) = crypto::kem_encapsulate(&to.prekey_ek)?;
    let init = Initiation { eph: XPublic::from(&eph).to_bytes(), kem_ct };
    let prekey_kem = crypto::ek_bytes(&to.prekey_ek);
    let k = derive(&dh1, &dh2, &dh3, &ss, &me.public.core, &to.core, &to.prekey_x, &prekey_kem, &init);
    let ratchet = Ratchet::init_initiator(&k.sk, to.prekey_x, &to.kem, me.kem.clone(), k.hk, k.nhk)?;
    Ok((init, ratchet))
}

/// Côté Bob : cet en-tête ouvre-t-il une session venant d'un de `contacts` ?
/// Toutes les prekeys encore gardées sont essayées.
/// `Ok(None)` : pas une initiation pour nous (ou expéditeur inconnu).
pub fn respond(me: &Identity, contacts: &[PublicBundle], init: &Initiation, header: &EncHeader) -> Result<Option<Accepted>> {
    // DH2 ne dépend que de nous et de EK : une clé EK invalide ne peut pas
    // venir d'un initiateur honnête.
    let Ok(dh2) = crypto::x25519(&me.x, &init.eph) else { return Ok(None) };
    for pk in &me.prekeys {
        let prekey_x = XPublic::from(&pk.x).to_bytes();
        let prekey_kem = crypto::ek_bytes(pk.dk.encapsulation_key());
        let ss = crypto::kem_decapsulate(&pk.dk, &init.kem_ct)?;
        let dh3 = crypto::x25519(&pk.x, &init.eph).map_err(|_| anyhow!("invalid ephemeral key"))?;
        for (i, c) in contacts.iter().enumerate() {
            let Ok(dh1) = crypto::x25519(&pk.x, &c.x) else { continue };
            let k = derive(&dh1, &dh2, &dh3, &ss, &c.core, &me.public.core, &prekey_x, &prekey_kem, init);
            let r = Ratchet::init_responder(&k.sk, pk.x.clone(), me.kem.clone(), c.kem_bytes(), k.hk, k.nhk);
            if let Some(received) = r.receive(header)? {
                return Ok(Some(Accepted { contact: i, received }));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ratchet::Sent;

    struct Msg {
        init: Option<Initiation>,
        header: EncHeader,
        body: Vec<u8>,
    }

    fn chiffrer(s: Sent, init: Option<Initiation>, texte: &str) -> Msg {
        let body = crypto::seal(&s.mk, &[0u8; 24], &s.header, texte.as_bytes()).unwrap();
        Msg { init, header: s.header, body }
    }

    fn ouvrir(mk: &[u8; 32], m: &Msg) -> String {
        String::from_utf8(crypto::open(mk, &[0u8; 24], &m.header, &m.body).unwrap().to_vec()).unwrap()
    }

    /// Comme le fera la relève : session existante d'abord, puis poignée de main.
    fn relever(me: &Identity, contacts: &[PublicBundle], session: &mut Option<Ratchet>, m: &Msg) -> Option<(usize, String)> {
        if let Some(s) = session
            && let Some(r) = s.receive(&m.header).unwrap()
        {
            let t = ouvrir(&r.mk, m);
            *s = r.state;
            return Some((usize::MAX, t));
        }
        let a = respond(me, contacts, m.init.as_ref()?, &m.header).unwrap()?;
        let t = ouvrir(&a.received.mk, m);
        *session = Some(a.received.state);
        Some((a.contact, t))
    }

    #[test]
    fn premier_contact_puis_conversation() {
        let (alice, bob, carole) = (Identity::generate(), Identity::generate(), Identity::generate());
        let (init, mut ra) = initiate(&alice, &bob.public).unwrap();
        let m = chiffrer(ra.send().unwrap(), Some(init), "bonjour Bob");

        let contacts = [carole.public.clone(), alice.public.clone()];
        let mut rb = None;
        assert_eq!(relever(&bob, &contacts, &mut rb, &m), Some((1, "bonjour Bob".into())));

        let rep = chiffrer(rb.as_mut().unwrap().send().unwrap(), None, "salut Alice");
        let r = ra.receive(&rep.header).unwrap().unwrap();
        assert_eq!(ouvrir(&r.mk, &rep), "salut Alice");
    }

    #[test]
    fn second_message_avant_le_premier() {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let (init, mut ra) = initiate(&alice, &bob.public).unwrap();
        let m1 = chiffrer(ra.send().unwrap(), Some(init.clone()), "un");
        let m2 = chiffrer(ra.send().unwrap(), Some(init), "deux");
        let contacts = [alice.public.clone()];
        let mut rb = None;
        assert_eq!(relever(&bob, &contacts, &mut rb, &m2).unwrap().1, "deux");
        // m1 est reconnu par la session déjà ouverte (clé mise de côté).
        assert_eq!(relever(&bob, &contacts, &mut rb, &m1), Some((usize::MAX, "un".into())));
    }

    #[test]
    fn expediteur_inconnu_ou_mauvais_destinataire() {
        let (alice, bob, carole) = (Identity::generate(), Identity::generate(), Identity::generate());
        let (init, mut ra) = initiate(&alice, &bob.public).unwrap();
        let m = chiffrer(ra.send().unwrap(), Some(init), "x");
        // Bob ne connaît pas Alice : rien.
        assert!(relever(&bob, std::slice::from_ref(&carole.public), &mut None, &m).is_none());
        // Carole connaît Alice, mais le message est pour Bob : rien.
        assert!(relever(&carole, std::slice::from_ref(&alice.public), &mut None, &m).is_none());
    }

    #[test]
    fn usurpation_d_identite_refusee() {
        // Mallory connaît les clés PUBLIQUES d'Alice, pas sa clé privée :
        // elle fabrique un bundle « Alice » avec sa propre clé X25519.
        let (alice, bob, mallory) = (Identity::generate(), Identity::generate(), Identity::generate());
        let (init, mut rm) = initiate(&mallory, &bob.public).unwrap();
        let m = chiffrer(rm.send().unwrap(), Some(init), "c'est Alice");
        assert!(relever(&bob, std::slice::from_ref(&alice.public), &mut None, &m).is_none());
    }

    #[test]
    fn ancienne_prekey_puis_effacement() {
        let (alice, mut bob) = (Identity::generate_at(0), Identity::generate_at(0));
        let vieux_bundle = bob.public.clone();
        bob.rotate_prekey(1000);
        let (init, mut ra) = initiate(&alice, &vieux_bundle).unwrap();
        let m = chiffrer(ra.send().unwrap(), Some(init), "x");
        let contacts = [alice.public.clone()];
        assert!(relever(&bob, &contacts, &mut None, &m).is_some(), "ancienne prekey encore gardée");
        bob.prune_prekeys(1000 + 3600, 60);
        assert!(relever(&bob, &contacts, &mut None, &m).is_none(), "prekey effacée : message illisible");
    }

    #[test]
    fn initiation_alteree() {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let (init, mut ra) = initiate(&alice, &bob.public).unwrap();
        let m = chiffrer(ra.send().unwrap(), Some(init), "x");
        let contacts = [alice.public.clone()];
        for (eph_i, ct_i) in [(Some(0), None), (Some(31), None), (None, Some(0)), (None, Some(KEM_CT_LEN - 1))] {
            let mut i = m.init.clone().unwrap();
            if let Some(j) = eph_i {
                i.eph[j] ^= 1;
            }
            if let Some(j) = ct_i {
                i.kem_ct[j] ^= 1;
            }
            assert!(respond(&bob, &contacts, &i, &m.header).unwrap().is_none());
        }
    }

    /// Qui casserait X25519 aurait la clé privée X25519 d'Alice, mais pas sa
    /// clé ML-KEM à long terme : l'ouverture qu'il fait en son nom est refusée.
    #[test]
    fn usurpation_avec_x25519_casse_refusee() {
        let (alice, bob, mallory) = (Identity::generate(), Identity::generate(), Identity::generate());
        let faux = Identity { x: alice.x.clone(), ed: mallory.ed.clone(), kem: mallory.kem.clone(), prekeys: Vec::new(), public: alice.public.clone() };
        let (init, mut r) = initiate(&faux, &bob.public).unwrap();
        let m = chiffrer(r.send().unwrap(), Some(init), "c'est Alice");
        let Err(e) = respond(&bob, std::slice::from_ref(&alice.public), m.init.as_ref().unwrap(), &m.header) else {
            panic!("ouverture d'un usurpateur acceptée")
        };
        assert!(e.to_string().contains("long-term"), "{e}");
    }

    /// Même secret, même transcript X25519, autre clé ML-KEM de prekey :
    /// les clés de session diffèrent (parade à la ré-encapsulation).
    #[test]
    fn contexte_lie_la_prekey_kem() {
        let (s, init) = ([7u8; 32], Initiation { eph: [1u8; 32], kem_ct: [2u8; KEM_CT_LEN] });
        let k1 = derive(&s, &s, &s, &s, b"a", b"b", &[3u8; 32], &[4u8; 1184], &init);
        let k2 = derive(&s, &s, &s, &s, b"a", b"b", &[3u8; 32], &[5u8; 1184], &init);
        assert_ne!(*k1.sk, *k2.sk);
        assert_ne!(k1.hk, k2.hk);
    }

    #[test]
    fn eph_de_petit_ordre_ignore() {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let (mut init, mut ra) = initiate(&alice, &bob.public).unwrap();
        let s = ra.send().unwrap();
        init.eph = [0u8; 32];
        assert!(respond(&bob, std::slice::from_ref(&alice.public), &init, &s.header).unwrap().is_none());
    }
}
