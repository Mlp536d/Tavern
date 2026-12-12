//! Sessions avec les contacts : ce qui relie la poignée de main, le ratchet
//! et le stockage.
//!
//! Un contact peut avoir **plusieurs** sessions, la plus récemment utilisée
//! en tête (c'est elle qui sert à écrire). Cas typique : Alice et Bob
//! s'écrivent pour la première fois au même moment ; chacun ouvre une
//! session, puis reçoit celle de l'autre. Chacun écrit ensuite sur la
//! dernière session où il a reçu un message, et les deux finissent par
//! utiliser la même. Les plus anciennes sont oubliées au-delà de `MAX_SESSIONS`.
//!
//! Tant que le contact n'a pas répondu, l'initiateur joint l'initiation
//! (clé éphémère + chiffré ML-KEM) à chaque message : si le premier se perd,
//! le suivant ouvre quand même la session.
//!
//! Rejeu : une enveloppe d'initiation recopiée plus tard ouvrirait une
//! nouvelle session et réafficherait le message. On garde donc l'empreinte
//! des initiations déjà acceptées.

use crate::crypto::{self, KEM_CT_LEN};
use crate::handshake::{self, Initiation};
use crate::identity::{Identity, PublicBundle};
use crate::ratchet::{EncHeader, Ratchet, Received, Sent};
use anyhow::{Result, anyhow, bail};
use zeroize::Zeroizing;

pub const MAX_SESSIONS: usize = 3;
/// Empreintes d'initiations gardées par contact. Au-delà, les plus
/// anciennes sont oubliées : leurs prekeys auront été effacées entre-temps.
pub const MAX_SEEN: usize = 256;
const FORMAT_VERSION: u8 = 1;

pub struct Session {
    pub ratchet: Ratchet,
    /// Initiation à joindre tant que le contact n'a pas répondu.
    pub pending: Option<Initiation>,
}

/// Tout ce qu'on sait d'un contact côté sessions.
#[derive(Default)]
pub struct Sessions {
    pub list: Vec<Session>,
    seen: Vec<[u8; 32]>,
}

/// Ce qu'il faut pour écrire une enveloppe.
pub struct Outgoing {
    pub init: Option<Initiation>,
    pub sent: Sent,
}

/// Enveloppe reconnue. Rien n'est modifié tant que `Sessions::commit`
/// n'est pas appelé, c'est-à-dire après authentification du contenu.
pub struct Found {
    pub contact: usize,
    pub mk: Zeroizing<[u8; 32]>,
    change: Change,
}

enum Change {
    Existing { index: usize, state: Ratchet },
    New { state: Ratchet, init_hash: [u8; 32] },
}

fn init_hash(init: &Initiation) -> [u8; 32] {
    crypto::sha256(&[init.eph.as_slice(), &init.kem_ct].concat())
}

impl Sessions {
    /// Prépare un envoi : session en tête, ou nouvelle session vers `to`.
    /// Les sessions doivent être sauvegardées AVANT de déposer l'enveloppe.
    pub fn prepare_send(&mut self, me: &Identity, to: &PublicBundle) -> Result<Outgoing> {
        if self.list.is_empty() {
            let (init, ratchet) = handshake::initiate(me, to)?;
            self.list.push(Session { ratchet, pending: Some(init) });
        }
        let s = &mut self.list[0];
        let sent = s.ratchet.send()?;
        Ok(Outgoing { init: s.pending.clone(), sent })
    }

    /// Applique une réception authentifiée.
    pub fn commit(&mut self, found: Found) {
        match found.change {
            Change::Existing { index, state } => {
                let mut s = self.list.remove(index);
                s.ratchet = state;
                // Le contact a répondu : plus besoin de joindre l'initiation.
                s.pending = None;
                self.list.insert(0, s);
            }
            Change::New { state, init_hash } => {
                self.list.insert(0, Session { ratchet: state, pending: None });
                self.list.truncate(MAX_SESSIONS);
                self.seen.push(init_hash);
                if self.seen.len() > MAX_SEEN {
                    self.seen.remove(0);
                }
            }
        }
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::new());
        v.push(FORMAT_VERSION);
        v.push(self.list.len() as u8);
        for s in &self.list {
            match &s.pending {
                Some(i) => {
                    v.push(1);
                    v.extend_from_slice(&i.eph);
                    v.extend_from_slice(&i.kem_ct);
                }
                None => v.push(0),
            }
            let r = s.ratchet.to_bytes();
            v.extend_from_slice(&(r.len() as u32).to_be_bytes());
            v.extend_from_slice(&r);
        }
        v.extend_from_slice(&(self.seen.len() as u16).to_be_bytes());
        for h in &self.seen {
            v.extend_from_slice(h);
        }
        v
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let corrupt = || anyhow!("fichier de sessions corrompu");
        let mut p = 0usize;
        let mut take = |n: usize| -> Result<&[u8]> {
            let end = p.checked_add(n).ok_or_else(corrupt)?;
            let r = b.get(p..end).ok_or_else(corrupt)?;
            p = end;
            Ok(r)
        };
        if take(1)?[0] != FORMAT_VERSION {
            bail!("fichier de sessions : version inconnue");
        }
        let n = take(1)?[0] as usize;
        if n > MAX_SESSIONS {
            return Err(corrupt());
        }
        let mut list = Vec::with_capacity(n);
        for _ in 0..n {
            let pending = match take(1)?[0] {
                0 => None,
                1 => Some(Initiation { eph: take(32)?.try_into()?, kem_ct: take(KEM_CT_LEN)?.try_into()? }),
                _ => return Err(corrupt()),
            };
            let len = u32::from_be_bytes(take(4)?.try_into()?) as usize;
            let ratchet = Ratchet::from_bytes(take(len)?)?;
            list.push(Session { ratchet, pending });
        }
        let n_seen = u16::from_be_bytes(take(2)?.try_into()?) as usize;
        if n_seen > MAX_SEEN {
            return Err(corrupt());
        }
        let mut seen = Vec::with_capacity(n_seen);
        for _ in 0..n_seen {
            seen.push(take(32)?.try_into()?);
        }
        if p != b.len() {
            return Err(corrupt());
        }
        Ok(Sessions { list, seen })
    }
}

/// Résultat d'une recherche dans toutes les sessions.
pub enum Lookup {
    Found(Box<Found>),
    /// Initiation valide d'un contact, mais déjà acceptée : enveloppe rejouée.
    Replay { contact: usize },
    NotForUs,
}

/// Cherche à qui est destiné un en-tête : sessions existantes d'abord (peu
/// coûteux : du symétrique), puis poignée de main si une initiation est jointe.
/// `contacts[i]` et `sessions[i]` désignent le même contact.
pub fn lookup(
    me: &Identity,
    contacts: &[PublicBundle],
    sessions: &[Sessions],
    init: Option<&Initiation>,
    header: &EncHeader,
) -> Result<Lookup> {
    if contacts.len() != sessions.len() {
        bail!("contacts et sessions ne correspondent pas");
    }
    for (contact, ss) in sessions.iter().enumerate() {
        for (index, s) in ss.list.iter().enumerate() {
            if let Some(Received { state, mk }) = s.ratchet.receive(header)? {
                return Ok(Lookup::Found(Box::new(Found { contact, mk, change: Change::Existing { index, state } })));
            }
        }
    }
    let Some(init) = init else { return Ok(Lookup::NotForUs) };
    let Some(a) = handshake::respond(me, contacts, init, header)? else { return Ok(Lookup::NotForUs) };
    let h = init_hash(init);
    if sessions[a.contact].seen.contains(&h) {
        return Ok(Lookup::Replay { contact: a.contact });
    }
    let Received { state, mk } = a.received;
    Ok(Lookup::Found(Box::new(Found { contact: a.contact, mk, change: Change::New { state, init_hash: h } })))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Msg {
        init: Option<Initiation>,
        header: EncHeader,
        body: Vec<u8>,
    }

    struct Pers {
        id: Identity,
        contacts: Vec<PublicBundle>,
        sessions: Vec<Sessions>,
    }

    impl Pers {
        fn new() -> Self {
            Pers { id: Identity::generate(), contacts: vec![], sessions: vec![] }
        }
        fn connait(&mut self, autre: &Pers) {
            self.contacts.push(autre.id.public.clone());
            self.sessions.push(Sessions::default());
        }
        fn ecrit(&mut self, a: usize, texte: &str) -> Msg {
            let o = self.sessions[a].prepare_send(&self.id, &self.contacts[a]).unwrap();
            // Comme la CLI : on sauvegarde avant de déposer.
            self.sessions[a] = Sessions::from_bytes(&self.sessions[a].to_bytes()).unwrap();
            let body = crypto::seal(&o.sent.mk, &[0u8; 24], &o.sent.header, texte.as_bytes()).unwrap();
            Msg { init: o.init, header: o.sent.header, body }
        }
        fn lit(&mut self, m: &Msg) -> Option<(usize, String)> {
            match lookup(&self.id, &self.contacts, &self.sessions, m.init.as_ref(), &m.header).unwrap() {
                Lookup::Found(f) => {
                    let t = crypto::open(&f.mk, &[0u8; 24], &m.header, &m.body).ok()?;
                    let c = f.contact;
                    self.sessions[c].commit(*f);
                    Some((c, String::from_utf8(t.to_vec()).unwrap()))
                }
                Lookup::Replay { .. } | Lookup::NotForUs => None,
            }
        }
    }

    fn duo() -> (Pers, Pers) {
        let (mut a, mut b) = (Pers::new(), Pers::new());
        a.connait(&b);
        b.connait(&a);
        (a, b)
    }

    #[test]
    fn initiation_jointe_jusqu_a_la_reponse() {
        let (mut a, mut b) = duo();
        let m1 = a.ecrit(0, "un");
        let m2 = a.ecrit(0, "deux");
        assert!(m1.init.is_some() && m2.init.is_some());
        assert_eq!(b.lit(&m1).unwrap().1, "un");
        assert_eq!(b.lit(&m2).unwrap().1, "deux");
        let r = b.ecrit(0, "réponse");
        assert!(r.init.is_none(), "le répondant n'a pas d'initiation à joindre");
        assert_eq!(a.lit(&r).unwrap().1, "réponse");
        assert!(a.ecrit(0, "trois").init.is_none(), "réponse reçue : plus d'initiation");
    }

    #[test]
    fn premiers_messages_simultanes() {
        let (mut a, mut b) = duo();
        let ma = a.ecrit(0, "de a");
        let mb = b.ecrit(0, "de b");
        assert_eq!(b.lit(&ma).unwrap().1, "de a");
        assert_eq!(a.lit(&mb).unwrap().1, "de b");
        assert_eq!(a.sessions[0].list.len(), 2);
        // Chacun écrit sur la dernière session reçue ; tout reste lisible.
        for i in 0..4 {
            let x = a.ecrit(0, &format!("a{i}"));
            assert_eq!(b.lit(&x).unwrap().1, format!("a{i}"));
            let y = b.ecrit(0, &format!("b{i}"));
            assert_eq!(a.lit(&y).unwrap().1, format!("b{i}"));
        }
    }

    #[test]
    fn initiation_rejouee_refusee() {
        let (mut a, mut b) = duo();
        let m1 = a.ecrit(0, "un");
        b.lit(&m1).unwrap();
        // Conversation qui avance : la chaîne de m1 n'est plus connue.
        for i in 0..2 {
            let r = b.ecrit(0, "r");
            a.lit(&r).unwrap();
            let x = a.ecrit(0, &i.to_string());
            b.lit(&x).unwrap();
        }
        match lookup(&b.id, &b.contacts, &b.sessions, m1.init.as_ref(), &m1.header).unwrap() {
            Lookup::Replay { contact } => assert_eq!(contact, 0),
            _ => panic!("rejeu non détecté"),
        }
    }

    #[test]
    fn plusieurs_contacts() {
        let (mut a, mut b, mut c) = (Pers::new(), Pers::new(), Pers::new());
        a.connait(&b);
        a.connait(&c);
        b.connait(&a);
        c.connait(&b); // c ne connaît pas a
        c.connait(&a);
        let pour_b = a.ecrit(0, "pour b");
        let pour_c = a.ecrit(1, "pour c");
        assert_eq!(b.lit(&pour_b), Some((0, "pour b".into())));
        assert!(b.lit(&pour_c).is_none());
        assert_eq!(c.lit(&pour_c), Some((1, "pour c".into())));
        assert!(c.lit(&pour_b).is_none());
    }

    #[test]
    fn nombre_de_sessions_borne() {
        let (mut a, mut b) = duo();
        for i in 0..MAX_SESSIONS + 2 {
            // a « réinstallé » : il repart de zéro à chaque fois.
            a.sessions[0] = Sessions::default();
            let m = a.ecrit(0, &i.to_string());
            b.lit(&m).unwrap();
        }
        assert_eq!(b.sessions[0].list.len(), MAX_SESSIONS);
    }

    #[test]
    fn fichier_de_sessions_corrompu_sans_panique() {
        use rand::{Rng, SeedableRng, rngs::StdRng};
        let (mut a, mut b) = duo();
        let m = a.ecrit(0, "x");
        b.lit(&m).unwrap();
        let base = a.sessions[0].to_bytes().to_vec();
        let mut rng = StdRng::seed_from_u64(9);
        for _ in 0..5_000 {
            let mut v = base.clone();
            match rng.gen_range(0..3) {
                0 => {
                    let i = rng.gen_range(0..v.len());
                    v[i] = rng.r#gen();
                }
                1 => v.truncate(rng.gen_range(0..v.len())),
                _ => v.push(rng.r#gen()),
            }
            let _ = Sessions::from_bytes(&v);
        }
    }
}
