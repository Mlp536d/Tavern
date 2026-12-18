//! Sessions avec les contacts : ce qui relie la poignée de main, le ratchet
//! et le stockage.
//!
//! Un contact peut avoir **plusieurs** sessions, la plus récemment utilisée
//! en tête (c'est elle qui sert à écrire). Cas typique : Alice et Bob
//! s'écrivent pour la première fois au même moment ; chacun ouvre une
//! session, puis reçoit celle de l'autre. Chacun écrit ensuite sur la
//! dernière session où il a reçu un message, et les deux finissent par
//! utiliser la même.
//!
//! Les sessions **confirmées** (voir [`Ratchet::confirmee`]) passent devant :
//! on n'écrit sur une session à confirmer que faute d'autre. Elles ont leurs
//! propres places : au plus `MAX_SESSIONS` confirmées et `MAX_A_CONFIRMER`
//! à confirmer, les plus anciennes oubliées au-delà. Qui saurait ouvrir des
//! sessions au nom d'un contact (en cassant X25519) ne peut donc ni chasser
//! les vraies, ni faire écrire dans les siennes.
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

/// Sessions confirmées gardées par contact.
pub const MAX_SESSIONS: usize = 3;
/// Sessions à confirmer gardées par contact, en plus.
pub const MAX_A_CONFIRMER: usize = 2;
/// Empreintes d'initiations gardées par contact. Au-delà, les plus
/// anciennes sont oubliées : leurs prekeys auront été effacées entre-temps.
pub const MAX_SEEN: usize = 256;
const FORMAT_VERSION: u8 = 2;

pub struct Session {
    pub ratchet: Ratchet,
    /// Initiation à joindre tant que le contact n'a pas répondu.
    pub pending: Option<Initiation>,
    /// Désigne la session sur ce disque seulement (aléa, jamais transmis) :
    /// les interfaces y rattachent les messages à confirmer.
    pub etiquette: u64,
}

/// Étiquette neuve (jamais nulle).
fn etiquette() -> u64 {
    loop {
        let e = rand::random::<u64>();
        if e != 0 {
            return e;
        }
    }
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
    /// La session qui l'a reconnue.
    pub etiquette: u64,
    /// L'expéditeur est-il authentifié au sens post-quantique (session
    /// confirmée, une fois ce message accepté) ?
    pub confirmee: bool,
    /// Ce message vient-il de confirmer la session ?
    pub vient_de_confirmer: bool,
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
    /// Oublie toutes les sessions ; le prochain envoi en ouvre une neuve.
    /// Les empreintes des initiations déjà acceptées restent (rejeu).
    /// Rend le nombre de sessions oubliées.
    pub fn oublier_tout(&mut self) -> usize {
        let n = self.list.len();
        self.list.clear();
        n
    }

    /// Prépare un envoi : session en tête, ou nouvelle session vers `to`.
    /// Les sessions doivent être sauvegardées AVANT de déposer l'enveloppe.
    pub fn prepare_send(&mut self, me: &Identity, to: &PublicBundle) -> Result<Outgoing> {
        if self.list.is_empty() {
            let (init, ratchet) = handshake::initiate(me, to)?;
            self.list.push(Session { ratchet, pending: Some(init), etiquette: etiquette() });
        }
        let s = &mut self.list[0];
        let sent = s.ratchet.send()?;
        Ok(Outgoing { init: s.pending.clone(), sent })
    }

    /// Étiquettes des sessions où il faut écrire pour que le contact puisse
    /// confirmer (voir [`Ratchet::relance`]).
    pub fn relances(&self) -> Vec<u64> {
        self.list.iter().filter(|s| s.ratchet.relance()).map(|s| s.etiquette).collect()
    }

    /// Notre session est-elle celle qu'on a ouverte ?
    pub fn ouverte_par_nous(&self, etiquette: u64) -> bool {
        self.list.iter().any(|s| s.etiquette == etiquette && s.ratchet.initiateur())
    }

    /// Prépare un envoi sur une session précise (une relance).
    pub fn prepare_send_on(&mut self, etiquette: u64) -> Result<Outgoing> {
        let s = self.list.iter_mut().find(|s| s.etiquette == etiquette).ok_or_else(|| anyhow!("session introuvable"))?;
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
                self.list.insert(0, Session { ratchet: state, pending: None, etiquette: found.etiquette });
                self.seen.push(init_hash);
                if self.seen.len() > MAX_SEEN {
                    self.seen.remove(0);
                }
            }
        }
        self.ranger();
    }

    /// Confirmées d'abord, chaque groupe du plus récent au plus ancien ;
    /// au-delà des places de chaque groupe, les plus anciennes sont oubliées.
    fn ranger(&mut self) {
        // Tri stable : l'ordre d'utilisation est gardé dans chaque groupe.
        self.list.sort_by_key(|s| !s.ratchet.confirmee());
        let (mut confirmees, mut autres) = (0, 0);
        self.list.retain(|s| {
            if s.ratchet.confirmee() {
                confirmees += 1;
                confirmees <= MAX_SESSIONS
            } else {
                autres += 1;
                autres <= MAX_A_CONFIRMER
            }
        });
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
            v.extend_from_slice(&s.etiquette.to_be_bytes());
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
        let corrupt = || anyhow!("corrupted sessions file");
        let mut p = 0usize;
        let mut take = |n: usize| -> Result<&[u8]> {
            let end = p.checked_add(n).ok_or_else(corrupt)?;
            let r = b.get(p..end).ok_or_else(corrupt)?;
            p = end;
            Ok(r)
        };
        if take(1)?[0] != FORMAT_VERSION {
            bail!("sessions file: unknown version");
        }
        let n = take(1)?[0] as usize;
        if n > MAX_SESSIONS + MAX_A_CONFIRMER {
            return Err(corrupt());
        }
        let mut list = Vec::with_capacity(n);
        for _ in 0..n {
            let pending = match take(1)?[0] {
                0 => None,
                1 => Some(Initiation { eph: take(32)?.try_into()?, kem_ct: take(KEM_CT_LEN)?.try_into()? }),
                _ => return Err(corrupt()),
            };
            let etiquette = u64::from_be_bytes(take(8)?.try_into()?);
            let len = u32::from_be_bytes(take(4)?.try_into()?) as usize;
            let ratchet = Ratchet::from_bytes(take(len)?)?;
            list.push(Session { ratchet, pending, etiquette });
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
        bail!("contacts and sessions do not match");
    }
    for (contact, ss) in sessions.iter().enumerate() {
        for (index, s) in ss.list.iter().enumerate() {
            if let Some(Received { state, mk }) = s.ratchet.receive(header)? {
                let (avant, apres) = (s.ratchet.confirmee(), state.confirmee());
                return Ok(Lookup::Found(Box::new(Found {
                    contact,
                    mk,
                    etiquette: s.etiquette,
                    confirmee: apres,
                    vient_de_confirmer: apres && !avant,
                    change: Change::Existing { index, state },
                })));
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
    let confirmee = state.confirmee();
    Ok(Lookup::Found(Box::new(Found {
        contact: a.contact,
        mk,
        etiquette: etiquette(),
        confirmee,
        vient_de_confirmer: false,
        change: Change::New { state, init_hash: h },
    })))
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
        /// Les relances dues au contact `a` (voir `Inbox::relancer` côté client).
        fn relance(&mut self, a: usize) -> Vec<Msg> {
            let mut v = Vec::new();
            for e in self.sessions[a].relances() {
                let o = self.sessions[a].prepare_send_on(e).unwrap();
                let body = crypto::seal(&o.sent.mk, &[0u8; 24], &o.sent.header, b"").unwrap();
                v.push(Msg { init: o.init, header: o.sent.header, body });
            }
            v
        }
        fn confirmees(&self, a: usize) -> usize {
            self.sessions[a].list.iter().filter(|s| s.ratchet.confirmee()).count()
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
        // a « réinstallé » : il repart de zéro à chaque fois. Sans aller-retour,
        // aucune session n'est confirmée chez b.
        for i in 0..MAX_SESSIONS + 2 {
            a.sessions[0] = Sessions::default();
            let m = a.ecrit(0, &i.to_string());
            b.lit(&m).unwrap();
        }
        assert_eq!((b.sessions[0].list.len(), b.confirmees(0)), (MAX_A_CONFIRMER, 0));

        // Cette fois, les relances confirment chaque session.
        for i in 0..MAX_SESSIONS + 2 {
            a.sessions[0] = Sessions::default();
            let m = a.ecrit(0, &i.to_string());
            b.lit(&m).unwrap();
            for r in b.relance(0) {
                // Les relances des anciennes sessions ne trouvent plus personne.
                let _ = a.lit(&r);
            }
            let retour = a.relance(0);
            assert_eq!(retour.len(), 1);
            b.lit(&retour[0]).unwrap();
            assert!(b.sessions[0].list[0].ratchet.confirmee(), "la session confirmée passe en tête");
        }
        assert_eq!(b.confirmees(0), MAX_SESSIONS);
        assert!(b.sessions[0].list.len() <= MAX_SESSIONS + MAX_A_CONFIRMER);
        assert!(b.relance(0).is_empty(), "une relance au plus par session");
    }

    /// Des sessions jamais confirmées (ouvertes par qui saurait le faire au
    /// nom de a en cassant X25519, sans sa clé ML-KEM) ne chassent pas la
    /// session confirmée, et b continue d'écrire sur celle-ci.
    #[test]
    fn sessions_a_confirmer_sans_effet_sur_les_confirmees() {
        let (mut a, mut b) = duo();
        let m = a.ecrit(0, "un");
        b.lit(&m).unwrap();
        for r in b.relance(0) {
            a.lit(&r).unwrap();
        }
        for r in a.relance(0) {
            b.lit(&r).unwrap();
        }
        assert_eq!(b.confirmees(0), 1);
        let vraie = b.sessions[0].list[0].etiquette;

        // De nouvelles sessions, jamais confirmées, arrivent ensuite (ici
        // ouvertes par a lui-même, qui n'achève pas l'aller-retour).
        let garde = std::mem::take(&mut a.sessions[0]);
        for i in 0..MAX_A_CONFIRMER + 2 {
            a.sessions[0] = Sessions::default();
            b.lit(&a.ecrit(0, &i.to_string())).unwrap();
        }
        a.sessions[0] = garde;
        assert_eq!(b.sessions[0].list.len(), 1 + MAX_A_CONFIRMER);
        assert_eq!(b.sessions[0].list[0].etiquette, vraie);
        // b écrit toujours sur la session confirmée.
        assert_eq!(a.lit(&b.ecrit(0, "toujours là")).unwrap().1, "toujours là");
    }

    #[test]
    fn fichier_de_sessions_corrompu_sans_panique() {
        use rand::{RngExt, SeedableRng, rngs::StdRng};
        let (mut a, mut b) = duo();
        let m = a.ecrit(0, "x");
        b.lit(&m).unwrap();
        let base = a.sessions[0].to_bytes().to_vec();
        let mut rng = StdRng::seed_from_u64(9);
        for _ in 0..5_000 {
            let mut v = base.clone();
            match rng.random_range(0..3) {
                0 => {
                    let i = rng.random_range(0..v.len());
                    v[i] = rng.random();
                }
                1 => v.truncate(rng.random_range(0..v.len())),
                _ => v.push(rng.random()),
            }
            let _ = Sessions::from_bytes(&v);
        }
    }
}
