//! Groupes : la liste des membres, signée par le propriétaire.
//!
//! Un groupe n'a pas de clé partagée : chaque message est envoyé à chaque
//! membre par la session deux à deux (Double Ratchet) qui le relie à
//! l'expéditeur. On garde ainsi forward secrecy, guérison et niabilité, et
//! retirer un membre ne demande aucun changement de clé : on cesse
//! simplement de lui écrire.
//!
//! Ce qui fait autorité, c'est la **liste** :
//!
//! ```text
//! version | graine (16) | époque (u64) | nom | clés du propriétaire (64)
//!         | membres : (surnom | bundle taverne2 binaire)* | signature Ed25519
//!
//! id du groupe = SHA-256("taverne-v2/groupe" || clés du propriétaire || graine)[..16]
//! ```
//!
//! - L'identifiant est **lié au propriétaire** : il est calculé, jamais lu.
//!   Un membre connaît l'identifiant du groupe, mais ne peut pas en signer
//!   une fausse liste sous son propre nom avec le même identifiant (il lui
//!   faudrait une seconde préimage de SHA-256). Sinon, en invitant le premier
//!   un autre membre dans cette copie (mêmes nom et membres, plus un complice),
//!   il ferait accepter sa liste à la place de la vraie, et partir chez le
//!   complice ce que la victime écrit au groupe.
//! - Chaque liste est un état complet, pas une modification : un membre resté
//!   longtemps hors ligne n'a besoin que de la dernière.
//! - Seul le propriétaire la signe ; une liste dont l'époque n'est pas
//!   strictement supérieure à celle qu'on connaît est ignorée (pas de retour
//!   en arrière pour réintroduire un membre retiré).
//! - Les bundles des membres y figurent : deux membres qui ne se connaissent
//!   pas peuvent ouvrir une session, le propriétaire se portant garant d'eux.
//! - Les surnoms sont uniques dans un groupe : personne ne peut se faire
//!   passer pour un autre membre à l'affichage.

use crate::envelope::{Kind, Plain};
use crate::identity::{BUNDLE_LEN, CORE_LEN, Identity, PublicBundle};
use anyhow::{Result, anyhow, bail};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use rand::{RngCore, rngs::OsRng};

pub const MAX_MEMBERS: usize = 50;
pub const MAX_GROUP_NAME: usize = 64;
pub const MAX_NICK: usize = 32;
const SIG_CTX: &[u8] = b"taverne-v2/liste-groupe";
const ID_CTX: &[u8] = b"taverne-v2/groupe";
const VERSION: u8 = 2;

pub type GroupId = [u8; 16];

#[derive(Clone)]
pub struct Member {
    pub nick: String,
    pub bundle: PublicBundle,
}

/// Identifiant d'un groupe, lié à son propriétaire (voir l'en-tête du module).
fn group_id(owner: &[u8], graine: &[u8; 16]) -> GroupId {
    let h = crate::crypto::sha256(&[ID_CTX, owner, graine].concat());
    let mut id = [0u8; 16];
    id.copy_from_slice(&h[..16]);
    id
}

#[derive(Clone)]
pub struct Roster {
    /// Calculé à partir du propriétaire et de la graine, jamais lu tel quel.
    pub id: GroupId,
    /// Tirée à la création, gardée d'une époque à l'autre.
    graine: [u8; 16],
    pub epoch: u64,
    pub name: String,
    /// Clés à long terme du propriétaire (`PublicBundle::core`).
    pub owner: Vec<u8>,
    pub members: Vec<Member>,
    sig: Signature,
}

/// Ce que devient une liste reçue.
#[derive(Debug, PartialEq, Eq)]
pub enum Check {
    /// Nouvelle liste (invitation ou mise à jour) : à conserver.
    Accept,
    /// Époque déjà connue ou dépassée : à ignorer sans bruit.
    Stale,
}

fn valid_label(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

fn same_nick(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

impl Roster {
    /// Nouveau groupe (époque 1). Le propriétaire en est membre d'office,
    /// sous le surnom `owner_nick`.
    pub fn create(owner: &Identity, owner_nick: &str, name: &str, members: Vec<Member>) -> Result<Self> {
        let mut graine = [0u8; 16];
        OsRng.fill_bytes(&mut graine);
        Self::build(owner, graine, 1, name, owner_nick, members)
    }

    /// Liste suivante (époque + 1), avec le bundle du propriétaire à jour.
    /// `members` ne contient pas le propriétaire.
    pub fn next(&self, owner: &Identity, members: Vec<Member>) -> Result<Self> {
        if owner.public.core != self.owner {
            bail!("seul le propriétaire du groupe peut modifier la liste");
        }
        let epoch = self.epoch.checked_add(1).ok_or_else(|| anyhow!("époque épuisée"))?;
        let nick = self.owner_member().map(|m| m.nick.clone()).unwrap_or_else(|| "propriétaire".into());
        Self::build(owner, self.graine, epoch, &self.name, &nick, members)
    }

    fn build(owner: &Identity, graine: [u8; 16], epoch: u64, name: &str, owner_nick: &str, members: Vec<Member>) -> Result<Self> {
        let mut all = vec![Member { nick: owner_nick.to_string(), bundle: owner.public.clone() }];
        all.extend(members.into_iter().filter(|m| !m.bundle.same_person(&owner.public)));
        let mut r = Roster {
            id: group_id(&owner.public.core, &graine),
            graine,
            epoch,
            name: name.to_string(),
            owner: owner.public.core.clone(),
            members: all,
            sig: Signature::from_bytes(&[0u8; 64]),
        };
        r.validate()?;
        r.sig = owner.ed.sign(&r.signed_bytes());
        Ok(r)
    }

    /// Règles de forme, vérifiées à la création comme à la lecture.
    fn validate(&self) -> Result<()> {
        if !valid_label(&self.name, MAX_GROUP_NAME) {
            bail!("nom de groupe invalide (1 à {MAX_GROUP_NAME} octets, sans caractère de contrôle)");
        }
        if self.members.is_empty() || self.members.len() > MAX_MEMBERS {
            bail!("un groupe compte de 1 à {MAX_MEMBERS} membres");
        }
        for (i, m) in self.members.iter().enumerate() {
            if !valid_label(&m.nick, MAX_NICK) {
                bail!("surnom invalide (1 à {MAX_NICK} octets, sans caractère de contrôle)");
            }
            for o in &self.members[..i] {
                if o.bundle.same_person(&m.bundle) {
                    bail!("membre en double dans la liste");
                }
                if same_nick(&o.nick, &m.nick) {
                    bail!("surnom « {} » en double dans la liste", m.nick);
                }
            }
        }
        if self.owner_member().is_none() {
            bail!("le propriétaire doit être membre du groupe");
        }
        Ok(())
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(SIG_CTX.len() + 128 + self.members.len() * (BUNDLE_LEN + 33));
        v.extend_from_slice(SIG_CTX);
        v.extend_from_slice(&self.body());
        v
    }

    fn body(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.push(VERSION);
        v.extend_from_slice(&self.graine);
        v.extend_from_slice(&self.epoch.to_be_bytes());
        v.push(self.name.len() as u8);
        v.extend_from_slice(self.name.as_bytes());
        v.extend_from_slice(&self.owner);
        v.push(self.members.len() as u8);
        for m in &self.members {
            v.push(m.nick.len() as u8);
            v.extend_from_slice(m.nick.as_bytes());
            v.extend_from_slice(&m.bundle.to_raw());
        }
        v
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = self.body();
        v.extend_from_slice(&self.sig.to_bytes());
        v
    }

    /// Lit une liste reçue : forme, bundles des membres et signature du
    /// propriétaire. Ne dit pas si elle doit remplacer la liste connue : voir `check`.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let err = || anyhow!("liste de groupe mal formée");
        let mut p = 0usize;
        let mut take = |n: usize| -> Result<&[u8]> {
            let end = p.checked_add(n).ok_or_else(err)?;
            let r = b.get(p..end).ok_or_else(err)?;
            p = end;
            Ok(r)
        };
        if take(1)?[0] != VERSION {
            bail!("liste de groupe : version inconnue");
        }
        let graine: [u8; 16] = take(16)?.try_into()?;
        let epoch = u64::from_be_bytes(take(8)?.try_into()?);
        let name_len = take(1)?[0] as usize;
        let name = String::from_utf8(take(name_len)?.to_vec()).map_err(|_| err())?;
        let owner = take(CORE_LEN)?.to_vec();
        let n = take(1)?[0] as usize;
        if n > MAX_MEMBERS {
            return Err(err());
        }
        let mut members = Vec::with_capacity(n);
        for _ in 0..n {
            let nick_len = take(1)?[0] as usize;
            let nick = String::from_utf8(take(nick_len)?.to_vec()).map_err(|_| err())?;
            let bundle = PublicBundle::from_raw(take(BUNDLE_LEN)?)?;
            members.push(Member { nick, bundle });
        }
        let sig = Signature::from_bytes(take(64)?.try_into()?);
        if p != b.len() {
            return Err(err());
        }
        let r = Roster { id: group_id(&owner, &graine), graine, epoch, name, owner, members, sig };
        r.validate()?;
        // Clés à long terme du propriétaire : X25519 | Ed25519 | ML-KEM.
        let ed = VerifyingKey::from_bytes(r.owner.get(32..64).ok_or_else(err)?.try_into()?).map_err(|_| err())?;
        ed.verify_strict(&r.signed_bytes(), &r.sig)
            .map_err(|_| anyhow!("liste de groupe non signée par son propriétaire"))?;
        Ok(r)
    }

    pub fn owner_member(&self) -> Option<&Member> {
        self.members.iter().find(|m| m.bundle.core == self.owner)
    }

    pub fn member(&self, core: &[u8]) -> Option<&Member> {
        self.members.iter().find(|m| m.bundle.core == core)
    }

    pub fn is_owner(&self, core: &[u8]) -> bool {
        self.owner == core
    }
}

/// Une liste reçue doit-elle remplacer `current` ?
/// - invitation (aucune liste connue) : seulement si le propriétaire est
///   un de nos contacts directs. Un membre d'un autre groupe ne peut pas nous
///   faire entrer dans le groupe d'un inconnu ;
/// - mise à jour : même groupe, même propriétaire, époque strictement supérieure.
pub fn check(current: Option<&Roster>, new: &Roster, contacts: &[PublicBundle]) -> Result<Check> {
    match current {
        None => {
            if !contacts.iter().any(|c| c.core == new.owner) {
                bail!("invitation dans « {} » refusée : son propriétaire n'est pas dans tes contacts", new.name);
            }
            Ok(Check::Accept)
        }
        Some(cur) => {
            if cur.id != new.id {
                bail!("liste d'un autre groupe");
            }
            if cur.owner != new.owner {
                bail!("liste du groupe « {} » signée par quelqu'un d'autre que son propriétaire", cur.name);
            }
            Ok(if new.epoch > cur.epoch { Check::Accept } else { Check::Stale })
        }
    }
}

/// Un groupe tel que conservé localement.
#[derive(Clone)]
pub struct GroupState {
    pub roster: Roster,
    /// Groupe quitté : ses messages et ses listes sont ignorés.
    pub left: bool,
}

impl GroupState {
    pub fn is_member(&self, core: &[u8]) -> bool {
        !self.left && self.roster.member(core).is_some()
    }
}

/// Que faire d'un message ouvert ?
pub enum Decision {
    /// Message direct, ou message d'un groupe dont l'expéditeur est membre.
    Show { group: Option<usize> },
    /// Liste acceptée (invitation si `group` vaut `None`, sinon mise à jour
    /// du groupe d'indice donné). À enregistrer avant d'avancer le ratchet.
    NewRoster { group: Option<usize>, roster: Box<Roster> },
    /// Message d'un groupe dont on n'a pas encore la liste (ou pas la
    /// bonne époque) : ne pas avancer le ratchet, réessayer plus tard.
    Defer,
    /// À ignorer (la raison est à signaler, sauf si vide).
    Drop(String),
}

/// Règles d'acceptation d'un message reçu de `sender` (identifié par sa
/// session). `confirmee` : la session est-elle confirmée (expéditeur
/// authentifié au sens post-quantique) ? `me` : nos propres clés à long terme.
pub fn decide(
    msg: &Plain,
    sender: &PublicBundle,
    confirmee: bool,
    me: &[u8],
    groups: &[GroupState],
    contacts: &[PublicBundle],
) -> Decision {
    // Un message de contrôle a servi en faisant avancer la session : rien à montrer.
    if msg.kind == Kind::Relance {
        return Decision::Drop(String::new());
    }
    let Some(g) = msg.group else {
        return Decision::Show { group: None };
    };
    let idx = groups.iter().position(|s| s.roster.id == g.id);
    if msg.kind == Kind::Roster {
        let roster = match Roster::from_bytes(&msg.content) {
            Ok(r) if r.id == g.id => r,
            Ok(_) => return Decision::Drop("liste de groupe incohérente".into()),
            Err(e) => return Decision::Drop(format!("{e}")),
        };
        if idx.is_some_and(|i| groups[i].left) {
            return Decision::Drop(String::new());
        }
        // Seul le propriétaire envoie sa liste, par sa propre session : la
        // signature Ed25519 ne suffit pas face à qui saurait la contrefaire.
        if sender.core != roster.owner {
            return Decision::Drop("liste de groupe relayée par un autre que son propriétaire".into());
        }
        // Session pas encore confirmée : écartée sans bruit. Le propriétaire
        // la renvoie dès qu'il reçoit notre relance (voir `Client::receive`).
        if !confirmee {
            return Decision::Drop(String::new());
        }
        return match check(idx.map(|i| &groups[i].roster), &roster, contacts) {
            Ok(Check::Accept) => Decision::NewRoster { group: idx, roster: Box::new(roster) },
            Ok(Check::Stale) => Decision::Drop(String::new()),
            Err(e) => Decision::Drop(format!("{e}")),
        };
    }
    let Some(i) = idx else {
        // L'invitation peut arriver après le premier message du groupe.
        return Decision::Defer;
    };
    let st = &groups[i];
    if st.left {
        return Decision::Drop(String::new());
    }
    if st.roster.member(&sender.core).is_some() && st.roster.member(me).is_some() {
        return Decision::Show { group: Some(i) };
    }
    if g.epoch > st.roster.epoch {
        // L'expéditeur connaît une liste plus récente que la nôtre.
        return Decision::Defer;
    }
    if st.roster.member(me).is_none() {
        Decision::Drop(format!("tu ne fais plus partie du groupe « {} »", st.roster.name))
    } else {
        Decision::Drop(format!("message refusé : l'expéditeur n'est pas membre de « {} »", st.roster.name))
    }
}

/// Pour les tests d'attaque : une liste au nom d'un autre propriétaire, avec
/// une graine choisie (celle d'un groupe existant, lue dans sa liste).
#[cfg(test)]
impl Roster {
    pub(crate) fn graine(&self) -> [u8; 16] {
        self.graine
    }

    pub(crate) fn create_avec_graine(owner: &Identity, owner_nick: &str, name: &str, members: Vec<Member>, graine: [u8; 16]) -> Result<Self> {
        Self::build(owner, graine, 1, name, owner_nick, members)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn membre(nick: &str, id: &Identity) -> Member {
        Member { nick: nick.into(), bundle: id.public.clone() }
    }

    #[test]
    fn creation_relecture_et_mise_a_jour() {
        let (alice, bob, carole) = (Identity::generate(), Identity::generate(), Identity::generate());
        let r1 = Roster::create(&alice, "alice", "tavern", vec![membre("bob", &bob)]).unwrap();
        assert_eq!(r1.epoch, 1);
        assert_eq!(r1.members.len(), 2);
        let lu = Roster::from_bytes(&r1.to_bytes()).unwrap();
        assert_eq!(lu.to_bytes(), r1.to_bytes());
        assert!(lu.is_owner(&alice.public.core));
        assert_eq!(lu.member(&bob.public.core).unwrap().nick, "bob");

        let r2 = r1.next(&alice, vec![membre("bob", &bob), membre("carole", &carole)]).unwrap();
        assert_eq!((r2.id, r2.epoch, r2.members.len()), (r1.id, 2, 3));
        assert_eq!(check(Some(&r1), &r2, &[]).unwrap(), Check::Accept);
        assert_eq!(check(Some(&r2), &r1, &[]).unwrap(), Check::Stale, "retour en arrière ignoré");
        assert_eq!(check(Some(&r2), &r2, &[]).unwrap(), Check::Stale);
    }

    #[test]
    fn seul_le_proprietaire_modifie() {
        let (alice, bob, mallory) = (Identity::generate(), Identity::generate(), Identity::generate());
        let r1 = Roster::create(&alice, "alice", "g", vec![membre("bob", &bob)]).unwrap();
        // Bob essaie de produire la liste suivante.
        assert!(r1.next(&bob, vec![membre("mallory", &mallory)]).is_err());
        // Bob forge une liste « d'Alice » en la signant lui-même.
        let mut forge = r1.next(&alice, vec![membre("bob", &bob), membre("mallory", &mallory)]).unwrap();
        forge.sig = bob.ed.sign(&forge.signed_bytes());
        assert!(Roster::from_bytes(&forge.to_bytes()).is_err());
        // Bob crée un groupe de même identifiant dont il est propriétaire.
        let mut sien = Roster::create(&bob, "bob", "g", vec![membre("alice", &alice)]).unwrap();
        sien.id = r1.id;
        sien.epoch = 99;
        sien.sig = bob.ed.sign(&sien.signed_bytes());
        let sien = Roster::from_bytes(&sien.to_bytes()).unwrap();
        assert!(check(Some(&r1), &sien, &[]).is_err());
    }

    #[test]
    fn invitation_seulement_d_un_contact() {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let r = Roster::create(&alice, "alice", "g", vec![membre("bob", &bob)]).unwrap();
        assert!(check(None, &r, &[]).is_err());
        assert_eq!(check(None, &r, std::slice::from_ref(&alice.public)).unwrap(), Check::Accept);
    }

    #[test]
    fn regles_de_forme() {
        let (alice, bob, carole) = (Identity::generate(), Identity::generate(), Identity::generate());
        // Surnoms en double (casse et espaces ignorés) : usurpation à l'affichage.
        assert!(Roster::create(&alice, "alice", "g", vec![membre("Bob", &bob), membre(" bob", &carole)]).is_err());
        assert!(Roster::create(&alice, "bob", "g", vec![membre("bob", &bob)]).is_err());
        assert!(Roster::create(&alice, "alice", "", vec![]).is_err());
        assert!(Roster::create(&alice, "alice", "g\u{1b}[2J", vec![]).is_err());
        assert!(Roster::create(&alice, "a\nb", "g", vec![]).is_err());
        let trop: Vec<Member> = (0..MAX_MEMBERS).map(|i| membre(&format!("m{i}"), &Identity::generate())).collect();
        assert!(Roster::create(&alice, "alice", "g", trop).is_err());
        // Le propriétaire listé parmi les membres n'est pas doublé.
        let r = Roster::create(&alice, "alice", "g", vec![membre("moi", &alice), membre("bob", &bob)]).unwrap();
        assert_eq!(r.members.len(), 2);
    }

    #[test]
    fn mutation_liste_sans_panique_ni_acceptation() {
        use rand::{Rng, SeedableRng, rngs::StdRng};
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let valide = Roster::create(&alice, "alice", "g", vec![membre("bob", &bob)]).unwrap().to_bytes();
        let mut rng = StdRng::seed_from_u64(0x6772);
        for _ in 0..3_000 {
            let mut v = valide.clone();
            match rng.gen_range(0..3) {
                0 => {
                    let i = rng.gen_range(0..v.len());
                    v[i] ^= 1 << rng.gen_range(0..8);
                }
                1 => v.truncate(rng.gen_range(0..v.len())),
                _ => v.push(rng.r#gen()),
            }
            assert!(Roster::from_bytes(&v).is_err(), "liste altérée acceptée");
        }
    }

    // ---- Règles d'acceptation des messages ----

    use crate::envelope::GroupRef;

    fn msg(kind: Kind, g: Option<GroupRef>, content: Vec<u8>) -> Plain {
        Plain { kind, group: g, name: String::new(), content }
    }

    fn etat(r: &Roster) -> GroupState {
        GroupState { roster: r.clone(), left: false }
    }

    #[test]
    fn decisions_messages_de_groupe() {
        let (alice, bob, carole, dan) = (Identity::generate(), Identity::generate(), Identity::generate(), Identity::generate());
        let r1 = Roster::create(&alice, "alice", "g", vec![membre("bob", &bob)]).unwrap();
        let r2 = r1.next(&alice, vec![membre("bob", &bob), membre("carole", &carole)]).unwrap();
        let g1 = GroupRef { id: r1.id, epoch: 1 };
        let g2 = GroupRef { id: r1.id, epoch: 2 };
        let chez_bob = [etat(&r1)];
        let me = &bob.public.core;

        // Direct, ou membre connu : affiché.
        assert!(matches!(decide(&msg(Kind::Text, None, vec![]), &dan.public, true, me, &chez_bob, &[]), Decision::Show { group: None }));
        assert!(matches!(decide(&msg(Kind::Text, Some(g1), vec![]), &alice.public, true, me, &chez_bob, &[]), Decision::Show { group: Some(0) }));
        // Carole écrit avec l'époque 2, Bob n'a que la 1 : en attente.
        assert!(matches!(decide(&msg(Kind::Text, Some(g2), vec![]), &carole.public, true, me, &chez_bob, &[]), Decision::Defer));
        // Dan, jamais membre, prétend l'époque 1 : refusé.
        assert!(matches!(decide(&msg(Kind::Text, Some(g1), vec![]), &dan.public, true, me, &chez_bob, &[]), Decision::Drop(_)));
        // Groupe inconnu : en attente de l'invitation.
        assert!(matches!(decide(&msg(Kind::Text, Some(g1), vec![]), &alice.public, true, me, &[], &[]), Decision::Defer));

        // La liste 2 arrive : acceptée, puis Carole est affichée.
        let l2 = msg(Kind::Roster, Some(g2), r2.to_bytes());
        let Decision::NewRoster { group: Some(0), roster } = decide(&l2, &alice.public, true, me, &chez_bob, &[]) else { panic!() };
        let chez_bob = [etat(&roster)];
        assert!(matches!(decide(&msg(Kind::Text, Some(g2), vec![]), &carole.public, true, me, &chez_bob, &[]), Decision::Show { group: Some(0) }));
        // L'ancienne liste, rejouée par le propriétaire, est ignorée sans bruit ;
        // relayée par un autre membre, elle est refusée.
        let l1 = msg(Kind::Roster, Some(g1), r1.to_bytes());
        assert!(matches!(decide(&l1, &alice.public, true, me, &chez_bob, &[]), Decision::Drop(r) if r.is_empty()));
        assert!(matches!(decide(&l1, &carole.public, true, me, &chez_bob, &[]), Decision::Drop(r) if r.contains("propriétaire")));
    }

    /// Une liste valide, bien signée, ne passe que par la session confirmée
    /// de son propriétaire. Un message de contrôle ne s'affiche jamais.
    #[test]
    fn liste_seulement_par_le_proprietaire_confirme() {
        let (alice, bob, carole) = (Identity::generate(), Identity::generate(), Identity::generate());
        let r = Roster::create(&alice, "alice", "g", vec![membre("bob", &bob), membre("carole", &carole)]).unwrap();
        let inv = msg(Kind::Roster, Some(GroupRef { id: r.id, epoch: 1 }), r.to_bytes());
        let contacts = [alice.public.clone(), carole.public.clone()];
        let me = &bob.public.core;
        // Session pas encore confirmée : écartée sans bruit (elle sera renvoyée).
        assert!(matches!(decide(&inv, &alice.public, false, me, &[], &contacts), Decision::Drop(r) if r.is_empty()));
        // Relayée par Carole, même confirmée : refusée.
        assert!(matches!(decide(&inv, &carole.public, true, me, &[], &contacts), Decision::Drop(r) if r.contains("propriétaire")));
        assert!(matches!(decide(&inv, &alice.public, true, me, &[], &contacts), Decision::NewRoster { group: None, .. }));
        assert!(matches!(decide(&Plain::relance(), &alice.public, false, me, &[], &contacts), Decision::Drop(r) if r.is_empty()));
    }

    #[test]
    fn decisions_retrait_et_depart() {
        let (alice, bob, carole) = (Identity::generate(), Identity::generate(), Identity::generate());
        let r1 = Roster::create(&alice, "alice", "g", vec![membre("bob", &bob), membre("carole", &carole)]).unwrap();
        let r2 = r1.next(&alice, vec![membre("carole", &carole)]).unwrap(); // bob retiré
        let g2 = GroupRef { id: r1.id, epoch: 2 };
        // Chez Carole : Bob n'écrit plus dans le groupe.
        let chez_carole = [etat(&r2)];
        let d = decide(&msg(Kind::Text, Some(GroupRef { id: r1.id, epoch: 1 }), vec![]), &bob.public, true, &carole.public.core, &chez_carole, &[]);
        assert!(matches!(d, Decision::Drop(r) if r.contains("pas membre")));
        // Chez Bob : il reçoit la liste qui le retire, puis plus rien.
        let Decision::NewRoster { roster, .. } = decide(&msg(Kind::Roster, Some(g2), r2.to_bytes()), &alice.public, true, &bob.public.core, &[etat(&r1)], &[]) else { panic!() };
        let chez_bob = [etat(&roster)];
        let d = decide(&msg(Kind::Text, Some(g2), vec![]), &carole.public, true, &bob.public.core, &chez_bob, &[]);
        assert!(matches!(d, Decision::Drop(r) if r.contains("plus partie")));
        // Groupe quitté : tout est ignoré, listes comprises.
        let quitte = [GroupState { roster: r1.clone(), left: true }];
        assert!(matches!(decide(&msg(Kind::Text, Some(g2), vec![]), &alice.public, true, &carole.public.core, &quitte, &[]), Decision::Drop(_)));
        assert!(matches!(decide(&msg(Kind::Roster, Some(g2), r2.to_bytes()), &alice.public, true, &carole.public.core, &quitte, &[]), Decision::Drop(_)));
    }

    #[test]
    fn decisions_listes_hostiles() {
        let (alice, bob, mallory) = (Identity::generate(), Identity::generate(), Identity::generate());
        let r = Roster::create(&alice, "alice", "g", vec![membre("bob", &bob)]).unwrap();
        let g = GroupRef { id: r.id, epoch: 1 };
        // Invitation d'Alice : acceptée seulement si Alice est un contact.
        let inv = msg(Kind::Roster, Some(g), r.to_bytes());
        assert!(matches!(decide(&inv, &alice.public, true, &bob.public.core, &[], &[]), Decision::Drop(_)));
        assert!(matches!(
            decide(&inv, &alice.public, true, &bob.public.core, &[], std::slice::from_ref(&alice.public)),
            Decision::NewRoster { group: None, .. }
        ));
        // Liste annoncée pour un autre groupe que le sien.
        let faux = msg(Kind::Roster, Some(GroupRef { id: [0u8; 16], epoch: 1 }), r.to_bytes());
        assert!(matches!(decide(&faux, &alice.public, true, &bob.public.core, &[], std::slice::from_ref(&alice.public)), Decision::Drop(_)));
        // Liste illisible.
        let bidon = msg(Kind::Roster, Some(g), vec![1, 2, 3]);
        assert!(matches!(decide(&bidon, &mallory.public, true, &bob.public.core, &[], &[]), Decision::Drop(_)));
    }
}
