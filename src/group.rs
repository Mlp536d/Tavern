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
//! version | id du groupe (16) | époque (u64) | nom | clés du propriétaire (64)
//!         | membres : (surnom | bundle taverne2 binaire)* | signature Ed25519
//! ```
//!
//! - Chaque liste est un état complet, pas une modification : un membre resté
//!   longtemps hors ligne n'a besoin que de la dernière.
//! - Seul le propriétaire la signe ; une liste dont l'époque n'est pas
//!   strictement supérieure à celle qu'on connaît est ignorée (pas de retour
//!   en arrière pour réintroduire un membre retiré).
//! - Les bundles des membres y figurent : deux membres qui ne se connaissent
//!   pas peuvent ouvrir une session, le propriétaire se portant garant d'eux.
//! - Les surnoms sont uniques dans un groupe : personne ne peut se faire
//!   passer pour un autre membre à l'affichage.

use crate::identity::{BUNDLE_LEN, CORE_LEN, Identity, PublicBundle};
use anyhow::{Result, anyhow, bail};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use rand::{RngCore, rngs::OsRng};

pub const MAX_MEMBERS: usize = 50;
pub const MAX_GROUP_NAME: usize = 64;
pub const MAX_NICK: usize = 32;
const SIG_CTX: &[u8] = b"taverne-v2/liste-groupe";
const VERSION: u8 = 1;

pub type GroupId = [u8; 16];

#[derive(Clone)]
pub struct Member {
    pub nick: String,
    pub bundle: PublicBundle,
}

#[derive(Clone)]
pub struct Roster {
    pub id: GroupId,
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
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        Self::build(owner, id, 1, name, owner_nick, members)
    }

    /// Liste suivante (époque + 1), avec le bundle du propriétaire à jour.
    /// `members` ne contient pas le propriétaire.
    pub fn next(&self, owner: &Identity, members: Vec<Member>) -> Result<Self> {
        if owner.public.core != self.owner {
            bail!("seul le propriétaire du groupe peut modifier la liste");
        }
        let epoch = self.epoch.checked_add(1).ok_or_else(|| anyhow!("époque épuisée"))?;
        let nick = self.owner_member().map(|m| m.nick.clone()).unwrap_or_else(|| "propriétaire".into());
        Self::build(owner, self.id, epoch, &self.name, &nick, members)
    }

    fn build(owner: &Identity, id: GroupId, epoch: u64, name: &str, owner_nick: &str, members: Vec<Member>) -> Result<Self> {
        let mut all = vec![Member { nick: owner_nick.to_string(), bundle: owner.public.clone() }];
        all.extend(members.into_iter().filter(|m| !m.bundle.same_person(&owner.public)));
        let mut r = Roster {
            id,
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
        v.extend_from_slice(&self.id);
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
        let id: GroupId = take(16)?.try_into()?;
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
        let r = Roster { id, epoch, name, owner, members, sig };
        r.validate()?;
        let ed = VerifyingKey::from_bytes(r.owner[32..].try_into()?).map_err(|_| err())?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn membre(nick: &str, id: &Identity) -> Member {
        Member { nick: nick.into(), bundle: id.public.clone() }
    }

    #[test]
    fn creation_relecture_et_mise_a_jour() {
        let (alice, bob, carole) = (Identity::generate(), Identity::generate(), Identity::generate());
        let r1 = Roster::create(&alice, "alice", "taverne", vec![membre("bob", &bob)]).unwrap();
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
}
