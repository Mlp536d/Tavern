//! Double Ratchet avec en-têtes chiffrés (spécification Signal, section 4,
//! « header encryption »).
//!
//! Deux cliquets imbriqués :
//! - le cliquet **symétrique** : chaque message fait avancer une chaîne
//!   (`KDF_CK`) et reçoit sa propre clé, effacée après usage. Voler l'état
//!   actuel ne permet pas de remonter aux messages passés (forward secrecy) ;
//! - le cliquet **Diffie-Hellman** : à chaque changement de sens de la
//!   conversation, une nouvelle paire X25519 est tirée et mélangée à la clé
//!   racine (`KDF_RK`). Un attaquant qui a volé l'état perd la main dès
//!   l'échange suivant (« guérison » après compromission).
//!
//! Pourquoi chiffrer les en-têtes ? L'en-tête contient la clé publique du
//! cliquet et les compteurs : en clair, il permettrait de relier entre eux
//! tous les messages d'une conversation. Chiffré, il ressemble à de l'aléa,
//! et le destinataire le reconnaît en essayant ses clés d'en-tête
//! (« déchiffrement à l'essai », comme pour les enveloppes).
//!
//! Ce module ne chiffre pas le contenu : il fournit l'en-tête chiffré et une
//! clé de message unique, que `envelope` utilise pour ses blocs.
//!
//! La partie post-quantique est dans la poignée de main (clé racine initiale
//! issue d'un échange hybride X25519 + ML-KEM) : le cliquet lui-même est en
//! X25519 seul. Les messages restent protégés contre « stocker maintenant,
//! déchiffrer plus tard » ; seule la guérison n'est pas post-quantique.

use crate::crypto;
use anyhow::{Result, anyhow, bail};
use hkdf::Hkdf;
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// Nombre maximal de messages manquants qu'on accepte de sauter dans une
/// chaîne. Sans limite, un en-tête annonçant n = 4 milliards ferait calculer
/// (et stocker) 4 milliards de clés.
pub const MAX_SKIP: u32 = 1000;
/// Nombre maximal de clés sautées conservées, toutes chaînes confondues.
/// Au-delà, les plus anciennes sont oubliées (leurs messages seront illisibles).
pub const MAX_SKIPPED_TOTAL: usize = 2000;

/// En-tête en clair : clé publique du cliquet | n° dans la chaîne précédente | n°.
const HEADER_PT_LEN: usize = 32 + 4 + 4;
/// En-tête chiffré : nonce (24) | en-tête (40) | tag Poly1305 (16).
pub const ENC_HEADER_LEN: usize = 24 + HEADER_PT_LEN + 16;

const HEADER_AAD: &[u8] = b"taverne-v2/ratchet-header";
const RK_INFO: &[u8] = b"taverne-v2/ratchet-rk";
const CK_INFO: &[u8] = b"taverne-v2/ratchet-ck";
const STATE_VERSION: u8 = 1;

type Key = [u8; 32];

pub type EncHeader = [u8; ENC_HEADER_LEN];

struct Header {
    dh: [u8; 32],
    pn: u32,
    n: u32,
}

/// Clé d'un message pas encore reçu (arrivé dans le désordre ou perdu).
#[derive(Clone)]
struct Skipped {
    hk: Key,
    n: u32,
    mk: Key,
}

impl Drop for Skipped {
    fn drop(&mut self) {
        self.hk.zeroize();
        self.mk.zeroize();
    }
}

/// État d'une session avec un contact. Les noms suivent la spécification :
/// `dhs`/`dhr` paires du cliquet DH (nous / eux), `rk` clé racine, `cks`/`ckr`
/// chaînes d'envoi et de réception, `hks`/`hkr` clés d'en-tête courantes,
/// `nhks`/`nhkr` clés d'en-tête de la chaîne suivante.
#[derive(Clone)]
pub struct Ratchet {
    dhs: StaticSecret,
    dhr: Option<[u8; 32]>,
    rk: Key,
    cks: Option<Key>,
    ckr: Option<Key>,
    hks: Option<Key>,
    hkr: Option<Key>,
    nhks: Key,
    nhkr: Key,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: Vec<Skipped>,
}

impl Drop for Ratchet {
    fn drop(&mut self) {
        // `dhs` (StaticSecret) s'efface lui-même.
        self.rk.zeroize();
        self.cks.zeroize();
        self.ckr.zeroize();
        self.hks.zeroize();
        self.hkr.zeroize();
        self.nhks.zeroize();
        self.nhkr.zeroize();
    }
}

/// Ce qu'il faut pour écrire un message.
pub struct Sent {
    pub header: EncHeader,
    pub mk: Zeroizing<Key>,
}

/// Message reconnu. `state` est l'état APRÈS réception : l'appelant ne doit
/// le conserver (et l'écrire sur disque) qu'une fois le contenu authentifié
/// avec `mk`. Sinon, un message forgé pourrait faire avancer le cliquet.
pub struct Received {
    pub state: Ratchet,
    pub mk: Zeroizing<Key>,
}

/// Cliquet racine : (clé racine, sortie DH) -> (clé racine, clé de chaîne,
/// clé d'en-tête de la chaîne suivante).
fn kdf_rk(rk: &Key, dh_out: &[u8]) -> (Key, Key, Key) {
    let hk = Hkdf::<Sha256>::new(Some(rk), dh_out);
    let mut out = Zeroizing::new([0u8; 96]);
    hk.expand(RK_INFO, out.as_mut()).expect("96 octets : longueur HKDF valide");
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    let mut c = [0u8; 32];
    a.copy_from_slice(&out[..32]);
    b.copy_from_slice(&out[32..64]);
    c.copy_from_slice(&out[64..]);
    (a, b, c)
}

/// Cliquet symétrique : clé de chaîne -> (clé de chaîne suivante, clé de message).
/// La clé de chaîne fait 32 octets : elle sert directement de PRK à HKDF.
fn kdf_ck(ck: &Key) -> (Zeroizing<Key>, Zeroizing<Key>) {
    let hk = Hkdf::<Sha256>::from_prk(ck).expect("PRK de 32 octets");
    let mut out = Zeroizing::new([0u8; 64]);
    hk.expand(CK_INFO, out.as_mut()).expect("64 octets : longueur HKDF valide");
    let mut next = Zeroizing::new([0u8; 32]);
    let mut mk = Zeroizing::new([0u8; 32]);
    next.copy_from_slice(&out[..32]);
    mk.copy_from_slice(&out[32..]);
    (next, mk)
}

fn dh(ours: &StaticSecret, theirs: &[u8; 32]) -> Result<Zeroizing<Key>> {
    let ss = ours.diffie_hellman(&XPublic::from(*theirs));
    if !ss.was_contributory() {
        bail!("clé de cliquet invalide (point de petit ordre)");
    }
    Ok(Zeroizing::new(ss.to_bytes()))
}

fn encrypt_header(hk: &Key, h: &Header) -> Result<EncHeader> {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let mut pt = [0u8; HEADER_PT_LEN];
    pt[..32].copy_from_slice(&h.dh);
    pt[32..36].copy_from_slice(&h.pn.to_be_bytes());
    pt[36..].copy_from_slice(&h.n.to_be_bytes());
    let ct = crypto::seal(hk, &nonce, HEADER_AAD, &pt)?;
    let mut out = [0u8; ENC_HEADER_LEN];
    out[..24].copy_from_slice(&nonce);
    out[24..].copy_from_slice(&ct);
    Ok(out)
}

/// `None` si l'en-tête n'a pas été chiffré avec `hk`.
fn decrypt_header(hk: &Key, enc: &EncHeader) -> Option<Header> {
    let nonce: [u8; 24] = enc.get(..24)?.try_into().ok()?;
    let pt = crypto::open(hk, &nonce, HEADER_AAD, enc.get(24..)?).ok()?;
    Some(Header {
        dh: pt.get(..32)?.try_into().ok()?,
        pn: u32::from_be_bytes(pt.get(32..36)?.try_into().ok()?),
        n: u32::from_be_bytes(pt.get(36..40)?.try_into().ok()?),
    })
}

impl Ratchet {
    /// Côté de celui qui écrit en premier. `sk` vient de la poignée de main ;
    /// `their_ratchet` est la clé publique de la prekey du destinataire.
    /// `hk` : clé d'en-tête de l'initiateur ; `nhk` : celle de la première
    /// chaîne du répondant. Les deux sont partagées, issues de la poignée de main.
    pub fn init_initiator(sk: &Key, their_ratchet: [u8; 32], hk: Key, nhk: Key) -> Result<Self> {
        let dhs = StaticSecret::random_from_rng(OsRng);
        let out = dh(&dhs, &their_ratchet)?;
        let (rk, cks, nhks) = kdf_rk(sk, out.as_ref());
        Ok(Ratchet {
            dhs,
            dhr: Some(their_ratchet),
            rk,
            cks: Some(cks),
            ckr: None,
            hks: Some(hk),
            hkr: None,
            nhks,
            nhkr: nhk,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: Vec::new(),
        })
    }

    /// Côté de celui qui reçoit le premier message. `our_ratchet` est la
    /// partie privée de sa prekey. Il ne peut pas écrire avant d'avoir reçu.
    pub fn init_responder(sk: &Key, our_ratchet: StaticSecret, hk: Key, nhk: Key) -> Self {
        Ratchet {
            dhs: our_ratchet,
            dhr: None,
            rk: *sk,
            cks: None,
            ckr: None,
            hks: None,
            hkr: None,
            nhks: nhk,
            nhkr: hk,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: Vec::new(),
        }
    }

    /// Prépare l'envoi d'un message : en-tête chiffré + clé unique.
    /// L'état doit être sauvegardé AVANT de déposer l'enveloppe : sinon, après
    /// un plantage, la même clé de message resservirait.
    pub fn send(&mut self) -> Result<Sent> {
        let (Some(cks), Some(hks)) = (&self.cks, &self.hks) else {
            bail!("session pas encore établie : il faut d'abord recevoir un message de ce contact");
        };
        let ns = self.ns;
        let next_ns = ns.checked_add(1).ok_or_else(|| anyhow!("compteur de messages épuisé"))?;
        let (next, mk) = kdf_ck(cks);
        let h = Header { dh: XPublic::from(&self.dhs).to_bytes(), pn: self.pn, n: ns };
        let header = encrypt_header(hks, &h)?;
        self.cks = Some(*next);
        self.ns = next_ns;
        Ok(Sent { header, mk })
    }

    /// Essaie de reconnaître un en-tête. `Ok(None)` : pas pour cette session.
    /// `Err` : en-tête de cette session mais message refusé (rejeu, trop de
    /// messages manquants...). `self` n'est jamais modifié : voir `Received`.
    pub fn receive(&self, enc: &EncHeader) -> Result<Option<Received>> {
        let mut st = self.clone();

        // 1. Message attendu depuis longtemps : sa clé a été mise de côté.
        let mut tried: Vec<&Key> = Vec::new();
        for s in &self.skipped {
            if tried.contains(&&s.hk) {
                continue;
            }
            tried.push(&s.hk);
            if let Some(h) = decrypt_header(&s.hk, enc)
                && let Some(i) = st.skipped.iter().position(|k| k.hk == s.hk && k.n == h.n)
            {
                let k = st.skipped.remove(i);
                return Ok(Some(Received { state: st, mk: Zeroizing::new(k.mk) }));
            }
        }

        // 2. Chaîne de réception courante, ou nouvelle chaîne (le contact a
        //    tourné son cliquet DH).
        let (h, new_chain) = if let Some(h) = st.hkr.as_ref().and_then(|k| decrypt_header(k, enc)) {
            (h, false)
        } else if let Some(h) = decrypt_header(&st.nhkr, enc) {
            (h, true)
        } else {
            return Ok(None);
        };

        if new_chain {
            // Les messages restants de l'ancienne chaîne sont mis de côté.
            st.skip_message_keys(h.pn)?;
            st.dh_ratchet(&h)?;
        } else {
            if st.dhr != Some(h.dh) {
                bail!("en-tête incohérent");
            }
            if h.n < st.nr {
                bail!("message déjà relevé (rejeu)");
            }
        }
        st.skip_message_keys(h.n)?;
        let ckr = st.ckr.as_ref().ok_or_else(|| anyhow!("chaîne de réception absente"))?;
        let (next, mk) = kdf_ck(ckr);
        st.ckr = Some(*next);
        st.nr = h.n.checked_add(1).ok_or_else(|| anyhow!("compteur de messages épuisé"))?;
        Ok(Some(Received { state: st, mk }))
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<()> {
        if until > self.nr.saturating_add(MAX_SKIP) {
            bail!("trop de messages manquants (plus de {MAX_SKIP})");
        }
        if let (Some(hkr), Some(ckr)) = (self.hkr, self.ckr.as_mut()) {
            while self.nr < until {
                let (next, mk) = kdf_ck(ckr);
                *ckr = *next;
                self.skipped.push(Skipped { hk: hkr, n: self.nr, mk: *mk });
                self.nr += 1;
            }
        }
        if self.skipped.len() > MAX_SKIPPED_TOTAL {
            let excess = self.skipped.len() - MAX_SKIPPED_TOTAL;
            self.skipped.drain(..excess);
        }
        Ok(())
    }

    fn dh_ratchet(&mut self, h: &Header) -> Result<()> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.hks = Some(self.nhks);
        self.hkr = Some(self.nhkr);
        self.dhr = Some(h.dh);
        let out = dh(&self.dhs, &h.dh)?;
        let (rk, ckr, nhkr) = kdf_rk(&self.rk, out.as_ref());
        self.rk = rk;
        self.ckr = Some(ckr);
        self.nhkr = nhkr;
        // Nouvelle paire : l'ancienne partie privée disparaît ici.
        self.dhs = StaticSecret::random_from_rng(OsRng);
        let out = dh(&self.dhs, &h.dh)?;
        let (rk, cks, nhks) = kdf_rk(&self.rk, out.as_ref());
        self.rk = rk;
        self.cks = Some(cks);
        self.nhks = nhks;
        Ok(())
    }

    /// Sérialisation (à chiffrer avant d'écrire sur disque).
    ///
    /// ```text
    /// version | dhs | dhr? | rk | cks? | ckr? | hks? | hkr? | nhks | nhkr
    ///         | ns | nr | pn | nombre de clés sautées | (hk | n | mk)*
    /// ```
    /// `x?` : 1 octet de présence puis 32 octets (des zéros si absent).
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(1 + 32 * 4 + 33 * 5 + 16 + self.skipped.len() * 68));
        let opt = |v: &mut Vec<u8>, k: &Option<Key>| {
            v.push(k.is_some() as u8);
            v.extend_from_slice(k.as_ref().unwrap_or(&[0u8; 32]));
        };
        v.push(STATE_VERSION);
        v.extend_from_slice(self.dhs.as_bytes());
        opt(&mut v, &self.dhr);
        v.extend_from_slice(&self.rk);
        opt(&mut v, &self.cks);
        opt(&mut v, &self.ckr);
        opt(&mut v, &self.hks);
        opt(&mut v, &self.hkr);
        v.extend_from_slice(&self.nhks);
        v.extend_from_slice(&self.nhkr);
        for n in [self.ns, self.nr, self.pn, self.skipped.len() as u32] {
            v.extend_from_slice(&n.to_be_bytes());
        }
        for s in &self.skipped {
            v.extend_from_slice(&s.hk);
            v.extend_from_slice(&s.n.to_be_bytes());
            v.extend_from_slice(&s.mk);
        }
        v
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut r = Reader { b, p: 0 };
        if r.take(1)?[0] != STATE_VERSION {
            bail!("état de session : version inconnue");
        }
        let dhs = StaticSecret::from(r.key()?);
        let dhr = r.opt()?;
        let rk = r.key()?;
        let cks = r.opt()?;
        let ckr = r.opt()?;
        let hks = r.opt()?;
        let hkr = r.opt()?;
        let nhks = r.key()?;
        let nhkr = r.key()?;
        let (ns, nr, pn) = (r.u32()?, r.u32()?, r.u32()?);
        let count = r.u32()? as usize;
        if count > MAX_SKIPPED_TOTAL {
            bail!("état de session corrompu");
        }
        let mut skipped = Vec::with_capacity(count);
        for _ in 0..count {
            skipped.push(Skipped { hk: r.key()?, n: r.u32()?, mk: r.key()? });
        }
        if r.p != b.len() {
            bail!("état de session corrompu");
        }
        Ok(Ratchet { dhs, dhr, rk, cks, ckr, hks, hkr, nhks, nhkr, ns, nr, pn, skipped })
    }
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        let end = self.p.checked_add(n).ok_or_else(|| anyhow!("état de session corrompu"))?;
        let r = self.b.get(self.p..end).ok_or_else(|| anyhow!("état de session corrompu"))?;
        self.p = end;
        Ok(r)
    }
    fn key(&mut self) -> Result<Key> {
        Ok(self.take(32)?.try_into()?)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into()?))
    }
    fn opt(&mut self) -> Result<Option<Key>> {
        let present = self.take(1)?[0];
        let k = self.key()?;
        match present {
            0 => Ok(None),
            1 => Ok(Some(k)),
            _ => bail!("état de session corrompu"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rnd() -> Key {
        let mut k = [0u8; 32];
        OsRng.fill_bytes(&mut k);
        k
    }

    /// Alice (initiatrice) et Bob (répondant), comme après une poignée de main.
    fn paire() -> (Ratchet, Ratchet) {
        let (sk, hk, nhk) = (rnd(), rnd(), rnd());
        let prekey = StaticSecret::random_from_rng(OsRng);
        let alice = Ratchet::init_initiator(&sk, XPublic::from(&prekey).to_bytes(), hk, nhk).unwrap();
        let bob = Ratchet::init_responder(&sk, prekey, hk, nhk);
        (alice, bob)
    }

    /// Un message de test : en-tête + contenu chiffré avec la clé de message.
    struct Msg {
        header: EncHeader,
        body: Vec<u8>,
    }

    fn envoyer(r: &mut Ratchet, texte: &str) -> Msg {
        let s = r.send().unwrap();
        let body = crypto::seal(&s.mk, &[0u8; 24], &s.header, texte.as_bytes()).unwrap();
        Msg { header: s.header, body }
    }

    /// Comme le fera `envelope` : l'état n'est conservé que si le contenu s'ouvre.
    fn recevoir(r: &mut Ratchet, m: &Msg) -> Result<Option<String>> {
        let Some(rec) = r.receive(&m.header)? else { return Ok(None) };
        let pt = crypto::open(&rec.mk, &[0u8; 24], &m.header, &m.body)?;
        *r = rec.state;
        Ok(Some(String::from_utf8(pt.to_vec()).unwrap()))
    }

    fn lu(r: &mut Ratchet, m: &Msg) -> String {
        recevoir(r, m).unwrap().expect("message non reconnu")
    }

    #[test]
    fn conversation_aller_retour() {
        let (mut a, mut b) = paire();
        for tour in 0..5 {
            let m1 = envoyer(&mut a, &format!("a{tour}-1"));
            let m2 = envoyer(&mut a, &format!("a{tour}-2"));
            assert_eq!(lu(&mut b, &m1), format!("a{tour}-1"));
            assert_eq!(lu(&mut b, &m2), format!("a{tour}-2"));
            let r = envoyer(&mut b, &format!("b{tour}"));
            assert_eq!(lu(&mut a, &r), format!("b{tour}"));
        }
    }

    #[test]
    fn le_repondant_ne_peut_pas_ecrire_en_premier() {
        let (_, mut b) = paire();
        assert!(b.send().is_err());
    }

    #[test]
    fn desordre_dans_une_chaine() {
        let (mut a, mut b) = paire();
        let m: Vec<Msg> = (0..5).map(|i| envoyer(&mut a, &format!("m{i}"))).collect();
        for i in [3, 0, 4, 1, 2] {
            assert_eq!(lu(&mut b, &m[i]), format!("m{i}"));
        }
        assert!(b.skipped.is_empty());
    }

    #[test]
    fn message_en_retard_apres_un_tour_de_cliquet() {
        let (mut a, mut b) = paire();
        let a0 = envoyer(&mut a, "a0");
        let a1 = envoyer(&mut a, "a1");
        assert_eq!(lu(&mut b, &a1), "a1");
        let b0 = envoyer(&mut b, "b0");
        assert_eq!(lu(&mut a, &b0), "b0");
        let a2 = envoyer(&mut a, "a2");
        assert_eq!(lu(&mut b, &a2), "a2");
        // a0 arrive enfin : sa clé a été mise de côté.
        assert_eq!(lu(&mut b, &a0), "a0");
    }

    #[test]
    fn premier_message_perdu_nouvelle_chaine() {
        // La chaîne précédente est sautée grâce au champ `pn`.
        let (mut a, mut b) = paire();
        let a0 = envoyer(&mut a, "a0");
        assert_eq!(lu(&mut b, &a0), "a0");
        let b0 = envoyer(&mut b, "b0");
        let b1 = envoyer(&mut b, "b1");
        assert_eq!(lu(&mut a, &b1), "b1");
        let a1 = envoyer(&mut a, "a1");
        assert_eq!(lu(&mut b, &a1), "a1");
        let b2 = envoyer(&mut b, "b2");
        assert_eq!(lu(&mut a, &b2), "b2");
        assert_eq!(lu(&mut a, &b0), "b0");
    }

    #[test]
    fn rejeu_refuse() {
        let (mut a, mut b) = paire();
        let m0 = envoyer(&mut a, "m0");
        let m1 = envoyer(&mut a, "m1");
        let m2 = envoyer(&mut a, "m2");
        lu(&mut b, &m0);
        lu(&mut b, &m2);
        lu(&mut b, &m1); // depuis les clés sautées
        for m in [&m0, &m1, &m2] {
            assert!(!matches!(recevoir(&mut b, m), Ok(Some(_))), "rejeu accepté");
        }
        // Et après un tour de cliquet, l'ancienne chaîne ne revient pas.
        let r = envoyer(&mut b, "r");
        lu(&mut a, &r);
        let n = envoyer(&mut a, "n");
        lu(&mut b, &n);
        assert!(!matches!(recevoir(&mut b, &m0), Ok(Some(_))));
    }

    #[test]
    fn trop_de_messages_manquants() {
        let (mut a, mut b) = paire();
        let premier = envoyer(&mut a, "0");
        let mut dernier = None;
        for i in 1..=MAX_SKIP + 1 {
            dernier = Some(envoyer(&mut a, &i.to_string()));
        }
        assert!(recevoir(&mut b, &dernier.unwrap()).is_err());
        // L'état de Bob n'a pas bougé : il lit encore le premier message.
        assert_eq!(lu(&mut b, &premier), "0");
    }

    #[test]
    fn juste_assez_de_messages_manquants() {
        let (mut a, mut b) = paire();
        let mut dernier = envoyer(&mut a, "0");
        for i in 1..=MAX_SKIP {
            dernier = envoyer(&mut a, &i.to_string());
        }
        assert_eq!(lu(&mut b, &dernier), MAX_SKIP.to_string());
        assert_eq!(b.skipped.len(), MAX_SKIP as usize);
    }

    #[test]
    fn limite_totale_des_cles_sautees() {
        let (mut a, mut b) = paire();
        // Trois chaînes de A dont on ne lit que le dernier message.
        let mut premier = None;
        for tour in 0..3 {
            let mut last = envoyer(&mut a, "x");
            if tour == 0 {
                premier = Some(last);
                last = envoyer(&mut a, "x");
            }
            for _ in 0..MAX_SKIP - 1 {
                last = envoyer(&mut a, "x");
            }
            lu(&mut b, &last);
            let r = envoyer(&mut b, "r");
            lu(&mut a, &r);
        }
        assert_eq!(b.skipped.len(), MAX_SKIPPED_TOTAL);
        // Le plus ancien a été oublié.
        assert!(!matches!(recevoir(&mut b, &premier.unwrap()), Ok(Some(_))));
    }

    #[test]
    fn pas_pour_cette_session() {
        let (mut a, _) = paire();
        let (_, mut autre) = paire();
        let m = envoyer(&mut a, "secret");
        assert!(recevoir(&mut autre, &m).unwrap().is_none());
    }

    #[test]
    fn contenu_altere_ne_fait_pas_avancer_l_etat() {
        let (mut a, mut b) = paire();
        let mut m = envoyer(&mut a, "m0");
        m.body[0] ^= 1;
        assert!(recevoir(&mut b, &m).is_err());
        assert!(b.hkr.is_none(), "l'état a avancé sur un message refusé");
        let m1 = envoyer(&mut a, "m1");
        assert_eq!(lu(&mut b, &m1), "m1");
    }

    #[test]
    fn en_tete_altere_ignore() {
        let (mut a, mut b) = paire();
        let mut m = envoyer(&mut a, "m");
        for i in [0, 30, ENC_HEADER_LEN - 1] {
            let mut h = m.header;
            h[i] ^= 0x80;
            std::mem::swap(&mut m.header, &mut h);
            assert!(recevoir(&mut b, &m).unwrap().is_none());
            std::mem::swap(&mut m.header, &mut h);
        }
        assert_eq!(lu(&mut b, &m), "m");
    }

    #[test]
    fn serialisation_en_cours_de_conversation() {
        let (mut a, mut b) = paire();
        let m: Vec<Msg> = (0..4).map(|i| envoyer(&mut a, &format!("m{i}"))).collect();
        lu(&mut b, &m[3]);
        let mut b2 = Ratchet::from_bytes(&b.to_bytes()).unwrap();
        assert_eq!(b2.to_bytes(), b.to_bytes());
        assert_eq!(lu(&mut b2, &m[1]), "m1");
        let r = envoyer(&mut b2, "r");
        let mut a2 = Ratchet::from_bytes(&a.to_bytes()).unwrap();
        assert_eq!(lu(&mut a2, &r), "r");
    }

    #[test]
    fn etat_corrompu_sans_panique() {
        use rand::{Rng, SeedableRng, rngs::StdRng};
        let (mut a, mut b) = paire();
        let m: Vec<Msg> = (0..3).map(|i| envoyer(&mut a, &format!("m{i}"))).collect();
        lu(&mut b, &m[2]);
        let base = b.to_bytes().to_vec();
        let mut rng = StdRng::seed_from_u64(3);
        for _ in 0..20_000 {
            let mut v = base.clone();
            match rng.gen_range(0..3) {
                0 => {
                    let i = rng.gen_range(0..v.len());
                    v[i] = rng.r#gen();
                }
                1 => v.truncate(rng.gen_range(0..v.len())),
                _ => v.push(rng.r#gen()),
            }
            let _ = Ratchet::from_bytes(&v);
        }
    }
}
