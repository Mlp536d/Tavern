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
//! Chaque pas du cliquet DH est aussi **post-quantique** : l'en-tête porte
//! une clé publique ML-KEM-768 neuve et un chiffré ML-KEM encapsulé vers la
//! dernière clé reçue de l'autre. La clé racine avance avec les deux secrets :
//!
//! ```text
//! rk, ck, nhk = KDF_RK(rk, DH(nous, eux) || ML-KEM)
//! ```
//!
//! Qui casserait X25519 (ordinateur quantique) après avoir volé l'état d'une
//! session la perd quand même au pas suivant : il lui manque le secret
//! encapsulé vers une clé ML-KEM dont il n'a pas la partie privée.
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
//! **Authentification post-quantique.** Le premier pas, dans chaque sens,
//! encapsule vers la clé ML-KEM *à long terme* de l'autre (couverte par son
//! empreinte), au lieu d'une clé neuve :
//!
//! - l'initiateur encapsule vers celle du répondant : dès le premier message,
//!   seul le vrai répondant peut suivre la session ;
//! - l'initiateur annonce la sienne dans ses premiers en-têtes ; le répondant
//!   vérifie que c'est bien celle de son contact, et y encapsule son premier
//!   pas : seul le vrai initiateur peut lire la réponse et continuer.
//!
//! Le répondant ne tient donc l'initiateur pour authentifié (au sens
//! post-quantique) qu'au second pas : quand arrive une chaîne calculée après
//! sa réponse. La session est alors **confirmée**, rétroactivement : celui qui
//! l'a ouverte est celui qui détient la clé à long terme. Avant, l'ouverture
//! ne repose que sur X25519 (voir `handshake`). Pour que la confirmation
//! vienne sans attendre que chacun écrive, le client envoie un message de
//! contrôle quand la session le demande (voir [`Ratchet::relance`]).

use crate::crypto::{self, Dk, EK_LEN, Ek, KEM_CT_LEN};
use anyhow::{Result, anyhow, bail};
use hkdf::Hkdf;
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
/// Les clés sautées ne survivent qu'aux 5 dernières chaînes de réception
/// (la courante et les 4 précédentes), comme dans libsignal : un message
/// perdu ne garde pas sa clé indéfiniment dans l'état (spécification du
/// Double Ratchet, § 8.4).
pub const MAX_RECEIVER_CHAINS: u32 = 5;

/// En-tête en clair : clé publique X25519 du cliquet | clé publique ML-KEM
/// | chiffré ML-KEM | n° dans la chaîne précédente | n°.
const HEADER_PT_LEN: usize = 32 + EK_LEN + KEM_CT_LEN + 4 + 4;
/// En-tête chiffré : nonce (24) | en-tête (2312) | tag Poly1305 (16).
pub const ENC_HEADER_LEN: usize = 24 + HEADER_PT_LEN + 16;

const HEADER_AAD: &[u8] = b"taverne-v2/ratchet-header";
const RK_INFO: &[u8] = b"taverne-v2/ratchet-rk";
const CK_INFO: &[u8] = b"taverne-v2/ratchet-ck";
const STATE_VERSION: u8 = 5;

type Key = [u8; 32];

pub type EncHeader = [u8; ENC_HEADER_LEN];

/// Un en-tête : clés publiques et chiffré, répétés dans chaque message d'une
/// chaîne (le premier peut se perdre), puis les compteurs.
struct Header {
    dh: [u8; 32],
    kem_ek: [u8; EK_LEN],
    kem_ct: [u8; KEM_CT_LEN],
    pn: u32,
    n: u32,
}

/// Clé d'un message pas encore reçu (arrivé dans le désordre ou perdu).
#[derive(Clone)]
struct Skipped {
    hk: Key,
    n: u32,
    mk: Key,
    /// Pas du cliquet où la chaîne de ce message était la chaîne de réception.
    pas: u32,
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
/// `nhks`/`nhkr` clés d'en-tête de la chaîne suivante. Côté post-quantique :
/// `kem`, notre clé ML-KEM du moment (sa partie publique part dans nos
/// en-têtes), et `kem_ct`, le chiffré de notre chaîne d'envoi.
#[derive(Clone)]
pub struct Ratchet {
    dhs: StaticSecret,
    /// S'efface elle-même (option `zeroize` de `ml-kem`). Pour l'initiateur,
    /// c'est d'abord sa clé à long terme, jusqu'à son premier pas.
    kem: Dk,
    kem_ct: Option<[u8; KEM_CT_LEN]>,
    /// Avons-nous ouvert la session ?
    initiateur: bool,
    /// Nombre de pas du cliquet DH faits (de chaînes du contact reçues).
    pas: u32,
    /// Répondant, avant son premier pas : la clé ML-KEM à long terme que
    /// l'initiateur doit annoncer.
    attendu: Option<[u8; EK_LEN]>,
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

/// Cliquet racine : (clé racine, sortie DH, secret ML-KEM) -> (clé racine,
/// clé de chaîne, clé d'en-tête de la chaîne suivante). Il faut connaître les
/// deux secrets pour suivre la clé racine.
fn kdf_rk(rk: &Key, dh_out: &[u8; 32], kem_ss: &[u8; 32]) -> (Key, Key, Key) {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(dh_out);
    ikm[32..].copy_from_slice(kem_ss);
    let hk = Hkdf::<Sha256>::new(Some(rk), ikm.as_ref());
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
    let hk = Hkdf::<Sha256>::from_prk(ck).expect("32-byte PRK");
    let mut out = Zeroizing::new([0u8; 64]);
    hk.expand(CK_INFO, out.as_mut()).expect("64 octets : longueur HKDF valide");
    let mut next = Zeroizing::new([0u8; 32]);
    let mut mk = Zeroizing::new([0u8; 32]);
    next.copy_from_slice(&out[..32]);
    mk.copy_from_slice(&out[32..]);
    (next, mk)
}

/// Nouvelle clé ML-KEM pour notre prochaine chaîne d'envoi.
fn kem_neuve() -> Dk {
    crypto::kem_generate()
}

/// Partie publique de notre clé ML-KEM, telle qu'elle part dans l'en-tête.
fn kem_publique(dk: &Dk) -> [u8; EK_LEN] {
    crypto::ek_bytes(dk.encapsulation_key())
}

const EK_AT: usize = 32;
const CT_AT: usize = EK_AT + EK_LEN;
const PN_AT: usize = CT_AT + KEM_CT_LEN;
const N_AT: usize = PN_AT + 4;

fn encrypt_header(hk: &Key, h: &Header) -> Result<EncHeader> {
    let mut pt = [0u8; HEADER_PT_LEN];
    pt[..EK_AT].copy_from_slice(&h.dh);
    pt[EK_AT..CT_AT].copy_from_slice(&h.kem_ek);
    pt[CT_AT..PN_AT].copy_from_slice(&h.kem_ct);
    pt[PN_AT..N_AT].copy_from_slice(&h.pn.to_be_bytes());
    pt[N_AT..].copy_from_slice(&h.n.to_be_bytes());
    sceller_en_tete(hk, &pt)
}

fn sceller_en_tete(hk: &Key, pt: &[u8; HEADER_PT_LEN]) -> Result<EncHeader> {
    let mut nonce = [0u8; 24];
    crate::crypto::alea(&mut nonce);
    let ct = crypto::seal(hk, &nonce, HEADER_AAD, pt)?;
    let mut out = [0u8; ENC_HEADER_LEN];
    out[..24].copy_from_slice(&nonce);
    out[24..].copy_from_slice(&ct);
    Ok(out)
}

/// `None` si l'en-tête n'a pas été chiffré avec `hk`.
fn decrypt_header(hk: &Key, enc: &EncHeader) -> Option<Header> {
    let nonce: [u8; 24] = enc.get(..24)?.try_into().ok()?;
    let pt = crypto::open(hk, &nonce, HEADER_AAD, enc.get(24..)?).ok()?;
    if pt.len() != HEADER_PT_LEN {
        return None;
    }
    Some(Header {
        dh: pt.get(..EK_AT)?.try_into().ok()?,
        kem_ek: pt.get(EK_AT..CT_AT)?.try_into().ok()?,
        kem_ct: pt.get(CT_AT..PN_AT)?.try_into().ok()?,
        pn: u32::from_be_bytes(pt.get(PN_AT..N_AT)?.try_into().ok()?),
        n: u32::from_be_bytes(pt.get(N_AT..)?.try_into().ok()?),
    })
}

impl Ratchet {
    /// Côté de celui qui écrit en premier. `sk` vient de la poignée de main ;
    /// `their_ratchet` est la clé X25519 de la prekey du destinataire,
    /// `their_kem` sa clé ML-KEM à long terme ; `our_kem`, notre clé ML-KEM à
    /// long terme. `hk` : clé d'en-tête de l'initiateur ; `nhk` : celle de la
    /// première chaîne du répondant. Les deux sont partagées, issues de la
    /// poignée de main.
    pub fn init_initiator(sk: &Key, their_ratchet: [u8; 32], their_kem: &Ek, our_kem: Dk, hk: Key, nhk: Key) -> Result<Self> {
        let dhs = StaticSecret::random();
        let out = crypto::x25519(&dhs, &their_ratchet)?;
        let (kem_ct, ss) = crypto::kem_encapsulate(their_kem)?;
        let (rk, cks, nhks) = kdf_rk(sk, &out, &ss);
        Ok(Ratchet {
            dhs,
            kem: our_kem,
            kem_ct: Some(kem_ct),
            initiateur: true,
            pas: 0,
            attendu: None,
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
    /// partie privée X25519 de sa prekey, `our_kem` sa clé ML-KEM à long
    /// terme ; `their_kem`, la clé ML-KEM à long terme de l'initiateur
    /// présumé. Il ne peut pas écrire avant d'avoir reçu.
    pub fn init_responder(sk: &Key, our_ratchet: StaticSecret, our_kem: Dk, their_kem: [u8; EK_LEN], hk: Key, nhk: Key) -> Self {
        Ratchet {
            dhs: our_ratchet,
            kem: our_kem,
            kem_ct: None,
            initiateur: false,
            pas: 0,
            attendu: Some(their_kem),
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

    /// L'autre est-il authentifié au sens post-quantique ? Toujours pour
    /// l'initiateur (seul le vrai répondant peut lire et répondre) ; pour le
    /// répondant, à partir du second pas (voir l'en-tête du module).
    pub fn confirmee(&self) -> bool {
        self.initiateur || self.pas >= 2
    }

    /// Avons-nous ouvert la session ?
    pub fn initiateur(&self) -> bool {
        self.initiateur
    }

    /// Faut-il écrire pour que l'autre puisse confirmer la session ? Au
    /// premier pas, tant que rien n'est parti sur la nouvelle chaîne : le
    /// répondant doit répondre, puis l'initiateur réécrire. Deux messages au
    /// plus par session, et aucun quand chacun écrit de lui-même.
    pub fn relance(&self) -> bool {
        self.pas == 1 && self.ns == 0
    }

    /// Prépare l'envoi d'un message : en-tête chiffré + clé unique.
    /// L'état doit être sauvegardé AVANT de déposer l'enveloppe : sinon, après
    /// un plantage, la même clé de message resservirait.
    pub fn send(&mut self) -> Result<Sent> {
        let (Some(cks), Some(hks), Some(kem_ct)) = (&self.cks, &self.hks, &self.kem_ct) else {
            bail!("session not established yet: a message from this contact must be received first");
        };
        let ns = self.ns;
        let next_ns = ns.checked_add(1).ok_or_else(|| anyhow!("message counter exhausted"))?;
        let (next, mk) = kdf_ck(cks);
        let h = Header { dh: XPublic::from(&self.dhs).to_bytes(), kem_ek: kem_publique(&self.kem), kem_ct: *kem_ct, pn: self.pn, n: ns };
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
                bail!("inconsistent header");
            }
            if h.n < st.nr {
                bail!("message already fetched (replay)");
            }
        }
        st.skip_message_keys(h.n)?;
        let ckr = st.ckr.as_ref().ok_or_else(|| anyhow!("receiving chain missing"))?;
        let (next, mk) = kdf_ck(ckr);
        st.ckr = Some(*next);
        st.nr = h.n.checked_add(1).ok_or_else(|| anyhow!("message counter exhausted"))?;
        Ok(Some(Received { state: st, mk }))
    }

    fn skip_message_keys(&mut self, until: u32) -> Result<()> {
        if until > self.nr.saturating_add(MAX_SKIP) {
            bail!("too many missing messages (more than {MAX_SKIP})");
        }
        if let (Some(hkr), Some(ckr)) = (self.hkr, self.ckr.as_mut()) {
            while self.nr < until {
                let (next, mk) = kdf_ck(ckr);
                *ckr = *next;
                self.skipped.push(Skipped { hk: hkr, n: self.nr, mk: *mk, pas: self.pas });
                self.nr += 1;
            }
        }
        let pas = self.pas;
        self.skipped.retain(|s| pas.saturating_sub(s.pas) < MAX_RECEIVER_CHAINS);
        if self.skipped.len() > MAX_SKIPPED_TOTAL {
            let excess = self.skipped.len() - MAX_SKIPPED_TOTAL;
            self.skipped.drain(..excess);
        }
        Ok(())
    }

    /// Pas du cliquet DH (et ML-KEM). L'en-tête vient du contact : sa clé
    /// ML-KEM est vérifiée avant tout calcul. Appelée sur une copie de l'état
    /// (voir `receive`) : une erreur ne laisse rien de modifié.
    fn dh_ratchet(&mut self, h: &Header) -> Result<()> {
        // Premier pas du répondant : l'initiateur doit annoncer la clé à long
        // terme de notre contact, la seule vers laquelle on accepte d'encapsuler.
        if let Some(attendu) = self.attendu.take()
            && h.kem_ek != attendu
        {
            bail!("inconsistent header (not the contact's long-term ML-KEM key)");
        }
        let leur_kem = crypto::ek_from_bytes(&h.kem_ek).map_err(|_| anyhow!("inconsistent header (invalid ML-KEM key)"))?;
        self.pas = self.pas.saturating_add(1);
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.hks = Some(self.nhks);
        self.hkr = Some(self.nhkr);
        self.dhr = Some(h.dh);
        // Chaîne de réception : notre clé X25519 et notre clé ML-KEM du
        // moment, vers lesquelles le contact a calculé sa nouvelle chaîne.
        let out = crypto::x25519(&self.dhs, &h.dh)?;
        let ss = crypto::kem_decapsulate(&self.kem, &h.kem_ct)?;
        let (rk, ckr, nhkr) = kdf_rk(&self.rk, &out, &ss);
        self.rk = rk;
        self.ckr = Some(ckr);
        self.nhkr = nhkr;
        // Nouvelles paires : les anciennes parties privées disparaissent ici.
        self.dhs = StaticSecret::random();
        self.kem = kem_neuve();
        let out = crypto::x25519(&self.dhs, &h.dh)?;
        let (kem_ct, ss) = crypto::kem_encapsulate(&leur_kem)?;
        let (rk, cks, nhks) = kdf_rk(&self.rk, &out, &ss);
        self.rk = rk;
        self.cks = Some(cks);
        self.nhks = nhks;
        self.kem_ct = Some(kem_ct);
        Ok(())
    }

    /// Sérialisation (à chiffrer avant d'écrire sur disque).
    ///
    /// ```text
    /// version | dhs | graine kem (64) | kem_ct? (1088) | initiateur | pas
    ///         | attendu (présence, puis 1184 octets s'il y en a un)
    ///         | dhr? | rk | cks? | ckr? | hks? | hkr? | nhks | nhkr | ns | nr | pn
    ///         | nombre de clés sautées | (hk | n | mk | pas)*
    /// ```
    /// `x?` : 1 octet de présence puis la valeur (des zéros si absente).
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(1 + crypto::KEM_SEED_LEN + 1 + KEM_CT_LEN + 32 * 4 + 33 * 5 + 16 + self.skipped.len() * 72));
        let opt = |v: &mut Vec<u8>, k: &Option<Key>| {
            v.push(k.is_some() as u8);
            v.extend_from_slice(k.as_ref().unwrap_or(&[0u8; 32]));
        };
        v.push(STATE_VERSION);
        v.extend_from_slice(self.dhs.as_bytes());
        v.extend_from_slice(crypto::dk_seed(&self.kem).as_ref());
        v.push(self.kem_ct.is_some() as u8);
        v.extend_from_slice(self.kem_ct.as_ref().unwrap_or(&[0u8; KEM_CT_LEN]));
        v.push(self.initiateur as u8);
        v.extend_from_slice(&self.pas.to_be_bytes());
        match &self.attendu {
            Some(a) => {
                v.push(1);
                v.extend_from_slice(a);
            }
            None => v.push(0),
        }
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
            v.extend_from_slice(&s.pas.to_be_bytes());
        }
        v
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut r = Reader { b, p: 0 };
        if r.take(1)?[0] != STATE_VERSION {
            bail!("session state: unknown version");
        }
        let dhs = StaticSecret::from(r.key()?);
        let kem = crypto::dk_from_seed(r.take(crypto::KEM_SEED_LEN)?)?;
        let kem_ct = match r.take(1)?[0] {
            0 => {
                r.take(KEM_CT_LEN)?;
                None
            }
            1 => Some(r.take(KEM_CT_LEN)?.try_into()?),
            _ => bail!("corrupted session state"),
        };
        let initiateur = match r.take(1)?[0] {
            0 => false,
            1 => true,
            _ => bail!("corrupted session state"),
        };
        let pas = r.u32()?;
        let attendu = match r.take(1)?[0] {
            0 => None,
            1 => Some(r.take(EK_LEN)?.try_into()?),
            _ => bail!("corrupted session state"),
        };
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
            bail!("corrupted session state");
        }
        let mut skipped = Vec::with_capacity(count);
        for _ in 0..count {
            skipped.push(Skipped { hk: r.key()?, n: r.u32()?, mk: r.key()?, pas: r.u32()? });
        }
        if r.p != b.len() {
            bail!("corrupted session state");
        }
        Ok(Ratchet { dhs, kem, kem_ct, initiateur, pas, attendu, dhr, rk, cks, ckr, hks, hkr, nhks, nhkr, ns, nr, pn, skipped })
    }
}

/// Pour le fuzzing : l'en-tête en clair d'un contact (derrière l'AEAD, que
/// l'aléa ne franchit jamais) présenté à un vrai cliquet.
#[cfg(any(fuzzing, test))]
pub mod fuzzing {
    use super::*;
    use std::sync::OnceLock;

    /// Bob a lu le premier message d'Alice et lui a répondu ; Alice a lu la
    /// réponse. Avec deux en-têtes en clair valides, pas encore lus par Bob :
    /// le second message de la première chaîne d'Alice, et le premier de sa
    /// chaîne suivante.
    struct Banc {
        bob: Ratchet,
        courante: [u8; HEADER_PT_LEN],
        suivante: [u8; HEADER_PT_LEN],
    }

    fn banc() -> &'static Banc {
        static BANC: OnceLock<Banc> = OnceLock::new();
        BANC.get_or_init(|| {
            let cle = || {
                let mut k = [0u8; 32];
                crate::crypto::alea(&mut k);
                k
            };
            let (sk, hk, nhk) = (cle(), cle(), cle());
            let prekey = StaticSecret::random();
            let (alice_lt, bob_lt) = (kem_neuve(), kem_neuve());
            let (ek_a, ek_b) = (kem_publique(&alice_lt), bob_lt.encapsulation_key().clone());
            let mut alice = Ratchet::init_initiator(&sk, XPublic::from(&prekey).to_bytes(), &ek_b, alice_lt, hk, nhk).expect("initiatrice");
            let mut bob = Ratchet::init_responder(&sk, prekey, bob_lt, ek_a, hk, nhk);
            let clair = |r: &mut Ratchet, hk: &Key| {
                let s = r.send().expect("envoi");
                let h = decrypt_header(hk, &s.header).expect("en-tête");
                (s.header, h)
            };
            let (a0, _) = clair(&mut alice, &hk);
            let (_, h0) = clair(&mut alice, &hk);
            bob = bob.receive(&a0).expect("réception").expect("pour Bob").state;
            let nhkr_alice = alice.nhkr;
            let (b0, _) = clair(&mut bob, &nhkr_alice);
            alice = alice.receive(&b0).expect("réception").expect("pour Alice").state;
            let hks = alice.hks.expect("chaîne d'envoi");
            let (_, h1) = clair(&mut alice, &hks);
            let brut = |h: &Header| {
                let mut pt = [0u8; HEADER_PT_LEN];
                pt[..EK_AT].copy_from_slice(&h.dh);
                pt[EK_AT..CT_AT].copy_from_slice(&h.kem_ek);
                pt[CT_AT..PN_AT].copy_from_slice(&h.kem_ct);
                pt[PN_AT..N_AT].copy_from_slice(&h.pn.to_be_bytes());
                pt[N_AT..].copy_from_slice(&h.n.to_be_bytes());
                pt
            };
            Banc { courante: brut(&h0), suivante: brut(&h1), bob }
        })
    }

    /// Altère par `masque` (OU exclusif, octet par octet ; au-delà de sa
    /// longueur, rien ne change) un en-tête valide de la chaîne courante ou
    /// suivante, le chiffre avec la bonne clé d'en-tête et le présente au
    /// cliquet de Bob. Rend son nouvel état, sérialisé, s'il est accepté.
    pub fn recevoir_en_tete(masque: &[u8], suivante: bool) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let b = banc();
        let (mut pt, hk) = if suivante { (b.suivante, b.bob.nhkr) } else { (b.courante, b.bob.hkr.expect("chaîne de réception")) };
        for (o, m) in pt.iter_mut().zip(masque) {
            *o ^= m;
        }
        let enc = sceller_en_tete(&hk, &pt)?;
        Ok(b.bob.receive(&enc)?.map(|r| r.state.to_bytes()))
    }
}

struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        let end = self.p.checked_add(n).ok_or_else(|| anyhow!("corrupted session state"))?;
        let r = self.b.get(self.p..end).ok_or_else(|| anyhow!("corrupted session state"))?;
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
            _ => bail!("corrupted session state"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rnd() -> Key {
        let mut k = [0u8; 32];
        crate::crypto::alea(&mut k);
        k
    }

    /// Alice (initiatrice) et Bob (répondant), comme après une poignée de main.
    fn paire() -> (Ratchet, Ratchet) {
        let (sk, hk, nhk) = (rnd(), rnd(), rnd());
        let prekey = StaticSecret::random();
        let (alice_lt, bob_lt) = (kem_neuve(), kem_neuve());
        let (ek_a, ek_b) = (kem_publique(&alice_lt), bob_lt.encapsulation_key().clone());
        let alice = Ratchet::init_initiator(&sk, XPublic::from(&prekey).to_bytes(), &ek_b, alice_lt, hk, nhk).unwrap();
        let bob = Ratchet::init_responder(&sk, prekey, bob_lt, ek_a, hk, nhk);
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

    /// Un message perdu garde sa clé pendant 5 chaînes de réception, pas au-delà.
    #[test]
    fn cles_sautees_expirent_apres_cinq_chaines() {
        let (mut a, mut b) = paire();
        let perdu = envoyer(&mut a, "perdu");
        let suivant = envoyer(&mut a, "suivant");
        lu(&mut b, &suivant);
        for tour in 1..=MAX_RECEIVER_CHAINS {
            let r = envoyer(&mut b, "r");
            lu(&mut a, &r);
            let m = envoyer(&mut a, "m");
            lu(&mut b, &m);
            let mut copie = b.clone();
            let lisible = matches!(recevoir(&mut copie, &perdu), Ok(Some(_)));
            assert_eq!(lisible, tour < MAX_RECEIVER_CHAINS, "après {tour} chaîne(s) de plus");
        }
        // L'état sérialisé ne garde pas non plus la clé expirée.
        let relu = Ratchet::from_bytes(&b.to_bytes()).unwrap();
        assert!(relu.skipped.is_empty());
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
    fn cle_ml_kem_neuve_a_chaque_pas() {
        let (mut a, mut b) = paire();
        let (m0, m1) = (envoyer(&mut a, "0"), envoyer(&mut a, "1"));
        let h0 = decrypt_header(&b.nhkr, &m0.header).unwrap();
        let h1 = decrypt_header(&b.nhkr, &m1.header).unwrap();
        // Une même chaîne répète clés publiques et chiffré : son premier
        // message peut se perdre.
        assert!(h0.dh == h1.dh && h0.kem_ek == h1.kem_ek && h0.kem_ct == h1.kem_ct);
        lu(&mut b, &m1);
        lu(&mut b, &m0);
        let r = envoyer(&mut b, "r");
        let hr = decrypt_header(&a.nhkr, &r.header).unwrap();
        assert_eq!(hr.kem_ek, kem_publique(&b.kem), "Bob annonce sa nouvelle clé ML-KEM");
        lu(&mut a, &r);
        let m2 = envoyer(&mut a, "2");
        let h2 = decrypt_header(&b.nhkr, &m2.header).unwrap();
        assert!(h2.kem_ek != h0.kem_ek && h2.kem_ct != h0.kem_ct, "nouvelle clé et nouveau chiffré à chaque pas");
        assert_eq!(lu(&mut b, &m2), "2");
    }

    /// Un voleur de l'état de Bob qui saurait aussi casser X25519 (ordinateur
    /// quantique) perd la session au pas suivant : il lui manque le secret
    /// encapsulé vers la clé ML-KEM d'Alice.
    #[test]
    fn guerison_post_quantique() {
        let (mut a, mut b) = paire();
        lu(&mut b, &envoyer(&mut a, "a0"));
        lu(&mut a, &envoyer(&mut b, "b0"));
        let vole = b.clone();
        let m = envoyer(&mut a, "a1");
        // Avec l'état volé, il suit encore la nouvelle chaîne d'Alice...
        let mut voleur = vole.clone();
        assert_eq!(lu(&mut voleur, &m), "a1");
        lu(&mut b, &m);
        let h = decrypt_header(&vole.nhkr, &m.header).unwrap();
        let dh1 = crypto::x25519(&vole.dhs, &h.dh).unwrap();
        let ss1 = crypto::kem_decapsulate(&vole.kem, &h.kem_ct).unwrap();
        let (rk1, _, _) = kdf_rk(&vole.rk, &dh1, &ss1);
        // ... et, X25519 cassé, connaît la nouvelle clé privée de Bob.
        let dh2 = crypto::x25519(&b.dhs, &h.dh).unwrap();
        // Il ne retrouve pas la nouvelle clé racine de Bob sans le secret ML-KEM...
        assert_ne!(kdf_rk(&rk1, &dh2, &[0u8; 32]).0, b.rk);
        // ... qu'Alice, elle, tire du chiffré avec sa clé privée ML-KEM.
        let r = envoyer(&mut b, "b1");
        let hb = decrypt_header(&a.nhkr, &r.header).unwrap();
        let ss2 = crypto::kem_decapsulate(&a.kem, &hb.kem_ct).unwrap();
        assert_eq!(kdf_rk(&rk1, &dh2, &ss2).0, b.rk);
        assert_eq!(lu(&mut a, &r), "b1");
        // Le voleur, lui, a tiré ses propres clés : la chaîne de Bob lui échappe.
        assert!(recevoir(&mut voleur, &r).unwrap().is_none());
    }

    #[test]
    fn confirmation_apres_un_aller_retour() {
        let (mut a, mut b) = paire();
        assert!(a.confirmee() && !a.relance(), "l'initiatrice tient le répondant pour authentifié");
        lu(&mut b, &envoyer(&mut a, "a0"));
        assert!(!b.confirmee(), "Bob n'a encore que X25519 pour croire que c'est Alice");
        assert!(b.relance(), "Bob doit répondre pour qu'Alice puisse confirmer");
        lu(&mut b, &envoyer(&mut a, "a1"));
        assert!(!b.confirmee(), "toujours la première chaîne d'Alice");
        let r = envoyer(&mut b, "r");
        assert!(!b.relance(), "une réponse suffit");
        lu(&mut a, &r);
        assert!(a.relance(), "Alice doit réécrire après la réponse");
        let a2 = envoyer(&mut a, "a2");
        assert!(!a.relance());
        assert_eq!(lu(&mut b, &a2), "a2");
        assert!(b.confirmee() && !b.relance(), "chaîne calculée après la réponse : confirmée");
        // Plus aucune relance ensuite, dans un sens comme dans l'autre.
        lu(&mut a, &envoyer(&mut b, "r2"));
        assert!(!a.relance() && !b.relance());
    }

    /// Quelqu'un qui casse X25519 (il connaît la poignée de main) et a la clé
    /// publique à long terme d'Alice, pas sa clé privée : Bob accepte ses
    /// messages sans les confirmer, mais il ne lit pas la réponse et ne peut
    /// pas confirmer la session.
    #[test]
    fn usurpation_quantique_sans_suite() {
        let (sk, hk, nhk) = (rnd(), rnd(), rnd());
        let prekey = StaticSecret::random();
        let (alice_lt, bob_lt, faux_lt) = (kem_neuve(), kem_neuve(), kem_neuve());
        let ek_a = kem_publique(&alice_lt);
        let ek_b = bob_lt.encapsulation_key().clone();
        let mut faux = Ratchet::init_initiator(&sk, XPublic::from(&prekey).to_bytes(), &ek_b, faux_lt, hk, nhk).unwrap();
        let mut b = Ratchet::init_responder(&sk, prekey, bob_lt, ek_a, hk, nhk);
        // Avec sa propre clé ML-KEM, il est refusé...
        let m = envoyer(&mut faux, "c'est Alice");
        let Err(e) = b.receive(&m.header) else { panic!("clé à long terme d'un autre acceptée") };
        assert!(e.to_string().contains("long-term"), "{e}");
        // ... alors il recopie dans l'en-tête celle d'Alice, qu'il connaît.
        let mut h = decrypt_header(&hk, &m.header).unwrap();
        h.kem_ek = ek_a;
        let mut faux_msg = Msg { header: encrypt_header(&hk, &h).unwrap(), body: Vec::new() };
        let s = faux.send().unwrap();
        let mut h1 = decrypt_header(&hk, &s.header).unwrap();
        h1.kem_ek = ek_a;
        faux_msg.header = encrypt_header(&hk, &h1).unwrap();
        faux_msg.body = crypto::seal(&s.mk, &[0u8; 24], &faux_msg.header, b"c'est Alice").unwrap();
        assert_eq!(lu(&mut b, &faux_msg), "c'est Alice");
        assert!(!b.confirmee(), "accepté, mais pas confirmé");
        // La réponse de Bob est encapsulée vers la vraie Alice : illisible.
        let r = envoyer(&mut b, "qui es-tu ?");
        assert!(!matches!(recevoir(&mut faux, &r), Ok(Some(_))), "l'usurpateur lit la réponse");
        // Dans sa première chaîne, il peut encore écrire : jamais confirmé.
        let _ = recevoir(&mut b, &envoyer(&mut faux, "encore moi"));
        assert!(!b.confirmee());
        // Pour confirmer, il lui faut une nouvelle chaîne. Même en adoptant
        // l'état qu'il tire de la réponse (sans pouvoir l'authentifier), il
        // calcule une autre clé racine. La clé d'en-tête, issue de la moitié
        // « réception » du pas, lui est connue : Bob reconnaît l'en-tête, mais
        // le contenu est refusé et l'état de Bob n'avance pas.
        let tire = faux.receive(&r.header).unwrap().expect("en-tête de Bob déchiffrable").state;
        let mut faux = tire;
        assert!(recevoir(&mut b, &envoyer(&mut faux, "confirme-moi")).is_err());
        assert!(!b.confirmee());
    }

    #[test]
    fn cle_ml_kem_hors_module_refusee() {
        let (mut a, mut b) = paire();
        let m = envoyer(&mut a, "a0");
        let mut h = decrypt_header(&b.nhkr, &m.header).unwrap();
        // Premier coefficient à 4095, au-delà de q = 3329 (FIPS 203, § 7.2).
        h.kem_ek[0] = 0xff;
        h.kem_ek[1] |= 0x0f;
        let faux = encrypt_header(&b.nhkr, &h).unwrap();
        let Err(e) = b.receive(&faux) else { panic!("clé ML-KEM hors module acceptée") };
        assert!(e.to_string().contains("ML-KEM"), "{e}");
        assert!(b.hkr.is_none(), "l'état a avancé sur un en-tête refusé");
        assert_eq!(lu(&mut b, &m), "a0");
    }

    #[test]
    fn en_tete_hostile_sans_panique() {
        use rand::{RngExt, SeedableRng, rngs::StdRng};
        // Sans altération, les deux en-têtes du banc sont acceptés, et l'état
        // obtenu se relit à l'identique.
        for suivante in [false, true] {
            let e = fuzzing::recevoir_en_tete(&[], suivante).unwrap().expect("en-tête valide");
            assert_eq!(Ratchet::from_bytes(&e).unwrap().to_bytes(), e);
        }
        let mut rng = StdRng::seed_from_u64(5);
        let zones = [0..EK_AT, EK_AT..CT_AT, CT_AT..PN_AT, PN_AT..HEADER_PT_LEN];
        for i in 0..2_000 {
            let mut masque = vec![0u8; HEADER_PT_LEN];
            let zone = zones[i % zones.len()].clone();
            for _ in 0..rng.random_range(1..=4) {
                masque[rng.random_range(zone.clone())] = rng.random_range(1..=255);
            }
            if let Ok(Some(e)) = fuzzing::recevoir_en_tete(&masque, rng.random()) {
                assert_eq!(Ratchet::from_bytes(&e).unwrap().to_bytes(), e);
            }
        }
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
        use rand::{RngExt, SeedableRng, rngs::StdRng};
        let (mut a, mut b) = paire();
        let m: Vec<Msg> = (0..3).map(|i| envoyer(&mut a, &format!("m{i}"))).collect();
        lu(&mut b, &m[2]);
        let base = b.to_bytes().to_vec();
        let mut rng = StdRng::seed_from_u64(3);
        for _ in 0..20_000 {
            let mut v = base.clone();
            match rng.random_range(0..3) {
                0 => {
                    let i = rng.random_range(0..v.len());
                    v[i] = rng.random();
                }
                1 => v.truncate(rng.random_range(0..v.len())),
                _ => v.push(rng.random()),
            }
            let _ = Ratchet::from_bytes(&v);
        }
    }
}
