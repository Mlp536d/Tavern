//! Identité : trois paires de clés à long terme et des prekeys.
//! - X25519 (« IK ») : participe à la poignée de main (voir `handshake`) ;
//! - Ed25519 : signe le bundle, donc la prekey. Les messages, eux, ne sont
//!   pas signés (ils restent niables) ;
//! - ML-KEM-768 : authentification post-quantique. Le premier pas du ratchet,
//!   dans chaque sens, est encapsulé vers cette clé (voir `ratchet`) : seul
//!   son détenteur peut suivre la session, même face à qui casserait X25519
//!   et Ed25519. Elle est couverte par l'empreinte ;
//! - prekey signée hybride (X25519 + ML-KEM-768) : clé à moyen terme sur
//!   laquelle un contact ouvre une session sans que nous soyons en ligne.
//!   Elle est renouvelée régulièrement ; les anciennes sont gardées un temps
//!   (des contacts ont pu recevoir un ancien bundle), puis effacées : c'est
//!   cet effacement qui donne la forward secrecy au premier message.
//!
//! La clé X25519 à long terme sert aussi, par paire de contacts, aux clés de
//! « découverte restreinte » de Tor (voir [`Identity::secret_decouverte`]).
//!
//! La partie privée est stockée chiffrée (Argon2id + XChaCha20-Poly1305).
//! La partie publique (le « bundle ») s'échange hors bande et se vérifie par
//! son empreinte, calculée sur les seules clés à long terme : elle ne change
//! pas quand la prekey tourne.

use crate::crypto::{self, Dk, EK_LEN, Ek, KEM_SEED_LEN};
use anyhow::{Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

pub const BUNDLE_PREFIX: &str = "taverne2:";
const BUNDLE_SIG_CTX: &[u8] = b"taverne-v2/bundle";
const KEYFILE_MAGIC: &[u8; 4] = b"TVK5";
/// Contexte de l'AAD du fichier d'identité, suivi de tout l'en-tête.
const KEYFILE_CTX: &[u8] = b"taverne-v2/fichier-identite";
/// En-tête du fichier : magique | mémoire | passes | voies | sel | nonce.
const KEYFILE_HEADER_LEN: usize = 4 + 4 * 3 + 16 + 24;
/// Contexte de domaine des clés de découverte restreinte (étape 10).
const DECOUVERTE_CTX: &[u8] = b"taverne-v2/decouverte";
/// Clés à long terme : X25519 | Ed25519 | ML-KEM-768.
pub const CORE_LEN: usize = 32 + 32 + EK_LEN;
/// Prekey publique : date de création (u64) | X25519 | ML-KEM.
const PREKEY_PUB_LEN: usize = 8 + 32 + EK_LEN;
/// Bundle binaire (sans base64) : clés à long terme | prekey | signature.
pub const BUNDLE_LEN: usize = CORE_LEN + PREKEY_PUB_LEN + 64;
const PREKEY_SECRET_LEN: usize = 8 + 32 + KEM_SEED_LEN;
/// Secrets à long terme dans le fichier d'identité : X25519 | Ed25519 | graine ML-KEM.
const SECRET_FIXE: usize = 32 + 32 + KEM_SEED_LEN;
/// Au-delà, le fichier d'identité est refusé (on n'en garde jamais autant).
pub const MAX_PREKEYS: usize = 16;

/// Secondes depuis 1970 (horloge locale).
pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub struct Prekey {
    pub created: u64,
    pub x: StaticSecret,
    pub dk: Dk,
}

impl Prekey {
    fn generate(created: u64) -> Self {
        Prekey { created, x: StaticSecret::random(), dk: crypto::kem_generate() }
    }
}

pub struct Identity {
    pub x: StaticSecret,
    pub ed: SigningKey,
    /// Clé ML-KEM à long terme (s'efface elle-même).
    pub kem: Dk,
    /// La plus récente en premier : c'est elle qui figure dans le bundle.
    pub prekeys: Vec<Prekey>,
    pub public: PublicBundle,
}

#[derive(Clone)]
pub struct PublicBundle {
    pub x: [u8; 32],
    pub ed: VerifyingKey,
    /// Clé ML-KEM-768 à long terme.
    pub kem: Ek,
    /// x || ed || kem : ce qui identifie la personne (base de l'empreinte).
    pub core: Vec<u8>,
    pub prekey_created: u64,
    pub prekey_x: [u8; 32],
    pub prekey_ek: Ek,
    pub sig: Signature,
}

fn signed_part(core: &[u8], created: u64, px: &[u8; 32], pek: &Ek) -> Vec<u8> {
    let mut v = Vec::with_capacity(BUNDLE_SIG_CTX.len() + CORE_LEN + PREKEY_PUB_LEN);
    v.extend_from_slice(BUNDLE_SIG_CTX);
    v.extend_from_slice(core);
    v.extend_from_slice(&created.to_be_bytes());
    v.extend_from_slice(px);
    v.extend_from_slice(&crypto::ek_bytes(pek));
    v
}

impl PublicBundle {
    fn build(x: &StaticSecret, signer: &SigningKey, kem: &Dk, pk: &Prekey) -> Self {
        let x = XPublic::from(x).to_bytes();
        let ed = signer.verifying_key();
        let kem = kem.encapsulation_key().clone();
        let core = [x.as_slice(), ed.as_bytes(), &crypto::ek_bytes(&kem)].concat();
        let prekey_x = XPublic::from(&pk.x).to_bytes();
        let prekey_ek = pk.dk.encapsulation_key().clone();
        let sig = signer.sign(&signed_part(&core, pk.created, &prekey_x, &prekey_ek));
        PublicBundle { x, ed, kem, core, prekey_created: pk.created, prekey_x, prekey_ek, sig }
    }

    /// Clé ML-KEM à long terme, telle qu'elle figure dans les en-têtes.
    pub fn kem_bytes(&self) -> [u8; EK_LEN] {
        let mut b = [0u8; EK_LEN];
        b.copy_from_slice(&self.core[64..]);
        b
    }

    pub fn fingerprint(&self) -> String {
        crypto::fingerprint(&self.core)
    }

    /// Même personne (mêmes clés à long terme), quelle que soit la prekey.
    pub fn same_person(&self, other: &PublicBundle) -> bool {
        self.core == other.core
    }

    pub fn export(&self) -> String {
        format!("{BUNDLE_PREFIX}{}", URL_SAFE_NO_PAD.encode(self.to_raw()))
    }

    /// Forme binaire, embarquée par exemple dans une liste de groupe.
    pub fn to_raw(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(BUNDLE_LEN);
        raw.extend_from_slice(&self.core);
        raw.extend_from_slice(&self.prekey_created.to_be_bytes());
        raw.extend_from_slice(&self.prekey_x);
        raw.extend_from_slice(&crypto::ek_bytes(&self.prekey_ek));
        raw.extend_from_slice(&self.sig.to_bytes());
        raw
    }

    pub fn import(s: &str) -> Result<Self> {
        let s = s.trim();
        let b64 = s.strip_prefix(BUNDLE_PREFIX).ok_or_else(|| anyhow!("not a tavern public key"))?;
        let raw = URL_SAFE_NO_PAD.decode(b64).map_err(|_| anyhow!("badly encoded public key"))?;
        Self::from_raw(&raw)
    }

    /// Lit et vérifie un bundle binaire (signature comprise).
    pub fn from_raw(raw: &[u8]) -> Result<Self> {
        if raw.len() != BUNDLE_LEN {
            bail!("public key of wrong size");
        }
        let (core, rest) = raw.split_at(CORE_LEN);
        let (pre, sig) = rest.split_at(PREKEY_PUB_LEN);
        let x: [u8; 32] = core[..32].try_into()?;
        let ed = VerifyingKey::from_bytes(core[32..64].try_into()?).map_err(|_| anyhow!("invalid Ed25519 key"))?;
        let kem = crypto::ek_from_bytes(&core[64..])?;
        let prekey_created = u64::from_be_bytes(pre[..8].try_into()?);
        let prekey_x: [u8; 32] = pre[8..40].try_into()?;
        let prekey_ek = crypto::ek_from_bytes(&pre[40..])?;
        let sig = Signature::from_bytes(sig.try_into()?);
        // La signature lie la prekey (et la clé X25519 d'identité) au détenteur
        // de la clé Ed25519 : impossible de substituer une prekey.
        ed.verify_strict(&signed_part(core, prekey_created, &prekey_x, &prekey_ek), &sig)
            .map_err(|_| anyhow!("invalid signature: public key tampered with"))?;
        Ok(PublicBundle { x, ed, kem, core: core.to_vec(), prekey_created, prekey_x, prekey_ek, sig })
    }
}

/// Sens d'une clé de découverte : qui joint le service onion de qui.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sens {
    /// Je joins le service onion de l'autre (je suis le client Tor).
    VersEux,
    /// L'autre joint le mien (c'est moi qui l'autorise).
    VersMoi,
}

/// Clé publique X25519 d'un secret de découverte : celle que le service
/// inscrit dans la liste de ses clients autorisés.
pub fn publique_decouverte(secret: &[u8; 32]) -> [u8; 32] {
    XPublic::from(&StaticSecret::from(*secret)).to_bytes()
}

/// Nouvelle clé Ed25519, tirée de l'aléa du système (graine effacée ensuite).
pub(crate) fn nouvelle_cle_ed() -> SigningKey {
    let mut graine = Zeroizing::new([0u8; 32]);
    crate::crypto::alea(graine.as_mut());
    SigningKey::from_bytes(&graine)
}

impl Identity {
    /// Secret X25519 de découverte restreinte pour le couple formé avec `eux`,
    /// dans le sens `sens`. Un service onion en découverte restreinte ne
    /// publie ses points d'introduction que chiffrés pour ses clients
    /// autorisés : sans ce secret, son adresse ne mène nulle part.
    ///
    /// ```text
    /// secret = HKDF-SHA256(DH(X25519 de l'un, X25519 de l'autre),
    ///                      "taverne-v2/decouverte" || X client || X service)
    /// ```
    ///
    /// Les deux membres du couple le calculent chacun de son côté, à partir
    /// des bundles qu'ils ont déjà : le format ne change pas et aucune clé
    /// de plus ne circule. Une clé différente par couple et par sens. Le
    /// service connaît donc aussi le secret de son client : sans
    /// conséquence, il ne sert qu'à lire le descripteur de ce même service.
    ///
    /// `None` si la clé de l'autre est un point de petit ordre (résultat
    /// nul, que n'importe qui pourrait calculer).
    pub fn secret_decouverte(&self, eux: &PublicBundle, sens: Sens) -> Option<Zeroizing<[u8; 32]>> {
        let ss = self.x.diffie_hellman(&XPublic::from(eux.x));
        if !ss.was_contributory() {
            return None;
        }
        let (client, service) = match sens {
            Sens::VersEux => (self.public.x, eux.x),
            Sens::VersMoi => (eux.x, self.public.x),
        };
        let info = [DECOUVERTE_CTX, client.as_slice(), service.as_slice()].concat();
        let mut out = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, ss.as_bytes()).expand(&info, out.as_mut()).ok()?;
        Some(out)
    }

    pub fn generate() -> Self {
        Self::generate_at(now_secs())
    }

    pub fn generate_at(now: u64) -> Self {
        let x = StaticSecret::random();
        let ed = nouvelle_cle_ed();
        let kem = crypto::kem_generate();
        let pk = Prekey::generate(now);
        let public = PublicBundle::build(&x, &ed, &kem, &pk);
        Identity { x, ed, kem, prekeys: vec![pk], public }
    }

    /// Nouvelle prekey courante ; les anciennes restent jusqu'à `prune_prekeys`.
    pub fn rotate_prekey(&mut self, now: u64) {
        self.prekeys.insert(0, Prekey::generate(now));
        self.prekeys.truncate(MAX_PREKEYS);
        self.public = PublicBundle::build(&self.x, &self.ed, &self.kem, &self.prekeys[0]);
    }

    /// Efface les anciennes prekeys remplacées depuis plus de `keep` secondes.
    /// La prekey courante n'est jamais effacée. Renvoie le nombre effacé.
    pub fn prune_prekeys(&mut self, now: u64, keep: u64) -> usize {
        let before = self.prekeys.len();
        // Une prekey cesse de servir quand la suivante la remplace :
        // on compte la durée de rétention à partir de ce moment-là.
        let mut replaced_at = u64::MAX;
        let mut i = 0;
        self.prekeys.retain(|p| {
            let keep_it = i == 0 || now.saturating_sub(replaced_at) < keep;
            replaced_at = p.created;
            i += 1;
            keep_it
        });
        before - self.prekeys.len()
    }

    /// x (32) | ed (32) | graine ML-KEM (64) | nombre de prekeys | prekeys.
    fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(SECRET_FIXE + 1 + self.prekeys.len() * PREKEY_SECRET_LEN));
        v.extend_from_slice(&self.x.to_bytes());
        v.extend_from_slice(&self.ed.to_bytes());
        v.extend_from_slice(crypto::dk_seed(&self.kem).as_ref());
        v.push(self.prekeys.len() as u8);
        for p in &self.prekeys {
            v.extend_from_slice(&p.created.to_be_bytes());
            v.extend_from_slice(&p.x.to_bytes());
            v.extend_from_slice(crypto::dk_seed(&p.dk).as_ref());
        }
        v
    }

    fn from_secret_bytes(b: &[u8]) -> Result<Self> {
        let corrupt = || anyhow!("corrupted identity file");
        let n = *b.get(SECRET_FIXE).ok_or_else(corrupt)? as usize;
        if n == 0 || n > MAX_PREKEYS || b.len() != SECRET_FIXE + 1 + n * PREKEY_SECRET_LEN {
            return Err(corrupt());
        }
        let xb: [u8; 32] = b[..32].try_into()?;
        let x = StaticSecret::from(xb);
        let ed = SigningKey::from_bytes(b[32..64].try_into()?);
        let kem = crypto::dk_from_seed(&b[64..SECRET_FIXE])?;
        let mut prekeys = Vec::with_capacity(n);
        for p in b[SECRET_FIXE + 1..].as_chunks::<PREKEY_SECRET_LEN>().0 {
            let created = u64::from_be_bytes(p[..8].try_into()?);
            let pxb: [u8; 32] = p[8..40].try_into()?;
            let dk = crypto::dk_from_seed(&p[40..])?;
            prekeys.push(Prekey { created, x: StaticSecret::from(pxb), dk });
        }
        let public = PublicBundle::build(&x, &ed, &kem, &prekeys[0]);
        Ok(Identity { x, ed, kem, prekeys, public })
    }

    /// Format : "TVK5" | mémoire Argon2 en Kio (u32) | passes (u32)
    /// | voies (u32) | sel (16) | nonce (24) | secrets chiffrés.
    /// L'AAD est `KEYFILE_CTX` suivi de tout l'en-tête : les réglages
    /// d'Argon2 sont authentifiés. Toujours écrit avec les réglages du
    /// moment : un fichier ancien les prend à sa prochaine réécriture.
    pub fn encrypt(&self, pass: &[u8]) -> Result<Vec<u8>> {
        let pp = crypto::PassParams::DEFAULT;
        let mut header = Vec::with_capacity(KEYFILE_HEADER_LEN);
        header.extend_from_slice(KEYFILE_MAGIC);
        for v in [pp.m_kib, pp.t, pp.p] {
            header.extend_from_slice(&v.to_be_bytes());
        }
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        crypto::alea(&mut salt);
        crypto::alea(&mut nonce);
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce);
        let key = crypto::derive_passphrase_key(pass, &salt, &pp)?;
        let ct = crypto::seal(&key, &nonce, &[KEYFILE_CTX, &header].concat(), &self.secret_bytes())?;
        Ok([header, ct].concat())
    }

    pub fn decrypt(data: &[u8], pass: &[u8]) -> Result<Self> {
        let unreadable = || anyhow!("unreadable identity file");
        let header = data.get(..KEYFILE_HEADER_LEN).ok_or_else(unreadable)?;
        if &header[..4] != KEYFILE_MAGIC {
            return Err(unreadable());
        }
        let u32_at = |i: usize| u32::from_be_bytes(header[i..i + 4].try_into().expect("4 octets"));
        let pp = crypto::PassParams { m_kib: u32_at(4), t: u32_at(8), p: u32_at(12) };
        pp.check().map_err(|_| unreadable())?;
        let salt: [u8; 16] = header[16..32].try_into()?;
        let nonce: [u8; 24] = header[32..56].try_into()?;
        let key = crypto::derive_passphrase_key(pass, &salt, &pp)?;
        let secrets = crypto::open(&key, &nonce, &[KEYFILE_CTX, header].concat(), &data[KEYFILE_HEADER_LEN..])
            .map_err(|_| anyhow!("wrong passphrase"))?;
        Self::from_secret_bytes(&secrets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_garde_l_empreinte() {
        let mut a = Identity::generate_at(1000);
        let avant = a.public.clone();
        a.rotate_prekey(2000);
        assert_eq!(a.public.fingerprint(), avant.fingerprint());
        assert!(a.public.same_person(&avant));
        assert_ne!(a.public.prekey_x, avant.prekey_x);
        assert_eq!(a.prekeys.len(), 2);
        let b = PublicBundle::import(&a.public.export()).unwrap();
        assert_eq!(b.prekey_created, 2000);
    }

    #[test]
    fn effacement_des_anciennes_prekeys() {
        let mut a = Identity::generate_at(0);
        a.rotate_prekey(100); // la prekey 0 est remplacée à t=100
        a.rotate_prekey(200); // la prekey 100 est remplacée à t=200
        assert_eq!(a.prune_prekeys(249, 50), 1); // 0 : remplacée il y a 149 s
        assert_eq!(a.prekeys.len(), 2);
        assert_eq!(a.prune_prekeys(249, 50), 0); // 100 : remplacée il y a 49 s
        assert_eq!(a.prune_prekeys(10_000, 50), 1);
        assert_eq!(a.prekeys.len(), 1, "la prekey courante reste toujours");
        assert_eq!(a.prekeys[0].created, 200);
    }

    #[test]
    fn identite_chiffree_avec_prekeys() {
        let mut a = Identity::generate_at(5);
        a.rotate_prekey(6);
        let f = a.encrypt(b"phrase de test").unwrap();
        assert!(Identity::decrypt(&f, b"mauvaise").is_err());
        let a2 = Identity::decrypt(&f, b"phrase de test").unwrap();
        assert_eq!(a2.public.export(), a.public.export());
        assert_eq!(a2.prekeys.len(), 2);
        assert_eq!(a2.prekeys[1].x.to_bytes(), a.prekeys[1].x.to_bytes());
    }

    /// Les réglages d'Argon2 sont lus dans le fichier, bornés, et
    /// authentifiés : les modifier rend le fichier illisible.
    #[test]
    fn reglages_argon2_du_fichier() {
        let a = Identity::generate();
        let f = a.encrypt(b"phrase de test").unwrap();
        assert_eq!(&f[4..16], [&(256u32 * 1024).to_be_bytes()[..], &3u32.to_be_bytes(), &1u32.to_be_bytes()].concat());
        // Hors bornes : refusé avant tout calcul (sinon 4 Gio de mémoire).
        for (i, v) in [(4, 64 * 1024 - 1), (4, 4 * 1024 * 1024 + 1), (8, 0), (8, 17), (12, 0), (12, 17)] {
            let mut g = f.clone();
            g[i..i + 4].copy_from_slice(&(v as u32).to_be_bytes());
            let e = Identity::decrypt(&g, b"phrase de test").err().unwrap();
            assert!(e.to_string().contains("unreadable"), "{e}");
        }
        // Dans les bornes mais modifiés : l'AAD ne correspond plus.
        let mut g = f.clone();
        g[4..8].copy_from_slice(&(64u32 * 1024).to_be_bytes());
        assert!(Identity::decrypt(&g, b"phrase de test").is_err());
        assert!(Identity::decrypt(&f[..KEYFILE_HEADER_LEN - 1], b"phrase de test").is_err(), "tronqué");
    }

    #[test]
    fn prekey_substituee_refusee() {
        let a = Identity::generate();
        let autre = Identity::generate();
        let mut faux = a.public.clone();
        faux.prekey_x = autre.public.prekey_x;
        assert!(PublicBundle::import(&faux.export()).is_err());
    }

    #[test]
    fn decouverte_calculee_des_deux_cotes() {
        let (alice, bob, carol) = (Identity::generate(), Identity::generate(), Identity::generate());
        let a_vers_b = alice.secret_decouverte(&bob.public, Sens::VersEux).unwrap();
        // Bob calcule le même secret pour autoriser Alice.
        assert_eq!(*a_vers_b, *bob.secret_decouverte(&alice.public, Sens::VersMoi).unwrap());
        // L'autre sens et un autre couple donnent d'autres clés.
        let b_vers_a = bob.secret_decouverte(&alice.public, Sens::VersEux).unwrap();
        assert_ne!(*a_vers_b, *b_vers_a);
        assert_eq!(*b_vers_a, *alice.secret_decouverte(&bob.public, Sens::VersMoi).unwrap());
        assert_ne!(*a_vers_b, *alice.secret_decouverte(&carol.public, Sens::VersEux).unwrap());
        // Une prekey qui tourne ne change rien (seules les clés à long terme comptent).
        let mut bob2 = bob;
        bob2.rotate_prekey(now_secs() + 1);
        assert_eq!(*a_vers_b, *alice.secret_decouverte(&bob2.public, Sens::VersEux).unwrap());
        assert_eq!(publique_decouverte(&a_vers_b), publique_decouverte(&bob2.secret_decouverte(&alice.public, Sens::VersMoi).unwrap()));
    }

    #[test]
    fn decouverte_refusee_pour_un_point_de_petit_ordre() {
        let alice = Identity::generate();
        let mut faux = Identity::generate().public;
        faux.x = [0u8; 32];
        assert!(alice.secret_decouverte(&faux, Sens::VersEux).is_none());
    }
}
