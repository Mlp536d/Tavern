//! Identité : trois paires de clés.
//! - X25519 et ML-KEM-768 pour RECEVOIR (échange de clés hybride),
//! - Ed25519 pour SIGNER (prouver qui a écrit).
//!
//! La partie privée est stockée chiffrée (Argon2id + XChaCha20-Poly1305).
//! La partie publique (le "bundle") s'échange hors bande et se vérifie par
//! son empreinte.

use crate::crypto::{self, DK_LEN, Dk, EK_LEN, Ek, X_LEN};
use anyhow::{Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand::{RngCore, rngs::OsRng};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

const BUNDLE_PREFIX: &str = "taverne1:";
const BUNDLE_SIG_CTX: &[u8] = b"taverne-v1/bundle";
const KEYFILE_MAGIC: &[u8; 4] = b"TVK1";
const CORE_LEN: usize = X_LEN + EK_LEN + 32;
const SECRET_LEN: usize = 32 + DK_LEN + 32;

pub struct Identity {
    pub x: StaticSecret,
    pub dk: Dk,
    pub ed: SigningKey,
    pub public: PublicBundle,
}

#[derive(Clone)]
pub struct PublicBundle {
    pub x: [u8; 32],
    pub ek: Ek,
    pub ed: VerifyingKey,
    /// x || ek || ed : ce qui identifie la personne (base de l'empreinte).
    pub core: Vec<u8>,
    pub sig: Signature,
}

impl PublicBundle {
    fn build(x: [u8; 32], ek: Ek, signer: &SigningKey) -> Self {
        let ed = signer.verifying_key();
        let core = core_bytes(&x, &ek, &ed);
        let sig = signer.sign(&[BUNDLE_SIG_CTX, &core].concat());
        PublicBundle { x, ek, ed, core, sig }
    }

    pub fn fingerprint(&self) -> String {
        crypto::fingerprint(&self.core)
    }

    pub fn export(&self) -> String {
        let mut raw = self.core.clone();
        raw.extend_from_slice(&self.sig.to_bytes());
        format!("{BUNDLE_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw))
    }

    pub fn import(s: &str) -> Result<Self> {
        let s = s.trim();
        let b64 = s.strip_prefix(BUNDLE_PREFIX).ok_or_else(|| anyhow!("ce n'est pas une clé publique taverne"))?;
        let raw = URL_SAFE_NO_PAD.decode(b64).map_err(|_| anyhow!("clé publique mal encodée"))?;
        if raw.len() != CORE_LEN + 64 {
            bail!("clé publique de mauvaise taille");
        }
        let (core, sig) = raw.split_at(CORE_LEN);
        let x: [u8; 32] = core[..X_LEN].try_into()?;
        let ek = crypto::ek_from_bytes(&core[X_LEN..X_LEN + EK_LEN])?;
        let ed = VerifyingKey::from_bytes(core[X_LEN + EK_LEN..].try_into()?)
            .map_err(|_| anyhow!("clé Ed25519 invalide"))?;
        let sig = Signature::from_bytes(sig.try_into()?);
        // L'auto-signature prouve que les clés de réception appartiennent bien
        // au détenteur de la clé de signature (pas de mélange de clés).
        ed.verify_strict(&[BUNDLE_SIG_CTX, core].concat(), &sig)
            .map_err(|_| anyhow!("auto-signature invalide : clé publique altérée"))?;
        Ok(PublicBundle { x, ek, ed, core: core.to_vec(), sig })
    }
}

fn core_bytes(x: &[u8; 32], ek: &Ek, ed: &VerifyingKey) -> Vec<u8> {
    let mut v = Vec::with_capacity(CORE_LEN);
    v.extend_from_slice(x);
    v.extend_from_slice(ek.as_bytes().as_slice());
    v.extend_from_slice(ed.as_bytes());
    v
}

impl Identity {
    pub fn generate() -> Self {
        let x = StaticSecret::random_from_rng(OsRng);
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        let ed = SigningKey::generate(&mut OsRng);
        let public = PublicBundle::build(XPublic::from(&x).to_bytes(), ek, &ed);
        Identity { x, dk, ed, public }
    }

    fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(SECRET_LEN));
        v.extend_from_slice(&self.x.to_bytes());
        v.extend_from_slice(self.dk.as_bytes().as_slice());
        v.extend_from_slice(&self.ed.to_bytes());
        v
    }

    fn from_secret_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != SECRET_LEN {
            bail!("fichier d'identité corrompu");
        }
        let xb: [u8; 32] = b[..32].try_into()?;
        let x = StaticSecret::from(xb);
        let dk = crypto::dk_from_bytes(&b[32..32 + DK_LEN])?;
        let ed = SigningKey::from_bytes(b[32 + DK_LEN..].try_into()?);
        let ek = dk.encapsulation_key().clone();
        let public = PublicBundle::build(XPublic::from(&x).to_bytes(), ek, &ed);
        Ok(Identity { x, dk, ed, public })
    }

    /// Format : "TVK1" | sel (16) | nonce (24) | secrets chiffrés.
    pub fn encrypt(&self, pass: &[u8]) -> Result<Vec<u8>> {
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        let key = crypto::derive_passphrase_key(pass, &salt)?;
        let ct = crypto::seal(&key, &nonce, KEYFILE_MAGIC, &self.secret_bytes())?;
        Ok([KEYFILE_MAGIC.as_slice(), &salt, &nonce, &ct].concat())
    }

    pub fn decrypt(data: &[u8], pass: &[u8]) -> Result<Self> {
        if data.len() < 4 + 16 + 24 || &data[..4] != KEYFILE_MAGIC {
            bail!("fichier d'identité illisible");
        }
        let salt: [u8; 16] = data[4..20].try_into()?;
        let nonce: [u8; 24] = data[20..44].try_into()?;
        let key = crypto::derive_passphrase_key(pass, &salt)?;
        let secrets = crypto::open(&key, &nonce, KEYFILE_MAGIC, &data[44..])
            .map_err(|_| anyhow!("phrase de passe incorrecte"))?;
        Self::from_secret_bytes(&secrets)
    }
}
