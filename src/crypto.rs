//! Primitives cryptographiques du labo.
//!
//! - X25519 (classique) et ML-KEM-768 (post-quantique) : briques de la
//!   poignée de main hybride (voir `handshake`) et du ratchet.
//! - Chiffrement authentifié : XChaCha20-Poly1305 (nonce de 192 bits).
//! - Protection de l'identité au repos : Argon2id (phrase de passe -> clé).

use anyhow::{Result, anyhow, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use ml_kem::{
    EncodedSizeUser, KemCore, MlKem768,
    kem::{Decapsulate, Encapsulate},
};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

pub type Ek = <MlKem768 as KemCore>::EncapsulationKey;
pub type Dk = <MlKem768 as KemCore>::DecapsulationKey;

pub const X_LEN: usize = 32;
pub const EK_LEN: usize = 1184;
pub const DK_LEN: usize = 2400;
pub const KEM_CT_LEN: usize = 1088;

pub fn ek_from_bytes(b: &[u8]) -> Result<Ek> {
    let arr = ml_kem::Encoded::<Ek>::try_from(b).map_err(|_| anyhow!("clé publique ML-KEM invalide"))?;
    Ok(Ek::from_bytes(&arr))
}

pub fn dk_from_bytes(b: &[u8]) -> Result<Dk> {
    let arr = ml_kem::Encoded::<Dk>::try_from(b).map_err(|_| anyhow!("clé privée ML-KEM invalide"))?;
    Ok(Dk::from_bytes(&arr))
}

/// X25519 avec refus des points de petit ordre (secret partagé nul ou
/// prévisible, que l'autre partie pourrait imposer).
pub fn x25519(ours: &StaticSecret, theirs: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let ss = ours.diffie_hellman(&XPublic::from(*theirs));
    if !ss.was_contributory() {
        bail!("clé X25519 invalide (point de petit ordre)");
    }
    Ok(Zeroizing::new(ss.to_bytes()))
}

/// Encapsulation ML-KEM-768 : (chiffré, secret partagé).
pub fn kem_encapsulate(ek: &Ek) -> Result<([u8; KEM_CT_LEN], Zeroizing<[u8; 32]>)> {
    let (ct, ss) = ek.encapsulate(&mut OsRng).map_err(|_| anyhow!("encapsulation ML-KEM échouée"))?;
    let ct: [u8; KEM_CT_LEN] = ct.as_slice().try_into()?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(ss.as_slice());
    Ok((ct, out))
}

/// Décapsulation ML-KEM-768. Ne détecte pas un mauvais chiffré (rejet
/// implicite : on obtient un secret pseudo-aléatoire, que l'AEAD refusera).
pub fn kem_decapsulate(dk: &Dk, ct: &[u8; KEM_CT_LEN]) -> Result<Zeroizing<[u8; 32]>> {
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct.as_slice()).map_err(|_| anyhow!("chiffré ML-KEM invalide"))?;
    let ss = dk.decapsulate(&ct).map_err(|_| anyhow!("décapsulation ML-KEM échouée"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(ss.as_slice());
    Ok(out)
}

pub fn seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let c = XChaCha20Poly1305::new(key.into());
    c.encrypt(XNonce::from_slice(nonce), Payload { msg: pt, aad })
        .map_err(|_| anyhow!("chiffrement échoué"))
}

pub fn open(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let c = XChaCha20Poly1305::new(key.into());
    c.decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("déchiffrement refusé (mauvaise clé ou données modifiées)"))
}

/// Phrase de passe -> clé de 32 octets. Argon2id est volontairement lent et
/// gourmand en mémoire (64 Mio) pour freiner les attaques par force brute.
pub fn derive_passphrase_key(pass: &[u8], salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|e| anyhow!("{e}"))?;
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(pass, salt, out.as_mut()).map_err(|e| anyhow!("Argon2 : {e}"))?;
    Ok(out)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Empreinte lisible à comparer de vive voix : 20 octets en groupes de 4.
pub fn fingerprint(data: &[u8]) -> String {
    let h = hex::encode_upper(&sha256(data)[..20]);
    h.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}
