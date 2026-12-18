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
use ml_kem::{Decapsulate, Encapsulate, Generate, KeyExport, MlKem768, Seed};
use rand::Rng;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

pub type Ek = ml_kem::ml_kem_768::EncapsulationKey;
pub type Dk = ml_kem::ml_kem_768::DecapsulationKey;

pub const X_LEN: usize = 32;
pub const EK_LEN: usize = 1184;
/// Clé privée ML-KEM stockée : la graine d || z de FIPS 203 (64 octets),
/// d'où l'on recalcule toute la clé (la forme étendue de 2400 octets est
/// dépréciée, et une graine donne toujours une paire cohérente).
pub const KEM_SEED_LEN: usize = 64;
pub const KEM_CT_LEN: usize = 1088;

/// Générateur aléatoire du système (getrandom), pour toutes les clés et
/// tous les nonces. Une panne du système panique, comme `OsRng` autrefois :
/// mieux vaut s'arrêter que tirer une clé prévisible.
pub fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// Remplit `buf` d'aléa du système.
pub fn alea(buf: &mut [u8]) {
    rng().fill_bytes(buf);
}

/// Lit une clé publique ML-KEM-768 venue d'un bundle (hostile). La crate
/// fait le contrôle de module de FIPS 203 (§ 7.2) : les 768 coefficients
/// de 12 bits qui précèdent la graine ρ doivent être inférieurs à
/// q = 3329. Une clé hors norme est refusée.
pub fn ek_from_bytes(b: &[u8]) -> Result<Ek> {
    let arr = ml_kem::Key::<Ek>::try_from(b).map_err(|_| anyhow!("invalid ML-KEM public key"))?;
    Ek::new(&arr).map_err(|_| anyhow!("invalid ML-KEM public key (coefficient out of range)"))
}

/// Forme publiée d'une clé publique ML-KEM-768.
pub fn ek_bytes(ek: &Ek) -> [u8; EK_LEN] {
    ek.to_bytes().into()
}

/// Nouvelle paire ML-KEM-768 (clé privée ; la publique s'en déduit).
pub fn kem_generate() -> Dk {
    Dk::generate_from_rng(&mut rng())
}

/// Clé privée ML-KEM-768 recalculée depuis sa graine.
pub fn dk_from_seed(b: &[u8]) -> Result<Dk> {
    let seed = Seed::try_from(b).map_err(|_| anyhow!("invalid ML-KEM private key"))?;
    Ok(Dk::from_seed(seed))
}

/// Graine d'une clé privée ML-KEM-768, à chiffrer avant tout stockage.
pub fn dk_seed(dk: &Dk) -> Zeroizing<[u8; KEM_SEED_LEN]> {
    // Toutes nos clés viennent de `kem_generate` ou `dk_from_seed` : elles
    // gardent leur graine (seule une clé lue sous forme étendue la perd).
    let seed = dk.to_seed().expect("ML-KEM key created from a seed");
    let mut out = Zeroizing::new([0u8; KEM_SEED_LEN]);
    out.copy_from_slice(seed.as_slice());
    out
}

/// X25519 avec refus des points de petit ordre (secret partagé nul ou
/// prévisible, que l'autre partie pourrait imposer).
pub fn x25519(ours: &StaticSecret, theirs: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let ss = ours.diffie_hellman(&XPublic::from(*theirs));
    if !ss.was_contributory() {
        bail!("invalid X25519 key (small-order point)");
    }
    Ok(Zeroizing::new(ss.to_bytes()))
}

/// Encapsulation ML-KEM-768 : (chiffré, secret partagé).
pub fn kem_encapsulate(ek: &Ek) -> Result<([u8; KEM_CT_LEN], Zeroizing<[u8; 32]>)> {
    let (ct, ss) = ek.encapsulate_with_rng(&mut rng());
    let ct: [u8; KEM_CT_LEN] = ct.into();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(ss.as_slice());
    Ok((ct, out))
}

/// Décapsulation ML-KEM-768. Ne détecte pas un mauvais chiffré (rejet
/// implicite : on obtient un secret pseudo-aléatoire, que l'AEAD refusera).
pub fn kem_decapsulate(dk: &Dk, ct: &[u8; KEM_CT_LEN]) -> Result<Zeroizing<[u8; 32]>> {
    let ct = ml_kem::Ciphertext::<MlKem768>::from(*ct);
    let ss = dk.decapsulate(&ct);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(ss.as_slice());
    Ok(out)
}

pub fn seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let c = XChaCha20Poly1305::new(key.into());
    c.encrypt(&XNonce::from(*nonce), Payload { msg: pt, aad })
        .map_err(|_| anyhow!("encryption failed"))
}

pub fn open(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let c = XChaCha20Poly1305::new(key.into());
    c.decrypt(&XNonce::from(*nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("decryption refused (wrong key or modified data)"))
}

/// Réglages d'Argon2id pour la phrase de passe. Ils sont écrits dans le
/// fichier qu'ils protègent : une version future pourra les relever sans
/// rendre illisibles les fichiers déjà écrits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassParams {
    /// Mémoire, en Kio.
    pub m_kib: u32,
    /// Nombre de passes.
    pub t: u32,
    /// Nombre de voies (parallélisme).
    pub p: u32,
}

impl PassParams {
    /// 256 Mio, 3 passes, 1 voie : environ une demi-seconde sur un PC récent,
    /// au-dessus du second choix de la RFC 9106 (64 Mio, 3 passes).
    pub const DEFAULT: PassParams = PassParams { m_kib: 256 * 1024, t: 3, p: 1 };

    /// Bornes acceptées à la lecture. Un fichier modifié ne doit ni demander
    /// des gigaoctets de mémoire, ni descendre sous l'ancien réglage (64 Mio).
    pub fn check(&self) -> Result<()> {
        if !(64 * 1024..=4 * 1024 * 1024).contains(&self.m_kib) || !(1..=16).contains(&self.t) || !(1..=16).contains(&self.p) {
            bail!("passphrase settings out of bounds");
        }
        Ok(())
    }
}

/// Phrase de passe -> clé de 32 octets. Argon2id est volontairement lent et
/// gourmand en mémoire pour freiner les attaques par force brute.
pub fn derive_passphrase_key(pass: &[u8], salt: &[u8; 16], pp: &PassParams) -> Result<Zeroizing<[u8; 32]>> {
    pp.check()?;
    let params = Params::new(pp.m_kib, pp.t, pp.p, Some(32)).map_err(|e| anyhow!("{e}"))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cle_ml_kem_hors_module_refusee() {
        let ek = kem_generate().encapsulation_key().clone();
        let mut b = ek_bytes(&ek).to_vec();
        assert!(ek_from_bytes(&b).is_ok());
        // Premier coefficient à 4095 (12 bits à un) : au-delà de q = 3329.
        b[0] = 0xff;
        b[1] |= 0x0f;
        assert!(ek_from_bytes(&b).is_err());
        // Second coefficient du même groupe de 3 octets.
        let mut b = ek_bytes(&ek).to_vec();
        b[1] |= 0xf0;
        b[2] = 0xff;
        assert!(ek_from_bytes(&b).is_err());
        assert!(ek_from_bytes(&b[..100]).is_err(), "clé tronquée");
    }

    /// La graine redonne exactement la même paire : clé publique et secrets
    /// décapsulés identiques.
    #[test]
    fn graine_ml_kem_aller_retour() {
        let dk = kem_generate();
        let seed = dk_seed(&dk);
        let dk2 = dk_from_seed(seed.as_ref()).unwrap();
        assert_eq!(ek_bytes(dk.encapsulation_key()), ek_bytes(dk2.encapsulation_key()));
        let (ct, ss) = kem_encapsulate(dk.encapsulation_key()).unwrap();
        assert_eq!(*kem_decapsulate(&dk2, &ct).unwrap(), *ss);
        assert!(dk_from_seed(&seed[..63]).is_err(), "graine tronquée");
    }
}
