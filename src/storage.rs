//! Stockage local : écriture atomique et fichiers de sessions chiffrés.
//!
//! L'état des sessions change à chaque message envoyé ou reçu. Il est chiffré
//! avec une clé dérivée de l'identité (déjà déverrouillée par la phrase de
//! passe : pas de second passage par Argon2). Chaque fichier est lié à son
//! contact par les données associées : on ne peut pas échanger les fichiers
//! de deux contacts sans que l'ouverture échoue.
//!
//! ```text
//! sessions/<32 hex>.ses : "TVS1" | nonce (24) | Sessions::to_bytes chiffré
//! ```
//!
//! Limite connue : restaurer une ancienne copie d'un fichier (sauvegarde,
//! synchronisation) ramènerait d'anciennes clés de message. Le labo ne s'en
//! protège pas.

use crate::crypto;
use crate::identity::{Identity, PublicBundle};
use crate::session::Sessions;
use anyhow::{Context, Result, anyhow, bail};
use hkdf::Hkdf;
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"TVS1";
const KEY_INFO: &[u8] = b"taverne-v2/stockage-sessions";
const AAD_CTX: &[u8] = b"taverne-v2/fichier-sessions";
/// Au-delà, un fichier de sessions est refusé (3 sessions + clés sautées : ~1 Mio au pire).
const MAX_FILE_LEN: u64 = 4 * 1024 * 1024;

/// Écriture dans un fichier temporaire puis renommage : un lecteur (ou une
/// synchro) ne voit jamais un fichier à moitié écrit, et un plantage laisse
/// l'ancienne version intacte.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp-taverne");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub struct Store {
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

impl Store {
    pub fn open(dir: PathBuf, me: &Identity) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(&me.x.to_bytes());
        ikm[32..].copy_from_slice(&me.ed.to_bytes());
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, ikm.as_ref())
            .expand(KEY_INFO, key.as_mut())
            .map_err(|_| anyhow!("HKDF échouée"))?;
        Ok(Store { dir, key })
    }

    /// Nom de fichier tiré des clés à long terme du contact : il ne change
    /// ni si le contact est renommé, ni quand sa prekey tourne.
    fn path(&self, contact: &PublicBundle) -> PathBuf {
        self.dir.join(format!("{}.ses", hex::encode(&crypto::sha256(&contact.core)[..16])))
    }

    fn aad(contact: &PublicBundle) -> Vec<u8> {
        [AAD_CTX, MAGIC.as_slice(), &contact.core].concat()
    }

    /// Sessions du contact ; vide s'il n'y en a pas encore.
    pub fn load(&self, contact: &PublicBundle) -> Result<Sessions> {
        let path = self.path(contact);
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Sessions::default()),
            Err(e) => return Err(e.into()),
        };
        if meta.len() > MAX_FILE_LEN {
            bail!("fichier de sessions trop gros : {}", path.display());
        }
        let data = fs::read(&path)?;
        if data.len() < 4 + 24 || &data[..4] != MAGIC {
            bail!("fichier de sessions illisible : {}", path.display());
        }
        let nonce: [u8; 24] = data[4..28].try_into()?;
        let pt = crypto::open(&self.key, &nonce, &Self::aad(contact), &data[28..])
            .with_context(|| format!("fichier de sessions altéré ou d'un autre contact : {}", path.display()))?;
        Sessions::from_bytes(&pt)
    }

    pub fn save(&self, contact: &PublicBundle, s: &Sessions) -> Result<()> {
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let ct = crypto::seal(&self.key, &nonce, &Self::aad(contact), &s.to_bytes())?;
        write_atomic(&self.path(contact), &[MAGIC.as_slice(), &nonce, &ct].concat())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dossier() -> PathBuf {
        let mut r = [0u8; 8];
        OsRng.fill_bytes(&mut r);
        std::env::temp_dir().join(format!("taverne-test-{}", hex::encode(r)))
    }

    #[test]
    fn sauvegarde_et_relecture() {
        let (moi, bob) = (Identity::generate(), Identity::generate());
        let dir = dossier();
        let store = Store::open(dir.clone(), &moi).unwrap();
        assert!(store.load(&bob.public).unwrap().list.is_empty());
        let mut s = Sessions::default();
        s.prepare_send(&moi, &bob.public).unwrap();
        store.save(&bob.public, &s).unwrap();
        let relu = store.load(&bob.public).unwrap();
        assert_eq!(relu.to_bytes(), s.to_bytes());
        // Même identité rechargée : même clé de stockage.
        let store2 = Store::open(dir.clone(), &moi).unwrap();
        assert!(store2.load(&bob.public).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fichiers_echanges_ou_autre_identite_refuses() {
        let (moi, bob, carole) = (Identity::generate(), Identity::generate(), Identity::generate());
        let dir = dossier();
        let store = Store::open(dir.clone(), &moi).unwrap();
        let mut s = Sessions::default();
        s.prepare_send(&moi, &bob.public).unwrap();
        store.save(&bob.public, &s).unwrap();
        // Le fichier de Bob présenté comme celui de Carole.
        fs::copy(store.path(&bob.public), store.path(&carole.public)).unwrap();
        assert!(store.load(&carole.public).is_err());
        // Une autre identité ne peut pas le lire.
        let autre = Store::open(dir.clone(), &carole).unwrap();
        assert!(autre.load(&bob.public).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
