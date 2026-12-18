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
//! groupes/<32 hex>.grp  : "TVG1" | nonce (24) | [quitté ? (1) | liste signée] chiffré
//! vus.tvv               : "TVV1" | nonce (24) | identifiants des enveloppes relevées, chiffrés
//! contacts/<32 hex>.tvc : "TVC1" | nonce (24) | [longueur du nom (1) | nom | clé publique] chiffré
//! reglages.tvg          : "TVP1" | nonce (24) | lignes clé=valeur chiffrées
//! ```
//!
//! Les fichiers reçus ont leur propre format, par blocs (voir [`crate::recus`]).
//!
//! Les `<32 hex>` des sessions, groupes et contacts sont des **noms secrets**
//! ([`nom_secret`]) : tirés de la clé du contact ou de l'identifiant du groupe
//! avec une clé dérivée de l'identité, ils ne permettent pas de vérifier,
//! sans la phrase de passe, qu'on connaît telle personne ou tel groupe.
//!
//! Les listes de groupe gardent la signature du propriétaire : elle est
//! revérifiée à chaque lecture.
//!
//! Limite connue : restaurer une ancienne copie d'un fichier (sauvegarde,
//! synchronisation) ramènerait d'anciennes clés de message. Le labo ne s'en
//! protège pas.

use crate::crypto;
use crate::group::{GroupId, GroupState, Roster};
use crate::identity::{Identity, PublicBundle};
use crate::session::Sessions;
use anyhow::{Context, Result, anyhow, bail};
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"TVS1";
const KEY_INFO: &[u8] = b"taverne-v2/stockage-sessions";
const GROUP_MAGIC: &[u8; 4] = b"TVG1";
const GROUP_KEY_INFO: &[u8] = b"taverne-v2/stockage-groupes";
const GROUP_AAD_CTX: &[u8] = b"taverne-v2/fichier-groupe";
const AAD_CTX: &[u8] = b"taverne-v2/fichier-sessions";
const NOM_SESSION: &[u8] = b"taverne-v2/nom-fichier-session";
const NOM_GROUPE: &[u8] = b"taverne-v2/nom-fichier-groupe";
const NOM_CONTACT: &[u8] = b"taverne-v2/nom-fichier-contact";
const CONTACT_MAGIC: &[u8; 4] = b"TVC1";
const CONTACT_KEY_INFO: &[u8] = b"taverne-v2/stockage-contacts";
const CONTACT_AAD_CTX: &[u8] = b"taverne-v2/fichier-contact";
const SEEN_MAGIC: &[u8; 4] = b"TVV1";
const REGLAGES_MAGIC: &[u8; 4] = b"TVP1";
const REGLAGES_KEY_INFO: &[u8] = b"taverne-v2/stockage-reglages";
const REGLAGES_AAD_CTX: &[u8] = b"taverne-v2/fichier-reglages";
const SEEN_KEY_INFO: &[u8] = b"taverne-v2/stockage-vus";
const SEEN_AAD_CTX: &[u8] = b"taverne-v2/fichier-vus";
/// Au-delà, un fichier de sessions est refusé (3 sessions + clés sautées : ~1 Mio au pire).
const MAX_FILE_LEN: u64 = 4 * 1024 * 1024;

/// Écriture dans un fichier temporaire puis renommage : un lecteur (ou une
/// synchro) ne voit jamais un fichier à moitié écrit, et un plantage laisse
/// l'ancienne version intacte.
///
/// - Le fichier temporaire a un nom aléatoire et il est créé de façon
///   exclusive (`create_new`) : il ne peut ni écraser un fichier existant
///   (un fichier reçu nommé « x.tmp-tavern »), ni suivre un lien symbolique
///   posé à l'avance.
/// - Le contenu est forcé sur le disque (`sync_all`) AVANT le renommage :
///   sans cela, après une coupure de courant, l'enveloppe déposée pourrait
///   survivre alors que l'état du ratchet, écrit avant elle, serait perdu.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_with(path, |f| Ok(f.write_all(bytes)?))
}

/// Comme [`write_atomic`], mais le contenu est produit par `ecrire` au fil
/// de l'eau (gros fichiers déchiffrés bloc par bloc). Si `ecrire` échoue,
/// le fichier temporaire est supprimé et `path` n'est pas touché.
pub fn write_atomic_with(path: &Path, ecrire: impl FnOnce(&mut io::BufWriter<fs::File>) -> Result<()>) -> Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut rnd = [0u8; 8];
    crate::crypto::alea(&mut rnd);
    let tmp = dir.join(format!(".{}.tmp-tavern", hex::encode(rnd)));
    let ecrire = || -> Result<()> {
        let f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let mut w = io::BufWriter::new(f);
        ecrire(&mut w)?;
        let f = w.into_inner().map_err(|e| e.into_error())?;
        f.sync_all()?;
        Ok(())
    };
    if let Err(e) = ecrire().and_then(|()| Ok(fs::rename(&tmp, path)?)) {
        let _ = fs::remove_file(&tmp);
        return Err(e.context(format!("writing {}", path.display())));
    }
    synchroniser_dossier(dir).with_context(|| format!("writing {}", path.display()))
}

/// Force sur le disque l'entrée du dossier (le renommage lui-même). Sans
/// cela, sous Unix, une coupure de courant peut garder un renommage plus
/// récent (l'enveloppe déposée) et perdre un plus ancien (l'état du
/// ratchet) : la même clé de message resservirait. Une erreur est rendue :
/// l'appelant ne doit pas croire l'écriture acquise.
///
/// Sous Windows, la bibliothèque standard n'ouvre pas un dossier pour le
/// synchroniser ; NTFS journalise les renommages, sans garantie d'ordre
/// documentée : limite connue.
#[cfg(unix)]
fn synchroniser_dossier(dir: &Path) -> Result<()> {
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn synchroniser_dossier(_dir: &Path) -> Result<()> {
    Ok(())
}

/// Nom de fichier tiré d'un identifiant connu d'autres personnes (clé
/// publique d'un contact, identifiant de groupe) **avec une clé secrète** :
/// sans la phrase de passe, impossible de tester « ce fichier est-il celui
/// de Bob, ou du groupe X ? ». (Un simple hachage le permettrait.)
pub(crate) fn nom_secret(key: &[u8; 32], info: &[u8], public: &[u8]) -> [u8; 16] {
    let mut nom = [0u8; 16];
    // 16 octets : toujours sous la limite de HKDF (255 × 32), ne peut pas échouer.
    let _ = Hkdf::<Sha256>::new(Some(key.as_slice()), public).expand(info, &mut nom);
    nom
}

/// Clé de stockage local dérivée des secrets d'identité (une par usage).
pub(crate) fn derive_key(me: &Identity, info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(&me.x.to_bytes());
    ikm[32..].copy_from_slice(&me.ed.to_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, ikm.as_ref())
        .expand(info, key.as_mut())
        .map_err(|_| anyhow!("HKDF failed"))?;
    Ok(key)
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    if fs::metadata(path)?.len() > MAX_FILE_LEN {
        bail!("file too large: {}", path.display());
    }
    Ok(fs::read(path)?)
}

pub struct Store {
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

impl Store {
    pub fn open(dir: PathBuf, me: &Identity) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Store { dir, key: derive_key(me, KEY_INFO)? })
    }

    /// Nom de fichier tiré des clés à long terme du contact (et d'une clé
    /// secrète, voir [`nom_secret`]) : il ne change ni si le contact est
    /// renommé, ni quand sa prekey tourne.
    fn path(&self, contact: &PublicBundle) -> PathBuf {
        self.dir.join(format!("{}.ses", hex::encode(nom_secret(&self.key, NOM_SESSION, &contact.core))))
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
            bail!("sessions file too large: {}", path.display());
        }
        let data = fs::read(&path)?;
        if data.len() < 4 + 24 || &data[..4] != MAGIC {
            bail!("unreadable sessions file: {}", path.display());
        }
        let nonce: [u8; 24] = data[4..28].try_into()?;
        let pt = crypto::open(&self.key, &nonce, &Self::aad(contact), &data[28..])
            .with_context(|| format!("sessions file tampered with or from another contact: {}", path.display()))?;
        Sessions::from_bytes(&pt)
    }

    /// Détruit les sessions du contact (rien à faire s'il n'y en a pas).
    pub fn remove(&self, contact: &PublicBundle) -> Result<()> {
        match fs::remove_file(self.path(contact)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    pub fn save(&self, contact: &PublicBundle, s: &Sessions) -> Result<()> {
        let mut nonce = [0u8; 24];
        crate::crypto::alea(&mut nonce);
        let ct = crypto::seal(&self.key, &nonce, &Self::aad(contact), &s.to_bytes())?;
        write_atomic(&self.path(contact), &[MAGIC.as_slice(), &nonce, &ct].concat())
    }
}

/// Groupes dont on fait (ou a fait) partie.
pub struct GroupStore {
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

impl GroupStore {
    pub fn open(dir: PathBuf, me: &Identity) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(GroupStore { dir, key: derive_key(me, GROUP_KEY_INFO)? })
    }

    /// Nom du fichier : tiré de l'identifiant du groupe avec une clé secrète
    /// (tous les membres connaissent l'identifiant, voir [`nom_secret`]).
    fn nom(&self, id: &GroupId) -> [u8; 16] {
        nom_secret(&self.key, NOM_GROUPE, id)
    }

    fn path(&self, id: &GroupId) -> PathBuf {
        self.dir.join(format!("{}.grp", hex::encode(self.nom(id))))
    }

    /// Données associées : le nom du fichier (vérifié contre l'identifiant
    /// lu, une fois déchiffré).
    fn aad(nom: &[u8; 16]) -> Vec<u8> {
        [GROUP_AAD_CTX, GROUP_MAGIC.as_slice(), nom].concat()
    }

    pub fn save(&self, g: &GroupState) -> Result<()> {
        let mut nonce = [0u8; 24];
        crate::crypto::alea(&mut nonce);
        let pt = [&[g.left as u8][..], &g.roster.to_bytes()].concat();
        let ct = crypto::seal(&self.key, &nonce, &Self::aad(&self.nom(&g.roster.id)), &pt)?;
        write_atomic(&self.path(&g.roster.id), &[GROUP_MAGIC.as_slice(), &nonce, &ct].concat())
    }

    /// Lit un fichier de groupe.
    fn load_file(&self, path: &Path) -> Result<GroupState> {
        let data = read_bounded(path)?;
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let nom: [u8; 16] = hex::decode(stem).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| anyhow!("invalid group file name"))?;
        let (nonce, ct) = match (data.get(..4), data.get(4..28), data.get(28..)) {
            (Some(m), Some(n), Some(ct)) if m == GROUP_MAGIC => (n, ct),
            _ => bail!("unreadable group file"),
        };
        let nonce: [u8; 24] = nonce.try_into()?;
        // L'AAD est le nom du fichier : un fichier renommé ne s'ouvre pas.
        let pt = crypto::open(&self.key, &nonce, &Self::aad(&nom), ct).context("group file tampered with")?;
        let (&left, roster) = pt.split_first().ok_or_else(|| anyhow!("empty group file"))?;
        let roster = Roster::from_bytes(roster)?;
        if self.nom(&roster.id) != nom {
            bail!("inconsistent group file");
        }
        Ok(GroupState { roster, left: left == 1 })
    }

    /// Tous les groupes, plus un avertissement par fichier illisible.
    pub fn load_all(&self) -> Result<(Vec<GroupState>, Vec<String>)> {
        let (mut ok, mut errs) = (Vec::new(), Vec::new());
        for e in fs::read_dir(&self.dir)? {
            let path = e?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("grp") {
                continue;
            }
            match self.load_file(&path) {
                Ok(g) => ok.push(g),
                Err(e) => errs.push(format!("{} : {e}", path.display())),
            }
        }
        ok.sort_by(|a, b| a.roster.name.cmp(&b.roster.name));
        Ok((ok, errs))
    }
}

/// Identifiants des enveloppes déjà relevées (`vus.tvv`, chiffré). Ils
/// relient la boîte à cette identité : rien de lisible ne doit en rester.
pub struct SeenStore {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

impl SeenStore {
    pub fn open(data: &Path, me: &Identity) -> Result<Self> {
        Ok(SeenStore { path: data.join("vus.tvv"), key: derive_key(me, SEEN_KEY_INFO)? })
    }

    fn aad() -> Vec<u8> {
        [SEEN_AAD_CTX, SEEN_MAGIC.as_slice()].concat()
    }

    /// Les identifiants déjà relevés.
    pub fn load(&self) -> Result<HashSet<String>> {
        if !self.path.exists() {
            return Ok(HashSet::new());
        }
        let data = read_bounded(&self.path)?;
        let (nonce, ct) = match (data.get(..4), data.get(4..28), data.get(28..)) {
            (Some(m), Some(n), Some(ct)) if m == SEEN_MAGIC => (n, ct),
            _ => bail!("unreadable vus.tvv file"),
        };
        let nonce: [u8; 24] = nonce.try_into()?;
        let pt = crypto::open(&self.key, &nonce, &Self::aad(), ct).context("vus.tvv file tampered with")?;
        let t = std::str::from_utf8(&pt).context("invalid vus.tvv file")?;
        Ok(t.lines().filter(|l| !l.is_empty()).map(str::to_string).collect())
    }

    pub fn save(&self, ids: &HashSet<String>) -> Result<()> {
        let mut v: Vec<&str> = ids.iter().map(String::as_str).collect();
        v.sort_unstable();
        let mut nonce = [0u8; 24];
        crate::crypto::alea(&mut nonce);
        let pt = Zeroizing::new(v.join("\n").into_bytes());
        let ct = crypto::seal(&self.key, &nonce, &Self::aad(), &pt)?;
        write_atomic(&self.path, &[SEEN_MAGIC.as_slice(), &nonce, &ct].concat())
    }
}

/// Réglages de l'utilisateur (`reglages.tvg`, chiffré) : des lignes
/// `clé=valeur`. Même un réglage dit quelque chose de l'usage (le niveau de
/// couverture, par exemple) : il est chiffré comme le reste.
pub struct ReglagesStore {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

impl ReglagesStore {
    pub fn open(data: &Path, me: &Identity) -> Result<Self> {
        Ok(ReglagesStore { path: data.join("reglages.tvg"), key: derive_key(me, REGLAGES_KEY_INFO)? })
    }

    fn aad() -> Vec<u8> {
        [REGLAGES_AAD_CTX, REGLAGES_MAGIC.as_slice()].concat()
    }

    /// Les réglages enregistrés (aucun si le fichier n'existe pas encore).
    pub fn load(&self) -> Result<std::collections::BTreeMap<String, String>> {
        if !self.path.exists() {
            return Ok(Default::default());
        }
        let pt = open_small(&self.path, REGLAGES_MAGIC, &self.key, &Self::aad())?;
        let t = std::str::from_utf8(&pt).context("invalid reglages.tvg file")?;
        Ok(t.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect())
    }

    /// Enregistre `valeur` sous `cle` (les autres réglages sont gardés).
    pub fn fixer(&self, cle: &str, valeur: &str) -> Result<()> {
        if cle.contains(['=', '\n']) || valeur.contains('\n') {
            bail!("invalid setting");
        }
        let mut r = self.load()?;
        r.insert(cle.to_string(), valeur.to_string());
        let t: String = r.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
        save_small(&self.path, REGLAGES_MAGIC, &self.key, &Self::aad(), t.as_bytes())
    }
}

/// Ouvre `"MAGIC" | nonce | chiffré` (petit fichier lu en entier, borné).
fn open_small(path: &Path, magic: &[u8; 4], key: &[u8; 32], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let data = read_bounded(path)?;
    let (nonce, ct) = match (data.get(..4), data.get(4..28), data.get(28..)) {
        (Some(m), Some(n), Some(ct)) if m == magic => (n, ct),
        _ => bail!("unreadable file: {}", path.display()),
    };
    let nonce: [u8; 24] = nonce.try_into()?;
    crypto::open(key, &nonce, aad, ct).with_context(|| format!("file tampered with: {}", path.display()))
}

/// Écrit `"MAGIC" | nonce | chiffré` de façon atomique.
fn save_small(path: &Path, magic: &[u8; 4], key: &[u8; 32], aad: &[u8], pt: &[u8]) -> Result<()> {
    let mut nonce = [0u8; 24];
    crate::crypto::alea(&mut nonce);
    let ct = crypto::seal(key, &nonce, aad, pt)?;
    write_atomic(path, &[magic.as_slice(), &nonce, &ct].concat())
}

/// Contacts : un fichier chiffré par contact, nommé d'après l'empreinte de
/// sa clé. Ni les noms ni leur longueur ne se lisent sur le disque.
pub struct ContactStore {
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

impl ContactStore {
    pub fn open(dir: PathBuf, me: &Identity) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(ContactStore { dir, key: derive_key(me, CONTACT_KEY_INFO)? })
    }

    /// Identifiant du fichier : tiré des clés à long terme du contact avec
    /// une clé secrète (voir [`nom_secret`]) ; il ne change pas quand la
    /// prekey du contact tourne.
    fn id(&self, bundle: &PublicBundle) -> [u8; 16] {
        nom_secret(&self.key, NOM_CONTACT, &bundle.core)
    }

    fn path(&self, id: &[u8; 16]) -> PathBuf {
        self.dir.join(format!("{}.tvc", hex::encode(id)))
    }

    fn aad(id: &[u8; 16]) -> Vec<u8> {
        [CONTACT_AAD_CTX, CONTACT_MAGIC.as_slice(), id].concat()
    }

    /// Enregistre (ou remplace) le contact `nom` (déjà validé, 64 octets au plus).
    pub fn save(&self, nom: &str, bundle: &PublicBundle) -> Result<()> {
        let n = u8::try_from(nom.len()).map_err(|_| anyhow!("contact name too long"))?;
        let id = self.id(bundle);
        let pt = [&[n][..], nom.as_bytes(), bundle.export().as_bytes()].concat();
        save_small(&self.path(&id), CONTACT_MAGIC, &self.key, &Self::aad(&id), &pt)
    }

    pub fn remove(&self, bundle: &PublicBundle) -> Result<()> {
        Ok(fs::remove_file(self.path(&self.id(bundle)))?)
    }

    fn load_file(&self, path: &Path) -> Result<(String, PublicBundle)> {
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let id: [u8; 16] = hex::decode(stem).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| anyhow!("invalid contact file name"))?;
        let pt = open_small(path, CONTACT_MAGIC, &self.key, &Self::aad(&id))?;
        let (&n, reste) = pt.split_first().ok_or_else(|| anyhow!("empty contact file"))?;
        let nom = reste.get(..n as usize).ok_or_else(|| anyhow!("truncated contact file"))?;
        let cle = reste.get(n as usize..).ok_or_else(|| anyhow!("truncated contact file"))?;
        let nom = std::str::from_utf8(nom)?.to_string();
        let bundle = PublicBundle::import(std::str::from_utf8(cle)?)?;
        if self.id(&bundle) != id {
            bail!("inconsistent contact file");
        }
        Ok((nom, bundle))
    }

    /// Tous les contacts (triés par nom), plus un avertissement par fichier illisible.
    pub fn load_all(&self) -> Result<(crate::client::Contacts, Vec<String>)> {
        let (mut ok, mut errs) = (Vec::new(), Vec::new());
        for e in fs::read_dir(&self.dir)? {
            let path = e?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("tvc") {
                continue;
            }
            match self.load_file(&path) {
                Ok(c) => ok.push(c),
                Err(e) => errs.push(format!("{} : {e:#}", path.display())),
            }
        }
        ok.sort_by(|a, b| a.0.cmp(&b.0));
        Ok((ok, errs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dossier() -> PathBuf {
        let mut r = [0u8; 8];
        crate::crypto::alea(&mut r);
        std::env::temp_dir().join(format!("tavern-test-{}", hex::encode(r)))
    }

    #[test]
    fn regression_ecriture_atomique_sans_temporaire_fixe() {
        let dir = dossier();
        fs::create_dir_all(&dir).unwrap();
        // Un fichier reçu qui porte l'ancien nom temporaire n'est plus écrasé.
        let piege = dir.join("x.tmp-tavern");
        fs::write(&piege, b"a garder").unwrap();
        write_atomic(&dir.join("x.pdf"), b"contenu").unwrap();
        assert_eq!(fs::read(&piege).unwrap(), b"a garder");
        assert_eq!(fs::read(dir.join("x.pdf")).unwrap(), b"contenu");
        // Remplacement d'un fichier existant, sans temporaire laissé derrière.
        write_atomic(&dir.join("x.pdf"), b"v2").unwrap();
        assert_eq!(fs::read(dir.join("x.pdf")).unwrap(), b"v2");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        // Dossier absent : erreur, et rien de créé.
        assert!(write_atomic(&dir.join("absent").join("y"), b"z").is_err());
        fs::remove_dir_all(&dir).unwrap();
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

    /// Les noms de fichiers ne trahissent ni l'empreinte d'un contact, ni
    /// l'identifiant d'un groupe.
    #[test]
    fn noms_de_fichiers_secrets() {
        let (moi, bob) = (Identity::generate(), Identity::generate());
        let dir = dossier();
        let empreinte = hex::encode(&crypto::sha256(&bob.public.core)[..16]);

        // Sessions.
        let store = Store::open(dir.join("sessions"), &moi).unwrap();
        let mut s = Sessions::default();
        s.prepare_send(&moi, &bob.public).unwrap();
        store.save(&bob.public, &s).unwrap();
        assert!(!store.path(&bob.public).to_string_lossy().contains(&empreinte));
        assert_eq!(store.load(&bob.public).unwrap().to_bytes(), s.to_bytes());

        // Contacts.
        let contacts = ContactStore::open(dir.join("contacts"), &moi).unwrap();
        contacts.save("bob", &bob.public).unwrap();
        for e in fs::read_dir(dir.join("contacts")).unwrap() {
            assert!(!e.unwrap().file_name().to_string_lossy().contains(&empreinte));
        }

        // Groupes : un fichier renommé (ici d'après l'identifiant du groupe)
        // ne s'ouvre pas, l'AAD étant son nom.
        let groupes = GroupStore::open(dir.join("groupes"), &moi).unwrap();
        let roster = Roster::create(&moi, "moi", "cave", Vec::new()).unwrap();
        let id = roster.id;
        groupes.save(&GroupState { roster, left: false }).unwrap();
        assert!(!groupes.path(&id).to_string_lossy().contains(&hex::encode(id)));
        assert_eq!(groupes.load_all().unwrap().0[0].roster.id, id);
        fs::rename(groupes.path(&id), dir.join("groupes").join(format!("{}.grp", hex::encode(id)))).unwrap();
        let (lus, erreurs) = groupes.load_all().unwrap();
        assert!(lus.is_empty() && erreurs.len() == 1, "{erreurs:?}");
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
        // Une autre identité ne le trouve pas (nom secret différent)...
        let autre = Store::open(dir.clone(), &carole).unwrap();
        assert!(autre.load(&bob.public).unwrap().list.is_empty());
        // ... et ne peut pas le lire, même placé sous le nom qu'elle attend.
        fs::copy(store.path(&bob.public), autre.path(&bob.public)).unwrap();
        assert!(autre.load(&bob.public).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn groupes_sauvegarde_et_relecture() {
        use crate::group::Member;
        let (moi, bob) = (Identity::generate(), Identity::generate());
        let dir = dossier();
        let gs = GroupStore::open(dir.clone(), &moi).unwrap();
        let r = Roster::create(&moi, "moi", "atelier", vec![Member { nick: "bob".into(), bundle: bob.public.clone() }]).unwrap();
        gs.save(&GroupState { roster: r.clone(), left: false }).unwrap();
        let (v, errs) = gs.load_all().unwrap();
        assert!(errs.is_empty());
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].roster.to_bytes(), r.to_bytes());
        // Une autre identité ne lit pas ces fichiers.
        let autre = GroupStore::open(dir.clone(), &bob).unwrap();
        let (v, errs) = autre.load_all().unwrap();
        assert!(v.is_empty() && errs.len() == 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
