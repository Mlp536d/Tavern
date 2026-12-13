//! Fichiers reçus, chiffrés sur le disque ; on n'en sort une copie en clair
//! que sur demande (« Enregistrer sous »), vers un chemin choisi.
//!
//! Chaque fichier reçu devient `recus/<32 hex aléatoires>.tvr`. Rien de
//! lisible sur le disque : ni le contenu, ni le nom d'origine, ni
//! l'expéditeur (tout est dans des blocs chiffrés). Seule la taille approchée
//! reste visible.
//!
//! ```text
//! "TVR1" | id (16)
//!        | méta chiffrée      : META_LEN octets en clair + 16   (compteur 0)
//!        | contenu chiffré    : blocs de BLOC octets en clair + 16 (compteurs 1, 2...),
//!                               le dernier plus court (ou vide), marqué « dernier »
//! ```
//!
//! Clé : dérivée de l'identité (contexte `taverne-v2/stockage-recus`).
//! Nonce de chaque bloc : id (16) | compteur (8). Données associées : contexte,
//! id, compteur et drapeau « dernier ». Ainsi un bloc ne peut être ni modifié,
//! ni déplacé, ni pris dans un autre fichier, et un fichier tronqué à une
//! frontière de bloc est refusé (son nouveau dernier bloc n'était pas scellé
//! comme tel).
//!
//! Le déchiffrement se fait bloc par bloc, vers un fichier temporaire
//! renommé à la fin : en cas d'altération, la copie partielle est supprimée.

use crate::client::{safe_file_name, unique_path};
use crate::crypto;
use crate::identity::Identity;
use crate::storage::{derive_key, write_atomic_with};
use anyhow::{Context, Result, anyhow, bail};
use rand::{RngCore, rngs::OsRng};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"TVR1";
const KEY_INFO: &[u8] = b"taverne-v2/stockage-recus";
const AAD_CTX: &[u8] = b"taverne-v2/fichier-recu";
/// Extension des fichiers reçus chiffrés.
pub const EXT: &str = "tvr";
const ID_LEN: usize = 16;
const ENTETE: usize = 4 + ID_LEN;
/// Taille en clair d'un bloc de contenu.
const BLOC: usize = 64 * 1024;
const TAG: usize = 16;
/// Taille fixe de la méta en clair : la longueur du nom ne se voit pas.
const META_LEN: usize = 1024;
/// Plus gros contenu accepté (comme une enveloppe : 256 Mio).
const MAX_CONTENU: u64 = (crate::envelope::MAX_CHUNKS * crate::envelope::CHUNK_DATA) as u64;
/// Bornes des champs de la méta (en octets, coupés entre deux caractères).
const MAX_NOM: usize = 255;
const MAX_DE: usize = 128;

/// Ce qu'on sait d'un fichier reçu (tout est chiffré sur le disque).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// Nom d'origine, déjà assaini (sans chemin ni caractère dangereux).
    pub nom: String,
    /// Expéditeur (nom du contact, ou surnom dans le groupe).
    pub de: String,
    /// Groupe où le fichier a été envoyé.
    pub groupe: Option<String>,
    /// Date de réception (secondes Unix).
    pub date: u64,
    /// Taille du contenu en octets.
    pub taille: u64,
    /// Pour un dossier (archive, voir [`crate::dossier`]) : son nombre de fichiers.
    pub dossier: Option<u32>,
}

/// Coupe `s` à `max` octets au plus, entre deux caractères.
fn borner(s: &str, max: usize) -> &str {
    let mut fin = s.len().min(max);
    while !s.is_char_boundary(fin) {
        fin -= 1;
    }
    &s[..fin]
}

impl Meta {
    /// `date (8) | taille (8) | nom | de | groupe ? | dossier ?`, chaque texte
    /// précédé de sa longueur (2), puis des zéros jusqu'à META_LEN. (Le
    /// drapeau « dossier » est venu après : un fichier plus ancien y a un zéro.)
    fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut b = Zeroizing::new(Vec::with_capacity(META_LEN));
        b.extend_from_slice(&self.date.to_be_bytes());
        b.extend_from_slice(&self.taille.to_be_bytes());
        let texte = |b: &mut Vec<u8>, s: &str| {
            b.extend_from_slice(&(s.len() as u16).to_be_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        texte(&mut b, borner(&self.nom, MAX_NOM));
        texte(&mut b, borner(&self.de, MAX_DE));
        match &self.groupe {
            Some(g) => {
                b.push(1);
                texte(&mut b, borner(g, MAX_DE));
            }
            None => b.push(0),
        }
        match self.dossier {
            Some(n) => {
                b.push(1);
                b.extend_from_slice(&n.to_be_bytes());
            }
            None => b.push(0),
        }
        // 8 + 8 + (2 + 255) + (2 + 128) + 1 + (2 + 128) + 1 + 4 = 539 < META_LEN.
        b.resize(META_LEN, 0);
        b
    }

    /// Lecture stricte : longueurs bornées, UTF-8 valide, remplissage nul.
    fn from_bytes(b: &[u8]) -> Result<Meta> {
        if b.len() != META_LEN {
            bail!("méta de taille invalide");
        }
        let mut l = Lecteur { b, pos: 0 };
        let date = u64::from_be_bytes(l.prendre(8)?.try_into()?);
        let taille = u64::from_be_bytes(l.prendre(8)?.try_into()?);
        let nom = l.texte(MAX_NOM)?;
        let de = l.texte(MAX_DE)?;
        let groupe = match l.prendre(1)? {
            [0] => None,
            [1] => Some(l.texte(MAX_DE)?),
            _ => bail!("drapeau de groupe invalide"),
        };
        let dossier = match l.prendre(1)? {
            [0] => None,
            [1] => Some(u32::from_be_bytes(l.prendre(4)?.try_into()?)),
            _ => bail!("drapeau de dossier invalide"),
        };
        if taille > MAX_CONTENU {
            bail!("taille annoncée trop grande");
        }
        if b.get(l.pos..).is_none_or(|reste| reste.iter().any(|&o| o != 0)) {
            bail!("remplissage de la méta invalide");
        }
        Ok(Meta { nom, de, groupe, date, taille, dossier })
    }
}

/// Lecture pas à pas d'un tampon, sans jamais indexer hors des bornes.
struct Lecteur<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Lecteur<'a> {
    fn prendre(&mut self, n: usize) -> Result<&'a [u8]> {
        let fin = self.pos.checked_add(n).ok_or_else(|| anyhow!("méta tronquée"))?;
        let s = self.b.get(self.pos..fin).ok_or_else(|| anyhow!("méta tronquée"))?;
        self.pos = fin;
        Ok(s)
    }

    /// Texte précédé de sa longueur (2 octets), au plus `max` octets.
    fn texte(&mut self, max: usize) -> Result<String> {
        let n = u16::from_be_bytes(self.prendre(2)?.try_into()?) as usize;
        if n > max {
            bail!("texte trop long dans la méta");
        }
        Ok(std::str::from_utf8(self.prendre(n)?)?.to_string())
    }
}

fn nonce(id: &[u8; ID_LEN], compteur: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..ID_LEN].copy_from_slice(id);
    n[ID_LEN..].copy_from_slice(&compteur.to_be_bytes());
    n
}

fn aad(id: &[u8; ID_LEN], compteur: u64, dernier: bool) -> Vec<u8> {
    [AAD_CTX, MAGIC.as_slice(), id, &compteur.to_be_bytes(), &[dernier as u8]].concat()
}

/// Taille maximale d'un fichier `.tvr` (au-delà, refusé sans lecture).
fn max_fichier() -> u64 {
    let blocs = MAX_CONTENU / BLOC as u64 + 1;
    (ENTETE + META_LEN + TAG) as u64 + MAX_CONTENU + blocs * TAG as u64
}

/// Chiffre méta et contenu, et écrit le tout dans `w`.
fn chiffrer(key: &[u8; 32], id: &[u8; ID_LEN], meta: &Meta, contenu: &[u8], w: &mut impl Write) -> Result<()> {
    w.write_all(MAGIC)?;
    w.write_all(id)?;
    w.write_all(&crypto::seal(key, &nonce(id, 0), &aad(id, 0, false), &meta.to_bytes())?)?;
    let blocs: Vec<&[u8]> = if contenu.is_empty() { vec![&[]] } else { contenu.chunks(BLOC).collect() };
    let n = blocs.len();
    for (i, bloc) in blocs.into_iter().enumerate() {
        let c = i as u64 + 1;
        w.write_all(&crypto::seal(key, &nonce(id, c), &aad(id, c, i + 1 == n), bloc)?)?;
    }
    Ok(())
}

/// Lit exactement `n` octets, ou moins si le fichier finit avant.
fn lire_bloc(r: &mut impl Read, n: usize) -> Result<Vec<u8>> {
    let mut v = Vec::with_capacity(n);
    r.take(n as u64).read_to_end(&mut v)?;
    Ok(v)
}

/// Lit l'en-tête et la méta de `r` (`longueur` : taille totale du fichier).
fn lire_meta(key: &[u8; 32], r: &mut impl Read, longueur: u64) -> Result<([u8; ID_LEN], Meta)> {
    if longueur > max_fichier() {
        bail!("fichier reçu trop gros");
    }
    let entete = lire_bloc(r, ENTETE)?;
    if entete.len() != ENTETE || entete.get(..4) != Some(MAGIC.as_slice()) {
        bail!("ce n'est pas un fichier reçu taverne");
    }
    let id: [u8; ID_LEN] = entete.get(4..).and_then(|s| s.try_into().ok()).ok_or_else(|| anyhow!("en-tête invalide"))?;
    let ct = lire_bloc(r, META_LEN + TAG)?;
    let pt = crypto::open(key, &nonce(&id, 0), &aad(&id, 0, false), &ct).context("fichier reçu altéré (méta)")?;
    Ok((id, Meta::from_bytes(&pt)?))
}

/// Déchiffre tout le fichier lu dans `r`, bloc par bloc, vers `w`.
fn dechiffrer(key: &[u8; 32], r: &mut impl Read, longueur: u64, w: &mut impl Write) -> Result<Meta> {
    let (id, meta) = lire_meta(key, r, longueur)?;
    let mut reste = longueur.checked_sub((ENTETE + META_LEN + TAG) as u64).ok_or_else(|| anyhow!("fichier reçu tronqué"))?;
    let (mut compteur, mut total) = (1u64, 0u64);
    loop {
        let n = reste.min((BLOC + TAG) as u64);
        if n < TAG as u64 {
            bail!("fichier reçu tronqué");
        }
        reste -= n;
        let dernier = reste == 0;
        let ct = lire_bloc(r, n as usize)?;
        if ct.len() as u64 != n {
            bail!("fichier reçu tronqué");
        }
        let pt = crypto::open(key, &nonce(&id, compteur), &aad(&id, compteur, dernier), &ct)
            .context("fichier reçu altéré")?;
        total = total.checked_add(pt.len() as u64).ok_or_else(|| anyhow!("taille invalide"))?;
        w.write_all(&pt)?;
        if dernier {
            break;
        }
        compteur += 1;
    }
    if total != meta.taille {
        bail!("taille du fichier reçu incohérente");
    }
    Ok(meta)
}

/// Un fichier reçu, tel que les interfaces le listent.
#[derive(Debug, Clone)]
pub struct Recu {
    /// Identifiant (32 hex) : nom du fichier `.tvr`.
    pub id: String,
    pub meta: Meta,
}

impl Recu {
    /// Une ligne pour les listes : « photo.jpg · 1,2 Mo · de alice (#cave) · 13/12 07:42 ».
    /// Les textes sont nettoyés (ils viennent d'un contact).
    pub fn decrire(&self) -> String {
        let m = &self.meta;
        let net = crate::client::sanitize_terminal;
        let groupe = m.groupe.as_ref().map(|g| format!(" (#{})", net(g))).unwrap_or_default();
        let genre = match m.dossier {
            Some(n) => format!("/ · dossier, {n} fichier(s), {}", taille_lisible(m.taille)),
            None => format!(" · {}", taille_lisible(m.taille)),
        };
        format!("{}{genre} · de {}{groupe} · {}", net(&m.nom), net(&m.de), date_locale(m.date))
    }
}

/// « fichier a.txt » ou « dossier photos/ (12 fichiers) », nettoyé, pour annoncer
/// un fichier reçu ([`crate::client::Event::File`]).
pub fn etiquette(nom: &str, dossier: Option<u32>) -> String {
    let nom = crate::client::sanitize_terminal(nom);
    match dossier {
        Some(n) => format!("dossier {nom}/ ({n} fichier(s))"),
        None => format!("fichier {nom}"),
    }
}

/// « 532 o », « 12,4 Ko », « 3,1 Mo »...
pub fn taille_lisible(n: u64) -> String {
    const UNITES: [&str; 4] = ["o", "Ko", "Mo", "Go"];
    let (mut v, mut u) = (n as f64, 0);
    while v >= 1024.0 && u + 1 < UNITES.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 { format!("{n} o") } else { format!("{v:.1} {}", UNITES[u]).replace('.', ",") }
}

/// Date locale « JJ/MM HH:MM » d'un instant Unix (UTC si le fuseau est introuvable).
fn date_locale(secs: u64) -> String {
    let Ok(t) = jiff::Timestamp::from_second(i64::try_from(secs).unwrap_or(0)) else { return "?".into() };
    t.to_zoned_datetime(jiff::tz::TimeZone::system()).strftime("%d/%m %H:%M").to_string()
}

/// Le dossier des fichiers reçus chiffrés.
pub struct Recus {
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

impl Recus {
    pub fn open(dir: PathBuf, me: &Identity) -> Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Recus { dir, key: derive_key(me, KEY_INFO)? })
    }

    /// Chemin du fichier `id` ; seul un identifiant bien formé est accepté
    /// (jamais de « .. » ni de séparateur venant d'une saisie).
    fn chemin(&self, id: &str) -> Result<PathBuf> {
        if id.len() != 2 * ID_LEN || !id.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
            bail!("identifiant de fichier reçu invalide");
        }
        Ok(self.dir.join(format!("{id}.{EXT}")))
    }

    /// Range un fichier reçu, chiffré. Renvoie son identifiant.
    pub fn ajouter(&self, meta: &Meta, contenu: &[u8]) -> Result<String> {
        let mut id = [0u8; ID_LEN];
        OsRng.fill_bytes(&mut id);
        let hex_id = hex::encode(id);
        let meta = Meta { taille: contenu.len() as u64, ..meta.clone() };
        write_atomic_with(&self.chemin(&hex_id)?, |f| chiffrer(&self.key, &id, &meta, contenu, f))?;
        Ok(hex_id)
    }

    fn ouvrir(&self, id: &str) -> Result<(fs::File, u64)> {
        let p = self.chemin(id)?;
        let f = fs::File::open(&p).with_context(|| format!("fichier reçu {id} introuvable"))?;
        let n = f.metadata()?.len();
        Ok((f, n))
    }

    /// Les fichiers reçus, du plus ancien au plus récent, et un avertissement
    /// par fichier illisible. Seule la méta est déchiffrée.
    pub fn liste(&self) -> Result<(Vec<Recu>, Vec<String>)> {
        let (mut ok, mut erreurs) = (Vec::new(), Vec::new());
        for e in fs::read_dir(&self.dir)? {
            let p = e?.path();
            if p.extension().and_then(|s| s.to_str()) != Some(EXT) {
                continue;
            }
            let Some(id) = p.file_stem().and_then(|s| s.to_str()).filter(|id| self.chemin(id).is_ok()) else { continue };
            let r = self.ouvrir(id).and_then(|(mut f, n)| lire_meta(&self.key, &mut f, n));
            match r {
                Ok((_, meta)) => ok.push(Recu { id: id.to_string(), meta }),
                Err(e) => erreurs.push(format!("{} : {e:#}", p.display())),
            }
        }
        ok.sort_by(|a: &Recu, b: &Recu| (a.meta.date, &a.id).cmp(&(b.meta.date, &b.id)));
        Ok((ok, erreurs))
    }

    /// « Enregistrer sous » : déchiffre le fichier `id` vers `dest`, en clair.
    /// `dest` est un dossier existant (le nom d'origine y est repris, sans
    /// écraser un fichier déjà là) ou le chemin d'un fichier qui ne doit pas
    /// encore exister. Renvoie le chemin écrit.
    pub fn enregistrer(&self, id: &str, dest: &Path) -> Result<PathBuf> {
        let (mut f, n) = self.ouvrir(id)?;
        // Le nom d'origine est lu d'abord (pour un dossier de destination).
        let (_, meta) = lire_meta(&self.key, &mut f, n)?;
        if meta.dossier.is_some() {
            // Un dossier : l'archive est déchiffrée en mémoire (256 Mio au plus),
            // vérifiée en entier, puis recréée dans un dossier neuf.
            let (mut f, n) = self.ouvrir(id)?;
            let mut archive = Zeroizing::new(Vec::new());
            dechiffrer(&self.key, &mut f, n, &mut *archive)?;
            return crate::dossier::extraire(&archive, dest, &meta.nom);
        }
        let cible = if dest.is_dir() {
            unique_path(dest, &safe_file_name(&meta.nom))?
        } else {
            // Réservation exclusive : un fichier existant n'est jamais écrasé.
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dest)
                .with_context(|| format!("{} existe déjà ou ne peut pas être créé", dest.display()))?;
            dest.to_path_buf()
        };
        let (mut f, n) = self.ouvrir(id)?;
        let r = write_atomic_with(&cible, |w| dechiffrer(&self.key, &mut f, n, w).map(|_| ()));
        if r.is_err() {
            // Rien de partiel : on retire le fichier vide réservé.
            let _ = fs::remove_file(&cible);
        }
        r.map(|()| cible)
    }
}

/// Accès pour les cibles de fuzzing (parseurs derrière l'AEAD).
#[cfg(any(fuzzing, test))]
pub mod fuzzing {
    use super::*;

    /// La méta en clair, telle qu'elle sort du déchiffrement.
    pub fn meta_from_bytes(b: &[u8]) -> Result<Meta> {
        Meta::from_bytes(b)
    }

    /// Un fichier `.tvr` entier (hostile) ouvert avec une clé fixe.
    pub fn dechiffrer_tout(key: &[u8; 32], fichier: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        dechiffrer(key, &mut &fichier[..], fichier.len() as u64, &mut out)?;
        Ok(out)
    }

    /// Un fichier `.tvr` valide, pour amorcer le fuzzing et les mutations.
    pub fn chiffrer_pour_test(key: &[u8; 32], meta: &Meta, contenu: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        chiffrer(key, &[9; ID_LEN], meta, contenu, &mut v).expect("chiffrement en mémoire");
        v
    }
}

#[cfg(test)]
mod tests {
    use super::fuzzing::*;
    use super::*;

    const CLE: [u8; 32] = [42; 32];

    fn meta() -> Meta {
        Meta { nom: "photo été.jpg".into(), de: "alice".into(), groupe: Some("cave".into()), date: 1_765_000_000, taille: 0, dossier: None }
    }

    #[test]
    fn tailles_lisibles() {
        assert_eq!(taille_lisible(532), "532 o");
        assert_eq!(taille_lisible(12_700), "12,4 Ko");
        assert_eq!(taille_lisible(3_250_000), "3,1 Mo");
    }

    #[test]
    fn aller_retour_meta() {
        let m = meta();
        assert_eq!(Meta::from_bytes(&m.to_bytes()).unwrap(), m);
        let sans = Meta { groupe: None, ..m.clone() };
        assert_eq!(Meta::from_bytes(&sans.to_bytes()).unwrap(), sans);
        let dossier = Meta { dossier: Some(12), ..m };
        assert_eq!(Meta::from_bytes(&dossier.to_bytes()).unwrap(), dossier);
    }

    #[test]
    fn champs_trop_longs_bornes() {
        let m = Meta { nom: "é".repeat(300), de: "x".repeat(500), ..meta() };
        let lu = Meta::from_bytes(&m.to_bytes()).unwrap();
        assert!(lu.nom.len() <= MAX_NOM && lu.nom.chars().all(|c| c == 'é'));
        assert_eq!(lu.de.len(), MAX_DE);
    }

    #[test]
    fn aller_retour_contenu_toutes_tailles() {
        for n in [0, 1, BLOC - 1, BLOC, BLOC + 1, 3 * BLOC] {
            let contenu: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let m = Meta { taille: n as u64, ..meta() };
            let f = chiffrer_pour_test(&CLE, &m, &contenu);
            assert_eq!(dechiffrer_tout(&CLE, &f).unwrap(), contenu, "taille {n}");
        }
    }

    #[test]
    fn rien_en_clair_sur_le_disque() {
        let m = Meta { taille: 11, ..meta() };
        let f = chiffrer_pour_test(&CLE, &m, b"contenu lisible");
        let voir = |aiguille: &[u8]| f.windows(aiguille.len()).any(|w| w == aiguille);
        assert!(!voir(b"photo") && !voir(b"alice") && !voir(b"cave") && !voir(b"lisible"));
    }

    #[test]
    fn mauvaise_cle_refusee() {
        let f = chiffrer_pour_test(&CLE, &Meta { taille: 3, ..meta() }, b"abc");
        assert!(dechiffrer_tout(&[1; 32], &f).is_err());
    }

    /// Test de mutation à graine fixe : chaque octet modifié, chaque
    /// troncature et chaque bloc retiré doit faire échouer l'ouverture,
    /// sans jamais paniquer.
    #[test]
    fn mutations_refusees() {
        let contenu: Vec<u8> = (0..2 * BLOC + 100).map(|i| i as u8).collect();
        let f = chiffrer_pour_test(&CLE, &Meta { taille: contenu.len() as u64, ..meta() }, &contenu);
        // Un octet changé, à des positions réparties dans tout le fichier.
        let mut graine = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..400 {
            graine ^= graine << 13;
            graine ^= graine >> 7;
            graine ^= graine << 17;
            let mut g = f.clone();
            let i = (graine % g.len() as u64) as usize;
            g[i] ^= 1 << (graine >> 60 & 7);
            assert!(dechiffrer_tout(&CLE, &g).is_err(), "octet {i} modifié accepté");
        }
        // Troncatures, y compris pile à une frontière de bloc.
        let frontieres = [ENTETE + META_LEN + TAG, ENTETE + META_LEN + TAG + BLOC + TAG, ENTETE + META_LEN + TAG + 2 * (BLOC + TAG)];
        for n in [0, 3, ENTETE, ENTETE + 10, f.len() - 1].into_iter().chain(frontieres) {
            assert!(dechiffrer_tout(&CLE, &f[..n]).is_err(), "tronqué à {n} accepté");
        }
        // Le deuxième bloc de contenu retiré (les suivants se décalent).
        let debut = ENTETE + META_LEN + TAG + BLOC + TAG;
        let g = [&f[..debut], &f[debut + BLOC + TAG..]].concat();
        assert!(dechiffrer_tout(&CLE, &g).is_err());
        // Octets ajoutés à la fin.
        assert!(dechiffrer_tout(&CLE, &[f.as_slice(), &[0; 20]].concat()).is_err());
    }

    #[test]
    fn meta_hostile_refusee_sans_panique() {
        assert!(meta_from_bytes(&[]).is_err());
        assert!(meta_from_bytes(&[0xff; META_LEN]).is_err());
        let mut b = meta().to_bytes().to_vec();
        b[META_LEN - 1] = 1; // remplissage non nul
        assert!(meta_from_bytes(&b).is_err());
    }
}
