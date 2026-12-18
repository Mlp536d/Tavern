//! Transport par Tor : files locales chiffrées et moteur réseau.
//!
//! **Files.** Ce qui part attend dans `sortants/`, ce qui arrive dans
//! `arrivees/`. Les objets sont déjà chiffrés de bout en bout, mais on
//! chiffre encore chaque fichier avec une clé dérivée de l'identité : sur le
//! disque, rien ne dit à qui part un message ni ce qui est arrivé. Un fichier :
//!
//! ```text
//! "TVF1" | nonce (24) | en-tête chiffré (112 + 16) | nonce (24) | corps chiffré
//! en-tête : correspondant Ed25519 (32) | n (u8) | nom (n) | zéros
//! ```
//!
//! L'en-tête se lit seul (lister une file ne déchiffre pas les gros objets).
//! L'AAD lie en-tête et corps au nom du fichier et à sa file : on ne peut ni
//! les échanger, ni déplacer un fichier d'une file à l'autre. Dans
//! `sortants/`, les noms sont aléatoires ; dans `arrivees/`, ils sont dérivés
//! du nom de l'objet par une clé secrète (un objet reçu deux fois n'est gardé
//! qu'une fois, et la pièce jointe se retrouve par son nom). Le correspondant
//! de l'en-tête est le destinataire au départ, l'expéditeur à l'arrivée.
//!
//! **Part par expéditeur.** Chaque objet arrivé est rangé au nom du pair
//! que le canal a authentifié. Un même expéditeur n'occupe pas plus de
//! [`PART_EXPEDITEUR`] places dans la file d'arrivée : un correspondant qui la
//! remplit (déchets, pièces dont le message ne vient jamais) ne bloque que
//! lui-même, et les autres livrent encore.
//!
//! **Moteur.** [`Reseau::demarrer`] lance un fil de fond : il rejoint Tor,
//! publie le service onion, range ce qui arrive dans `arrivees/`, et livre
//! `sortants/` à chaque contact dès qu'il est joignable. Un contact hors
//! ligne est réessayé plus tard, avec un délai croissant (30 s à 10 min) :
//! le message part dès que les deux sont en ligne, sans relais.
//!
//! **Canal.** Chaque connexion entre pairs commence par la poignée de main
//! du canal TVT2 (voir [`crate::canal`]) : les deux côtés s'authentifient
//! par leurs clés à long terme (ML-KEM-768 et X25519), puis trames et
//! accusés passent chiffrés. Le service ne range rien d'un client qu'il n'a
//! pas authentifié, et un accusé `✓` ne peut venir que du vrai destinataire,
//! même face à qui saurait se faire passer pour son service onion. Chaque
//! côté y annonce d'abord sa version (voir [`crate::version`]) : un
//! correspondant d'une autre version majeure est signalé à l'interface
//! ([`Reseau::incompatibles`]).
//!
//! **Couverture.** Sauf au niveau [`Couverture::Arret`], le moteur n'envoie
//! pas un message dès qu'il est déposé : il attend le prochain « tic »
//! d'une horloge aléatoire (loi de Poisson). À chaque tic, les vrais
//! messages en attente partent ; s'il n'y en a pas, un faux message
//! (trame de bourrage) part vers un contact tiré au hasard. Vu de
//! l'extérieur, le rythme et le volume restent les mêmes, qu'on écrive ou non,
//! et l'heure d'envoi ne trahit plus l'heure où le message a été écrit.
//!
//! **Découverte restreinte.** Notre service onion ne publie ses points
//! d'introduction que pour nos correspondants (contacts et membres de nos
//! groupes) : un inconnu qui a notre adresse ne trouve pas comment nous
//! joindre. Un ajout est autorisé à chaud. Un retrait (contact supprimé,
//! membre qui ne partage plus aucun groupe avec nous) relance le service avec
//! de nouveaux points d'introduction : l'accès du retiré est coupé tout de
//! suite, même s'il a gardé l'ancien descripteur. Pour joindre
//! un correspondant, le moteur donne à Tor la clé de découverte du couple
//! (voir [`Identity::secret_decouverte`]).

use crate::canal::{self, Canal, Moi};
use crate::crypto;
use crate::morceaux::MAX_OBJET_LEN;
use crate::identity::{Identity, PublicBundle};
use crate::invitation::{self, Etape};
use crate::protocole::{self, ACCEPTE, MAGIC, PLEIN, REFUSE, Trame};
use crate::storage::{derive_key, nom_secret, write_atomic_with};
use crate::tor;
use crate::webtunnel::Pont;
use crate::transport::{Transport, nom_valide, read_inbox};
use crate::version::Annonce;
use anyhow::{Context, Result, anyhow, bail};
use futures::StreamExt;
use futures::io::{AsyncReadExt, AsyncWriteExt};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore};
use zeroize::Zeroizing;

const MAGIC_FICHIER: &[u8; 4] = b"TVF1";
const ENTETE_PT: usize = 112;
const ENTETE_CT: usize = ENTETE_PT + 16;
/// Octets à lire pour avoir l'en-tête d'un fichier de file.
const DEBUT: usize = 4 + 24 + ENTETE_CT;
/// Taille maximale d'un fichier de file.
const MAX_FICHIER: usize = DEBUT + 24 + MAX_OBJET_LEN + 16;
const EXT_SORTANT: &str = "tvs";
const EXT_ARRIVEE: &str = "tva";
/// Clés des deux files (info HKDF), puis début de leurs données associées :
/// une chaîne par usage.
const CLE_SORTANTS: &[u8] = b"taverne-v2/stockage-sortants";
const CLE_ARRIVEES: &[u8] = b"taverne-v2/stockage-arrivees";
const AAD_SORTANTS: &[u8] = b"taverne-v2/fichier-sortant";
const AAD_ARRIVEES: &[u8] = b"taverne-v2/fichier-arrivee";
/// Clé des noms secrets des arrivées (info HKDF), puis info de chaque nom.
const CLE_NOMS: &[u8] = b"taverne-v2/stockage-noms-arrivees";
const NOM_ARRIVEE: &[u8] = b"taverne-v2/nom-fichier-arrivee";
/// Au-delà, la file d'arrivée refuse ce qu'on lui livre (« pleine »).
const MAX_ARRIVEES: usize = 20_000;
/// Places d'un même expéditeur dans la file d'arrivée. Large devant ce
/// qu'un vrai correspondant y laisse : la relève consomme les messages au
/// fil de l'eau, et le plus gros fichier fait 256 morceaux.
const PART_EXPEDITEUR: usize = 1_000;
/// Connexions entrantes servies en même temps.
const MAX_CONNEXIONS: usize = 8;
/// Délai de relance d'un contact injoignable : de 30 s à 10 min.
const RELANCE_MIN: Duration = Duration::from_secs(30);
const RELANCE_MAX: Duration = Duration::from_secs(600);
/// Délai d'inactivité d'une connexion.
const INACTIVITE: Duration = Duration::from_secs(120);

/// Délais d'une connexion entrante. Sans échéance par trame ni durée
/// maximale, un pair pouvait garder une des [`MAX_CONNEXIONS`] places en
/// envoyant un octet toutes les deux minutes, et bloquer les autres.
#[derive(Clone, Copy)]
struct Delais {
    /// Entre deux lectures.
    inactivite: Duration,
    /// Pour recevoir une trame entière (1 Mio au plus : 3,5 Ko/s au moins).
    trame: Duration,
    /// Pour toute la connexion : l'expéditeur reprend ensuite ce qui reste.
    connexion: Duration,
}

const DELAIS: Delais = Delais { inactivite: INACTIVITE, trame: Duration::from_secs(300), connexion: Duration::from_secs(3600) };
/// Délai maximal d'un envoi de couverture (contact hors ligne : abandon).
const DELAI_COUVERTURE: Duration = Duration::from_secs(90);
/// Envois de couverture en cours au plus.
const MAX_COUVERTURES: usize = 2;

/// Niveau de trafic de couverture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Couverture {
    /// Aucun : chaque message part dès qu'il est déposé.
    Arret,
    /// Un tic toutes les 2 minutes en moyenne (environ 6 Mo par jour).
    #[default]
    Leger,
    /// Un tic toutes les 20 secondes en moyenne (environ 35 Mo par jour).
    Fort,
}

impl Couverture {
    /// Intervalle moyen entre deux tics (`None` : pas de couverture).
    pub fn moyenne(self) -> Option<Duration> {
        match self {
            Couverture::Arret => None,
            Couverture::Leger => Some(Duration::from_secs(120)),
            Couverture::Fort => Some(Duration::from_secs(20)),
        }
    }

    pub fn nom(self) -> &'static str {
        match self {
            Couverture::Arret => "off",
            Couverture::Leger => "low",
            Couverture::Fort => "high",
        }
    }

    pub fn depuis_nom(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Couverture::Arret),
            "low" => Some(Couverture::Leger),
            "high" => Some(Couverture::Fort),
            _ => None,
        }
    }
}

/// Attente avant le prochain tic : loi exponentielle de moyenne `m` (les
/// tics forment un processus de Poisson, sans rythme reconnaissable),
/// bornée à 10 fois la moyenne.
fn tirage(m: Duration) -> Duration {
    use rand::RngExt;
    let u: f64 = crate::crypto::rng().random_range(f64::EPSILON..1.0);
    m.mul_f64((-u.ln()).min(10.0))
}

/// Destinataires injoignables : quand réessayer, et nombre d'échecs de suite.
type Relances = HashMap<[u8; 32], (Instant, u32)>;

/// Correspondants (clé Ed25519) qui ont annoncé une autre version majeure, et laquelle.
type Incompatibles = Arc<Mutex<HashMap<[u8; 32], u8>>>;

/// Erreur d'une connexion avec un correspondant d'une autre version majeure.
#[derive(Debug)]
struct Incompatible {
    ed: [u8; 32],
    majeure: u8,
}

impl std::fmt::Display for Incompatible {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the correspondent uses {}", crate::version::conseil(self.majeure))
    }
}

impl std::error::Error for Incompatible {}

/// Note le correspondant si `e` vient d'une version majeure incompatible.
fn noter_incompatible(incompatibles: &Mutex<HashMap<[u8; 32], u8>>, e: &anyhow::Error) {
    if let Some(i) = e.downcast_ref::<Incompatible>()
        && let Ok(mut m) = incompatibles.lock()
    {
        m.insert(i.ed, i.majeure);
    }
}

/// Un objet arrivé que la relève n'a jamais consommé est détruit au bout de ce
/// délai : pièce jointe ou morceau sans son message (envoi abandonné), message
/// d'un inconnu, rejoué ou abîmé, ou objets d'un pair qui remplit sa part de
/// la file d'arrivée. Pas plus tôt : un message de groupe peut arriver
/// bien avant la liste qui fait connaître son expéditeur.
const ARRIVEES_ABANDONNEES: Duration = Duration::from_secs(7 * 24 * 3600);

/// Les deux files locales, chiffrées. C'est le [`Transport`] que le client
/// utilise quand il passe par Tor ; le moteur réseau les partage.
pub struct FilesTor {
    sortants: PathBuf,
    arrivees: PathBuf,
    cle_sortants: Zeroizing<[u8; 32]>,
    cle_arrivees: Zeroizing<[u8; 32]>,
    cle_noms: Zeroizing<[u8; 32]>,
    /// Expéditeur de chaque fichier d'arrivée (`None` : en-tête illisible),
    /// lu une seule fois dans son en-tête. Le verrou range aussi un objet à
    /// la fois : les places se comptent juste.
    expediteurs: Mutex<HashMap<PathBuf, Option<[u8; 32]>>>,
    bornes: Bornes,
    /// Réveille le moteur quand un objet est déposé.
    reveil: Arc<Notify>,
}

/// Places de la file d'arrivée (un champ, pour que les tests les réduisent).
#[derive(Clone, Copy)]
struct Bornes {
    total: usize,
    par_expediteur: usize,
}

/// Un objet en attente d'envoi.
pub(crate) struct Sortant {
    fichier: PathBuf,
    dest: [u8; 32],
    nom: String,
}

impl FilesTor {
    pub(crate) fn new(data: &Path, me: &Identity) -> Result<Self> {
        Ok(FilesTor {
            sortants: data.join("sortants"),
            arrivees: data.join("arrivees"),
            cle_sortants: derive_key(me, CLE_SORTANTS)?,
            cle_arrivees: derive_key(me, CLE_ARRIVEES)?,
            cle_noms: derive_key(me, CLE_NOMS)?,
            expediteurs: Mutex::new(HashMap::new()),
            bornes: Bornes { total: MAX_ARRIVEES, par_expediteur: PART_EXPEDITEUR },
            reveil: Arc::new(Notify::new()),
        })
    }

    /// Nombre d'objets en attente d'envoi.
    pub fn en_attente(&self) -> usize {
        lister(&self.sortants, EXT_SORTANT).len()
    }

    /// Noms des objets encore dans la file d'envoi : ceux qui n'y sont plus
    /// ont été livrés (accusés de livraison, [`crate::statut::Livraison`]).
    pub fn noms_en_attente(&self) -> HashSet<String> {
        lister(&self.sortants, EXT_SORTANT).iter().filter_map(|f| Some(lire_entete(&self.cle_sortants, AAD_SORTANTS, f).ok()?.1)).collect()
    }

    /// Détruit (réécrit puis supprime) tout ce qui attend le destinataire
    /// `dest` (clé Ed25519). Renvoie le nombre d'objets détruits.
    pub fn purger(&self, dest: &[u8; 32]) -> usize {
        self.purger_si(|d| d == dest)
    }

    /// Détruit tout ce qui attend un destinataire absent de `gardes` (clés
    /// Ed25519). Renvoie le nombre d'objets détruits.
    pub fn purger_sauf(&self, gardes: &HashSet<[u8; 32]>) -> usize {
        self.purger_si(|d| !gardes.contains(d))
    }

    fn purger_si(&self, viser: impl Fn(&[u8; 32]) -> bool) -> usize {
        self.sortants()
            .into_iter()
            .filter(|s| viser(&s.dest))
            .filter(|s| crate::effacement::ecraser_et_supprimer(&s.fichier).is_ok())
            .count()
    }

    /// Retire les objets arrivés depuis plus de `age` : la relève consomme
    /// tout ce qu'elle sait ouvrir, ce qui reste n'est réclamé par aucun
    /// message (voir [`ARRIVEES_ABANDONNEES`]). Renvoie leur nombre.
    pub fn nettoyer_arrivees(&self, age: Duration) -> usize {
        lister(&self.arrivees, EXT_ARRIVEE)
            .iter()
            .filter(|f| fs::metadata(f).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|e| e > age))
            .filter(|f| fs::remove_file(f).is_ok())
            .count()
    }

    /// Fichier d'arrivée d'un objet, nommé par une clé secrète.
    fn fichier_arrivee(&self, nom: &str) -> PathBuf {
        let stem = hex::encode(nom_secret(&self.cle_noms, NOM_ARRIVEE, nom.as_bytes()));
        self.arrivees.join(format!("{stem}.{EXT_ARRIVEE}"))
    }

    /// Objets en attente d'envoi (en-têtes seulement), les plus anciens d'abord.
    pub(crate) fn sortants(&self) -> Vec<Sortant> {
        let mut v: Vec<(std::time::SystemTime, Sortant)> = lister(&self.sortants, EXT_SORTANT)
            .into_iter()
            .filter_map(|f| {
                let (dest, nom) = lire_entete(&self.cle_sortants, AAD_SORTANTS, &f).ok()?;
                let date = fs::metadata(&f).and_then(|m| m.modified()).ok()?;
                Some((date, Sortant { fichier: f, dest, nom }))
            })
            .collect();
        v.sort_by_key(|(d, _)| *d);
        v.into_iter().map(|(_, s)| s).collect()
    }

    /// Contenu d'un objet en attente.
    fn corps_sortant(&self, s: &Sortant) -> Result<Zeroizing<Vec<u8>>> {
        let (_, _, corps) = lire_fichier(&self.cle_sortants, AAD_SORTANTS, &s.fichier)?.ok_or_else(|| anyhow!("object gone"))?;
        Ok(corps)
    }

    /// Range un objet livré par le pair `de` (clé Ed25519, authentifiée par
    /// le canal). `Ok(false)` : file pleine, ou part de `de` prise.
    ///
    /// Un objet déjà là est gardé tel quel, avec son premier expéditeur :
    /// accusé perdu (le même renvoyé), ou pièce de groupe livrée aussi par un
    /// autre membre (même nom, donc même contenu). Une pièce (`.tvp`) dont le
    /// nom n'est pas tiré de son empreinte est refusée : personne ne peut
    /// écraser celle d'un autre (voir [`crate::morceaux::nom_conforme`]).
    pub(crate) fn stocker_arrivee(&self, de: &[u8; 32], nom: &str, octets: &[u8]) -> Result<bool> {
        if !nom_valide(nom) {
            bail!("invalid object name");
        }
        if !crate::morceaux::nom_conforme(nom, octets) {
            bail!("piece whose name does not match its content");
        }
        let f = self.fichier_arrivee(nom);
        // Une table de cache : même après une panique ailleurs, elle reste juste.
        let mut expediteurs = self.expediteurs.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if f.exists() {
            return Ok(true);
        }
        let presents = lister(&self.arrivees, EXT_ARRIVEE);
        if presents.len() >= self.bornes.total {
            return Ok(false);
        }
        self.recenser(&mut expediteurs, presents);
        if expediteurs.values().filter(|e| e.as_ref() == Some(de)).count() >= self.bornes.par_expediteur {
            return Ok(false);
        }
        ecrire_fichier(&self.cle_arrivees, AAD_ARRIVEES, &f, de, nom, octets)?;
        expediteurs.insert(f, Some(*de));
        Ok(true)
    }

    /// Met la table des expéditeurs à jour d'après les fichiers présents :
    /// oublie ceux qui sont partis (relevés, nettoyés), lit l'en-tête des
    /// nouveaux (au premier objet reçu après le démarrage, toute la file).
    fn recenser(&self, expediteurs: &mut HashMap<PathBuf, Option<[u8; 32]>>, presents: Vec<PathBuf>) {
        let presents: HashSet<PathBuf> = presents.into_iter().collect();
        expediteurs.retain(|f, _| presents.contains(f));
        for f in presents {
            expediteurs.entry(f).or_insert_with_key(|f| lire_entete(&self.cle_arrivees, AAD_ARRIVEES, f).ok().map(|(de, _)| de));
        }
    }
}

impl Transport for FilesTor {
    fn deposer(&self, dest: &PublicBundle, nom: &str, octets: &[u8]) -> Result<()> {
        if !nom_valide(nom) {
            bail!("invalid object name");
        }
        let mut rnd = [0u8; 16];
        crate::crypto::alea(&mut rnd);
        let f = self.sortants.join(format!("{}.{EXT_SORTANT}", hex::encode(rnd)));
        ecrire_fichier(&self.cle_sortants, AAD_SORTANTS, &f, dest.ed.as_bytes(), nom, octets)?;
        self.reveil.notify_one();
        Ok(())
    }

    /// Dans l'ordre d'arrivée (l'expéditeur livre les plus anciens d'abord) :
    /// les messages s'affichent dans l'ordre où ils ont été écrits.
    fn arrivees(&self) -> Result<Vec<String>> {
        let mut v: Vec<(std::time::SystemTime, String)> = lister(&self.arrivees, EXT_ARRIVEE)
            .iter()
            .filter_map(|f| {
                let (_, nom) = lire_entete(&self.cle_arrivees, AAD_ARRIVEES, f).ok()?;
                Some((fs::metadata(f).and_then(|m| m.modified()).ok()?, nom))
            })
            .collect();
        v.sort();
        Ok(v.into_iter().map(|(_, n)| n).collect())
    }

    fn lire(&self, nom: &str) -> Result<Option<Vec<u8>>> {
        if !nom_valide(nom) {
            bail!("invalid object name");
        }
        let Some((_, n, corps)) = lire_fichier(&self.cle_arrivees, AAD_ARRIVEES, &self.fichier_arrivee(nom))? else { return Ok(None) };
        if n != nom {
            bail!("received object tampered with");
        }
        Ok(Some(corps.to_vec()))
    }

    fn retirer(&self, nom: &str) {
        if nom_valide(nom) {
            let _ = fs::remove_file(self.fichier_arrivee(nom));
        }
    }
}

/// Fichiers `*.ext` d'un dossier (absent : aucun). Les temporaires
/// d'écriture atomique (`.xxx.tmp-tavern`) n'ont pas cette extension.
fn lister(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let Ok(entrees) = fs::read_dir(dir) else { return Vec::new() };
    entrees.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().and_then(|s| s.to_str()) == Some(ext)).collect()
}

fn aad(ctx: &[u8], fichier: &Path, partie: &[u8]) -> Vec<u8> {
    let stem = fichier.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    [ctx, b"|", stem.as_bytes(), b"|", partie].concat()
}

fn ecrire_fichier(cle: &[u8; 32], ctx: &[u8], f: &Path, dest: &[u8; 32], nom: &str, corps: &[u8]) -> Result<()> {
    if nom.len() > protocole::MAX_NOM || corps.len() > MAX_OBJET_LEN {
        bail!("object too large");
    }
    let mut entete = Zeroizing::new([0u8; ENTETE_PT]);
    entete[..32].copy_from_slice(dest);
    entete[32] = nom.len() as u8;
    entete[33..33 + nom.len()].copy_from_slice(nom.as_bytes());
    let (mut n1, mut n2) = ([0u8; 24], [0u8; 24]);
    crate::crypto::alea(&mut n1);
    crate::crypto::alea(&mut n2);
    let ct_entete = crypto::seal(cle, &n1, &aad(ctx, f, b"entete"), entete.as_ref())?;
    let ct_corps = crypto::seal(cle, &n2, &aad(ctx, f, b"corps"), corps)?;
    if let Some(dir) = f.parent() {
        fs::create_dir_all(dir)?;
    }
    write_atomic_with(f, |w| {
        w.write_all(MAGIC_FICHIER)?;
        w.write_all(&n1)?;
        w.write_all(&ct_entete)?;
        w.write_all(&n2)?;
        w.write_all(&ct_corps)?;
        Ok(())
    })
}

/// Déchiffre un en-tête : (correspondant, nom).
fn ouvrir_entete(cle: &[u8; 32], ctx: &[u8], f: &Path, debut: &[u8]) -> Result<([u8; 32], String)> {
    if debut.get(..4) != Some(MAGIC_FICHIER.as_slice()) {
        bail!("unknown queue file");
    }
    let n1: [u8; 24] = debut.get(4..28).and_then(|s| s.try_into().ok()).ok_or_else(|| anyhow!("truncated file"))?;
    let ct = debut.get(28..DEBUT).ok_or_else(|| anyhow!("truncated file"))?;
    let pt = crypto::open(cle, &n1, &aad(ctx, f, b"entete"), ct)?;
    let mut dest = [0u8; 32];
    dest.copy_from_slice(pt.get(..32).ok_or_else(|| anyhow!("invalid header"))?);
    let n = *pt.get(32).ok_or_else(|| anyhow!("invalid header"))? as usize;
    let nom = pt.get(33..33 + n).and_then(|b| std::str::from_utf8(b).ok()).filter(|s| nom_valide(s)).ok_or_else(|| anyhow!("invalid header"))?;
    Ok((dest, nom.to_string()))
}

/// Lit et déchiffre l'en-tête seul (les [`DEBUT`] premiers octets).
fn lire_entete(cle: &[u8; 32], ctx: &[u8], f: &Path) -> Result<([u8; 32], String)> {
    let m = fs::symlink_metadata(f)?;
    if !m.is_file() {
        bail!("not a regular file");
    }
    let mut debut = Vec::with_capacity(DEBUT);
    fs::File::open(f)?.take(DEBUT as u64).read_to_end(&mut debut)?;
    ouvrir_entete(cle, ctx, f, &debut)
}

/// Lit et déchiffre un fichier entier. `Ok(None)` : absent.
/// Un fichier de file déchiffré : correspondant, nom, corps.
type Contenu = ([u8; 32], String, Zeroizing<Vec<u8>>);

fn lire_fichier(cle: &[u8; 32], ctx: &[u8], f: &Path) -> Result<Option<Contenu>> {
    let Some(octets) = read_inbox(f, MAX_FICHIER)? else { return Ok(None) };
    let (dest, nom) = ouvrir_entete(cle, ctx, f, &octets)?;
    let n2: [u8; 24] = octets.get(DEBUT..DEBUT + 24).and_then(|s| s.try_into().ok()).ok_or_else(|| anyhow!("truncated file"))?;
    let ct = octets.get(DEBUT + 24..).ok_or_else(|| anyhow!("truncated file"))?;
    let corps = crypto::open(cle, &n2, &aad(ctx, f, b"corps"), ct)?;
    Ok(Some((dest, nom, corps)))
}

// ─── Moteur réseau ────────────────────────────────────────────────────────

/// Où en est le réseau, pour l'affichage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtatReseau {
    /// Connexion à Tor ou publication du service (détail de l'étape).
    Demarrage(String),
    /// Joignable : le service onion est publié.
    EnLigne,
    /// Échec ; une nouvelle tentative suit.
    Erreur(String),
}

/// Pour la pastille des interfaces (textes nettoyés).
impl From<EtatReseau> for crate::statut::Liaison {
    fn from(e: EtatReseau) -> Self {
        use crate::client::sanitize_terminal;
        match e {
            EtatReseau::Demarrage(s) => Self::Demarrage(sanitize_terminal(&s)),
            EtatReseau::EnLigne => Self::EnLigne,
            EtatReseau::Erreur(s) => Self::Panne(sanitize_terminal(&s)),
        }
    }
}

/// Un correspondant joignable par Tor : contact ou membre d'un de nos groupes.
#[derive(Clone)]
pub struct Correspondant {
    /// Ses clés publiques : sa clé Ed25519 donne son adresse onion, ses
    /// clés X25519 et ML-KEM à long terme authentifient le canal.
    pub bundle: PublicBundle,
    /// Secret de découverte pour joindre son service onion (`None` si sa clé
    /// X25519 est invalide : on tente alors sans).
    pub acces: Option<Zeroizing<[u8; 32]>>,
    /// Clé publique de découverte qu'il présente pour joindre le nôtre :
    /// notre service l'autorise (`None` : clé invalide, pas autorisé).
    pub autorise: Option<[u8; 32]>,
}

/// Au-delà, le descripteur risque de dépasser la taille admise par Tor
/// (50 Ko) : arti le dit, et on refuse d'ajouter soi-même plus de contacts.
pub const MAX_AUTORISES: usize = 160;

/// Clés publiques à autoriser sur notre service.
fn autorises(annuaire: &Mutex<Vec<Correspondant>>) -> Vec<[u8; 32]> {
    annuaire.lock().map(|v| v.iter().filter_map(|c| c.autorise).collect()).unwrap_or_default()
}

impl Correspondant {
    /// Sa clé Ed25519, qui donne son adresse onion.
    fn ed(&self) -> [u8; 32] {
        self.bundle.ed.to_bytes()
    }
}

/// Le correspondant `ed`, s'il est connu.
fn correspondant(annuaire: &Mutex<Vec<Correspondant>>, ed: &[u8; 32]) -> Option<Correspondant> {
    annuaire.lock().ok()?.iter().find(|c| c.bundle.ed.as_bytes() == ed).cloned()
}

/// Le moteur réseau, dans son fil. S'arrête quand on le lâche.
pub struct Reseau {
    etat: Arc<Mutex<EtatReseau>>,
    files: Arc<FilesTor>,
    /// Contacts et membres de groupe : destinataires possibles du trafic de
    /// couverture, et clés de découverte pour les joindre.
    destinataires: Arc<Mutex<Vec<Correspondant>>>,
    couverture: Arc<Mutex<Couverture>>,
    changement: Arc<Notify>,
    annuaire: Arc<Notify>,
    ponts: Arc<Mutex<Vec<Pont>>>,
    reprise: Arc<Notify>,
    arret: Arc<Notify>,
    fil: Option<std::thread::JoinHandle<()>>,
    /// Pour lancer les invitations par code dans le runtime du moteur.
    runtime: tokio::runtime::Handle,
    data: PathBuf,
    /// Client Tor de la session en cours (`None` avant d'avoir rejoint Tor).
    client_tor: Arc<Mutex<Option<tor::Client>>>,
    incompatibles: Incompatibles,
}

impl Reseau {
    /// Lance le moteur pour l'identité `me` et ses files. Rend la main tout
    /// de suite : voir [`Reseau::etat`]. Le fil ne garde de l'identité que
    /// la clé du service onion et les clés du canal (voir [`Cles`]).
    ///
    /// `publier` : publier le service onion pour recevoir. Sans lui (envoi
    /// seul), on livre la file d'envoi sans annoncer sa présence ; deux
    /// processus peuvent alors tourner sur le même dossier de données.
    /// `couverture` : niveau de trafic de couverture (ignoré en envoi seul,
    /// qui livre tout de suite). `destinataires` : voir [`Reseau::fixer_destinataires`].
    pub fn demarrer(
        data: &Path,
        me: &Identity,
        files: Arc<FilesTor>,
        publier: bool,
        couverture: Couverture,
        destinataires: Vec<Correspondant>,
        ponts: Vec<Pont>,
    ) -> Result<Reseau> {
        let rt = tor::runtime()?;
        let etat = Arc::new(Mutex::new(EtatReseau::Demarrage("connecting to Tor".into())));
        let arret = Arc::new(Notify::new());
        let destinataires = Arc::new(Mutex::new(destinataires));
        let couverture = Arc::new(Mutex::new(couverture));
        let changement = Arc::new(Notify::new());
        let annuaire = Arc::new(Notify::new());
        let ponts = Arc::new(Mutex::new(ponts));
        let reprise = Arc::new(Notify::new());
        let client_tor = Arc::new(Mutex::new(None));
        let incompatibles = Incompatibles::default();
        let reglages = Reglages {
            publier,
            couverture: couverture.clone(),
            changement: changement.clone(),
            destinataires: destinataires.clone(),
            annuaire: annuaire.clone(),
            ponts: ponts.clone(),
            reprise: reprise.clone(),
            client_tor: client_tor.clone(),
            incompatibles: incompatibles.clone(),
        };
        let cles = Cles { ed: me.ed.clone(), canal: Arc::new(Moi::new(me)) };
        let runtime = rt.handle().clone();
        let (data, f, e, a) = (data.to_path_buf(), files.clone(), etat.clone(), arret.clone());
        let dossier = data.clone();
        let fil = std::thread::Builder::new()
            .name("tavern-reseau".into())
            .spawn(move || {
                rt.block_on(async {
                    tokio::select! {
                        () = moteur(&data, &cles, &f, &e, &reglages) => {}
                        () = a.notified() => {}
                    }
                });
                rt.shutdown_background();
            })
            .context("starting the network thread")?;
        Ok(Reseau {
            etat,
            files,
            destinataires,
            couverture,
            changement,
            annuaire,
            ponts,
            reprise,
            arret,
            fil: Some(fil),
            runtime,
            data: dossier,
            client_tor,
            incompatibles,
        })
    }

    pub fn etat(&self) -> EtatReseau {
        self.etat.lock().map(|e| e.clone()).unwrap_or_else(|_| EtatReseau::Erreur("unreadable state".into()))
    }

    /// Correspondants (clé Ed25519) qui ont annoncé une autre version
    /// majeure que la nôtre, et laquelle : rien ne passe entre nous.
    pub fn incompatibles(&self) -> Vec<([u8; 32], u8)> {
        self.incompatibles.lock().map(|m| m.iter().map(|(e, v)| (*e, *v)).collect()).unwrap_or_default()
    }

    /// Nombre d'objets qui attendent leur destinataire.
    pub fn en_attente(&self) -> usize {
        self.files.en_attente()
    }

    /// Change le niveau de trafic de couverture, sans redémarrer.
    pub fn fixer_couverture(&self, c: Couverture) {
        if let Ok(mut n) = self.couverture.lock() {
            *n = c;
        }
        self.changement.notify_one();
    }

    /// Change les ponts : la connexion à Tor est refaite tout de suite avec eux
    /// (sans pont : connexion directe).
    pub fn fixer_ponts(&self, v: Vec<Pont>) {
        if let Ok(mut p) = self.ponts.lock() {
            *p = v;
        }
        self.reprise.notify_one();
    }

    /// Met à jour nos correspondants (après l'ajout ou la suppression d'un
    /// contact, ou une nouvelle liste de groupe) : destinataires du trafic de
    /// couverture, et clients autorisés de notre service onion, rechargés
    /// à chaud s'ils ont changé.
    pub fn fixer_destinataires(&self, v: Vec<Correspondant>) {
        if let Ok(mut d) = self.destinataires.lock() {
            *d = v;
        }
        self.annuaire.notify_one();
    }

    /// Noms des objets pas encore livrés (voir [`FilesTor::noms_en_attente`]).
    pub fn noms_en_attente(&self) -> HashSet<String> {
        self.files.noms_en_attente()
    }

    /// Invite un contact par code (voir [`crate::invitation`]) : le code
    /// est tiré une fois Tor rejoint, et paraît dans [`Invitation::suivi`].
    /// `moi` : notre bundle, remis à l'invité.
    pub fn inviter(&self, moi: PublicBundle) -> Invitation {
        self.invitation(None, moi)
    }

    /// Accepte l'invitation d'un contact, par son code.
    pub fn accepter(&self, code: invitation::Code, moi: PublicBundle) -> Invitation {
        self.invitation(Some(code), moi)
    }

    /// Lance une invitation (hôte sans code, invité avec) sur le client Tor
    /// du moteur, dès qu'il a rejoint Tor.
    fn invitation(&self, code: Option<invitation::Code>, moi: PublicBundle) -> Invitation {
        let suivi = Arc::new(Mutex::new(Suivi::default()));
        let (s, slot, data) = (suivi.clone(), self.client_tor.clone(), self.data.clone());
        let tache = self.runtime.spawn(async move {
            let noter = |e: Etape| {
                if let Ok(mut g) = s.lock() {
                    match e {
                        Etape::Avancement(t) => g.etape = t,
                        Etape::Code { code, expire } => g.code = Some((code, expire)),
                        Etape::Prete => {
                            g.prete = true;
                            g.etape = "ready: your contact can enter the code".into();
                        }
                    }
                }
            };
            // Le client Tor du moteur, dès qu'il a rejoint le réseau (le
            // détail de la connexion est déjà affiché par l'interface).
            let client = loop {
                if let Some(c) = slot.lock().ok().and_then(|c| c.clone()) {
                    break c;
                }
                noter(Etape::Avancement("waiting for the connection to Tor…".into()));
                tokio::time::sleep(Duration::from_secs(1)).await;
            };
            let fin = match &code {
                None => invitation::heberger(&data, &client, &moi, &noter).await,
                Some(c) => invitation::rejoindre(&client, c, &moi, &noter).await,
            };
            if let Ok(mut g) = s.lock() {
                g.fin = Some(fin.map_err(|e| format!("{e:#}")));
            }
        });
        Invitation { suivi, tache }
    }
}

/// Où en est une invitation par code.
#[derive(Clone, Default)]
pub struct Suivi {
    /// Hôte : le code à donner, et quand il expire.
    pub code: Option<(String, std::time::SystemTime)>,
    /// Hôte : l'invitation est publiée, le contact peut saisir le code.
    pub prete: bool,
    /// Dernière étape, à afficher.
    pub etape: String,
    /// Fin : le bundle de l'autre (à enregistrer comme contact), ou l'erreur.
    pub fin: Option<Result<PublicBundle, String>>,
}

/// Invitation par code en cours. La lâcher l'arrête, et le service
/// temporaire de l'hôte avec elle : le code ne sert plus.
pub struct Invitation {
    suivi: Arc<Mutex<Suivi>>,
    tache: tokio::task::JoinHandle<()>,
}

impl Invitation {
    pub fn suivi(&self) -> Suivi {
        self.suivi.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

impl Drop for Invitation {
    fn drop(&mut self) {
        self.tache.abort();
    }
}

impl Drop for Reseau {
    fn drop(&mut self) {
        self.arret.notify_one();
        if let Some(f) = self.fil.take() {
            let _ = f.join();
        }
    }
}

fn changer(etat: &Mutex<EtatReseau>, e: EtatReseau) {
    if let Ok(mut g) = etat.lock() {
        *g = e;
    }
}

/// Boucle principale : une session, et une nouvelle après une panne.
/// Ce que le fil réseau doit savoir de l'interface.
struct Reglages {
    publier: bool,
    couverture: Arc<Mutex<Couverture>>,
    /// Réveille le moteur quand le niveau change.
    changement: Arc<Notify>,
    destinataires: Arc<Mutex<Vec<Correspondant>>>,
    /// Signale un changement de correspondants (clients autorisés).
    annuaire: Arc<Notify>,
    /// Ponts WebTunnel (vide : connexion directe à Tor).
    ponts: Arc<Mutex<Vec<Pont>>>,
    /// Refait la connexion à Tor quand les ponts changent.
    reprise: Arc<Notify>,
    /// Client Tor de la session, prêté aux invitations par code.
    client_tor: Arc<Mutex<Option<tor::Client>>>,
    /// Correspondants d'une autre version majeure, pour l'interface.
    incompatibles: Incompatibles,
}

/// Prête le client Tor de la session aux invitations, et le reprend quand
/// la session finit (une invitation en cours garde le sien).
struct Pret<'a>(&'a Mutex<Option<tor::Client>>);

impl<'a> Pret<'a> {
    fn new(slot: &'a Mutex<Option<tor::Client>>, client: &tor::Client) -> Self {
        if let Ok(mut c) = slot.lock() {
            *c = Some(client.clone());
        }
        Pret(slot)
    }
}

impl Drop for Pret<'_> {
    fn drop(&mut self) {
        if let Ok(mut c) = self.0.lock() {
            *c = None;
        }
    }
}

impl Reglages {
    /// Niveau en vigueur ; l'envoi seul livre toujours tout de suite.
    fn niveau(&self) -> Couverture {
        match self.couverture.lock() {
            Ok(c) if self.publier => *c,
            _ => Couverture::Arret,
        }
    }
}

/// Ce que le fil réseau garde de l'identité.
struct Cles {
    /// Clé Ed25519 : donne la clé du service onion.
    ed: ed25519_dalek::SigningKey,
    /// Clés à long terme du canal entre pairs.
    canal: Arc<Moi>,
}

async fn moteur(data: &Path, cles: &Cles, files: &Arc<FilesTor>, etat: &Arc<Mutex<EtatReseau>>, r: &Reglages) {
    loop {
        tokio::select! {
            fin = session(data, cles, files, etat, r) => {
                if let Err(e) = fin {
                    changer(etat, EtatReseau::Erreur(format!("{e:#}")));
                }
                tokio::time::sleep(RELANCE_MIN).await;
            }
            // Nouveaux ponts : la session (client Tor, relais, service) est
            // lâchée et une autre commence aussitôt.
            () = r.reprise.notified() => changer(etat, EtatReseau::Demarrage("connecting to Tor".into())),
        }
    }
}

async fn session(data: &Path, cles: &Cles, files: &Arc<FilesTor>, etat: &Arc<Mutex<EtatReseau>>, r: &Reglages) -> Result<()> {
    let publier = r.publier;
    let e = etat.clone();
    let ponts = r.ponts.lock().map(|p| p.clone()).unwrap_or_default();
    let (client, _relais) = tor::amorcer(data, &ponts, &move |s: &str| changer(&e, EtatReseau::Demarrage(s.to_string()))).await?;
    let _pret = Pret::new(&r.client_tor, &client);
    let mut accueil = if publier {
        changer(etat, EtatReseau::Demarrage("publishing the onion service".into()));
        Some(accueillir(data, &client, cles, files, etat, r)?)
    } else {
        changer(etat, EtatReseau::EnLigne);
        None
    };

    // Livraisons : à chaque dépôt, et toutes les 30 s pour les contacts en
    // attente. Elles commencent sans attendre la publication du service.
    let mut relances = Relances::new();
    let couvertures = Arc::new(Semaphore::new(MAX_COUVERTURES));
    loop {
        files.nettoyer_arrivees(ARRIVEES_ABANDONNEES);
        match r.niveau().moyenne() {
            None => {
                livrer(&client, &cles.canal, files, r, &mut relances, usize::MAX).await;
                tokio::select! {
                    () = files.reveil.notified() => {}
                    () = r.changement.notified() => {}
                    () = tokio::time::sleep(RELANCE_MIN) => {}
                }
            }
            Some(m) => {
                // Un dépôt ne réveille pas le moteur : le message attend le tic.
                // Un changement de niveau, si : le nouveau rythme s'applique tout de suite.
                tokio::select! {
                    () = tokio::time::sleep(tirage(m)) => {}
                    () = r.changement.notified() => continue,
                }
                // Un seul destinataire par tic : un envoi de groupe s'étale sur
                // plusieurs tics, mêlé aux faux messages, au lieu d'une rafale
                // qui trahirait le nombre de membres.
                if livrer(&client, &cles.canal, files, r, &mut relances, 1).await == 0 {
                    let dest = r.destinataires.lock().ok().and_then(|d| {
                        use rand::seq::IndexedRandom;
                        d.choose(&mut crate::crypto::rng()).cloned()
                    });
                    // Un contact hors ligne ne doit pas bloquer l'horloge : en tâche à part.
                    if let (Some(d), Ok(jeton)) = (dest, couvertures.clone().try_acquire_owned()) {
                        let (c, moi, inc) = (client.clone(), cles.canal.clone(), r.incompatibles.clone());
                        tokio::spawn(async move {
                            if let Ok(Err(e)) = tokio::time::timeout(DELAI_COUVERTURE, couvrir(&c, &moi, &d)).await {
                                noter_incompatible(&inc, &e);
                            }
                            drop(jeton);
                        });
                    }
                }
            }
        }
        if let Some(a) = accueil.as_mut()
            && a.0.is_finished()
        {
            return match (&mut a.0).await {
                Ok(Err(e)) => Err(e),
                _ => Err(anyhow!("onion service stopped")),
            };
        }
    }
}

/// Tâche arrêtée quand on la lâche. À la fin d'une session (panne, nouveaux
/// ponts), le service onion qu'elle porte s'arrête ainsi avec elle, au lieu
/// de rester publié à côté de celui de la session suivante.
struct Tache<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for Tache<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Objets à livrer maintenant, regroupés par destinataire : celui qui attend
/// depuis le plus longtemps d'abord, sans ceux en attente de relance. Oublie
/// les relances des destinataires qui n'ont plus rien en attente.
fn a_livrer(files: &FilesTor, relances: &mut Relances) -> Vec<([u8; 32], Vec<Sortant>)> {
    let mut v: Vec<([u8; 32], Vec<Sortant>)> = Vec::new();
    // `sortants()` est trié du plus ancien au plus récent : l'ordre est gardé.
    for s in files.sortants() {
        match v.iter_mut().find(|(d, _)| *d == s.dest) {
            Some((_, objets)) => objets.push(s),
            None => v.push((s.dest, vec![s])),
        }
    }
    relances.retain(|d, _| v.iter().any(|(dest, _)| dest == d));
    let maintenant = Instant::now();
    v.retain(|(d, _)| relances.get(d).is_none_or(|(quand, _)| *quand <= maintenant));
    v
}

/// Envoie un faux message à `dest` : même connexion, même taille et même
/// échange qu'un message court.
async fn couvrir(client: &tor::Client, moi: &Moi, dest: &Correspondant) -> Result<()> {
    let flux = tor::joindre(client, &dest.ed(), dest.acces.as_deref()).await?;
    couvrir_sur(flux, moi, &dest.bundle).await
}

/// Faux message sur une connexion ouverte vers `eux` (voir [`couvrir`]).
async fn couvrir_sur<S: futures::AsyncRead + futures::AsyncWrite + Unpin>(mut flux: S, moi: &Moi, eux: &PublicBundle) -> Result<()> {
    let (mut canal, mut buf) = ouvrir_canal(&mut flux, moi, eux).await?;
    ecrire(&mut flux, &mut canal, &protocole::encoder(&protocole::bourrage())?, INACTIVITE).await?;
    lire_accuse(&mut flux, &mut canal, &mut buf).await?;
    ecrire(&mut flux, &mut canal, &protocole::encoder(&Trame::Fin)?, INACTIVITE).await
}

/// Côté client : protocole et poignée de main du canal vers `eux` (voir
/// [`crate::canal`]), qui partent ensemble, puis échange des annonces de
/// version. Rend le canal, et ce qui a déjà été lu au-delà de l'annonce.
async fn ouvrir_canal<S: futures::AsyncRead + futures::AsyncWrite + Unpin>(flux: &mut S, moi: &Moi, eux: &PublicBundle) -> Result<(Canal, Vec<u8>)> {
    ouvrir_canal_avec(flux, moi, eux, Annonce::NOTRE).await
}

/// [`ouvrir_canal`] avec une annonce donnée (les tests en font d'autres versions).
async fn ouvrir_canal_avec<S: futures::AsyncRead + futures::AsyncWrite + Unpin>(
    flux: &mut S,
    moi: &Moi,
    eux: &PublicBundle,
    annonce: Annonce,
) -> Result<(Canal, Vec<u8>)> {
    let (ouverture, appel) = canal::appeler(moi, eux)?;
    tokio::time::timeout(INACTIVITE, async {
        flux.write_all(&[MAGIC.as_slice(), &ouverture].concat()).await?;
        flux.flush().await
    })
    .await??;
    let mut reponse = vec![0u8; canal::REPONSE_LEN];
    tokio::time::timeout(INACTIVITE, flux.read_exact(&mut reponse)).await.context("peer silent")??;
    let mut canal = appel.conclure(moi, &reponse)?;
    // Notre annonce d'abord ; la sienne ne vient qu'une fois la nôtre
    // ouverte, c'est-à-dire de qui détient les clés du destinataire.
    let mut buf = Vec::new();
    ecrire(flux, &mut canal, &protocole::encoder(&Trame::Annonce(annonce))?, INACTIVITE).await?;
    let clair = lire(flux, &mut canal, &mut buf, tokio::time::Instant::now() + INACTIVITE, INACTIVITE).await?;
    let son = lire_annonce(&clair)?;
    if !son.compatible() {
        return Err(Incompatible { ed: eux.ed.to_bytes(), majeure: son.majeure }.into());
    }
    Ok((canal, buf))
}

/// Un enregistrement qui doit porter exactement une annonce.
fn lire_annonce(clair: &[u8]) -> Result<Annonce> {
    match protocole::decoder(clair) {
        Ok(Some((Trame::Annonce(a), n))) if n == clair.len() => Ok(a),
        _ => bail!("version announcement expected"),
    }
}

/// Scelle une trame dans le canal et l'écrit, en `delai` au plus.
async fn ecrire<S: futures::AsyncWrite + Unpin>(flux: &mut S, canal: &mut Canal, trame: &[u8], delai: Duration) -> Result<()> {
    let e = canal.sceller(trame)?;
    tokio::time::timeout(delai, async {
        flux.write_all(&e).await?;
        flux.flush().await
    })
    .await??;
    Ok(())
}

/// Lit le prochain enregistrement du canal et le rend en clair : attend
/// qu'il soit complet (sa taille est bornée par le canal), avant
/// `echeance`, sans rester plus de `inactivite` sans rien recevoir. `buf`
/// garde ce qui a été lu au-delà, pour l'enregistrement suivant.
async fn lire<S: futures::AsyncRead + Unpin>(
    flux: &mut S,
    canal: &mut Canal,
    buf: &mut Vec<u8>,
    echeance: tokio::time::Instant,
    inactivite: Duration,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut morceau = vec![0u8; 64 * 1024];
    loop {
        if let Some((clair, n)) = canal.ouvrir(buf)? {
            buf.drain(..n);
            return Ok(clair);
        }
        let limite = echeance.min(tokio::time::Instant::now() + inactivite);
        let lu = tokio::time::timeout_at(limite, flux.read(&mut morceau)).await.map_err(|_| anyhow!("peer too slow"))??;
        if lu == 0 {
            bail!("connection closed");
        }
        buf.extend_from_slice(morceau.get(..lu).unwrap_or_default());
    }
}

/// Accusé d'un objet ou d'un bourrage : un enregistrement d'un octet, que
/// seul le vrai destinataire peut sceller.
async fn lire_accuse<S: futures::AsyncRead + Unpin>(flux: &mut S, canal: &mut Canal, buf: &mut Vec<u8>) -> Result<u8> {
    let clair = lire(flux, canal, buf, tokio::time::Instant::now() + INACTIVITE, INACTIVITE).await?;
    match clair.as_slice() {
        [r] => Ok(*r),
        _ => bail!("invalid acknowledgement"),
    }
}

/// Publie le service onion, restreint à nos correspondants, et range ce que
/// les pairs livrent. La tâche rendue porte le service : elle se termine
/// s'il s'arrête, et l'arrête si on la lâche.
///
/// Elle suit les changements de correspondants. Un ajout est autorisé à
/// chaud (nouveau descripteur). Un retrait relance le service avec de
/// nouveaux points d'introduction (voir [`tor::lancer_service`]) : le retiré
/// ne peut plus nous joindre, même avec le descripteur qu'il a déjà lu, et
/// nous restons injoignables le temps de la nouvelle publication.
fn accueillir(
    data: &Path,
    client: &tor::Client,
    cles: &Cles,
    files: &Arc<FilesTor>,
    etat: &Arc<Mutex<EtatReseau>>,
    r: &Reglages,
) -> Result<Tache<Result<()>>> {
    let mut actuels = autorises(&r.destinataires);
    // Le premier lancement a lieu ici : son erreur remonte à la session.
    let mut lance = tor::lancer_service(data, client, tor::cle_onion(&cles.ed)?, &actuels)?;
    let (data, client, ed, moi) = (data.to_path_buf(), client.clone(), cles.ed.clone(), cles.canal.clone());
    let (files, etat) = (files.clone(), etat.clone());
    let (annuaire, signal, incompatibles) = (r.destinataires.clone(), r.annuaire.clone(), r.incompatibles.clone());
    Ok(Tache(tokio::spawn(async move {
        loop {
            let (service, demandes) = lance;
            {
                let mut accueil = Tache(tokio::spawn(recevoir(demandes, files.clone(), moi.clone(), annuaire.clone(), incompatibles.clone())));
                // L'état passe à « en ligne » quand le service est publié.
                let mut publication = std::pin::pin!(tor::attendre_publication(&service));
                let mut publie = false;
                loop {
                    tokio::select! {
                        fin = &mut publication, if !publie => {
                            publie = true;
                            match fin {
                                Ok(()) => changer(&etat, EtatReseau::EnLigne),
                                Err(err) => changer(&etat, EtatReseau::Erreur(format!("{err:#}"))),
                            }
                        }
                        () = signal.notified() => {
                            let nouveaux = autorises(&annuaire);
                            if nouveaux == actuels {
                                continue;
                            }
                            let retrait = actuels.iter().any(|k| !nouveaux.contains(k));
                            actuels = nouveaux;
                            if retrait {
                                break;
                            }
                            if let Err(err) = tor::restreindre(&service, &actuels) {
                                changer(&etat, EtatReseau::Erreur(format!("{err:#}")));
                            }
                        }
                        _ = &mut accueil.0 => bail!("onion service stopped"),
                    }
                }
            }
            // Retrait : ce service s'arrête (ses points d'introduction
            // ferment leurs circuits) et un autre, neuf, le remplace.
            drop(service);
            changer(&etat, EtatReseau::Demarrage("new introduction points (access revoked)".into()));
            lance = tor::lancer_service(&data, &client, tor::cle_onion(&ed)?, &actuels)?;
        }
    })))
}

/// Connexions entrantes : chaque pair livre ses objets, [`MAX_CONNEXIONS`]
/// au plus en même temps.
async fn recevoir(
    demandes: impl futures::Stream<Item = tor_hsservice::StreamRequest>,
    files: Arc<FilesTor>,
    moi: Arc<Moi>,
    annuaire: Arc<Mutex<Vec<Correspondant>>>,
    incompatibles: Incompatibles,
) {
    let places = Arc::new(Semaphore::new(MAX_CONNEXIONS));
    let mut demandes = std::pin::pin!(demandes);
    while let Some(req) = demandes.next().await {
        let Ok(place) = places.clone().acquire_owned().await else { break };
        let (f, moi, annuaire, inc) = (files.clone(), moi.clone(), annuaire.clone(), incompatibles.clone());
        tokio::spawn(async move {
            if let Ok(flux) = req.accept(tor_cell::relaycell::msg::Connected::new_empty()).await
                && let Err(e) = servir(flux, &f, &moi, &annuaire, DELAIS).await
            {
                noter_incompatible(&inc, &e);
            }
            drop(place);
        });
    }
}

/// Reçoit les objets d'un pair et les range dans la file d'arrivée.
///
/// Le pair n'est authentifié qu'au premier enregistrement qui s'ouvre (voir
/// [`canal::Accueil`]) : rien n'est rangé avant. Un enregistrement qui ne
/// s'ouvre pas (faux client, inconnu, données altérées) ferme la connexion
/// sans réponse.
async fn servir<S: futures::AsyncRead + futures::AsyncWrite + Unpin>(
    flux: S,
    files: &FilesTor,
    moi: &Moi,
    annuaire: &Mutex<Vec<Correspondant>>,
    d: Delais,
) -> Result<()> {
    servir_avec(flux, files, moi, annuaire, d, Annonce::NOTRE).await
}

/// [`servir`] avec une annonce donnée (les tests en font d'autres versions).
async fn servir_avec<S: futures::AsyncRead + futures::AsyncWrite + Unpin>(
    mut flux: S,
    files: &FilesTor,
    moi: &Moi,
    annuaire: &Mutex<Vec<Correspondant>>,
    d: Delais,
    annonce: Annonce,
) -> Result<()> {
    let fin = tokio::time::Instant::now() + d.connexion;
    let mut magic = [0u8; 4];
    tokio::time::timeout(d.inactivite, flux.read_exact(&mut magic)).await??;
    if &magic != MAGIC {
        bail!("unknown protocol");
    }
    // Ouverture de taille fixe, lue en entier dans le délai d'inactivité.
    let mut ouverture = vec![0u8; canal::OUVERTURE_LEN];
    tokio::time::timeout(d.inactivite, flux.read_exact(&mut ouverture)).await.map_err(|_| anyhow!("peer too slow"))??;
    let accueil = canal::accueillir(moi, &ouverture, |ed| correspondant(annuaire, ed).map(|c| c.bundle))?;
    tokio::time::timeout(d.inactivite, async {
        flux.write_all(&accueil.reponse).await?;
        flux.flush().await
    })
    .await??;
    let (mut canal, client) = (accueil.canal, accueil.client);
    let mut buf: Vec<u8> = Vec::new();
    // Son annonce : le premier enregistrement qui s'ouvre, donc d'un pair
    // authentifié. La nôtre en réponse, même s'il est d'une autre version
    // majeure : il saura dire pourquoi rien ne passe.
    let echeance = (tokio::time::Instant::now() + d.trame).min(fin);
    let son = lire_annonce(&lire(&mut flux, &mut canal, &mut buf, echeance, d.inactivite).await?)?;
    ecrire(&mut flux, &mut canal, &protocole::encoder(&Trame::Annonce(annonce))?, d.inactivite).await?;
    if !son.compatible() {
        return Err(Incompatible { ed: client, majeure: son.majeure }.into());
    }
    for _ in 0..protocole::MAX_OBJETS {
        // Un enregistrement complet (sa taille est bornée par le canal),
        // avant son échéance et celle de la connexion, contient une trame
        // entière, et rien d'autre.
        let echeance = (tokio::time::Instant::now() + d.trame).min(fin);
        let clair = lire(&mut flux, &mut canal, &mut buf, echeance, d.inactivite).await?;
        let trame = match protocole::decoder(&clair) {
            Ok(Some((t, n))) if n == clair.len() => t,
            Ok(_) => {
                let _ = ecrire(&mut flux, &mut canal, &[REFUSE], d.inactivite).await;
                bail!("record that does not hold exactly one frame");
            }
            Err(e) => {
                let _ = ecrire(&mut flux, &mut canal, &[REFUSE], d.inactivite).await;
                return Err(e);
            }
        };
        match trame {
            Trame::Fin => return Ok(()),
            // Une seule annonce, en tête : une autre ici est une faute.
            Trame::Annonce(_) => {
                let _ = ecrire(&mut flux, &mut canal, &[REFUSE], d.inactivite).await;
                bail!("second version announcement");
            }
            // Trafic de couverture : jeté sans rien écrire, mais acquitté
            // comme un vrai message (même échange vu de l'extérieur).
            Trame::Bourrage(_) => ecrire(&mut flux, &mut canal, &[ACCEPTE], d.inactivite).await?,
            Trame::Objet { nom, octets } => {
                let reponse = match files.stocker_arrivee(&client, &nom, &octets) {
                    Ok(true) => ACCEPTE,
                    Ok(false) => PLEIN,
                    Err(_) => REFUSE,
                };
                ecrire(&mut flux, &mut canal, &[reponse], d.inactivite).await?;
                if reponse != ACCEPTE {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

/// Livre la file d'envoi à `max` destinataires au plus (voir [`a_livrer`]).
/// Renvoie le nombre de destinataires essayés : 0 s'il n'y avait rien à livrer.
async fn livrer(client: &tor::Client, moi: &Moi, files: &FilesTor, r: &Reglages, relances: &mut Relances, max: usize) -> usize {
    let prets = a_livrer(files, relances);
    let essais = prets.len().min(max);
    for (dest, objets) in prets.into_iter().take(max) {
        // Sans ses clés, pas de canal : un destinataire qui n'est plus connu
        // attend (le démarrage suivant purge ce qui lui était destiné).
        let fait = match correspondant(&r.destinataires, &dest) {
            Some(c) => livrer_a(client, moi, files, &c, &objets).await,
            None => Err(anyhow!("unknown recipient")),
        };
        match fait {
            Ok(()) => {
                relances.remove(&dest);
            }
            Err(e) => {
                noter_incompatible(&r.incompatibles, &e);
                let echecs = relances.get(&dest).map_or(0, |(_, n)| *n).saturating_add(1);
                let delai = RELANCE_MIN.saturating_mul(1 << echecs.min(5)).min(RELANCE_MAX);
                relances.insert(dest, (Instant::now() + delai, echecs));
            }
        }
    }
    essais
}

/// Livre les objets d'un destinataire sur une connexion à son service onion,
/// avec sa clé de découverte (voir [`Correspondant`]).
async fn livrer_a(client: &tor::Client, moi: &Moi, files: &FilesTor, dest: &Correspondant, objets: &[Sortant]) -> Result<()> {
    let flux = tokio::time::timeout(tor::DELAI, tor::joindre(client, &dest.ed(), dest.acces.as_deref())).await.context("unreachable")??;
    livrer_sur(flux, moi, files, &dest.bundle, objets).await
}

/// Livre les objets sur une connexion ouverte vers `eux`. Un objet ne quitte
/// la file d'envoi que sur l'accusé du vrai destinataire, lu dans le canal.
async fn livrer_sur<S: futures::AsyncRead + futures::AsyncWrite + Unpin>(
    mut flux: S,
    moi: &Moi,
    files: &FilesTor,
    eux: &PublicBundle,
    objets: &[Sortant],
) -> Result<()> {
    let (mut canal, mut buf) = ouvrir_canal(&mut flux, moi, eux).await?;
    for s in objets.iter().take(protocole::MAX_OBJETS) {
        let corps = files.corps_sortant(s)?;
        let trame = protocole::encoder(&Trame::Objet { nom: s.nom.clone(), octets: corps.to_vec() })?;
        // Délai proportionnel à la taille (Tor : quelques centaines de Ko/s au moins).
        let delai = INACTIVITE + Duration::from_secs((trame.len() / 50_000) as u64);
        ecrire(&mut flux, &mut canal, &trame, delai).await?;
        match lire_accuse(&mut flux, &mut canal, &mut buf).await? {
            // Livré : il ne repartira pas.
            ACCEPTE => {
                let _ = fs::remove_file(&s.fichier);
            }
            PLEIN => bail!("recipient's queue full"),
            _ => bail!("object refused by the recipient"),
        }
    }
    ecrire(&mut flux, &mut canal, &protocole::encoder(&Trame::Fin)?, INACTIVITE).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un expéditeur quelconque, pour les tests de la file seule.
    const DE: [u8; 32] = [0xde; 32];

    fn dossier() -> PathBuf {
        let mut r = [0u8; 8];
        crate::crypto::alea(&mut r);
        let d = std::env::temp_dir().join(format!("tavern-reseau-{}", hex::encode(r)));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn files_chiffrees_sans_destinataire_ni_nom_en_clair() {
        let d = dossier();
        let (moi, bob) = (Identity::generate(), Identity::generate());
        let f = FilesTor::new(&d, &moi).unwrap();
        f.deposer(&bob.public, "00aa.tvn", b"enveloppe secrete").unwrap();
        assert_eq!(f.en_attente(), 1);
        let s = f.sortants();
        assert_eq!((s[0].dest, s[0].nom.as_str()), (*bob.public.ed.as_bytes(), "00aa.tvn"));
        assert_eq!(f.corps_sortant(&s[0]).unwrap().as_slice(), b"enveloppe secrete");
        let brut = fs::read(&s[0].fichier).unwrap();
        for motif in [&bob.public.ed.as_bytes()[..], b"00aa", b"secrete"] {
            assert!(!brut.windows(motif.len()).any(|w| w == motif), "en clair dans la file d'envoi");
        }

        assert!(f.stocker_arrivee(bob.public.ed.as_bytes(), "00bb.tvn", b"pour moi").unwrap());
        assert!(f.stocker_arrivee(bob.public.ed.as_bytes(), "00bb.tvn", b"pour moi").unwrap(), "reçu deux fois : gardé une fois");
        assert_eq!(f.arrivees().unwrap(), vec!["00bb.tvn".to_string()]);
        assert_eq!(f.lire("00bb.tvn").unwrap().unwrap(), b"pour moi");
        assert!(f.lire("00cc.tvn").unwrap().is_none());
        for p in lister(&d.join("arrivees"), EXT_ARRIVEE) {
            assert!(!p.to_string_lossy().contains("00bb"), "nom d'objet visible");
            let brut = fs::read(&p).unwrap();
            for motif in [&bob.public.ed.as_bytes()[..], b"00bb", b"pour moi"] {
                assert!(!brut.windows(motif.len()).any(|w| w == motif), "en clair dans la file d'arrivée");
            }
        }
        f.retirer("00bb.tvn");
        assert!(f.arrivees().unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn arrivees_dans_l_ordre_d_arrivee() {
        let d = dossier();
        let f = FilesTor::new(&d, &Identity::generate()).unwrap();
        for nom in ["ff.tvn", "00.tvn", "7a.tvn"] {
            f.stocker_arrivee(&DE, nom, b"x").unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(f.arrivees().unwrap(), ["ff.tvn", "00.tvn", "7a.tvn"]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn fichier_de_file_altere_ou_deplace_refuse() {
        let d = dossier();
        let moi = Identity::generate();
        let f = FilesTor::new(&d, &moi).unwrap();
        f.stocker_arrivee(&DE, "0a.tvn", b"x").unwrap();
        f.stocker_arrivee(&DE, "0b.tvn", b"y").unwrap();
        let (fa, fb) = (f.fichier_arrivee("0a.tvn"), f.fichier_arrivee("0b.tvn"));
        // Échanger deux fichiers : refusé (l'AAD lie le contenu au nom).
        let (a, b) = (fs::read(&fa).unwrap(), fs::read(&fb).unwrap());
        fs::write(&fa, &b).unwrap();
        fs::write(&fb, &a).unwrap();
        assert!(f.lire("0a.tvn").is_err() && f.lire("0b.tvn").is_err());
        assert!(f.arrivees().unwrap().is_empty());
        // Un octet changé : refusé.
        f.stocker_arrivee(&DE, "0c.tvn", b"z").unwrap();
        let fc = f.fichier_arrivee("0c.tvn");
        let mut c = fs::read(&fc).unwrap();
        *c.last_mut().unwrap() ^= 1;
        fs::write(&fc, c).unwrap();
        assert!(f.lire("0c.tvn").is_err());
        // Une autre identité ne lit rien.
        let autre = FilesTor::new(&d, &Identity::generate()).unwrap();
        assert!(autre.arrivees().unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    /// Les deux côtés du protocole, branchés l'un sur l'autre en mémoire.
    #[test]
    fn noms_en_attente_suivent_la_file_d_envoi() {
        let d = dossier();
        let moi = Identity::generate();
        let f = FilesTor::new(&d, &moi).unwrap();
        let bob = Identity::generate().public;
        f.deposer(&bob, "0a.tvn", b"un").unwrap();
        f.deposer(&bob, "0b.tvn", b"deux").unwrap();
        assert_eq!(f.noms_en_attente(), ["0a.tvn", "0b.tvn"].map(String::from).into());
        // Livré : le moteur retire le fichier de la file d'envoi.
        let s = f.sortants().into_iter().find(|s| s.nom == "0a.tvn").unwrap();
        fs::remove_file(&s.fichier).unwrap();
        assert_eq!(f.noms_en_attente(), ["0b.tvn"].map(String::from).into());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn horloge_de_poisson_bornee_et_de_bonne_moyenne() {
        let m = Duration::from_secs(120);
        let tirages: Vec<Duration> = (0..20_000).map(|_| tirage(m)).collect();
        assert!(tirages.iter().all(|t| *t <= m * 10), "borné à 10 fois la moyenne");
        let moyenne = tirages.iter().sum::<Duration>() / tirages.len() as u32;
        assert!(moyenne > Duration::from_secs(110) && moyenne < Duration::from_secs(130), "{moyenne:?}");
        // Sans rythme : les intervalles varient beaucoup.
        assert!(tirages.iter().any(|t| *t < Duration::from_secs(10)) && tirages.iter().any(|t| *t > Duration::from_secs(400)));
    }

    #[test]
    fn niveaux_de_couverture() {
        assert_eq!(Couverture::default(), Couverture::Leger);
        assert_eq!(Couverture::Arret.moyenne(), None);
        for c in [Couverture::Arret, Couverture::Leger, Couverture::Fort] {
            assert_eq!(Couverture::depuis_nom(c.nom()), Some(c));
        }
        assert_eq!(Couverture::depuis_nom("light"), None, "seulement off, low et high");
        assert_eq!(Couverture::depuis_nom("maximum"), None);
    }

    #[test]
    fn vrai_message_pret_sauf_en_attente_de_relance() {
        let d = dossier();
        let f = FilesTor::new(&d, &Identity::generate()).unwrap();
        let bob = Identity::generate().public;
        let mut relances = Relances::new();
        assert!(a_livrer(&f, &mut relances).is_empty(), "rien à livrer : un faux message part");
        f.deposer(&bob, "0a.tvn", b"un").unwrap();
        assert_eq!(a_livrer(&f, &mut relances).len(), 1);
        relances.insert(bob.ed.to_bytes(), (Instant::now() + Duration::from_secs(60), 1));
        assert!(a_livrer(&f, &mut relances).is_empty(), "contact hors ligne en attente de relance");
        let _ = fs::remove_dir_all(&d);
    }

    /// Date un fichier dans le passé (pour simuler l'attente).
    fn vieillir(fichier: &Path, age: Duration) {
        let f = fs::File::options().write(true).open(fichier).unwrap();
        f.set_modified(std::time::SystemTime::now() - age).unwrap();
    }

    #[test]
    fn envoi_de_groupe_un_destinataire_a_la_fois_le_plus_ancien_d_abord() {
        let d = dossier();
        let f = FilesTor::new(&d, &Identity::generate()).unwrap();
        let (bob, carole) = (Identity::generate().public, Identity::generate().public);
        f.deposer(&carole, "0c.tvn", b"c").unwrap();
        f.deposer(&bob, "0b.tvn", b"b1").unwrap();
        f.deposer(&bob, "1b.tvp", b"b2").unwrap();
        for s in f.sortants() {
            let age = if s.dest == carole.ed.to_bytes() { 30 } else { 10 };
            vieillir(&s.fichier, Duration::from_secs(age));
        }
        let mut relances = Relances::new();
        // Un oubli : cette relance vise quelqu'un qui n'attend plus rien.
        relances.insert([7; 32], (Instant::now(), 3));
        let v = a_livrer(&f, &mut relances);
        assert_eq!(v.len(), 2, "un groupe par destinataire, pas par objet");
        assert_eq!(v[0].0, carole.ed.to_bytes(), "celle qui attend depuis le plus longtemps d'abord");
        assert_eq!(v[1].1.len(), 2, "tous les objets de bob partent sur la même connexion");
        assert!(relances.is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn regression_arrivees_jamais_ouvertes_detruites_apres_le_delai() {
        // Quiconque a la clé publique peut joindre le service onion : des
        // objets qu'aucune relève n'ouvre (inconnu, rejeu, message abîmé)
        // restaient pour toujours et finissaient par remplir la file
        // d'arrivée (MAX_ARRIVEES), qui refusait alors les vrais messages.
        let d = dossier();
        let f = FilesTor::new(&d, &Identity::generate()).unwrap();
        let piece = format!("{}.tvp", hex::encode(crate::morceaux::nom_de_piece(&crypto::sha256(b"illisible"))));
        for nom in ["0a.tvn", piece.as_str(), "0c.tvn"] {
            assert!(f.stocker_arrivee(&DE, nom, b"illisible").unwrap());
        }
        vieillir(&f.fichier_arrivee("0a.tvn"), ARRIVEES_ABANDONNEES + Duration::from_secs(60));
        vieillir(&f.fichier_arrivee(&piece), ARRIVEES_ABANDONNEES + Duration::from_secs(60));
        assert_eq!(f.nettoyer_arrivees(ARRIVEES_ABANDONNEES), 2);
        assert_eq!(f.arrivees().unwrap(), vec!["0c.tvn".to_string()], "l'objet récent attend encore sa relève");
        let _ = fs::remove_dir_all(&d);
    }

    /// Un membre d'un groupe connaît le nom des pièces jointes et des
    /// morceaux du groupe : il livrait des déchets sous ce nom chez un autre
    /// membre et écrasait la vraie pièce, illisible ensuite chez sa victime.
    #[test]
    fn regression_piece_ecrasee_par_un_membre() {
        let d = dossier();
        let f = FilesTor::new(&d, &Identity::generate()).unwrap();
        let vraie = b"piece chiffree".to_vec();
        let nom = format!("{}.tvp", hex::encode(crate::morceaux::nom_de_piece(&crypto::sha256(&vraie))));
        assert!(f.stocker_arrivee(&DE, &nom, &vraie).unwrap());
        // Des déchets sous le même nom : refusés, la vraie pièce reste.
        assert!(f.stocker_arrivee(&DE, &nom, b"dechets").is_err());
        assert_eq!(f.lire(&nom).unwrap().unwrap(), vraie);
        // Une pièce sous un nom quelconque n'entre pas non plus ; une enveloppe, si.
        assert!(f.stocker_arrivee(&DE, "00ff.tvp", &vraie).is_err());
        assert!(f.stocker_arrivee(&DE, "00ff.tvn", b"enveloppe").unwrap());
        let _ = fs::remove_dir_all(&d);
    }

    /// Un correspondant qui remplit la file d'arrivée n'en prend que sa part :
    /// les autres livrent encore, et sa part se libère à la relève.
    #[test]
    fn part_de_la_file_par_expediteur() {
        let d = dossier();
        let moi = Identity::generate();
        let mut f = FilesTor::new(&d, &moi).unwrap();
        f.bornes = Bornes { total: 4, par_expediteur: 2 };
        let (bob, carole, dan) = ([0xb0; 32], [0xca; 32], [0xda; 32]);
        assert!(f.stocker_arrivee(&bob, "01.tvn", b"b").unwrap());
        assert!(f.stocker_arrivee(&bob, "02.tvn", b"b").unwrap());
        assert!(!f.stocker_arrivee(&bob, "03.tvn", b"b").unwrap(), "part de bob prise");
        assert!(f.stocker_arrivee(&bob, "02.tvn", b"b").unwrap(), "déjà là : accepté sans prendre de place");
        assert!(f.stocker_arrivee(&carole, "04.tvn", b"c").unwrap(), "les autres livrent encore");
        // L'expéditeur est gardé, chiffré, dans l'en-tête.
        let expediteur = |f: &FilesTor, nom| lire_entete(&f.cle_arrivees, AAD_ARRIVEES, &f.fichier_arrivee(nom)).unwrap().0;
        assert_eq!((expediteur(&f, "02.tvn"), expediteur(&f, "04.tvn")), (bob, carole));
        // La relève libère une place de bob.
        f.retirer("01.tvn");
        assert!(f.stocker_arrivee(&bob, "03.tvn", b"b").unwrap());
        // Au redémarrage, les places sont recomptées d'après les en-têtes.
        let mut g = FilesTor::new(&d, &moi).unwrap();
        g.bornes = f.bornes;
        assert!(!g.stocker_arrivee(&bob, "05.tvn", b"b").unwrap(), "part de bob toujours prise");
        assert!(g.stocker_arrivee(&carole, "05.tvn", b"c").unwrap());
        // La file entière garde sa borne.
        assert!(!g.stocker_arrivee(&dan, "06.tvn", b"d").unwrap(), "file pleine");
        assert_eq!(g.arrivees().unwrap().len(), 4);
        let _ = fs::remove_dir_all(&d);
    }

    /// Un service onion en mémoire : ses files, son identité, ses correspondants.
    struct Service {
        dossier: PathBuf,
        id: Identity,
        files: FilesTor,
        annuaire: Mutex<Vec<Correspondant>>,
    }

    impl Service {
        /// Service de `id`, qui accepte les objets de `connus`.
        fn new(id: Identity, connus: &[&PublicBundle]) -> Self {
            let dossier = dossier();
            let files = FilesTor::new(&dossier, &id).unwrap();
            let annuaire = connus.iter().map(|b| Correspondant { bundle: (*b).clone(), acces: None, autorise: None }).collect();
            Service { dossier, id, files, annuaire: Mutex::new(annuaire) }
        }
    }

    impl Drop for Service {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dossier);
        }
    }

    /// Branche `client` sur le service `s`, en mémoire, avec les délais `d` :
    /// rend ce que disent le service et le client.
    fn brancher<T>(s: &Service, d: Delais, client: impl AsyncFnOnce(Compat) -> T) -> (Result<()>, T) {
        let moi = Moi::new(&s.id);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (a, b) = tokio::io::duplex(1 << 20);
            tokio::join!(servir(Compat(b), &s.files, &moi, &s.annuaire, d), client(Compat(a)))
        })
    }

    /// Le service range chaque objet au nom du pair que le canal a
    /// authentifié, et lui répond « plein » quand sa part est prise.
    #[test]
    fn part_de_l_expediteur_authentifie() {
        let c = Identity::generate();
        let mut s = Service::new(Identity::generate(), &[&c.public]);
        s.files.bornes.par_expediteur = 1;
        let mc = Moi::new(&c);
        let (r, ()) = brancher(&s, DELAIS, async |mut a: Compat| {
            let (mut canal, mut buf) = ouvrir_canal(&mut a, &mc, &s.id.public).await.unwrap();
            for (nom, accuse) in [("01.tvn", ACCEPTE), ("02.tvn", PLEIN)] {
                let trame = protocole::encoder(&Trame::Objet { nom: nom.into(), octets: b"x".to_vec() }).unwrap();
                ecrire(&mut a, &mut canal, &trame, INACTIVITE).await.unwrap();
                assert_eq!(lire_accuse(&mut a, &mut canal, &mut buf).await.unwrap(), accuse);
            }
        });
        assert!(r.is_ok(), "part prise : le service ferme sans erreur");
        assert_eq!(s.files.arrivees().unwrap(), ["01.tvn"]);
        let (de, _) = lire_entete(&s.files.cle_arrivees, AAD_ARRIVEES, &s.files.fichier_arrivee("01.tvn")).unwrap();
        assert_eq!(de, c.public.ed.to_bytes());
    }

    #[test]
    fn livraison_en_memoire() {
        let c = Identity::generate();
        let s = Service::new(Identity::generate(), &[&c.public]);
        let mc = Moi::new(&c);
        let (r, ()) = brancher(&s, DELAIS, async |mut a: Compat| {
            let (mut canal, mut buf) = ouvrir_canal(&mut a, &mc, &s.id.public).await.unwrap();
            // Du bourrage : acquitté comme un vrai message, mais jeté.
            ecrire(&mut a, &mut canal, &protocole::encoder(&protocole::bourrage()).unwrap(), INACTIVITE).await.unwrap();
            assert_eq!(lire_accuse(&mut a, &mut canal, &mut buf).await.unwrap(), ACCEPTE);
            for (nom, octets) in [("01.tvn", &b"un"[..]), ("02.tvn", b"deux")] {
                let trame = protocole::encoder(&Trame::Objet { nom: nom.into(), octets: octets.to_vec() }).unwrap();
                ecrire(&mut a, &mut canal, &trame, INACTIVITE).await.unwrap();
                assert_eq!(lire_accuse(&mut a, &mut canal, &mut buf).await.unwrap(), ACCEPTE);
            }
            // Un nom piégé : refusé, la connexion se ferme.
            let piege = [&[1u8, 8][..], b"../x.tvn", &0u32.to_be_bytes()].concat();
            ecrire(&mut a, &mut canal, &piege, INACTIVITE).await.unwrap();
            assert_eq!(lire_accuse(&mut a, &mut canal, &mut buf).await.unwrap(), REFUSE);
        });
        assert!(r.is_err());
        assert_eq!(s.files.arrivees().unwrap(), ["01.tvn", "02.tvn"], "le bourrage n'est pas rangé");
    }

    /// Un objet livré à un imposteur du service onion du destinataire, qui
    /// n'a pas ses clés : ni lu, ni acquitté, il reste dans la file d'envoi.
    #[test]
    fn faux_destinataire_ni_lecture_ni_accuse() {
        let (c, vrai) = (Identity::generate(), Identity::generate());
        let imposteur = Service::new(Identity::generate(), &[&c.public]);
        let d = dossier();
        let fc = FilesTor::new(&d, &c).unwrap();
        fc.deposer(&vrai.public, "0a.tvn", b"enveloppe").unwrap();
        let mc = Moi::new(&c);
        let (r, livre) = brancher(&imposteur, DELAIS, async |a: Compat| livrer_sur(a, &mc, &fc, &vrai.public, &fc.sortants()).await);
        assert!(r.is_err() && livre.is_err());
        assert_eq!(fc.en_attente(), 1, "pas d'accusé : l'objet repartira");
        assert!(imposteur.files.arrivees().unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    /// Un pair que le service ne compte pas parmi ses correspondants : rien
    /// n'est rangé, rien n'est acquitté.
    #[test]
    fn client_inconnu_rien_range() {
        let c = Identity::generate();
        let s = Service::new(Identity::generate(), &[]);
        let d = dossier();
        let fc = FilesTor::new(&d, &c).unwrap();
        fc.deposer(&s.id.public, "0a.tvn", b"enveloppe").unwrap();
        let mc = Moi::new(&c);
        let (r, livre) = brancher(&s, DELAIS, async |a: Compat| livrer_sur(a, &mc, &fc, &s.id.public, &fc.sortants()).await);
        assert!(r.is_err() && livre.is_err());
        assert_eq!(fc.en_attente(), 1);
        assert!(s.files.arrivees().unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    /// Un client d'une autre version majeure : le service lui répond par son
    /// annonce (il saura pourquoi), ne range rien, et le signale.
    #[test]
    fn client_d_une_autre_majeure_signale() {
        let c = Identity::generate();
        let s = Service::new(Identity::generate(), &[&c.public]);
        let mc = Moi::new(&c);
        let deux = Annonce { majeure: crate::version::MAJEURE + 1, capacites: 0 };
        let (r, ouvert) = brancher(&s, DELAIS, async |mut a: Compat| ouvrir_canal_avec(&mut a, &mc, &s.id.public, deux).await.map(|_| ()));
        assert!(ouvert.is_ok(), "le client a reçu l'annonce du service");
        let e = r.unwrap_err();
        let i = e.downcast_ref::<Incompatible>().expect("incompatibilité");
        assert_eq!((i.ed, i.majeure), (c.public.ed.to_bytes(), deux.majeure));
        let notes = Mutex::new(HashMap::new());
        noter_incompatible(&notes, &e);
        noter_incompatible(&notes, &anyhow!("autre panne"));
        assert_eq!(notes.lock().unwrap().clone(), HashMap::from([(c.public.ed.to_bytes(), deux.majeure)]));
        assert!(e.to_string().contains("update tavern"), "{e}");
        assert!(s.files.arrivees().unwrap().is_empty());
    }

    /// Un service d'une autre version majeure : le client le dit, sans rien livrer.
    #[test]
    fn service_d_une_autre_majeure_signale() {
        let c = Identity::generate();
        let s = Service::new(Identity::generate(), &[&c.public]);
        let d = dossier();
        let fc = FilesTor::new(&d, &c).unwrap();
        fc.deposer(&s.id.public, "0a.tvn", b"enveloppe").unwrap();
        let (mc, ms) = (Moi::new(&c), Moi::new(&s.id));
        let deux = Annonce { majeure: crate::version::MAJEURE + 1, capacites: 0 };
        let (rt, sortants) = (tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap(), fc.sortants());
        let (r, livre) = rt.block_on(async {
            let (a, b) = tokio::io::duplex(1 << 20);
            tokio::join!(
                servir_avec(Compat(b), &s.files, &ms, &s.annuaire, DELAIS, deux),
                livrer_sur(Compat(a), &mc, &fc, &s.id.public, &sortants)
            )
        });
        let e = livre.unwrap_err();
        let i = e.downcast_ref::<Incompatible>().expect("incompatibilité");
        assert_eq!((i.ed, i.majeure), (s.id.public.ed.to_bytes(), deux.majeure));
        assert!(r.is_err(), "connexion fermée sans objet");
        assert_eq!(fc.en_attente(), 1, "rien de livré");
        let _ = fs::remove_dir_all(&d);
    }

    /// Des capacités inconnues (une 1.x plus récente) sont ignorées : la
    /// livraison se fait comme d'habitude.
    #[test]
    fn capacites_inconnues_ignorees() {
        let c = Identity::generate();
        let s = Service::new(Identity::generate(), &[&c.public]);
        let mc = Moi::new(&c);
        let futur = Annonce { majeure: crate::version::MAJEURE, capacites: u64::MAX };
        let (r, ()) = brancher(&s, DELAIS, async |mut a: Compat| {
            let (mut canal, mut buf) = ouvrir_canal_avec(&mut a, &mc, &s.id.public, futur).await.unwrap();
            let trame = protocole::encoder(&Trame::Objet { nom: "01.tvn".into(), octets: b"un".to_vec() }).unwrap();
            ecrire(&mut a, &mut canal, &trame, INACTIVITE).await.unwrap();
            assert_eq!(lire_accuse(&mut a, &mut canal, &mut buf).await.unwrap(), ACCEPTE);
            // Une seconde annonce, elle, est une faute.
            ecrire(&mut a, &mut canal, &protocole::encoder(&Trame::Annonce(futur)).unwrap(), INACTIVITE).await.unwrap();
            assert_eq!(lire_accuse(&mut a, &mut canal, &mut buf).await.unwrap(), REFUSE);
        });
        assert!(r.unwrap_err().to_string().contains("second version announcement"));
        assert_eq!(s.files.arrivees().unwrap(), ["01.tvn"]);
    }

    /// Un enregistrement porte exactement une trame : deux trames collées,
    /// ou une trame tronquée, sont refusées.
    #[test]
    fn une_trame_par_enregistrement() {
        let c = Identity::generate();
        let s = Service::new(Identity::generate(), &[&c.public]);
        let mc = Moi::new(&c);
        let un = protocole::encoder(&Trame::Objet { nom: "01.tvn".into(), octets: b"un".to_vec() }).unwrap();
        for clair in [[un.clone(), un.clone()].concat(), un[..un.len() - 1].to_vec()] {
            let (r, ()) = brancher(&s, DELAIS, async |mut a: Compat| {
                let (mut canal, mut buf) = ouvrir_canal(&mut a, &mc, &s.id.public).await.unwrap();
                ecrire(&mut a, &mut canal, &clair, INACTIVITE).await.unwrap();
                assert_eq!(lire_accuse(&mut a, &mut canal, &mut buf).await.unwrap(), REFUSE);
            });
            assert!(r.is_err());
        }
        assert!(s.files.arrivees().unwrap().is_empty());
    }

    /// Un faux message coûte exactement l'échange d'un message court, dans
    /// chaque sens : poignée de main, enregistrement, accusé, fin.
    #[test]
    fn faux_message_de_la_taille_d_un_message_court() {
        let c = Identity::generate();
        let s = Service::new(Identity::generate(), &[&c.public]);
        let d = dossier();
        let fc = FilesTor::new(&d, &c).unwrap();
        let nom = format!("{}.tvn", "ab".repeat(16));
        fc.deposer(&s.id.public, &nom, &vec![0; crate::envelope::HEADER_LEN + crate::envelope::CHUNK_CT]).unwrap();
        let mc = Moi::new(&c);
        let (r, faux) = brancher(&s, DELAIS, async |a: Compat| {
            let compte = Compte::new(a);
            let n = compte.compteurs();
            couvrir_sur(compte, &mc, &s.id.public).await.unwrap();
            n.lire()
        });
        r.unwrap();
        assert!(s.files.arrivees().unwrap().is_empty(), "le faux message n'est pas rangé");
        let (r, vrai) = brancher(&s, DELAIS, async |a: Compat| {
            let compte = Compte::new(a);
            let n = compte.compteurs();
            livrer_sur(compte, &mc, &fc, &s.id.public, &fc.sortants()).await.unwrap();
            n.lire()
        });
        r.unwrap();
        assert_eq!(faux, vrai, "octets (écrits, lus) par le client");
        assert_eq!(fc.en_attente(), 0, "livré et acquitté : retiré de la file d'envoi");
        assert_eq!(s.files.arrivees().unwrap(), [nom]);
        let _ = fs::remove_dir_all(&d);
    }

    /// Un pair qui envoie goutte à goutte (jamais assez lentement pour le
    /// délai d'inactivité) gardait sa place pour toujours.
    #[test]
    fn regression_pair_goutte_a_goutte_coupe() {
        let c = Identity::generate();
        let s = Service::new(Identity::generate(), &[&c.public]);
        let mc = Moi::new(&c);
        let delais = Delais { inactivite: Duration::from_millis(200), trame: Duration::from_millis(500), connexion: Duration::from_secs(60) };
        let debut = Instant::now();
        let (r, ()) = brancher(&s, delais, async |mut a: Compat| {
            let (mut canal, _) = ouvrir_canal(&mut a, &mc, &s.id.public).await.unwrap();
            let trame = protocole::encoder(&Trame::Objet { nom: "01.tvn".into(), octets: vec![7; 100] }).unwrap();
            for octet in canal.sceller(&trame).unwrap() {
                if a.write_all(&[octet]).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("trame acceptée au goutte-à-goutte");
        });
        assert!(r.unwrap_err().to_string().contains("too slow"));
        assert!(debut.elapsed() < Duration::from_secs(3));
        assert!(s.files.arrivees().unwrap().is_empty());
    }

    /// Octets écrits et lus par un bout de connexion.
    #[derive(Clone)]
    struct Compteurs(Arc<std::sync::atomic::AtomicUsize>, Arc<std::sync::atomic::AtomicUsize>);

    impl Compteurs {
        fn lire(&self) -> (usize, usize) {
            use std::sync::atomic::Ordering::Relaxed;
            (self.0.load(Relaxed), self.1.load(Relaxed))
        }
    }

    /// Bout de connexion qui compte ce qui passe.
    struct Compte(Compat, Compteurs);

    impl Compte {
        fn new(flux: Compat) -> Self {
            Compte(flux, Compteurs(Arc::default(), Arc::default()))
        }
        fn compteurs(&self) -> Compteurs {
            self.1.clone()
        }
    }

    impl futures::AsyncRead for Compte {
        fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut [u8]) -> std::task::Poll<std::io::Result<usize>> {
            let r = futures::AsyncRead::poll_read(std::pin::Pin::new(&mut self.0), cx, buf);
            if let std::task::Poll::Ready(Ok(n)) = r {
                self.1.1.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            }
            r
        }
    }

    impl futures::AsyncWrite for Compte {
        fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
            let r = futures::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.0), cx, buf);
            if let std::task::Poll::Ready(Ok(n)) = r {
                self.1.0.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            }
            r
        }
        fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            futures::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.0), cx)
        }
        fn poll_close(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            futures::AsyncWrite::poll_close(std::pin::Pin::new(&mut self.0), cx)
        }
    }

    /// Adaptateur minimal : flux tokio vers les traits `futures` d'arti.
    struct Compat(tokio::io::DuplexStream);

    impl futures::AsyncRead for Compat {
        fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut [u8]) -> std::task::Poll<std::io::Result<usize>> {
            let mut b = tokio::io::ReadBuf::new(buf);
            match tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.0), cx, &mut b) {
                std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(b.filled().len())),
                std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        }
    }

    impl futures::AsyncWrite for Compat {
        fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
            tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.0), cx, buf)
        }
        fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.0), cx)
        }
        fn poll_close(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
            tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.0), cx)
        }
    }

    /// Invitation par code sur le vrai réseau Tor, par deux moteurs comme
    /// ceux de la fenêtre et du salon (service temporaire à côté du service
    /// principal, sur le client Tor du moteur) : l'hôte tire le code, l'invité
    /// le saisit, chacun obtient la clé de l'autre.
    /// `cargo test --release -- --ignored reseau_reel_invitation`
    #[test]
    #[ignore = "réseau Tor réel"]
    fn reseau_reel_invitation() {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let (da, db) = (dossier(), dossier());
        let fa = Arc::new(FilesTor::new(&da, &alice).unwrap());
        let fb = Arc::new(FilesTor::new(&db, &bob).unwrap());
        let ra = Reseau::demarrer(&da, &alice, fa, true, Couverture::Arret, Vec::new(), Vec::new()).unwrap();
        let rb = Reseau::demarrer(&db, &bob, fb, true, Couverture::Arret, Vec::new(), Vec::new()).unwrap();
        let debut = Instant::now();
        let hote = ra.inviter(alice.public.clone());
        let code = loop {
            let s = hote.suivi();
            if let Some((c, _)) = s.code {
                break c;
            }
            assert!(s.fin.is_none(), "échec avant le code : {:?}", s.fin.and_then(|f| f.err()));
            assert!(debut.elapsed() < Duration::from_secs(300), "pas de code : {}", s.etape);
            std::thread::sleep(Duration::from_millis(200));
        };
        let invite = rb.accepter(invitation::Code::lire(&code).unwrap(), bob.public.clone());
        let fin = |i: &Invitation| loop {
            let s = i.suivi();
            if let Some(f) = s.fin {
                break f;
            }
            assert!(debut.elapsed() < Duration::from_secs(900), "invitation sans fin : {}", s.etape);
            std::thread::sleep(Duration::from_millis(500));
        };
        let (de_l_invite, de_l_hote) = (fin(&invite), fin(&hote));
        drop((ra, rb));
        let _ = (fs::remove_dir_all(&da), fs::remove_dir_all(&db));
        assert_eq!(de_l_invite.unwrap().to_raw(), alice.public.to_raw(), "l'invité a la clé de l'hôte");
        assert_eq!(de_l_hote.unwrap().to_raw(), bob.public.to_raw(), "l'hôte a la clé de l'invité");
        eprintln!("invitation réussie en {:.1} s", debut.elapsed().as_secs_f64());
    }

    /// Sur le vrai réseau Tor (une à deux minutes) : Bob livre un objet puis
    /// un faux message à Alice, par son service onion restreint, dans le
    /// canal TVT2. L'objet est rangé au nom de Bob, et quitte sa file d'envoi
    /// sur l'accusé d'Alice. `cargo test --release -- --ignored tvt2`
    #[test]
    #[ignore = "réseau Tor réel"]
    fn reseau_reel_livraison_tvt2() {
        use crate::identity::{Sens, publique_decouverte};
        let bob = Identity::generate();
        let alice = Service::new(Identity::generate(), &[&bob.public]);
        let envoi = dossier();
        let fb = FilesTor::new(&envoi, &bob).unwrap();
        fb.deposer(&alice.id.public, "0a.tvn", b"par tor").unwrap();
        let objets = fb.sortants();
        let (moi_a, moi_b) = (Moi::new(&alice.id), Moi::new(&bob));
        let tor_data = alice.dossier.join("tor-essai");
        let rt = tor::runtime().unwrap();
        let r: Result<()> = rt.block_on(async {
            let (client, _relais) = tor::amorcer(&tor_data, &[], &|_: &str| {}).await?;
            let autorise = publique_decouverte(&*alice.id.secret_decouverte(&bob.public, Sens::VersMoi).context("clé de découverte")?);
            let (service, demandes) = tor::lancer_service(&tor_data, &client, tor::cle_onion(&alice.id.ed)?, &[autorise])?;
            // Alice sert les deux connexions de Bob, l'une après l'autre.
            let accueil = async {
                let mut demandes = std::pin::pin!(demandes);
                for _ in 0..2 {
                    let req = demandes.next().await.context("plus de demandes")?;
                    let flux = req.accept(tor_cell::relaycell::msg::Connected::new_empty()).await?;
                    servir(flux, &alice.files, &moi_a, &alice.annuaire, DELAIS).await?;
                }
                Ok::<_, anyhow::Error>(())
            };
            let livraison = async {
                tor::attendre_publication(&service).await?;
                let eux = Correspondant { bundle: alice.id.public.clone(), acces: bob.secret_decouverte(&alice.id.public, Sens::VersEux), autorise: None };
                livrer_a(&client, &moi_b, &fb, &eux, &objets).await.context("livraison")?;
                couvrir(&client, &moi_b, &eux).await.context("faux message")
            };
            let (a, l) = tokio::join!(accueil, livraison);
            a.and(l)
        });
        rt.shutdown_background();
        let _ = fs::remove_dir_all(&envoi);
        r.unwrap();
        assert_eq!(fb.en_attente(), 0, "livré : sorti de la file d'envoi");
        assert_eq!(alice.files.arrivees().unwrap(), ["0a.tvn"], "le faux message n'est pas rangé");
        assert_eq!(alice.files.lire("0a.tvn").unwrap().unwrap(), b"par tor");
        let (de, _) = lire_entete(&alice.files.cle_arrivees, AAD_ARRIVEES, &alice.files.fichier_arrivee("0a.tvn")).unwrap();
        assert_eq!(de, bob.public.ed.to_bytes(), "rangé au nom de Bob");
    }
}
