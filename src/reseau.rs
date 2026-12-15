//! Transport par Tor : files locales chiffrées et moteur réseau.
//!
//! **Files.** Ce qui part attend dans `sortants/`, ce qui arrive dans
//! `arrivees/`. Les objets sont déjà chiffrés de bout en bout, mais on
//! chiffre encore chaque fichier avec une clé dérivée de l'identité : sur le
//! disque, rien ne dit à qui part un message ni ce qui est arrivé. Un fichier :
//!
//! ```text
//! "TVF1" | nonce (24) | en-tête chiffré (112 + 16) | nonce (24) | corps chiffré
//! en-tête : destinataire Ed25519 (32, zéros à l'arrivée) | n (u8) | nom (n) | zéros
//! ```
//!
//! L'en-tête se lit seul (lister une file ne déchiffre pas les gros objets).
//! L'AAD lie en-tête et corps au nom du fichier et à sa file : on ne peut ni
//! les échanger, ni déplacer un fichier d'une file à l'autre. Dans
//! `sortants/`, les noms sont aléatoires ; dans `arrivees/`, ils sont dérivés
//! du nom de l'objet par une clé secrète (un objet reçu deux fois n'est gardé
//! qu'une fois, et la pièce jointe se retrouve par son nom).
//!
//! **Moteur.** [`Reseau::demarrer`] lance un fil de fond : il rejoint Tor,
//! publie le service onion, range ce qui arrive dans `arrivees/`, et livre
//! `sortants/` à chaque contact dès qu'il est joignable. Un contact hors
//! ligne est réessayé plus tard, avec un délai croissant (30 s à 10 min) :
//! le message part dès que les deux sont en ligne, sans relais.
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

use crate::crypto;
use crate::morceaux::MAX_OBJET_LEN;
use crate::identity::{Identity, PublicBundle};
use crate::protocole::{self, ACCEPTE, MAGIC, PLEIN, REFUSE, Trame};
use crate::storage::{derive_key, nom_secret, write_atomic_with};
use crate::tor;
use crate::webtunnel::Pont;
use crate::transport::{Transport, nom_valide, read_inbox};
use anyhow::{Context, Result, anyhow, bail};
use futures::StreamExt;
use futures::io::{AsyncReadExt, AsyncWriteExt};
use rand::{RngCore, rngs::OsRng};
use std::collections::HashMap;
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
const CTX_SORTANTS: &[u8] = b"taverne-v2/sortants";
const CTX_ARRIVEES: &[u8] = b"taverne-v2/arrivees";
const CTX_NOMS: &[u8] = b"taverne-v2/arrivees/noms";
/// Au-delà, la file d'arrivée refuse ce qu'on lui livre (« pleine »).
const MAX_ARRIVEES: usize = 20_000;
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
    /// Un tic toutes les 2 minutes en moyenne (environ 4 Mo par jour).
    #[default]
    Leger,
    /// Un tic toutes les 20 secondes en moyenne (environ 25 Mo par jour).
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
            Couverture::Arret => "arret",
            Couverture::Leger => "leger",
            Couverture::Fort => "fort",
        }
    }

    pub fn depuis_nom(s: &str) -> Option<Self> {
        match s {
            "arret" | "arrêt" => Some(Couverture::Arret),
            "leger" | "léger" => Some(Couverture::Leger),
            "fort" => Some(Couverture::Fort),
            _ => None,
        }
    }
}

/// Attente avant le prochain tic : loi exponentielle de moyenne `m` (les
/// tics forment un processus de Poisson, sans rythme reconnaissable),
/// bornée à 10 fois la moyenne.
fn tirage(m: Duration) -> Duration {
    use rand::Rng;
    let u: f64 = rand::thread_rng().gen_range(f64::EPSILON..1.0);
    m.mul_f64((-u.ln()).min(10.0))
}

/// Destinataires injoignables : quand réessayer, et nombre d'échecs de suite.
type Relances = HashMap<[u8; 32], (Instant, u32)>;

/// Un objet arrivé que la relève n'a jamais consommé est détruit au bout de ce
/// délai : pièce jointe ou morceau sans son message (envoi abandonné), message
/// d'un inconnu, rejoué ou abîmé, ou objets d'un pair qui remplit la file
/// d'arrivée pour la bloquer. Pas plus tôt : un message de groupe peut arriver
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
    /// Réveille le moteur quand un objet est déposé.
    reveil: Arc<Notify>,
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
            cle_sortants: derive_key(me, CTX_SORTANTS)?,
            cle_arrivees: derive_key(me, CTX_ARRIVEES)?,
            cle_noms: derive_key(me, CTX_NOMS)?,
            reveil: Arc::new(Notify::new()),
        })
    }

    /// Nombre d'objets en attente d'envoi.
    pub fn en_attente(&self) -> usize {
        lister(&self.sortants, EXT_SORTANT).len()
    }

    /// Noms des objets encore dans la file d'envoi : ceux qui n'y sont plus
    /// ont été livrés (accusés de livraison, [`crate::statut::Livraison`]).
    pub fn noms_en_attente(&self) -> std::collections::HashSet<String> {
        lister(&self.sortants, EXT_SORTANT).iter().filter_map(|f| Some(lire_entete(&self.cle_sortants, CTX_SORTANTS, f).ok()?.1)).collect()
    }

    /// Détruit (réécrit puis supprime) tout ce qui attend le destinataire
    /// `dest` (clé Ed25519). Renvoie le nombre d'objets détruits.
    pub fn purger(&self, dest: &[u8; 32]) -> usize {
        self.purger_si(|d| d == dest)
    }

    /// Détruit tout ce qui attend un destinataire absent de `gardes` (clés
    /// Ed25519). Renvoie le nombre d'objets détruits.
    pub fn purger_sauf(&self, gardes: &std::collections::HashSet<[u8; 32]>) -> usize {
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
        let stem = hex::encode(nom_secret(&self.cle_noms, CTX_NOMS, nom.as_bytes()));
        self.arrivees.join(format!("{stem}.{EXT_ARRIVEE}"))
    }

    /// Objets en attente d'envoi (en-têtes seulement), les plus anciens d'abord.
    pub(crate) fn sortants(&self) -> Vec<Sortant> {
        let mut v: Vec<(std::time::SystemTime, Sortant)> = lister(&self.sortants, EXT_SORTANT)
            .into_iter()
            .filter_map(|f| {
                let (dest, nom) = lire_entete(&self.cle_sortants, CTX_SORTANTS, &f).ok()?;
                let date = fs::metadata(&f).and_then(|m| m.modified()).ok()?;
                Some((date, Sortant { fichier: f, dest, nom }))
            })
            .collect();
        v.sort_by_key(|(d, _)| *d);
        v.into_iter().map(|(_, s)| s).collect()
    }

    /// Contenu d'un objet en attente.
    fn corps_sortant(&self, s: &Sortant) -> Result<Zeroizing<Vec<u8>>> {
        let (_, _, corps) = lire_fichier(&self.cle_sortants, CTX_SORTANTS, &s.fichier)?.ok_or_else(|| anyhow!("objet disparu"))?;
        Ok(corps)
    }

    /// Range un objet livré par un pair. `Ok(false)` : file pleine.
    /// Une pièce (`.tvp`) dont le nom n'est pas tiré de son empreinte est
    /// refusée : personne ne peut écraser celle d'un autre (voir
    /// [`crate::morceaux::nom_conforme`]).
    pub(crate) fn stocker_arrivee(&self, nom: &str, octets: &[u8]) -> Result<bool> {
        if !nom_valide(nom) {
            bail!("nom d'objet invalide");
        }
        if !crate::morceaux::nom_conforme(nom, octets) {
            bail!("pièce dont le nom ne correspond pas au contenu");
        }
        let f = self.fichier_arrivee(nom);
        if !f.exists() && lister(&self.arrivees, EXT_ARRIVEE).len() >= MAX_ARRIVEES {
            return Ok(false);
        }
        ecrire_fichier(&self.cle_arrivees, CTX_ARRIVEES, &f, &[0; 32], nom, octets)?;
        Ok(true)
    }
}

impl Transport for FilesTor {
    fn deposer(&self, dest: &PublicBundle, nom: &str, octets: &[u8]) -> Result<()> {
        if !nom_valide(nom) {
            bail!("nom d'objet invalide");
        }
        let mut rnd = [0u8; 16];
        OsRng.fill_bytes(&mut rnd);
        let f = self.sortants.join(format!("{}.{EXT_SORTANT}", hex::encode(rnd)));
        ecrire_fichier(&self.cle_sortants, CTX_SORTANTS, &f, dest.ed.as_bytes(), nom, octets)?;
        self.reveil.notify_one();
        Ok(())
    }

    /// Dans l'ordre d'arrivée (l'expéditeur livre les plus anciens d'abord) :
    /// les messages s'affichent dans l'ordre où ils ont été écrits.
    fn arrivees(&self) -> Result<Vec<String>> {
        let mut v: Vec<(std::time::SystemTime, String)> = lister(&self.arrivees, EXT_ARRIVEE)
            .iter()
            .filter_map(|f| {
                let (_, nom) = lire_entete(&self.cle_arrivees, CTX_ARRIVEES, f).ok()?;
                Some((fs::metadata(f).and_then(|m| m.modified()).ok()?, nom))
            })
            .collect();
        v.sort();
        Ok(v.into_iter().map(|(_, n)| n).collect())
    }

    fn lire(&self, nom: &str) -> Result<Option<Vec<u8>>> {
        if !nom_valide(nom) {
            bail!("nom d'objet invalide");
        }
        let Some((_, n, corps)) = lire_fichier(&self.cle_arrivees, CTX_ARRIVEES, &self.fichier_arrivee(nom))? else { return Ok(None) };
        if n != nom {
            bail!("objet reçu altéré");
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
        bail!("objet trop gros");
    }
    let mut entete = Zeroizing::new([0u8; ENTETE_PT]);
    entete[..32].copy_from_slice(dest);
    entete[32] = nom.len() as u8;
    entete[33..33 + nom.len()].copy_from_slice(nom.as_bytes());
    let (mut n1, mut n2) = ([0u8; 24], [0u8; 24]);
    OsRng.fill_bytes(&mut n1);
    OsRng.fill_bytes(&mut n2);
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

/// Déchiffre un en-tête : (destinataire, nom).
fn ouvrir_entete(cle: &[u8; 32], ctx: &[u8], f: &Path, debut: &[u8]) -> Result<([u8; 32], String)> {
    if debut.get(..4) != Some(MAGIC_FICHIER.as_slice()) {
        bail!("fichier de file inconnu");
    }
    let n1: [u8; 24] = debut.get(4..28).and_then(|s| s.try_into().ok()).ok_or_else(|| anyhow!("fichier tronqué"))?;
    let ct = debut.get(28..DEBUT).ok_or_else(|| anyhow!("fichier tronqué"))?;
    let pt = crypto::open(cle, &n1, &aad(ctx, f, b"entete"), ct)?;
    let mut dest = [0u8; 32];
    dest.copy_from_slice(pt.get(..32).ok_or_else(|| anyhow!("en-tête invalide"))?);
    let n = *pt.get(32).ok_or_else(|| anyhow!("en-tête invalide"))? as usize;
    let nom = pt.get(33..33 + n).and_then(|b| std::str::from_utf8(b).ok()).filter(|s| nom_valide(s)).ok_or_else(|| anyhow!("en-tête invalide"))?;
    Ok((dest, nom.to_string()))
}

/// Lit et déchiffre l'en-tête seul (les [`DEBUT`] premiers octets).
fn lire_entete(cle: &[u8; 32], ctx: &[u8], f: &Path) -> Result<([u8; 32], String)> {
    let m = fs::symlink_metadata(f)?;
    if !m.is_file() {
        bail!("pas un fichier ordinaire");
    }
    let mut debut = Vec::with_capacity(DEBUT);
    fs::File::open(f)?.take(DEBUT as u64).read_to_end(&mut debut)?;
    ouvrir_entete(cle, ctx, f, &debut)
}

/// Lit et déchiffre un fichier entier. `Ok(None)` : absent.
/// Un fichier de file déchiffré : destinataire, nom, corps.
type Contenu = ([u8; 32], String, Zeroizing<Vec<u8>>);

fn lire_fichier(cle: &[u8; 32], ctx: &[u8], f: &Path) -> Result<Option<Contenu>> {
    let Some(octets) = read_inbox(f, MAX_FICHIER)? else { return Ok(None) };
    let (dest, nom) = ouvrir_entete(cle, ctx, f, &octets)?;
    let n2: [u8; 24] = octets.get(DEBUT..DEBUT + 24).and_then(|s| s.try_into().ok()).ok_or_else(|| anyhow!("fichier tronqué"))?;
    let ct = octets.get(DEBUT + 24..).ok_or_else(|| anyhow!("fichier tronqué"))?;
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
    /// Clé Ed25519 : donne son adresse onion.
    pub ed: [u8; 32],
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

/// Secret de découverte du correspondant `ed`, s'il est connu.
fn acces(annuaire: &Mutex<Vec<Correspondant>>, ed: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
    annuaire.lock().ok()?.iter().find(|c| c.ed == *ed)?.acces.clone()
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
}

impl Reseau {
    /// Lance le moteur pour l'identité `ed` (clé du service onion) et ses
    /// files. Rend la main tout de suite : voir [`Reseau::etat`].
    ///
    /// `publier` : publier le service onion pour recevoir. Sans lui (envoi
    /// seul), on livre la file d'envoi sans annoncer sa présence ; deux
    /// processus peuvent alors tourner sur le même dossier de données.
    /// `couverture` : niveau de trafic de couverture (ignoré en envoi seul,
    /// qui livre tout de suite). `destinataires` : voir [`Reseau::fixer_destinataires`].
    pub fn demarrer(
        data: &Path,
        ed: &ed25519_dalek::SigningKey,
        files: Arc<FilesTor>,
        publier: bool,
        couverture: Couverture,
        destinataires: Vec<Correspondant>,
        ponts: Vec<Pont>,
    ) -> Result<Reseau> {
        let rt = tor::runtime()?;
        let etat = Arc::new(Mutex::new(EtatReseau::Demarrage("connexion à Tor".into())));
        let arret = Arc::new(Notify::new());
        let destinataires = Arc::new(Mutex::new(destinataires));
        let couverture = Arc::new(Mutex::new(couverture));
        let changement = Arc::new(Notify::new());
        let annuaire = Arc::new(Notify::new());
        let ponts = Arc::new(Mutex::new(ponts));
        let reprise = Arc::new(Notify::new());
        let reglages = Reglages {
            publier,
            couverture: couverture.clone(),
            changement: changement.clone(),
            destinataires: destinataires.clone(),
            annuaire: annuaire.clone(),
            ponts: ponts.clone(),
            reprise: reprise.clone(),
        };
        let (data, ed, f, e, a) = (data.to_path_buf(), ed.clone(), files.clone(), etat.clone(), arret.clone());
        let fil = std::thread::Builder::new()
            .name("tavern-reseau".into())
            .spawn(move || {
                rt.block_on(async {
                    tokio::select! {
                        () = moteur(&data, &ed, &f, &e, &reglages) => {}
                        () = a.notified() => {}
                    }
                });
                rt.shutdown_background();
            })
            .context("lancement du fil réseau")?;
        Ok(Reseau { etat, files, destinataires, couverture, changement, annuaire, ponts, reprise, arret, fil: Some(fil) })
    }

    pub fn etat(&self) -> EtatReseau {
        self.etat.lock().map(|e| e.clone()).unwrap_or_else(|_| EtatReseau::Erreur("état illisible".into()))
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
    pub fn noms_en_attente(&self) -> std::collections::HashSet<String> {
        self.files.noms_en_attente()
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

async fn moteur(data: &Path, ed: &ed25519_dalek::SigningKey, files: &Arc<FilesTor>, etat: &Arc<Mutex<EtatReseau>>, r: &Reglages) {
    loop {
        tokio::select! {
            fin = session(data, ed, files, etat, r) => {
                if let Err(e) = fin {
                    changer(etat, EtatReseau::Erreur(format!("{e:#}")));
                }
                tokio::time::sleep(RELANCE_MIN).await;
            }
            // Nouveaux ponts : la session (client Tor, relais, service) est
            // lâchée et une autre commence aussitôt.
            () = r.reprise.notified() => changer(etat, EtatReseau::Demarrage("connexion à Tor".into())),
        }
    }
}

async fn session(data: &Path, ed: &ed25519_dalek::SigningKey, files: &Arc<FilesTor>, etat: &Arc<Mutex<EtatReseau>>, r: &Reglages) -> Result<()> {
    let publier = r.publier;
    let e = etat.clone();
    let ponts = r.ponts.lock().map(|p| p.clone()).unwrap_or_default();
    let (client, _relais) = tor::amorcer(data, &ponts, &move |s: &str| changer(&e, EtatReseau::Demarrage(s.to_string()))).await?;
    let mut accueil = if publier {
        changer(etat, EtatReseau::Demarrage("publication du service onion".into()));
        Some(accueillir(data, &client, ed, files, etat, r)?)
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
                livrer(&client, files, &r.destinataires, &mut relances, usize::MAX).await;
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
                if livrer(&client, files, &r.destinataires, &mut relances, 1).await == 0 {
                    let dest = r.destinataires.lock().ok().and_then(|d| {
                        use rand::seq::SliceRandom;
                        d.choose(&mut rand::thread_rng()).cloned()
                    });
                    // Un contact hors ligne ne doit pas bloquer l'horloge : en tâche à part.
                    if let (Some(d), Ok(jeton)) = (dest, couvertures.clone().try_acquire_owned()) {
                        let c = client.clone();
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(DELAI_COUVERTURE, couvrir(&c, &d)).await;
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
                _ => Err(anyhow!("service onion arrêté")),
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
async fn couvrir(client: &tor::Client, dest: &Correspondant) -> Result<()> {
    let mut flux = tor::joindre(client, &dest.ed, dest.acces.as_deref()).await?;
    flux.write_all(MAGIC).await?;
    flux.write_all(&protocole::encoder(&protocole::bourrage())?).await?;
    flux.flush().await?;
    let mut r = [0u8; 1];
    flux.read_exact(&mut r).await?;
    flux.write_all(&protocole::encoder(&Trame::Fin)?).await?;
    flux.flush().await?;
    Ok(())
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
    ed: &ed25519_dalek::SigningKey,
    files: &Arc<FilesTor>,
    etat: &Arc<Mutex<EtatReseau>>,
    r: &Reglages,
) -> Result<Tache<Result<()>>> {
    let mut actuels = autorises(&r.destinataires);
    // Le premier lancement a lieu ici : son erreur remonte à la session.
    let mut lance = tor::lancer_service(data, client, tor::cle_onion(ed)?, &actuels)?;
    let (data, client, ed, files, etat) = (data.to_path_buf(), client.clone(), ed.clone(), files.clone(), etat.clone());
    let (annuaire, signal) = (r.destinataires.clone(), r.annuaire.clone());
    Ok(Tache(tokio::spawn(async move {
        loop {
            let (service, demandes) = lance;
            {
                let mut accueil = Tache(tokio::spawn(recevoir(demandes, files.clone())));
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
                        _ = &mut accueil.0 => bail!("service onion arrêté"),
                    }
                }
            }
            // Retrait : ce service s'arrête (ses points d'introduction
            // ferment leurs circuits) et un autre, neuf, le remplace.
            drop(service);
            changer(&etat, EtatReseau::Demarrage("nouveaux points d'introduction (accès retiré)".into()));
            lance = tor::lancer_service(&data, &client, tor::cle_onion(&ed)?, &actuels)?;
        }
    })))
}

/// Connexions entrantes : chaque pair livre ses objets, [`MAX_CONNEXIONS`]
/// au plus en même temps.
async fn recevoir(demandes: impl futures::Stream<Item = tor_hsservice::StreamRequest>, files: Arc<FilesTor>) {
    let places = Arc::new(Semaphore::new(MAX_CONNEXIONS));
    let mut demandes = std::pin::pin!(demandes);
    while let Some(req) = demandes.next().await {
        let Ok(place) = places.clone().acquire_owned().await else { break };
        let f = files.clone();
        tokio::spawn(async move {
            if let Ok(flux) = req.accept(tor_cell::relaycell::msg::Connected::new_empty()).await {
                let _ = servir(flux, &f, DELAIS).await;
            }
            drop(place);
        });
    }
}

/// Reçoit les objets d'un pair et les range dans la file d'arrivée.
async fn servir<S: futures::AsyncRead + futures::AsyncWrite + Unpin>(mut flux: S, files: &FilesTor, d: Delais) -> Result<()> {
    let fin = tokio::time::Instant::now() + d.connexion;
    let mut magic = [0u8; 4];
    tokio::time::timeout(d.inactivite, flux.read_exact(&mut magic)).await??;
    if &magic != MAGIC {
        bail!("protocole inconnu");
    }
    let mut buf: Vec<u8> = Vec::new();
    let mut morceau = vec![0u8; 64 * 1024];
    for _ in 0..protocole::MAX_OBJETS {
        // Lit jusqu'à avoir une trame complète (le décodeur borne la taille),
        // avant son échéance et celle de la connexion.
        let echeance = (tokio::time::Instant::now() + d.trame).min(fin);
        let (trame, n) = loop {
            match protocole::decoder(&buf) {
                Ok(Some(t)) => break t,
                Ok(None) => {}
                Err(e) => {
                    let _ = flux.write_all(&[REFUSE]).await;
                    return Err(e);
                }
            }
            let limite = echeance.min(tokio::time::Instant::now() + d.inactivite);
            let lu = tokio::time::timeout_at(limite, flux.read(&mut morceau)).await.map_err(|_| anyhow!("pair trop lent"))??;
            if lu == 0 {
                bail!("connexion fermée");
            }
            buf.extend_from_slice(morceau.get(..lu).unwrap_or_default());
        };
        buf.drain(..n);
        match trame {
            Trame::Fin => return Ok(()),
            // Trafic de couverture : jeté sans rien écrire, mais acquitté
            // comme un vrai message (même échange vu de l'extérieur).
            Trame::Bourrage(_) => {
                flux.write_all(&[ACCEPTE]).await?;
                flux.flush().await?;
            }
            Trame::Objet { nom, octets } => {
                let reponse = match files.stocker_arrivee(&nom, &octets) {
                    Ok(true) => ACCEPTE,
                    Ok(false) => PLEIN,
                    Err(_) => REFUSE,
                };
                flux.write_all(&[reponse]).await?;
                flux.flush().await?;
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
async fn livrer(client: &tor::Client, files: &FilesTor, annuaire: &Mutex<Vec<Correspondant>>, relances: &mut Relances, max: usize) -> usize {
    let prets = a_livrer(files, relances);
    let essais = prets.len().min(max);
    for (dest, objets) in prets.into_iter().take(max) {
        let acces = acces(annuaire, &dest);
        match livrer_a(client, files, &dest, acces.as_deref(), &objets).await {
            Ok(()) => {
                relances.remove(&dest);
            }
            Err(_) => {
                let echecs = relances.get(&dest).map_or(0, |(_, n)| *n).saturating_add(1);
                let delai = RELANCE_MIN.saturating_mul(1 << echecs.min(5)).min(RELANCE_MAX);
                relances.insert(dest, (Instant::now() + delai, echecs));
            }
        }
    }
    essais
}

/// Livre les objets d'un destinataire sur une connexion à son service onion.
/// `acces` : secret de découverte pour son service (voir [`Correspondant`]).
async fn livrer_a(client: &tor::Client, files: &FilesTor, dest: &[u8; 32], acces: Option<&[u8; 32]>, objets: &[Sortant]) -> Result<()> {
    let mut flux = tokio::time::timeout(tor::DELAI, tor::joindre(client, dest, acces)).await.context("injoignable")??;
    flux.write_all(MAGIC).await?;
    for s in objets.iter().take(protocole::MAX_OBJETS) {
        let corps = files.corps_sortant(s)?;
        let trame = protocole::encoder(&Trame::Objet { nom: s.nom.clone(), octets: corps.to_vec() })?;
        // Délai proportionnel à la taille (Tor : quelques centaines de Ko/s au moins).
        let delai = INACTIVITE + Duration::from_secs((trame.len() / 50_000) as u64);
        tokio::time::timeout(delai, async {
            flux.write_all(&trame).await?;
            flux.flush().await
        })
        .await??;
        let mut r = [0u8; 1];
        tokio::time::timeout(INACTIVITE, flux.read_exact(&mut r)).await??;
        match r[0] {
            // Livré : il ne repartira pas.
            ACCEPTE => {
                let _ = fs::remove_file(&s.fichier);
            }
            PLEIN => bail!("file du destinataire pleine"),
            _ => bail!("objet refusé par le destinataire"),
        }
    }
    flux.write_all(&protocole::encoder(&Trame::Fin)?).await?;
    flux.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dossier() -> PathBuf {
        let mut r = [0u8; 8];
        OsRng.fill_bytes(&mut r);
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

        assert!(f.stocker_arrivee("00bb.tvn", b"pour moi").unwrap());
        assert!(f.stocker_arrivee("00bb.tvn", b"pour moi").unwrap(), "reçu deux fois : gardé une fois");
        assert_eq!(f.arrivees().unwrap(), vec!["00bb.tvn".to_string()]);
        assert_eq!(f.lire("00bb.tvn").unwrap().unwrap(), b"pour moi");
        assert!(f.lire("00cc.tvn").unwrap().is_none());
        for p in lister(&d.join("arrivees"), EXT_ARRIVEE) {
            assert!(!p.to_string_lossy().contains("00bb"), "nom d'objet visible");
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
            f.stocker_arrivee(nom, b"x").unwrap();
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
        f.stocker_arrivee("0a.tvn", b"x").unwrap();
        f.stocker_arrivee("0b.tvn", b"y").unwrap();
        let (fa, fb) = (f.fichier_arrivee("0a.tvn"), f.fichier_arrivee("0b.tvn"));
        // Échanger deux fichiers : refusé (l'AAD lie le contenu au nom).
        let (a, b) = (fs::read(&fa).unwrap(), fs::read(&fb).unwrap());
        fs::write(&fa, &b).unwrap();
        fs::write(&fb, &a).unwrap();
        assert!(f.lire("0a.tvn").is_err() && f.lire("0b.tvn").is_err());
        assert!(f.arrivees().unwrap().is_empty());
        // Un octet changé : refusé.
        f.stocker_arrivee("0c.tvn", b"z").unwrap();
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
        assert_eq!(Couverture::depuis_nom("léger"), Some(Couverture::Leger));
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
            assert!(f.stocker_arrivee(nom, b"illisible").unwrap());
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
        assert!(f.stocker_arrivee(&nom, &vraie).unwrap());
        // Des déchets sous le même nom : refusés, la vraie pièce reste.
        assert!(f.stocker_arrivee(&nom, b"dechets").is_err());
        assert_eq!(f.lire(&nom).unwrap().unwrap(), vraie);
        // Une pièce sous un nom quelconque n'entre pas non plus ; une enveloppe, si.
        assert!(f.stocker_arrivee("00ff.tvp", &vraie).is_err());
        assert!(f.stocker_arrivee("00ff.tvn", b"enveloppe").unwrap());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn livraison_en_memoire() {
        let d = dossier();
        let moi = Identity::generate();
        let f = FilesTor::new(&d, &moi).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (a, b) = tokio::io::duplex(1 << 20);
            let (a, b) = (tokio_util_compat(a), tokio_util_compat(b));
            let serveur = servir(b, &f, DELAIS);
            let client = async move {
                let mut a = a;
                a.write_all(MAGIC).await.unwrap();
                // Du bourrage : acquitté comme un vrai message, mais jeté.
                a.write_all(&protocole::encoder(&protocole::bourrage()).unwrap()).await.unwrap();
                let mut r = [0u8; 1];
                a.read_exact(&mut r).await.unwrap();
                assert_eq!(r[0], ACCEPTE);
                for (nom, octets) in [("01.tvn", &b"un"[..]), ("02.tvn", b"deux")] {
                    a.write_all(&protocole::encoder(&Trame::Objet { nom: nom.into(), octets: octets.to_vec() }).unwrap()).await.unwrap();
                    let mut r = [0u8; 1];
                    a.read_exact(&mut r).await.unwrap();
                    assert_eq!(r[0], ACCEPTE);
                }
                // Un nom piégé : refusé, la connexion se ferme.
                a.write_all(&[1, 8]).await.unwrap();
                a.write_all(b"../x.tvn").await.unwrap();
                let mut r = [0u8; 1];
                a.read_exact(&mut r).await.unwrap();
                assert_eq!(r[0], REFUSE);
            };
            let (r, ()) = tokio::join!(serveur, client);
            assert!(r.is_err());
        });
        assert_eq!(f.arrivees().unwrap(), vec!["01.tvn".to_string(), "02.tvn".to_string()], "le bourrage n'est pas rangé");
        let _ = fs::remove_dir_all(&d);
    }

    /// Un pair qui envoie goutte à goutte (jamais assez lentement pour le
    /// délai d'inactivité) gardait sa place pour toujours.
    #[test]
    fn regression_pair_goutte_a_goutte_coupe() {
        let d = dossier();
        let f = FilesTor::new(&d, &Identity::generate()).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let delais = Delais { inactivite: Duration::from_millis(200), trame: Duration::from_millis(500), connexion: Duration::from_secs(60) };
        rt.block_on(async {
            let (a, b) = tokio::io::duplex(1 << 16);
            let (mut a, b) = (tokio_util_compat(a), tokio_util_compat(b));
            let serveur = servir(b, &f, delais);
            let client = async move {
                a.write_all(MAGIC).await.unwrap();
                let trame = protocole::encoder(&Trame::Objet { nom: "01.tvn".into(), octets: vec![7; 100] }).unwrap();
                for octet in trame {
                    if a.write_all(&[octet]).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                panic!("trame acceptée au goutte-à-goutte");
            };
            let debut = std::time::Instant::now();
            let (r, ()) = tokio::join!(serveur, client);
            assert!(r.unwrap_err().to_string().contains("trop lent"));
            assert!(debut.elapsed() < Duration::from_secs(3));
        });
        assert!(f.arrivees().unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    /// Adaptateur minimal : flux tokio vers les traits `futures` d'arti.
    fn tokio_util_compat(s: tokio::io::DuplexStream) -> Compat {
        Compat(s)
    }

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
}
