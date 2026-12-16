//! Historique des conversations, chiffré sur le disque.
//!
//! Chaque conversation (avec un contact, ou un groupe) a son dossier, découpé
//! en **tranches** de 64 Kio en clair, bourrées de zéros : la taille des
//! fichiers ne dit que le volume, par paliers de 64 Kio, jamais la longueur
//! d'un message. Un nouveau message ne réécrit que la dernière tranche, si
//! gros que soit l'historique.
//!
//! ```text
//! historique/<32 hex>/<n>.tvh      n = 0, 1, 2... (décimal, sans zéro en tête)
//! fichier : "TVH1" | nonce (24) | chiffré (k × 64 Kio en clair + 16)
//! données associées : "taverne-v2/fichier-historique" | nom du dossier (16) | n (u64 BE)
//! clair   : entrées, puis des zéros jusqu'au bout
//! entrée  : longueur de la suite (u32 BE, jamais 0) | date (u64 BE, secondes Unix)
//!           | genre (u8) | auteur (u8 + octets) | texte (u32 + octets) | nombre (u64 BE)
//!           | session à confirmer (u64 BE, 0 : aucune)
//!
//! historique/confirmees.tvc        sessions confirmées depuis (taille fixe)
//! fichier : "TVC1" | nonce (24) | chiffré (32 Kio en clair + 16)
//! données associées : "taverne-v2/historique-confirmees"
//! clair   : étiquettes (u64 BE, jamais 0), de la plus ancienne à la plus
//!           récente, puis des zéros jusqu'au bout
//! ```
//!
//! `<32 hex>` est un nom secret ([`crate::storage::nom_secret`]) tiré des
//! clés du contact ou de l'identifiant du groupe : sans la phrase de passe, on
//! ne peut pas tester « est-ce la conversation avec Bob ? ». Les données
//! associées lient chaque tranche à sa conversation et à son rang : on ne peut
//! ni échanger deux tranches, ni en déplacer une. Retirer des tranches, ou
//! remettre une ancienne copie d'un fichier, reste possible à qui peut écrire
//! sur le disque : limite connue, comme pour les sessions.
//!
//! Une entrée plus grande qu'une tranche (un texte de 1 Mio) en occupe une à
//! elle seule, arrondie au multiple de 64 Kio supérieur.
//!
//! Ce qui vient d'un contact (auteur, texte, nom de fichier) est gardé tel que
//! la relève l'a nettoyé ; les interfaces le nettoient de nouveau à l'affichage.
//!
//! Une ligne reçue par une session pas encore confirmée (voir
//! [`crate::ratchet::Ratchet::confirmee`]) garde l'étiquette de cette session :
//! elle s'affiche avec un « ? ». Quand la session est confirmée, son étiquette
//! rejoint `confirmees.tvc`, et ses lignes perdent leur « ? » à la lecture. Ce
//! fichier retient les 4096 dernières ; au-delà, ou s'il est abîmé, des lignes
//! reprennent leur « ? », jamais l'inverse.

use crate::crypto;
use crate::group::GroupId;
use crate::identity::Identity;
use crate::storage::{derive_key, nom_secret, write_atomic};
use anyhow::{Context, Result, anyhow, bail, ensure};
use rand::{RngCore, rngs::OsRng};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"TVH1";
const KEY_INFO: &[u8] = b"taverne-v2/stockage-historique";
const AAD_CTX: &[u8] = b"taverne-v2/fichier-historique";
const NOM_CTX: &[u8] = b"taverne-v2/nom-dossier-historique";
/// Dossier de l'historique, dans le dossier de données.
pub const DOSSIER: &str = "historique";
const EXT: &str = "tvh";
/// Taille en clair d'une tranche (et palier des plus grosses).
pub const TRANCHE: usize = 64 * 1024;
const NONCE: usize = 24;
const ENTETE: usize = 4 + NONCE;
const TAG: usize = 16;
/// Bornes des champs, en octets (coupés entre deux caractères).
const MAX_AUTEUR: usize = 128;
const MAX_TEXTE: usize = crate::morceaux::TAILLE;
/// Plus grosse entrée : longueur, date, genre, auteur, texte, nombre, session.
const MAX_ENTREE: usize = 4 + 8 + 1 + 1 + MAX_AUTEUR + 4 + MAX_TEXTE + 8 + 8;
/// Plus grosse tranche en clair : la plus grosse entrée, arrondie.
const MAX_CLAIR: usize = MAX_ENTREE.div_ceil(TRANCHE) * TRANCHE;

/// Les sessions confirmées (voir plus haut).
const CONFIRMEES: &str = "confirmees.tvc";
const MAGIC_CONFIRMEES: &[u8; 4] = b"TVC1";
const AAD_CONFIRMEES: &[u8] = b"taverne-v2/historique-confirmees";
/// Sessions confirmées retenues ; au-delà, les plus anciennes sont oubliées.
const MAX_CONFIRMEES: usize = 4096;
const CLAIR_CONFIRMEES: usize = MAX_CONFIRMEES * 8;

/// Une conversation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Fil {
    /// Avec un contact, désigné par ses clés à long terme (`PublicBundle::core`).
    Contact(Vec<u8>),
    /// Un groupe.
    Groupe(GroupId),
}

impl Fil {
    /// Ce dont on tire le nom secret du dossier (un octet distingue les deux sortes).
    fn designation(&self) -> Vec<u8> {
        match self {
            Fil::Contact(core) => [&[1u8][..], core].concat(),
            Fil::Groupe(id) => [&[2u8][..], id].concat(),
        }
    }
}

/// Ce qui s'est passé dans une conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ligne {
    /// Texte reçu de `auteur` (nom du contact, ou surnom dans le groupe).
    Recu { auteur: String, texte: String },
    /// Texte envoyé.
    Envoye { texte: String },
    /// Fichier reçu ; `dossier` : pour un dossier, son nombre de fichiers.
    FichierRecu { auteur: String, nom: String, dossier: Option<u32> },
    /// Fichier (ou dossier) envoyé.
    FichierEnvoye { nom: String, dossier: bool },
    /// Invitation dans le groupe, par son propriétaire.
    Invite { par: String },
    /// Retrait du groupe.
    Retire { par: String },
    /// Liste des membres mise à jour.
    Liste { par: String, epoque: u64 },
}

/// Une ligne de l'historique et sa date (secondes Unix).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entree {
    pub date: u64,
    pub ligne: Ligne,
    /// Ligne reçue par une session pas encore confirmée : son étiquette
    /// (jamais 0). Relue par [`Historique::lire`], elle n'y reste que si la
    /// session n'a pas été confirmée depuis : la ligne porte un « ? ».
    pub a_confirmer: Option<u64>,
}

impl Entree {
    /// Une ligne confirmée (envoyée, ou reçue d'un expéditeur authentifié).
    pub fn new(date: u64, ligne: Ligne) -> Self {
        Entree { date, ligne, a_confirmer: None }
    }
}

/// Résultat de [`Historique::lire`].
#[derive(Debug, Default)]
pub struct Lecture {
    /// De la plus ancienne à la plus récente.
    pub entrees: Vec<Entree>,
    /// Il reste des entrées plus anciennes.
    pub encore: bool,
    /// Tranches illisibles (altérées), sautées.
    pub illisibles: usize,
}

/// Coupe `s` à `max` octets au plus, entre deux caractères.
fn borner(s: &str, max: usize) -> &str {
    let mut fin = s.len().min(max);
    while !s.is_char_boundary(fin) {
        fin -= 1;
    }
    &s[..fin]
}

// ─── Durée de conservation ────────────────────────────────────────────────

/// Combien de temps l'historique est gardé (réglage chiffré, illimité par défaut).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Conservation {
    #[default]
    Illimitee,
    /// Gardé ce nombre de jours, puis détruit.
    Jours(u32),
    /// Rien n'est gardé sur le disque : l'historique ne vit qu'en mémoire.
    Arret,
}

/// Les durées proposées, sous le nom qu'on tape, de la plus longue à la plus courte.
pub const DUREES: [(&str, Conservation); 6] = [
    ("illimite", Conservation::Illimitee),
    ("1an", Conservation::Jours(365)),
    ("30j", Conservation::Jours(30)),
    ("7j", Conservation::Jours(7)),
    ("1j", Conservation::Jours(1)),
    ("arret", Conservation::Arret),
];

impl Conservation {
    pub fn depuis_nom(s: &str) -> Option<Self> {
        DUREES.iter().find(|(n, _)| *n == s).map(|(_, c)| *c)
    }

    /// Le nom qu'on tape (« 30j ») ; une durée hors de la liste s'écrit « <n>j ».
    pub fn nom(self) -> String {
        match DUREES.iter().find(|(_, c)| *c == self) {
            Some((n, _)) => n.to_string(),
            None => match self {
                Conservation::Jours(n) => format!("{n}j"),
                _ => unreachable!("illimité et arrêt sont dans la liste"),
            },
        }
    }

    /// Libellé court : « illimité », « 30 jours », « arrêt ».
    pub fn libelle(self) -> String {
        match self {
            Conservation::Illimitee => "illimité".into(),
            Conservation::Jours(1) => "1 jour".into(),
            Conservation::Jours(365) => "1 an".into(),
            Conservation::Jours(n) => format!("{n} jours"),
            Conservation::Arret => "arrêt".into(),
        }
    }

    /// Phrase complète, pour `/historique` sans argument.
    pub fn decrire(self) -> String {
        match self {
            Conservation::Illimitee => "historique : gardé sans limite, chiffré sur ce disque (/oublier pour une conversation)".into(),
            Conservation::Arret => "historique : rien n'est gardé sur ce disque (il disparaît en quittant)".into(),
            c => format!("historique : gardé {}, chiffré sur ce disque, puis détruit", c.libelle()),
        }
    }

    /// Durée en secondes ; `None` : sans limite.
    fn secondes(self) -> Option<u64> {
        match self {
            Conservation::Illimitee => None,
            Conservation::Jours(n) => Some(u64::from(n) * 86_400),
            Conservation::Arret => Some(0),
        }
    }

    /// Passer de `self` à `autre` détruirait-il de l'historique ?
    pub fn raccourcie_par(self, autre: Conservation) -> bool {
        match (self.secondes(), autre.secondes()) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(a), Some(b)) => b < a,
        }
    }

    /// Ce qui est daté d'avant cette date (secondes Unix) est à détruire ; `None` : rien.
    pub fn limite(self, maintenant: u64) -> Option<u64> {
        self.secondes().map(|s| maintenant.saturating_sub(s))
    }
}

// ─── Entrées ──────────────────────────────────────────────────────────────

/// Genre, auteur, texte et nombre d'une ligne (les champs inutiles restent vides).
fn champs(l: &Ligne) -> (u8, &str, &str, u64) {
    match l {
        Ligne::Recu { auteur, texte } => (1, auteur, texte, 0),
        Ligne::Envoye { texte } => (2, "", texte, 0),
        Ligne::FichierRecu { auteur, nom, dossier } => (3, auteur, nom, dossier.map_or(0, |n| u64::from(n) + 1)),
        Ligne::FichierEnvoye { nom, dossier } => (4, "", nom, u64::from(*dossier)),
        Ligne::Invite { par } => (5, par, "", 0),
        Ligne::Retire { par } => (6, par, "", 0),
        Ligne::Liste { par, epoque } => (7, par, "", *epoque),
    }
}

/// Une entrée, longueur comprise. Les champs trop longs sont coupés ; seule
/// une ligne reçue garde sa session à confirmer.
fn encoder(e: &Entree) -> Vec<u8> {
    let (genre, auteur, texte, nombre) = champs(&e.ligne);
    let auteur = borner(auteur, MAX_AUTEUR);
    let texte = borner(texte, MAX_TEXTE);
    let a_confirmer = match e.ligne {
        Ligne::Recu { .. } | Ligne::FichierRecu { .. } => e.a_confirmer.unwrap_or(0),
        _ => 0,
    };
    let suite = 8 + 1 + 1 + auteur.len() + 4 + texte.len() + 8 + 8;
    let mut v = Vec::with_capacity(4 + suite);
    // Bornés plus haut : les longueurs tiennent dans leurs champs.
    v.extend_from_slice(&(suite as u32).to_be_bytes());
    v.extend_from_slice(&e.date.to_be_bytes());
    v.push(genre);
    v.push(auteur.len() as u8);
    v.extend_from_slice(auteur.as_bytes());
    v.extend_from_slice(&(texte.len() as u32).to_be_bytes());
    v.extend_from_slice(texte.as_bytes());
    v.extend_from_slice(&nombre.to_be_bytes());
    v.extend_from_slice(&a_confirmer.to_be_bytes());
    v
}

/// Lecture pas à pas d'octets hostiles : jamais d'indexation directe.
struct Curseur<'a>(&'a [u8]);

impl<'a> Curseur<'a> {
    fn octets(&mut self, n: usize) -> Result<&'a [u8]> {
        let (a, b) = (self.0.get(..n), self.0.get(n..));
        let (Some(a), Some(b)) = (a, b) else { bail!("entrée d'historique tronquée") };
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.octets(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.octets(4)?.try_into()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.octets(8)?.try_into()?))
    }
    fn texte(&mut self, n: usize, max: usize) -> Result<String> {
        ensure!(n <= max, "champ d'historique trop long");
        Ok(std::str::from_utf8(self.octets(n)?).context("texte d'historique invalide")?.to_string())
    }
}

/// Une entrée (sans sa longueur). Seule la forme qu'écrit [`encoder`] est
/// acceptée : un champ inutile doit être vide, un nombre dans ses bornes.
fn decoder_entree(corps: &[u8]) -> Result<Entree> {
    let mut c = Curseur(corps);
    let date = c.u64()?;
    let genre = c.u8()?;
    let n = usize::from(c.u8()?);
    let auteur = c.texte(n, MAX_AUTEUR)?;
    let n = c.u32()? as usize;
    let texte = c.texte(n, MAX_TEXTE)?;
    let nombre = c.u64()?;
    let etiquette = c.u64()?;
    ensure!(c.0.is_empty(), "entrée d'historique trop longue");
    let ligne = decoder_ligne(genre, auteur, texte, nombre)?;
    let a_confirmer = (etiquette != 0).then_some(etiquette);
    let recue = matches!(ligne, Ligne::Recu { .. } | Ligne::FichierRecu { .. });
    ensure!(recue || a_confirmer.is_none(), "session à confirmer inattendue dans l'historique");
    Ok(Entree { date, ligne, a_confirmer })
}

/// La ligne d'une entrée, d'après ses champs.
fn decoder_ligne(genre: u8, auteur: String, texte: String, nombre: u64) -> Result<Ligne> {
    let vide = |s: &str| -> Result<()> {
        ensure!(s.is_empty(), "champ d'historique inattendu");
        Ok(())
    };
    let ligne = match genre {
        1 => Ligne::Recu { auteur, texte },
        2 => {
            vide(&auteur)?;
            Ligne::Envoye { texte }
        }
        3 => {
            let dossier = match nombre {
                0 => None,
                n => Some(u32::try_from(n - 1).context("nombre de fichiers invalide")?),
            };
            return Ok(Ligne::FichierRecu { auteur, nom: texte, dossier });
        }
        4 => {
            vide(&auteur)?;
            ensure!(nombre <= 1, "drapeau de dossier invalide");
            return Ok(Ligne::FichierEnvoye { nom: texte, dossier: nombre == 1 });
        }
        5..=7 => {
            vide(&texte)?;
            match genre {
                5 => Ligne::Invite { par: auteur },
                6 => Ligne::Retire { par: auteur },
                _ => return Ok(Ligne::Liste { par: auteur, epoque: nombre }),
            }
        }
        g => bail!("genre d'entrée inconnu : {g}"),
    };
    ensure!(nombre == 0, "nombre inattendu dans l'historique");
    Ok(ligne)
}

/// Les entrées d'une tranche en clair, et la place qu'elles occupent (le
/// reste n'est que du bourrage, qui doit être nul).
fn decoder(clair: &[u8]) -> Result<(Vec<Entree>, usize)> {
    let mut entrees = Vec::new();
    let mut pos = 0usize;
    loop {
        let reste = clair.get(pos..).unwrap_or_default();
        let longueur = match reste.get(..4) {
            Some(b) => u32::from_be_bytes(b.try_into()?) as usize,
            None => 0,
        };
        if longueur == 0 {
            ensure!(reste.iter().all(|&b| b == 0), "bourrage d'historique non nul");
            return Ok((entrees, pos));
        }
        let fin = pos.checked_add(4).and_then(|d| d.checked_add(longueur)).ok_or_else(|| anyhow!("longueur d'entrée invalide"))?;
        let corps = clair.get(pos + 4..fin).ok_or_else(|| anyhow!("entrée d'historique tronquée"))?;
        entrees.push(decoder_entree(corps)?);
        pos = fin;
    }
}

// ─── Tranches ─────────────────────────────────────────────────────────────

fn aad(nom: &[u8; 16], n: u64) -> Vec<u8> {
    [AAD_CTX, nom.as_slice(), &n.to_be_bytes()].concat()
}

/// Chiffre une tranche : ses entrées, bourrées jusqu'au multiple de
/// [`TRANCHE`] supérieur (une tranche vide en fait une).
fn sceller(cle: &[u8; 32], nom: &[u8; 16], n: u64, entrees: &[u8]) -> Result<Vec<u8>> {
    let taille = entrees.len().max(1).div_ceil(TRANCHE) * TRANCHE;
    let mut clair = Zeroizing::new(vec![0u8; taille]);
    clair[..entrees.len()].copy_from_slice(entrees);
    let mut nonce = [0u8; NONCE];
    OsRng.fill_bytes(&mut nonce);
    let ct = crypto::seal(cle, &nonce, &aad(nom, n), &clair)?;
    Ok([MAGIC.as_slice(), &nonce, &ct].concat())
}

/// Déchiffre une tranche ; rend son clair (entrées et bourrage).
fn ouvrir(cle: &[u8; 32], nom: &[u8; 16], n: u64, fichier: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let (Some(magic), Some(nonce), Some(ct)) = (fichier.get(..4), fichier.get(4..ENTETE), fichier.get(ENTETE..)) else {
        bail!("tranche d'historique tronquée")
    };
    ensure!(magic == MAGIC, "tranche d'historique illisible");
    let clair_len = ct.len().checked_sub(TAG).ok_or_else(|| anyhow!("tranche d'historique tronquée"))?;
    ensure!(clair_len > 0 && clair_len % TRANCHE == 0 && clair_len <= MAX_CLAIR, "taille de tranche invalide");
    let nonce: &[u8; NONCE] = nonce.try_into()?;
    crypto::open(cle, nonce, &aad(nom, n), ct).context("tranche d'historique altérée")
}

// ─── Sessions confirmées ──────────────────────────────────────────────────

/// Les étiquettes, puis des zéros : toujours [`CLAIR_CONFIRMEES`] octets.
/// Au-delà de [`MAX_CONFIRMEES`], les plus anciennes sont laissées.
fn encoder_confirmees(v: &[u64]) -> Zeroizing<Vec<u8>> {
    let mut clair = Zeroizing::new(vec![0u8; CLAIR_CONFIRMEES]);
    let gardees = &v[v.len().saturating_sub(MAX_CONFIRMEES)..];
    for (case, e) in clair.as_chunks_mut::<8>().0.iter_mut().zip(gardees) {
        *case = e.to_be_bytes();
    }
    clair
}

/// Seule la forme qu'écrit [`encoder_confirmees`] est acceptée : la bonne
/// taille, et rien que des zéros après la première case vide.
fn decoder_confirmees(clair: &[u8]) -> Result<Vec<u64>> {
    ensure!(clair.len() == CLAIR_CONFIRMEES, "sessions confirmées : taille invalide");
    let mut v = Vec::new();
    let mut fin = false;
    for case in clair.as_chunks::<8>().0 {
        let e = u64::from_be_bytes(*case);
        if e == 0 {
            fin = true;
        } else {
            ensure!(!fin, "sessions confirmées : bourrage non nul");
            v.push(e);
        }
    }
    Ok(v)
}

fn sceller_confirmees(cle: &[u8; 32], v: &[u64]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE];
    OsRng.fill_bytes(&mut nonce);
    let ct = crypto::seal(cle, &nonce, AAD_CONFIRMEES, &encoder_confirmees(v))?;
    Ok([MAGIC_CONFIRMEES.as_slice(), &nonce, &ct].concat())
}

fn ouvrir_confirmees(cle: &[u8; 32], fichier: &[u8]) -> Result<Vec<u64>> {
    let (Some(magic), Some(nonce), Some(ct)) = (fichier.get(..4), fichier.get(4..ENTETE), fichier.get(ENTETE..)) else {
        bail!("sessions confirmées : fichier tronqué")
    };
    ensure!(magic == MAGIC_CONFIRMEES, "sessions confirmées : fichier illisible");
    ensure!(ct.len() == CLAIR_CONFIRMEES + TAG, "sessions confirmées : taille invalide");
    let nonce: &[u8; NONCE] = nonce.try_into()?;
    let clair = crypto::open(cle, nonce, AAD_CONFIRMEES, ct).context("sessions confirmées : fichier altéré")?;
    decoder_confirmees(&clair)
}

/// Rangs des tranches d'un dossier, dans l'ordre. Un fichier dont le nom
/// n'est pas exactement `<n>.tvh` est ignoré (fichier temporaire...).
fn rangs(dossier: &Path) -> Result<Vec<u64>> {
    let lecture = match fs::read_dir(dossier) {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut v = Vec::new();
    for e in lecture {
        let nom = e?.file_name();
        let Some(n) = nom.to_str().and_then(|s| s.strip_suffix(".tvh")) else { continue };
        let canonique = !n.is_empty() && n.len() <= 19 && n.bytes().all(|b| b.is_ascii_digit()) && (n == "0" || !n.starts_with('0'));
        if let Some(n) = canonique.then(|| n.parse::<u64>().ok()).flatten() {
            v.push(n);
        }
    }
    v.sort_unstable();
    Ok(v)
}

/// Détruit les fichiers d'un dossier (réécrits d'aléa, puis supprimés), puis le dossier.
fn detruire_dossier(d: &Path) -> Result<()> {
    let lecture = match fs::read_dir(d) {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for e in lecture {
        let chemin = e?.path();
        if fs::symlink_metadata(&chemin)?.is_file() {
            crate::effacement::ecraser_et_supprimer(&chemin).with_context(|| format!("destruction de {}", chemin.display()))?;
        } else {
            // Rien d'autre n'est censé s'y trouver : un lien seul disparaît, jamais ce qu'il désigne.
            fs::remove_file(&chemin).or_else(|_| fs::remove_dir(&chemin))?;
        }
    }
    fs::remove_dir(d)?;
    Ok(())
}

// ─── Le magasin ───────────────────────────────────────────────────────────

/// L'historique d'une identité. Les écritures se font sous le verrou du
/// dossier de données (voir `Client`), une seule à la fois.
pub struct Historique {
    dir: PathBuf,
    cle: Zeroizing<[u8; 32]>,
}

impl Historique {
    pub fn open(data: &Path, me: &Identity) -> Result<Self> {
        Ok(Historique { dir: data.join(DOSSIER), cle: derive_key(me, KEY_INFO)? })
    }

    fn nom(&self, fil: &Fil) -> [u8; 16] {
        nom_secret(&self.cle, NOM_CTX, &fil.designation())
    }

    fn dossier(&self, nom: &[u8; 16]) -> PathBuf {
        self.dir.join(hex::encode(nom))
    }

    fn chemin(&self, nom: &[u8; 16], n: u64) -> PathBuf {
        self.dossier(nom).join(format!("{n}.{EXT}"))
    }

    fn lire_tranche(&self, nom: &[u8; 16], n: u64) -> Result<(Vec<Entree>, usize)> {
        let chemin = self.chemin(nom, n);
        let taille = fs::metadata(&chemin)?.len();
        ensure!(taille <= (ENTETE + MAX_CLAIR + TAG) as u64, "tranche d'historique trop grosse");
        let clair = ouvrir(&self.cle, nom, n, &fs::read(&chemin)?)?;
        decoder(&clair)
    }

    fn ecrire_tranche(&self, nom: &[u8; 16], n: u64, entrees: &[u8]) -> Result<()> {
        write_atomic(&self.chemin(nom, n), &sceller(&self.cle, nom, n, entrees)?)
    }

    /// Ajoute une entrée à la fin de la conversation : dans la dernière
    /// tranche s'il y reste la place, sinon dans une nouvelle. Une dernière
    /// tranche illisible est laissée telle quelle (une nouvelle la suit) :
    /// un fichier abîmé ne doit pas bloquer la réception des messages.
    pub fn ajouter(&self, fil: &Fil, e: &Entree) -> Result<()> {
        let nom = self.nom(fil);
        fs::create_dir_all(self.dossier(&nom))?;
        let e = encoder(e);
        let rangs = rangs(&self.dossier(&nom))?;
        let Some(&dernier) = rangs.last() else { return self.ecrire_tranche(&nom, 0, &e) };
        if let Ok((entrees, utilise)) = self.lire_tranche(&nom, dernier)
            && utilise.checked_add(e.len()).is_some_and(|t| t <= TRANCHE)
        {
            let mut tout = Zeroizing::new(Vec::with_capacity(utilise + e.len()));
            for x in &entrees {
                tout.extend_from_slice(&encoder(x));
            }
            tout.extend_from_slice(&e);
            return self.ecrire_tranche(&nom, dernier, &tout);
        }
        let suivant = dernier.checked_add(1).ok_or_else(|| anyhow!("historique plein"))?;
        self.ecrire_tranche(&nom, suivant, &e)
    }

    /// Les `max` entrées qui précèdent les `saut` plus récentes, de la plus
    /// ancienne à la plus récente : `lire(fil, 0, 2000)` donne la fin de la
    /// conversation, `lire(fil, 2000, 500)` les 500 d'avant.
    pub fn lire(&self, fil: &Fil, saut: usize, max: usize) -> Result<Lecture> {
        let nom = self.nom(fil);
        let mut l = Lecture::default();
        let mut a_sauter = saut;
        'tranches: for n in rangs(&self.dossier(&nom))?.into_iter().rev() {
            let Ok((entrees, _)) = self.lire_tranche(&nom, n) else {
                l.illisibles += 1;
                continue;
            };
            for e in entrees.into_iter().rev() {
                if a_sauter > 0 {
                    a_sauter -= 1;
                } else if l.entrees.len() == max {
                    l.encore = true;
                    break 'tranches;
                } else {
                    l.entrees.push(e);
                }
            }
        }
        l.entrees.reverse();
        if l.entrees.iter().any(|e| e.a_confirmer.is_some()) {
            // Illisibles, les confirmations sont ignorées : le « ? » reste.
            let confirmees = self.confirmees().unwrap_or_default();
            for e in &mut l.entrees {
                e.a_confirmer = e.a_confirmer.filter(|x| !confirmees.contains(x));
            }
        }
        Ok(l)
    }

    /// Les sessions confirmées retenues. Fichier absent ou abîmé : aucune
    /// (leurs lignes gardent leur « ? ») ; erreur de lecture : signalée.
    fn confirmees(&self) -> Result<Vec<u64>> {
        let chemin = self.dir.join(CONFIRMEES);
        match fs::metadata(&chemin) {
            Ok(m) if m.len() != (ENTETE + CLAIR_CONFIRMEES + TAG) as u64 => return Ok(Vec::new()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        }
        Ok(ouvrir_confirmees(&self.cle, &fs::read(&chemin)?).unwrap_or_default())
    }

    /// Retient que la session `etiquette` est confirmée : ses lignes perdent
    /// leur « ? ».
    pub fn confirmer(&self, etiquette: u64) -> Result<()> {
        let mut v = self.confirmees()?;
        if etiquette == 0 || v.contains(&etiquette) {
            return Ok(());
        }
        v.push(etiquette);
        fs::create_dir_all(&self.dir)?;
        write_atomic(&self.dir.join(CONFIRMEES), &sceller_confirmees(&self.cle, &v)?)
    }

    /// Détruit l'historique d'une conversation.
    pub fn oublier(&self, fil: &Fil) -> Result<()> {
        detruire_dossier(&self.dossier(&self.nom(fil)))
    }

    /// Détruit tout l'historique.
    pub fn oublier_tout(&self) -> Result<()> {
        if !self.dir.exists() {
            return Ok(());
        }
        for e in fs::read_dir(&self.dir)? {
            let chemin = e?.path();
            if fs::symlink_metadata(&chemin)?.is_dir() {
                detruire_dossier(&chemin)?;
            } else {
                crate::effacement::ecraser_et_supprimer(&chemin)?;
            }
        }
        fs::remove_dir(&self.dir)?;
        Ok(())
    }

    /// Détruit les entrées datées d'avant `avant` (secondes Unix), dans
    /// toutes les conversations ; rend leur nombre. Les tranches sont dans
    /// l'ordre chronologique : on s'arrête à la première qui garde quelque
    /// chose. Une tranche illisible est laissée (sa date est inconnue).
    pub fn purger(&self, avant: u64) -> Result<usize> {
        let lecture = match fs::read_dir(&self.dir) {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let mut detruites = 0;
        for e in lecture {
            let e = e?;
            let nom: Option<[u8; 16]> = e.file_name().to_str().and_then(|s| hex::decode(s).ok()).and_then(|v| v.try_into().ok());
            let Some(nom) = nom.filter(|_| e.path().is_dir()) else { continue };
            for n in rangs(&self.dossier(&nom))? {
                let Ok((entrees, _)) = self.lire_tranche(&nom, n) else { continue };
                let total = entrees.len();
                let gardees: Vec<Entree> = entrees.into_iter().filter(|x| x.date >= avant).collect();
                detruites += total - gardees.len();
                if gardees.is_empty() {
                    crate::effacement::ecraser_et_supprimer(&self.chemin(&nom, n))?;
                    continue;
                }
                if gardees.len() < total {
                    let tout: Zeroizing<Vec<u8>> = Zeroizing::new(gardees.iter().flat_map(encoder).collect());
                    self.ecrire_tranche(&nom, n, &tout)?;
                }
                break;
            }
            // Conversation entièrement purgée : son dossier disparaît aussi.
            let _ = fs::remove_dir(self.dossier(&nom));
        }
        Ok(detruites)
    }
}

/// Accès pour les cibles de fuzzing (parseurs derrière l'AEAD).
#[cfg(any(fuzzing, test))]
pub mod fuzzing {
    use super::*;

    /// Les entrées d'une tranche en clair, telle qu'elle sort du déchiffrement.
    pub fn decoder_clair(b: &[u8]) -> Result<Vec<Entree>> {
        decoder(b).map(|(e, _)| e)
    }

    /// Ré-encode des entrées (pour vérifier l'aller-retour).
    pub fn encoder_entrees(e: &[Entree]) -> Vec<u8> {
        e.iter().flat_map(encoder).collect()
    }

    /// Une tranche entière (hostile) ouverte avec une clé fixe.
    pub fn ouvrir_tranche(cle: &[u8; 32], nom: &[u8; 16], n: u64, fichier: &[u8]) -> Result<Vec<Entree>> {
        decoder_clair(&ouvrir(cle, nom, n, fichier)?)
    }

    /// Une tranche valide, pour amorcer le fuzzing et les mutations.
    pub fn sceller_pour_test(cle: &[u8; 32], nom: &[u8; 16], n: u64, e: &[Entree]) -> Vec<u8> {
        sceller(cle, nom, n, &encoder_entrees(e)).expect("chiffrement en mémoire")
    }

    /// Le clair des sessions confirmées, complété de zéros jusqu'à sa taille
    /// (s'il n'est pas plus grand) : le fuzzer produit des entrées courtes.
    pub fn decoder_clair_confirmees(b: &[u8]) -> Result<Vec<u64>> {
        let mut clair = b.to_vec();
        if clair.len() < CLAIR_CONFIRMEES {
            clair.resize(CLAIR_CONFIRMEES, 0);
        }
        decoder_confirmees(&clair)
    }

    pub fn encoder_clair_confirmees(v: &[u64]) -> Vec<u8> {
        encoder_confirmees(v).to_vec()
    }

    /// Le fichier des sessions confirmées (hostile), ouvert avec une clé fixe.
    pub fn ouvrir_fichier_confirmees(cle: &[u8; 32], fichier: &[u8]) -> Result<Vec<u64>> {
        ouvrir_confirmees(cle, fichier)
    }

    pub fn sceller_confirmees_pour_test(cle: &[u8; 32], v: &[u64]) -> Vec<u8> {
        sceller_confirmees(cle, v).expect("chiffrement en mémoire")
    }
}

#[cfg(test)]
mod tests {
    use super::fuzzing::*;
    use super::*;

    const CLE: [u8; 32] = [42; 32];
    const NOM: [u8; 16] = [5; 16];

    /// Dossier temporaire, supprimé à la fin du test.
    struct Temp(PathBuf);

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn magasin() -> (Temp, Historique) {
        let t = Temp(std::env::temp_dir().join(format!("tavern-historique-{}", rand::random::<u64>())));
        let h = Historique { dir: t.0.join(DOSSIER), cle: Zeroizing::new(CLE) };
        (t, h)
    }

    fn toutes() -> Vec<Entree> {
        let e = Entree::new;
        vec![
            e(1, Ligne::Recu { auteur: "alice".into(), texte: "salut, ça va ? 🍺".into() }),
            Entree { a_confirmer: Some(77), ..e(1, Ligne::Recu { auteur: "alice".into(), texte: "c'est moi".into() }) },
            e(2, Ligne::Envoye { texte: "très bien\net toi".into() }),
            e(3, Ligne::FichierRecu { auteur: "bob".into(), nom: "photo.jpg".into(), dossier: None }),
            e(4, Ligne::FichierRecu { auteur: "bob".into(), nom: "vacances".into(), dossier: Some(12) }),
            e(5, Ligne::FichierRecu { auteur: "bob".into(), nom: "vide".into(), dossier: Some(u32::MAX) }),
            Entree { a_confirmer: Some(u64::MAX), ..e(5, Ligne::FichierRecu { auteur: "bob".into(), nom: "x".into(), dossier: None }) },
            e(6, Ligne::FichierEnvoye { nom: "plan.pdf".into(), dossier: false }),
            e(7, Ligne::FichierEnvoye { nom: "projet".into(), dossier: true }),
            e(8, Ligne::Invite { par: "alice".into() }),
            e(9, Ligne::Retire { par: "alice".into() }),
            e(u64::MAX, Ligne::Liste { par: "alice".into(), epoque: 42 }),
        ]
    }

    /// Une entrée d'un peu plus de 1 Kio : une tranche en tient 63 (les
    /// tests en écrivent peu, chaque écriture forçant le disque).
    fn texte(i: usize) -> Entree {
        Entree::new(i as u64, Ligne::Recu { auteur: "alice".into(), texte: format!("message {i} {}", "·".repeat(500)) })
    }

    fn textes(l: &Lecture) -> Vec<u64> {
        l.entrees.iter().map(|e| e.date).collect()
    }

    #[test]
    fn aller_retour_de_chaque_genre() {
        let v = toutes();
        assert_eq!(decoder_clair(&encoder_entrees(&v)).unwrap(), v);
        let f = sceller_pour_test(&CLE, &NOM, 3, &v);
        assert_eq!(ouvrir_tranche(&CLE, &NOM, 3, &f).unwrap(), v);
    }

    #[test]
    fn champs_trop_longs_bornes() {
        let e = Entree::new(1, Ligne::Recu { auteur: "é".repeat(200), texte: "x".repeat(MAX_TEXTE + 10) });
        let [lu] = &decoder_clair(&encoder_entrees(&[e])).unwrap()[..] else { panic!() };
        let Ligne::Recu { auteur, texte } = &lu.ligne else { panic!() };
        assert!(auteur.len() <= MAX_AUTEUR && auteur.chars().all(|c| c == 'é'));
        assert_eq!(texte.len(), MAX_TEXTE);
    }

    #[test]
    fn tranches_de_taille_fixe() {
        let (_t, h) = magasin();
        let alice = Fil::Contact(vec![1; 64]);
        h.ajouter(&alice, &texte(1)).unwrap();
        let fichier = h.chemin(&h.nom(&alice), 0);
        let taille = fs::metadata(&fichier).unwrap().len();
        assert_eq!(taille, (ENTETE + TRANCHE + TAG) as u64);
        // Un message de plus, plus long : même taille.
        let long = Entree::new(2, Ligne::Envoye { texte: "y".repeat(5000) });
        h.ajouter(&alice, &long).unwrap();
        assert_eq!(fs::metadata(&fichier).unwrap().len(), taille);
        // Rien de lisible dans le fichier, ni dans les noms.
        let octets = fs::read(&fichier).unwrap();
        let voir = |aiguille: &[u8]| octets.windows(aiguille.len()).any(|w| w == aiguille);
        assert!(!voir(b"alice") && !voir(b"message") && !voir(b"yyyy"));
        assert!(!fichier.to_string_lossy().contains("alice"));
    }

    #[test]
    fn nouvelle_tranche_quand_la_derniere_est_pleine() {
        let (_t, h) = magasin();
        let cave = Fil::Groupe([7; 16]);
        for i in 0..70 {
            h.ajouter(&cave, &texte(i)).unwrap();
        }
        assert_eq!(rangs(&h.dossier(&h.nom(&cave))).unwrap(), [0, 1]);
        // Un texte de 1 Mio occupe une tranche à lui seul, arrondie.
        let enorme = Entree::new(500, Ligne::Envoye { texte: "w".repeat(MAX_TEXTE) });
        h.ajouter(&cave, &enorme).unwrap();
        h.ajouter(&cave, &texte(501)).unwrap();
        assert_eq!(rangs(&h.dossier(&h.nom(&cave))).unwrap(), [0, 1, 2, 3]);
        assert_eq!(fs::metadata(h.chemin(&h.nom(&cave), 2)).unwrap().len(), (ENTETE + MAX_CLAIR + TAG) as u64);
        let l = h.lire(&cave, 0, 1000).unwrap();
        assert_eq!(l.entrees.len(), 72);
        assert_eq!(l.entrees.last().unwrap(), &texte(501));
    }

    #[test]
    fn lecture_en_remontant() {
        let (_t, h) = magasin();
        let alice = Fil::Contact(vec![1; 64]);
        assert_eq!(textes(&h.lire(&alice, 0, 10).unwrap()), Vec::<u64>::new());
        for i in 0..150 {
            h.ajouter(&alice, &texte(i)).unwrap();
        }
        assert_eq!(rangs(&h.dossier(&h.nom(&alice))).unwrap(), [0, 1, 2]);
        let fin = h.lire(&alice, 0, 5).unwrap();
        assert_eq!((textes(&fin), fin.encore), ((145..150).collect(), true));
        let avant = h.lire(&alice, 5, 3).unwrap();
        assert_eq!(textes(&avant), [142, 143, 144]);
        // À cheval sur deux tranches.
        let milieu = h.lire(&alice, 80, 10).unwrap();
        assert_eq!(textes(&milieu), (60..70).collect::<Vec<_>>());
        let debut = h.lire(&alice, 140, 50).unwrap();
        assert_eq!((textes(&debut), debut.encore), ((0..10).collect(), false));
        let pile = h.lire(&alice, 140, 10).unwrap();
        assert_eq!((pile.entrees.len(), pile.encore), (10, false));
        assert!(h.lire(&alice, 5000, 10).unwrap().entrees.is_empty());
        // Les conversations sont séparées.
        assert!(h.lire(&Fil::Contact(vec![2; 64]), 0, 10).unwrap().entrees.is_empty());
    }

    #[test]
    fn purge_des_entrees_anciennes() {
        let (_t, h) = magasin();
        let alice = Fil::Contact(vec![1; 64]);
        let cave = Fil::Groupe([7; 16]);
        for i in 0..150 {
            h.ajouter(&alice, &texte(i)).unwrap();
        }
        for i in 0..10 {
            h.ajouter(&cave, &texte(i)).unwrap();
        }
        let avant = rangs(&h.dossier(&h.nom(&alice))).unwrap();
        assert_eq!(h.purger(100).unwrap(), 100 + 10);
        let l = h.lire(&alice, 0, 5000).unwrap();
        assert_eq!(textes(&l), (100..150).collect::<Vec<_>>());
        assert!(rangs(&h.dossier(&h.nom(&alice))).unwrap().len() < avant.len(), "tranches vides détruites");
        assert!(!h.dossier(&h.nom(&cave)).exists(), "conversation vide : dossier détruit");
        assert_eq!(h.purger(100).unwrap(), 0);
        // On écrit toujours à la suite.
        h.ajouter(&alice, &texte(150)).unwrap();
        assert_eq!(h.lire(&alice, 0, 1).unwrap().entrees, [texte(150)]);
    }

    #[test]
    fn oubli_d_une_conversation_puis_de_tout() {
        let (_t, h) = magasin();
        let alice = Fil::Contact(vec![1; 64]);
        let cave = Fil::Groupe([7; 16]);
        h.ajouter(&alice, &texte(1)).unwrap();
        h.ajouter(&cave, &texte(2)).unwrap();
        h.oublier(&alice).unwrap();
        assert!(h.lire(&alice, 0, 10).unwrap().entrees.is_empty());
        assert_eq!(h.lire(&cave, 0, 10).unwrap().entrees.len(), 1);
        h.oublier(&alice).unwrap();
        h.oublier_tout().unwrap();
        assert!(!h.dir.exists());
        h.oublier_tout().unwrap();
    }

    #[test]
    fn tranche_deplacee_ou_echangee_refusee() {
        let (_t, h) = magasin();
        let alice = Fil::Contact(vec![1; 64]);
        let bob = Fil::Contact(vec![2; 64]);
        h.ajouter(&alice, &texte(1)).unwrap();
        h.ajouter(&bob, &texte(2)).unwrap();
        let (a, b) = (h.nom(&alice), h.nom(&bob));
        // La tranche d'Alice mise à la place de celle de Bob.
        fs::copy(h.chemin(&a, 0), h.chemin(&b, 0)).unwrap();
        let l = h.lire(&bob, 0, 10).unwrap();
        assert_eq!((l.entrees.len(), l.illisibles), (0, 1));
        // Une tranche renumérotée.
        fs::rename(h.chemin(&a, 0), h.chemin(&a, 1)).unwrap();
        assert_eq!(h.lire(&alice, 0, 10).unwrap().illisibles, 1);
    }

    #[test]
    fn tranche_abimee_ne_bloque_pas_l_ecriture() {
        let (_t, h) = magasin();
        let alice = Fil::Contact(vec![1; 64]);
        h.ajouter(&alice, &texte(1)).unwrap();
        let chemin = h.chemin(&h.nom(&alice), 0);
        let mut f = fs::read(&chemin).unwrap();
        f[100] ^= 1;
        fs::write(&chemin, f).unwrap();
        h.ajouter(&alice, &texte(2)).unwrap();
        let l = h.lire(&alice, 0, 10).unwrap();
        assert_eq!((l.entrees, l.illisibles), (vec![texte(2)], 1));
    }

    #[test]
    fn noms_etrangers_ignores() {
        let (_t, h) = magasin();
        let alice = Fil::Contact(vec![1; 64]);
        h.ajouter(&alice, &texte(1)).unwrap();
        let d = h.dossier(&h.nom(&alice));
        for n in ["01.tvh", "x.tvh", ".tvh", "1.tvh.tmp", "99999999999999999999.tvh", ".abc.tmp-tavern"] {
            fs::write(d.join(n), b"bidon").unwrap();
        }
        assert_eq!(rangs(&d).unwrap(), [0]);
        assert_eq!(h.lire(&alice, 0, 10).unwrap().entrees, [texte(1)]);
    }

    /// Test de mutation à graine fixe : chaque octet modifié et chaque
    /// troncature doit faire échouer l'ouverture, sans jamais paniquer.
    #[test]
    fn mutations_refusees() {
        let f = sceller_pour_test(&CLE, &NOM, 0, &toutes());
        let mut graine = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..400 {
            graine ^= graine << 13;
            graine ^= graine >> 7;
            graine ^= graine << 17;
            let mut g = f.clone();
            let i = (graine % g.len() as u64) as usize;
            g[i] ^= 1 << (graine >> 60 & 7);
            assert!(ouvrir_tranche(&CLE, &NOM, 0, &g).is_err(), "octet {i} modifié accepté");
        }
        for n in [0, 3, ENTETE, ENTETE + TAG, f.len() - 1] {
            assert!(ouvrir_tranche(&CLE, &NOM, 0, &f[..n]).is_err(), "tronquée à {n} acceptée");
        }
        assert!(ouvrir_tranche(&CLE, &NOM, 0, &[f.as_slice(), &[0; TRANCHE]].concat()).is_err());
        assert!(ouvrir_tranche(&[1; 32], &NOM, 0, &f).is_err(), "mauvaise clé");
        assert!(ouvrir_tranche(&CLE, &[6; 16], 0, &f).is_err(), "autre conversation");
        assert!(ouvrir_tranche(&CLE, &NOM, 1, &f).is_err(), "autre rang");
    }

    /// Une ligne reçue par une session à confirmer garde son « ? » jusqu'à
    /// la confirmation de cette session ; un fichier des confirmées abîmé le
    /// lui rend, jamais l'inverse.
    #[test]
    fn lignes_a_confirmer_puis_confirmees() {
        let (_t, h) = magasin();
        let alice = Fil::Contact(vec![1; 64]);
        let recu = |a_confirmer| Entree { a_confirmer, ..texte(1) };
        // Une ligne envoyée ne garde pas d'étiquette.
        let envoi = Entree { a_confirmer: Some(5), ..Entree::new(2, Ligne::Envoye { texte: "moi".into() }) };
        for e in [recu(Some(5)), recu(Some(6)), recu(None), envoi] {
            h.ajouter(&alice, &e).unwrap();
        }
        let marques = || h.lire(&alice, 0, 10).unwrap().entrees.iter().map(|e| e.a_confirmer).collect::<Vec<_>>();
        assert_eq!(marques(), [Some(5), Some(6), None, None]);
        h.confirmer(5).unwrap();
        h.confirmer(5).unwrap();
        assert_eq!(marques(), [None, Some(6), None, None]);
        // Taille fixe, rien de lisible.
        let chemin = h.dir.join(CONFIRMEES);
        assert_eq!(fs::metadata(&chemin).unwrap().len(), (ENTETE + CLAIR_CONFIRMEES + TAG) as u64);
        assert_eq!(h.confirmees().unwrap(), [5]);
        // Abîmé : les « ? » reviennent ; la confirmation suivante le refait.
        let mut f = fs::read(&chemin).unwrap();
        f[40] ^= 1;
        fs::write(&chemin, f).unwrap();
        assert_eq!(marques(), [Some(5), Some(6), None, None]);
        h.confirmer(6).unwrap();
        assert_eq!(marques(), [Some(5), None, None, None]);
        // Au-delà de la borne, les plus anciennes sont oubliées.
        let beaucoup: Vec<u64> = (1..=MAX_CONFIRMEES as u64 + 1).collect();
        assert_eq!(decoder_confirmees(&encoder_confirmees(&beaucoup)).unwrap(), beaucoup[1..]);
    }

    /// Test de mutation à graine fixe du fichier des sessions confirmées.
    #[test]
    fn mutations_des_confirmees_refusees() {
        let v = [3u64, u64::MAX, 1];
        let f = sceller_confirmees_pour_test(&CLE, &v);
        assert_eq!(ouvrir_fichier_confirmees(&CLE, &f).unwrap(), v);
        let mut graine = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..300 {
            graine ^= graine << 13;
            graine ^= graine >> 7;
            graine ^= graine << 17;
            let mut g = f.clone();
            let i = (graine % g.len() as u64) as usize;
            g[i] ^= 1 << (graine >> 60 & 7);
            assert!(ouvrir_fichier_confirmees(&CLE, &g).is_err(), "octet {i} modifié accepté");
        }
        for n in [0, 3, ENTETE, ENTETE + TAG, f.len() - 1] {
            assert!(ouvrir_fichier_confirmees(&CLE, &f[..n]).is_err(), "tronqué à {n} accepté");
        }
        assert!(ouvrir_fichier_confirmees(&CLE, &[f.as_slice(), &[0; 8]].concat()).is_err());
        assert!(ouvrir_fichier_confirmees(&[1; 32], &f).is_err(), "mauvaise clé");
        // Une tranche d'historique n'est pas un fichier des confirmées.
        assert!(ouvrir_fichier_confirmees(&CLE, &sceller_pour_test(&CLE, &NOM, 0, &toutes())).is_err());
        // Clair hostile : une étiquette après une case vide, une mauvaise taille.
        let mut clair = encoder_clair_confirmees(&v);
        clair[40] = 1;
        assert!(decoder_clair_confirmees(&clair).is_err());
        assert!(decoder_clair_confirmees(&[clair.as_slice(), &[0]].concat()).is_err());
        assert_eq!(decoder_clair_confirmees(&[]).unwrap(), Vec::<u64>::new());
    }

    #[test]
    fn durees_de_conservation() {
        for (nom, c) in DUREES {
            assert_eq!(Conservation::depuis_nom(nom), Some(c));
            assert_eq!(c.nom(), nom);
        }
        assert_eq!(Conservation::depuis_nom("2j"), None);
        assert_eq!(Conservation::Jours(3).nom(), "3j");
        assert_eq!(Conservation::default(), Conservation::Illimitee);
        // Chaque durée de la liste raccourcit les précédentes, jamais les suivantes.
        for (i, (_, a)) in DUREES.iter().enumerate() {
            for (j, (_, b)) in DUREES.iter().enumerate() {
                assert_eq!(a.raccourcie_par(*b), j > i, "{a:?} puis {b:?}");
            }
        }
        assert_eq!(Conservation::Illimitee.limite(1000), None);
        assert_eq!(Conservation::Jours(1).limite(100_000), Some(100_000 - 86_400));
        assert_eq!(Conservation::Jours(30).limite(5), Some(0));
        assert_eq!(Conservation::Arret.limite(1000), Some(1000));
        assert_eq!(Conservation::Jours(7).decrire(), "historique : gardé 7 jours, chiffré sur ce disque, puis détruit");
    }

    /// Le clair, s'il était forgé : refusé ou accepté, jamais de panique.
    #[test]
    fn clair_hostile_refuse_sans_panique() {
        assert_eq!(decoder_clair(&[]).unwrap(), []);
        assert_eq!(decoder_clair(&[0; 3]).unwrap(), []);
        assert!(decoder_clair(&[0, 0, 0, 0, 1]).is_err(), "bourrage non nul");
        assert!(decoder_clair(&[0xff; 64]).is_err(), "longueur énorme");
        assert!(decoder_clair(&[0, 0, 0, 2, 0, 0]).is_err(), "entrée tronquée");
        let bonne = encoder_entrees(&toutes()[..1]);
        // Chaque champ inutile rempli, chaque genre inconnu : refusé.
        let forger_avec = |genre: u8, auteur: &str, texte: &str, nombre: u64, etiquette: u64| {
            let mut v = encoder_entrees(&[Entree::new(0, Ligne::Recu { auteur: auteur.into(), texte: texte.into() })]);
            v[12] = genre;
            let fin = v.len() - 16;
            v[fin..fin + 8].copy_from_slice(&nombre.to_be_bytes());
            v[fin + 8..].copy_from_slice(&etiquette.to_be_bytes());
            decoder_clair(&v)
        };
        let forger = |genre, auteur, texte, nombre| forger_avec(genre, auteur, texte, nombre, 0);
        assert!(forger(1, "a", "b", 0).is_ok());
        assert!(forger(1, "a", "b", 1).is_err());
        assert!(forger(2, "a", "b", 0).is_err());
        assert!(forger(3, "a", "b", u64::from(u32::MAX) + 2).is_err());
        assert!(forger(4, "", "b", 2).is_err());
        assert!(forger(5, "a", "b", 0).is_err());
        assert!(forger(0, "a", "b", 0).is_err());
        assert!(forger(8, "a", "b", 0).is_err());
        // Une session à confirmer, seulement sur une ligne reçue.
        assert!(forger_avec(1, "a", "b", 0, 9).is_ok());
        assert!(forger_avec(3, "a", "b", 0, 9).is_ok());
        assert!(forger_avec(2, "", "b", 0, 9).is_err());
        assert!(forger_avec(4, "", "b", 0, 9).is_err());
        assert!(forger_avec(5, "a", "", 0, 9).is_err());
        // Texte qui n'est pas de l'UTF-8.
        let mut v = bonne.clone();
        let i = v.len() - 17;
        v[i] = 0xff;
        assert!(decoder_clair(&v).is_err());
        // Longueur annoncée plus courte ou plus longue que l'entrée.
        let mut v = bonne.clone();
        v[3] -= 1;
        assert!(decoder_clair(&v).is_err());
        let mut v = [bonne.as_slice(), &[0; 8]].concat();
        v[3] += 1;
        assert!(decoder_clair(&v).is_err());
    }
}
