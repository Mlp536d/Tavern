//! Client : tout ce que fait l'utilisateur (contacts, envoi, groupes, relève),
//! sans rien afficher.
//!
//! La CLI (`main.rs`) et l'interface terminal appellent les mêmes fonctions.
//! La relève transmet ce qu'elle trouve sous forme d'[`Event`], par un
//! rappel appelé **avant** que le ratchet n'avance : si l'interface plante
//! entre les deux, le message est relu à la relève suivante, jamais perdu.
//!
//! Tous les textes venant d'un contact (messages, surnoms, noms de groupe)
//! sont nettoyés ici ([`sanitize_terminal`]) : aucune interface ne peut
//! oublier de le faire.

use crate::couleur::{self, Cible, Couleur, Couleurs};
use crate::envelope::{self, AttachmentRef, GroupRef, Kind, Plain};
use crate::group::{self, Decision, GroupId, GroupState, Member, Roster};
pub use crate::historique::{Conservation, Entree, Fil, Lecture, Ligne};
use crate::historique::Historique;
use crate::identity::{self, Identity, PublicBundle};
use crate::session::{self, Lookup, Sessions};
use crate::recus::{Meta, Recu, Recus};
use crate::storage::{ContactStore, GroupStore, SeenStore, Store, write_atomic};
use crate::transport::{ENVELOPE_EXT, Transport};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Longueur minimale d'une nouvelle phrase de passe.
pub const MIN_PASSPHRASE: usize = 12;
/// Une prekey sert 30 jours, puis une nouvelle la remplace.
const PREKEY_ROTATION: u64 = 30 * 24 * 3600;
/// Une prekey remplacée reste utilisable 90 jours (des contacts peuvent avoir
/// un ancien bundle), puis elle est effacée : les premiers messages qui
/// l'utilisaient deviennent illisibles, même si l'identité fuit plus tard.
const PREKEY_RETENTION: u64 = 90 * 24 * 3600;

/// Dossier des données : `dossier` s'il est donné, sinon « tavern-data » à
/// côté de l'exécutable. Mode portable : rien n'est écrit dans le système,
/// et la CLI et la fenêtre, posées côte à côte, partagent les mêmes données.
pub fn data_dir(dossier: Option<PathBuf>) -> Result<PathBuf> {
    let dir = match dossier {
        Some(d) => d,
        None => {
            let exe = std::env::current_exe().context("executable location not found")?;
            let parent = exe.parent().ok_or_else(|| anyhow!("executable folder not found"))?;
            parent.join("tavern-data")
        }
    };
    fs::create_dir_all(dir.join("contacts"))?;
    Ok(dir)
}

/// Dossier de données donné par l'environnement (`TAVERN_DATA`).
pub fn data_env() -> Option<PathBuf> {
    std::env::var_os("TAVERN_DATA").map(PathBuf::from)
}

/// Vrai si une identité existe déjà dans `data`.
pub fn has_identity(data: &Path) -> bool {
    data.join("identite.key").exists()
}

/// Format du dossier de données, écrit en clair dans le fichier `format` de
/// sa racine (un nombre seul). Une 1.x qui change un format de fichier
/// l'augmente et ajoute sa migration dans [`verifier_format`] : chaque 1.x
/// lit les dossiers des 1.x précédentes.
pub const FORMAT_DOSSIER: u32 = 1;
const FICHIER_FORMAT: &str = "format";

/// Vérifie que cette version sait lire le dossier `data`, sans phrase de
/// passe : les interfaces l'appellent avant de la demander. Un dossier sans
/// identité n'a rien à vérifier.
pub fn verifier_format(data: &Path) -> Result<()> {
    if !has_identity(data) {
        return Ok(());
    }
    let brut = match fs::read(data.join(FICHIER_FORMAT)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            bail!("this data folder comes from a version of tavern before 1.0, which cannot be read: start a new one")
        }
        Err(e) => return Err(e).context("format file of the data folder unreadable"),
    };
    let n: u32 = std::str::from_utf8(&brut)
        .ok()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("format file of the data folder unreadable"))?;
    match n {
        FORMAT_DOSSIER => Ok(()),
        n if n > FORMAT_DOSSIER => bail!("this data folder was written by a newer version of tavern (format {n}): update tavern"),
        n => bail!("unknown data folder format ({n})"),
    }
}

// ─── Contacts ─────────────────────────────────────────────────────────────

/// Un nom de contact : lettres et chiffres ASCII, `-` et `_`, 64 octets au plus.
pub fn valider_nom_contact(nom: &str) -> Result<()> {
    let ok = !nom.is_empty() && nom.len() <= 64 && nom.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !ok {
        bail!("invalid contact name (letters, digits, - and _ only)");
    }
    Ok(())
}

/// Résultat de [`Client::add_contact`].
pub enum ContactAdded {
    /// Nouveau contact : son empreinte est à vérifier de vive voix.
    New { fingerprint: String },
    /// Même personne, prekey plus récente.
    Updated,
    UpToDate,
}

/// Contacts : (nom, clé publique).
pub type Contacts = Vec<(String, PublicBundle)>;

/// Action destructrice, que les interfaces ne font exécuter
/// ([`Client::detruire`]) qu'après une confirmation explicite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destruction {
    /// Supprimer le contact `nom`.
    Contact(String),
    /// Retirer le membre de surnom `membre` du groupe `groupe` (identifiant
    /// en hexadécimal ; `nom` : son nom affiché), dont on est propriétaire.
    Membre { groupe: String, nom: String, membre: String },
    /// Quitter le groupe `groupe` (`nom` : son nom affiché).
    Partir { groupe: String, nom: String },
    /// Détruire l'historique d'une conversation (`nom` : « #cave » ou « alice »).
    Oublier { fil: Fil, nom: String },
    /// Raccourcir la durée de conservation de l'historique : ce qui dépasse est détruit.
    Conserver(Conservation),
    /// Oublier toutes les sessions, après avoir rouvert une vieille copie du
    /// dossier de données (ses sessions ne correspondent plus à celles des
    /// contacts) : chaque conversation repart au message suivant.
    Sessions,
}

impl Destruction {
    /// Question à poser avant d'agir, nettoyée pour l'affichage.
    pub fn question(&self) -> String {
        match self {
            Destruction::Contact(n) => format!(
                "Delete contact \"{}\"? Their session, your history together and the messages waiting for them will be destroyed, \
                 and they lose access to your onion service at once (unless they share a group with you).",
                sanitize_terminal(n)
            ),
            Destruction::Membre { nom, membre, .. } => format!(
                "Remove \"{}\" from #{}? They will no longer receive the group's messages.",
                sanitize_terminal(membre),
                sanitize_terminal(nom)
            ),
            Destruction::Partir { nom, .. } => {
                format!("Leave #{}? Its messages will be ignored and you will no longer be able to write there.", sanitize_terminal(nom))
            }
            Destruction::Oublier { nom, .. } => format!(
                "Forget the history with {}? It will be destroyed from this disk (your correspondents keep theirs).",
                sanitize_terminal(nom)
            ),
            Destruction::Conserver(Conservation::Arret) => {
                "Stop keeping history? All history will be destroyed from this disk.".into()
            }
            Destruction::Conserver(c) => {
                format!("Keep history for {} only? Anything older will be destroyed.", c.libelle())
            }
            Destruction::Sessions => "Restart all conversations? Needed once after opening an older copy of your data folder, \
                 whose sessions no longer match your contacts'. Every session is erased; your next message to each contact \
                 opens a new one. What they write before that round trip is done may be lost."
                .into(),
        }
    }
}

/// Notre clé publique (fichier `identite.pub`), sans phrase de passe.
pub fn public_bundle(data: &Path) -> Result<PublicBundle> {
    let s = fs::read_to_string(data.join("identite.pub")).context("no identity: run \"tavern-cli init\" first")?;
    PublicBundle::import(&s)
}

// ─── Envoi ────────────────────────────────────────────────────────────────

/// À qui envoyer : un contact (par son nom) ou un groupe (nom ou début d'identifiant).
pub enum Target<'a> {
    Contact(&'a str),
    Group(&'a str),
}

pub enum Content {
    Text(String),
    File(PathBuf),
}

/// Résultat d'un envoi.
pub struct Sent {
    /// Nombre d'enveloppes déposées (une par destinataire).
    pub recipients: usize,
    /// Octets confiés au transport (pièce jointe comprise).
    pub bytes: usize,
    /// Nom du groupe, pour un envoi de groupe.
    pub group: Option<String>,
    /// Noms des enveloppes déposées, pour suivre leur livraison
    /// ([`crate::statut::Livraison`]).
    pub objets: Vec<String>,
    /// L'envoi est parti mais n'a pas pu être gardé dans l'historique.
    pub avertissement: Option<String>,
}

// ─── Relève ───────────────────────────────────────────────────────────────

/// Un groupe tel qu'une interface l'affiche (nom nettoyé).
#[derive(Debug, Clone)]
pub struct GroupLabel {
    pub id: GroupId,
    pub name: String,
}

/// L'expéditeur d'un message : nom du contact pour un message direct,
/// surnom dans le groupe pour un message de groupe.
#[derive(Debug, Clone)]
pub struct Sender {
    pub name: String,
    pub group: Option<GroupLabel>,
    /// Reçu par une session pas encore confirmée (son étiquette) :
    /// l'expéditeur n'est authentifié que par X25519, pas encore au sens
    /// post-quantique. Le message s'affiche avec un « ? », jusqu'à
    /// [`Event::Confirmee`] de la même étiquette.
    pub a_confirmer: Option<u64>,
}

/// Ce que veut dire le « ? » d'un message, pour les interfaces.
pub const EXPLICATION_A_CONFIRMER: &str = "\"?\": message from a new session, not confirmed yet: only a classical \
     key (X25519) authenticates the sender. The post-quantum confirmation follows on the next \
     round trip, exchanged automatically.";

/// Ce que la relève a trouvé. Tous les textes sont déjà nettoyés.
#[derive(Debug, Clone)]
pub enum Event {
    Text { from: Sender, text: String },
    /// Fichier reçu, rangé chiffré dans `recus/` : `nom` (assaini) pour
    /// l'affichage, `id` pour « Enregistrer sous » ([`Client::enregistrer_recu`]).
    /// `dossier` : pour un dossier reçu, son nombre de fichiers.
    File { from: Sender, nom: String, id: String, dossier: Option<u32> },
    Invited { by: String, group: GroupLabel },
    Removed { by: String, group: GroupLabel },
    RosterUpdated { by: String, group: GroupLabel, epoch: u64 },
    /// Une session vient d'être confirmée : les messages qu'elle a apportés
    /// ([`Sender::a_confirmer`] de cette étiquette) perdent leur « ? ».
    Confirmee(u64),
    /// Enveloppe refusée, fichier local illisible...
    Warning(String),
}

impl Event {
    /// La ligne d'historique de cet événement (`None` pour un avertissement).
    pub fn ligne(&self) -> Option<Ligne> {
        Some(match self {
            Event::Text { from, text } => Ligne::Recu { auteur: from.name.clone(), texte: text.clone() },
            Event::File { from, nom, dossier, .. } => Ligne::FichierRecu { auteur: from.name.clone(), nom: nom.clone(), dossier: *dossier },
            Event::Invited { by, .. } => Ligne::Invite { par: by.clone() },
            Event::Removed { by, .. } => Ligne::Retire { par: by.clone() },
            Event::RosterUpdated { by, epoch, .. } => Ligne::Liste { par: by.clone(), epoque: *epoch },
            Event::Confirmee(_) | Event::Warning(_) => return None,
        })
    }

    /// La session à confirmer qui a apporté ce message, s'il y en a une.
    pub fn a_confirmer(&self) -> Option<u64> {
        match self {
            Event::Text { from, .. } | Event::File { from, .. } => from.a_confirmer,
            _ => None,
        }
    }
}

/// Une relève détruit l'historique trop vieux au plus une fois par cet intervalle (secondes).
const PURGE: u64 = 3600;

#[derive(Default)]
pub struct ReceiveOptions {
    /// Retirer de la file d'arrivée les enveloppes ouvertes avec succès.
    pub delete: bool,
}

/// Refus définitif d'une enveloppe (rejeu, altération, contenu mal formé) :
/// elle ne s'ouvrira jamais mieux. La relève prévient une fois et la détruit,
/// au lieu de reprendre le même avertissement à chaque relève jusqu'au
/// ménage des 7 jours. Une erreur passagère (disque) n'est pas un refus :
/// l'enveloppe reste et sera relue.
#[derive(Debug)]
struct Refus(anyhow::Error);

impl std::fmt::Display for Refus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for Refus {}

/// Marque une erreur comme [`Refus`].
trait Refuser<T> {
    fn refus(self) -> Result<T>;
}

impl<T> Refuser<T> for Result<T> {
    fn refus(self) -> Result<T> {
        self.map_err(|e| anyhow::Error::new(Refus(e)))
    }
}

/// Erreur renvoyée par le rappel de la relève : elle interrompt la relève
/// au lieu de n'être qu'un avertissement sur une enveloppe.
#[derive(Debug)]
struct Interrupted(anyhow::Error);

impl std::fmt::Display for Interrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for Interrupted {}

/// Transmet un événement à l'interface ; son erreur est marquée [`Interrupted`].
fn emit(on_event: &mut impl FnMut(Event) -> Result<()>, e: Event) -> Result<()> {
    on_event(e).map_err(|e| anyhow::Error::new(Interrupted(e)))
}

/// Bilan d'une relève.
#[derive(Debug, Default, PartialEq)]
pub struct Summary {
    pub new: usize,
    /// Enveloppes destinées à d'autres.
    pub others: usize,
    /// Messages en attente (liste de groupe ou pièce jointe pas encore arrivée).
    pub pending: usize,
}

// ─── Client ───────────────────────────────────────────────────────────────

/// Une identité ouverte et ses stockages chiffrés.
pub struct Client {
    me: Identity,
    store: Store,
    gstore: GroupStore,
    recus: Recus,
    seen: SeenStore,
    cstore: ContactStore,
    /// Réglages chiffrés (couverture, ponts, durée de l'historique).
    reglages: crate::storage::ReglagesStore,
    historique: Historique,
    /// Date (secondes Unix) de la dernière purge de l'historique (voir [`Client::receive`]).
    derniere_purge: std::sync::atomic::AtomicU64,
    prekey_renewed: bool,
    /// Fichier de verrou du dossier de données (voir [`Client::verrouiller`]).
    verrou: PathBuf,
}

/// Fichier vide du dossier de données qui sert de verrou.
const VERROU: &str = "verrou";

/// Verrou exclusif du dossier de données, tenu par toute opération qui lit
/// puis réécrit les sessions, les groupes, les contacts ou l'identité (envoi,
/// relève, groupes, renouvellement de prekey). Deux processus peuvent ouvrir
/// le même dossier (le salon et `tavern-cli send`, par exemple) : sans verrou,
/// une relève réécrivait par-dessus un envoi fait entre-temps un état plus
/// ancien du ratchet, et l'envoi suivant reprenait une clé de message déjà
/// servie. L'autre processus attend son tour. Le verrou est libéré quand le
/// fichier est lâché (ou quand le processus meurt). Sur un système de
/// fichiers sans verrous, on continue sans.
///
/// Un verrou se prend par ouverture de fichier : une opération verrouillée
/// n'en appelle jamais une autre, sans quoi elle s'attendrait elle-même.
fn verrouiller(chemin: &Path) -> Result<Option<fs::File>> {
    let f = fs::OpenOptions::new().create(true).truncate(false).write(true).open(chemin)?;
    match f.lock() {
        Ok(()) => Ok(Some(f)),
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => Ok(None),
        Err(e) => Err(e).context("data folder lock"),
    }
}

impl Client {
    /// Crée une identité dans `data` (qui ne doit pas déjà en contenir une).
    pub fn init(data: &Path, pass: &[u8]) -> Result<Client> {
        let key_path = data.join("identite.key");
        if key_path.exists() {
            bail!("an identity already exists in {}", data.display());
        }
        if String::from_utf8_lossy(pass).chars().count() < MIN_PASSPHRASE {
            bail!("passphrase too short ({MIN_PASSPHRASE} characters minimum)");
        }
        fs::create_dir_all(data.join("contacts"))?;
        let me = Identity::generate();
        write_atomic(&data.join(FICHIER_FORMAT), format!("{FORMAT_DOSSIER}\n").as_bytes())?;
        write_atomic(&key_path, &me.encrypt(pass)?)?;
        write_atomic(&data.join("identite.pub"), me.public.export().as_bytes())?;
        Self::with_identity(data, me, false)
    }

    /// Ouvre l'identité de `data`, et renouvelle sa prekey si elle a fait son temps.
    pub fn open(data: &Path, pass: &[u8]) -> Result<Client> {
        // Deux processus qui renouvelleraient la prekey en même temps en
        // garderaient chacun une différente. (Sans dossier, pas de verrou :
        // la lecture ci-dessous dit quoi faire.)
        let verrou = if data.is_dir() { verrouiller(&data.join(VERROU))? } else { None };
        verifier_format(data)?;
        let f = fs::read(data.join("identite.key")).context("no identity: run \"tavern-cli init\" first")?;
        let mut me = Identity::decrypt(&f, pass)?;
        let now = identity::now_secs();
        let rotated = now.saturating_sub(me.prekeys[0].created) >= PREKEY_ROTATION;
        if rotated {
            me.rotate_prekey(now);
        }
        let pruned = me.prune_prekeys(now, PREKEY_RETENTION);
        if rotated || pruned > 0 {
            write_atomic(&data.join("identite.key"), &me.encrypt(pass)?)?;
            write_atomic(&data.join("identite.pub"), me.public.export().as_bytes())?;
        }
        drop(verrou);
        Self::with_identity(data, me, rotated)
    }

    fn with_identity(data: &Path, me: Identity, prekey_renewed: bool) -> Result<Client> {
        let store = Store::open(data.join("sessions"), &me)?;
        let gstore = GroupStore::open(data.join("groupes"), &me)?;
        let recus = Recus::open(data.join("recus"), &me)?;
        let seen = SeenStore::open(data, &me)?;
        let cstore = ContactStore::open(data.join("contacts"), &me)?;
        let reglages = crate::storage::ReglagesStore::open(data, &me)?;
        let historique = Historique::open(data, &me)?;
        Ok(Client {
            me,
            store,
            gstore,
            recus,
            seen,
            cstore,
            reglages,
            historique,
            derniere_purge: Default::default(),
            prekey_renewed,
            verrou: data.join(VERROU),
        })
    }

    /// Verrou du dossier de données, tenu le temps d'une opération qui lit
    /// puis réécrit un état (voir [`verrouiller`]).
    fn verrouiller(&self) -> Result<Option<fs::File>> {
        verrouiller(&self.verrou)
    }

    /// Contacts triés par nom, plus un avertissement par fichier illisible.
    pub fn contacts(&self) -> Result<(Contacts, Vec<String>)> {
        self.cstore.load_all()
    }

    /// Ajoute (ou met à jour) un contact à partir de sa clé publique `taverne2:...`.
    pub fn add_contact(&self, nom: &str, cle: &str) -> Result<ContactAdded> {
        let _verrou = self.verrouiller()?;
        valider_nom_contact(nom)?;
        let p = PublicBundle::import(cle)?;
        let (tous, _) = self.contacts()?;
        if let Some((_, old)) = tous.iter().find(|(n, _)| n == nom) {
            if !old.same_person(&p) {
                bail!("contact \"{nom}\" already exists with a DIFFERENT identity (fingerprint {})", old.fingerprint());
            }
            if p.prekey_created <= old.prekey_created {
                return Ok(ContactAdded::UpToDate);
            }
            self.cstore.save(nom, &p)?;
            return Ok(ContactAdded::Updated);
        }
        if let Some((autre, _)) = tous.iter().find(|(_, c)| c.same_person(&p)) {
            bail!("this key is already saved under the name \"{autre}\"");
        }
        // Le descripteur de notre service onion liste une clé par
        // correspondant : Tor en borne la taille.
        #[cfg(feature = "tor")]
        {
            let (connus, _) = self.connus()?;
            if connus.len() >= crate::reseau::MAX_AUTORISES && !connus.iter().any(|b| b.same_person(&p)) {
                bail!("{} correspondents at most (contacts and members of your groups): your onion service cannot authorize more", crate::reseau::MAX_AUTORISES);
            }
        }
        self.cstore.save(nom, &p)?;
        Ok(ContactAdded::New { fingerprint: p.fingerprint() })
    }

    /// Vérifie, avant une invitation par code, qu'un contact pourra être
    /// enregistré sous `nom` : nom valide et libre, place sur notre service
    /// onion. Mieux vaut le savoir avant que l'autre ne saisisse le code.
    pub fn verifier_nouveau_contact(&self, nom: &str) -> Result<()> {
        valider_nom_contact(nom)?;
        let (tous, _) = self.contacts()?;
        if tous.iter().any(|(n, _)| n == nom) {
            bail!("contact \"{nom}\" already exists: pick another name");
        }
        #[cfg(feature = "tor")]
        {
            let (connus, _) = self.connus()?;
            if connus.len() >= crate::reseau::MAX_AUTORISES {
                bail!("{} correspondents at most (contacts and members of your groups): your onion service cannot authorize more", crate::reseau::MAX_AUTORISES);
            }
        }
        Ok(())
    }

    /// Supprime un contact. Renvoie sa clé publique, pour purger ce qui
    /// l'attend encore ([`Client::purger_envois`]).
    pub fn remove_contact(&self, nom: &str) -> Result<PublicBundle> {
        let _verrou = self.verrouiller()?;
        let (tous, _) = self.contacts()?;
        let (_, b) = tous.iter().find(|(n, _)| n == nom).ok_or_else(|| anyhow!("contact \"{nom}\" not found"))?;
        // Sa couleur d'abord : un nouveau contact du même nom ne l'héritera pas.
        self.ecrire_couleur(&Cible::Contact(nom.to_string()), None)?;
        self.cstore.remove(b)?;
        // Ses sessions aussi, sauf s'il partage un de nos groupes : les
        // messages du groupe passent par elles.
        let (groups, _) = self.gstore.load_all()?;
        if !groups.iter().any(|g| g.is_member(&b.core)) {
            self.store.remove(b)?;
        }
        Ok(b.clone())
    }

    /// Détruit les messages qui attendent encore `b` dans la file d'envoi
    /// (après la suppression du contact). Si `b` est encore membre d'un de
    /// nos groupes, rien n'est touché (ses messages de groupe doivent partir) :
    /// `Ok(None)`. Sinon, renvoie le nombre d'objets détruits.
    #[cfg(feature = "tor")]
    pub fn purger_envois(&self, files: &crate::reseau::FilesTor, b: &PublicBundle) -> Result<Option<usize>> {
        let (groups, _) = self.gstore.load_all()?;
        if groups.iter().any(|g| g.is_member(&b.core)) {
            return Ok(None);
        }
        Ok(Some(files.purger(b.ed.as_bytes())))
    }

    /// Vérifie qu'une action destructrice est possible, sans rien changer :
    /// les interfaces ne demandent confirmation que pour une action qui
    /// aboutira.
    pub fn verifier(&self, d: &Destruction) -> Result<()> {
        let moi = &self.me.public.core;
        match d {
            Destruction::Contact(nom) => {
                let (tous, _) = self.contacts()?;
                if !tous.iter().any(|(n, _)| n == nom) {
                    bail!("contact \"{}\" not found", sanitize_terminal(nom));
                }
            }
            Destruction::Membre { groupe, membre, .. } => {
                let g = self.group(groupe)?;
                let nom = sanitize_terminal(&g.roster.name);
                if !g.roster.is_owner(moi) {
                    bail!("only the owner of #{nom} can remove a member");
                }
                if !g.roster.members.iter().any(|m| m.nick == *membre && m.bundle.core != *moi) {
                    bail!("no member \"{}\" in #{nom} (see /who; the owner cannot remove themselves)", sanitize_terminal(membre));
                }
            }
            Destruction::Partir { groupe, .. } => {
                let g = self.group(groupe)?;
                let nom = sanitize_terminal(&g.roster.name);
                if g.roster.is_owner(moi) {
                    bail!("you own #{nom}: you cannot leave it (no ownership transfer yet)");
                }
                if !g.is_member(moi) {
                    bail!("you are already no longer a member of #{nom}");
                }
            }
            Destruction::Oublier { .. } | Destruction::Conserver(_) | Destruction::Sessions => {}
        }
        Ok(())
    }

    /// Exécute une action destructrice déjà confirmée ; renvoie le compte
    /// rendu à afficher. Supprimer un contact détruit aussi ce qui l'attend
    /// dans la file d'envoi `files` ([`Client::purger_envois`]). L'interface
    /// doit ensuite redonner nos correspondants au moteur réseau
    /// ([`crate::reseau::Reseau::fixer_destinataires`]) : un retiré y perd
    /// aussitôt l'accès à notre service onion.
    #[cfg(feature = "tor")]
    pub fn detruire(&self, d: &Destruction, t: &dyn Transport, files: Option<&crate::reseau::FilesTor>) -> Result<String> {
        match d {
            Destruction::Contact(nom) => {
                let b = self.remove_contact(nom)?;
                let mut m = format!("contact \"{}\" deleted", sanitize_terminal(nom));
                if let Err(e) = self.oublier_historique(&Fil::Contact(b.core.clone())) {
                    m.push_str(&format!("; WARNING, your history together could not be destroyed: {}", sanitize_terminal(&format!("{e:#}"))));
                }
                match files.map(|f| self.purger_envois(f, &b)).transpose()?.flatten() {
                    Some(0) => {}
                    Some(n) => m.push_str(&format!("; {n} message(s) waiting for them destroyed")),
                    None if files.is_some() => {
                        m.push_str("; their pending messages are kept: they are still in one of your groups")
                    }
                    None => {}
                }
                Ok(m)
            }
            Destruction::Membre { groupe, nom, membre } => {
                let (r, n) = self.remove_member(groupe, membre, t)?;
                Ok(format!(
                    "{} removed from #{} (epoch {}), list queued for {n} person(s)",
                    sanitize_terminal(membre),
                    sanitize_terminal(nom),
                    r.epoch
                ))
            }
            Destruction::Partir { groupe, .. } => {
                let nom = self.leave_group(groupe)?;
                Ok(format!("you left #{nom}: its messages will be ignored"))
            }
            Destruction::Oublier { fil, nom } => {
                self.oublier_historique(fil)?;
                Ok(format!("history with {} forgotten", sanitize_terminal(nom)))
            }
            Destruction::Conserver(c) => self.regler_historique(Some(&c.nom())),
            Destruction::Sessions => {
                let n = self.oublier_sessions()?;
                Ok(format!("{n} conversation(s) restarted: your next message to each contact opens a new session"))
            }
        }
    }

    /// Oublie les sessions avec chacun de nos correspondants (voir
    /// [`Destruction::Sessions`]). Rend le nombre de correspondants touchés.
    #[cfg(feature = "tor")]
    fn oublier_sessions(&self) -> Result<usize> {
        let _verrou = self.verrouiller()?;
        let (connus, _) = self.connus()?;
        let mut n = 0;
        for b in &connus {
            let mut s = self.store.load(b)?;
            if s.oublier_tout() > 0 {
                self.store.save(b, &s)?;
                n += 1;
            }
        }
        Ok(n)
    }

    /// Détruit ce qui attend quelqu'un qui n'est plus ni un contact ni membre
    /// d'un de nos groupes (contacts supprimés avant que la suppression ne
    /// purge elle-même). Si un fichier de contact ou de groupe est illisible,
    /// on ne sait pas qui est encore connu : rien n'est touché.
    #[cfg(feature = "tor")]
    pub fn purger_orphelins(&self, files: &crate::reseau::FilesTor) -> Result<usize> {
        let (connus, complet) = self.connus()?;
        if !complet {
            return Ok(0);
        }
        Ok(files.purger_sauf(&connus.iter().map(|b| b.ed.to_bytes()).collect()))
    }

    /// Bundles de nos correspondants : contacts et membres des groupes dont
    /// on fait partie (sans nous), un par clé Ed25519. `complet` est faux si
    /// un fichier de contact ou de groupe est illisible.
    #[cfg(feature = "tor")]
    fn connus(&self) -> Result<(Vec<PublicBundle>, bool)> {
        let (contacts, e1) = self.contacts()?;
        let (groups, e2) = self.gstore.load_all()?;
        let moi = self.me.public.ed.to_bytes();
        let mut v: Vec<PublicBundle> = contacts
            .iter()
            .map(|(_, b)| b.clone())
            .chain(groups.iter().filter(|g| !g.left).flat_map(|g| g.roster.members.iter().map(|m| m.bundle.clone())))
            .filter(|b| b.ed.to_bytes() != moi)
            .collect();
        v.sort_by_key(|b| b.ed.to_bytes());
        v.dedup_by_key(|b| b.ed.to_bytes());
        Ok((v, e1.is_empty() && e2.is_empty()))
    }

    /// Niveau de trafic de couverture enregistré (« léger » par défaut, ou
    /// si le réglage est illisible).
    #[cfg(feature = "tor")]
    pub fn couverture(&self) -> crate::reseau::Couverture {
        let r = self.reglages.load().unwrap_or_default();
        r.get("couverture").and_then(|v| crate::reseau::Couverture::depuis_nom(v)).unwrap_or_default()
    }

    /// Enregistre le niveau de trafic de couverture (chiffré).
    #[cfg(feature = "tor")]
    pub fn fixer_couverture(&self, c: crate::reseau::Couverture) -> Result<()> {
        self.reglages.fixer("couverture", c.nom())
    }

    /// `/couverture [niveau]` : sans argument, décrit le niveau en vigueur ;
    /// sinon l'enregistre et l'applique au moteur réseau (s'il tourne).
    /// Renvoie le message à afficher.
    #[cfg(feature = "tor")]
    pub fn regler_couverture(&self, reseau: Option<&crate::reseau::Reseau>, niveau: Option<&str>) -> Result<String> {
        use crate::reseau::Couverture;
        let c = match niveau {
            None => self.couverture(),
            Some(n) => {
                let c = Couverture::depuis_nom(n).ok_or_else(|| anyhow!("unknown level: {} (off, low or high)", sanitize_terminal(n)))?;
                self.fixer_couverture(c)?;
                if let Some(r) = reseau {
                    r.fixer_couverture(c);
                }
                c
            }
        };
        Ok(match c {
            Couverture::Arret => "cover traffic: off (each message leaves at once; your writing rhythm shows)".into(),
            Couverture::Leger => "cover traffic: low (a send every 2 min on average, fake messages otherwise; about 6 MB per day)".into(),
            Couverture::Fort => "cover traffic: high (a send every 20 s on average, fake messages otherwise; about 35 MB per day)".into(),
        })
    }

    /// Ponts WebTunnel enregistrés (lignes canoniques séparées par une
    /// tabulation, qu'une ligne canonique ne contient jamais). Une ligne
    /// illisible est ignorée.
    pub fn ponts(&self) -> Vec<crate::webtunnel::Pont> {
        let r = self.reglages.load().unwrap_or_default();
        r.get("ponts").map(|v| v.split('\t').filter_map(|l| crate::webtunnel::Pont::lire(l).ok()).collect()).unwrap_or_default()
    }

    #[cfg(feature = "tor")]
    fn fixer_ponts(&self, v: &[crate::webtunnel::Pont]) -> Result<()> {
        let t: Vec<String> = v.iter().map(|p| p.to_string()).collect();
        self.reglages.fixer("ponts", &t.join("\t"))
    }

    /// `/ponts` : sans argument, liste les ponts ; `ajouter <ligne>`,
    /// `retirer <n>` ou `aucun` les changent (enregistrés chiffrés) et
    /// refont la connexion du moteur réseau s'il tourne. Renvoie le message
    /// à afficher.
    #[cfg(feature = "tor")]
    pub fn regler_ponts(&self, reseau: Option<&crate::reseau::Reseau>, args: &str) -> Result<String> {
        use crate::webtunnel::Pont;
        let mut v = self.ponts();
        let (cmd, reste) = args.trim().split_once(char::is_whitespace).unwrap_or((args.trim(), ""));
        let message = match cmd {
            "" => {
                if v.is_empty() {
                    return Ok("no bridge: direct connection to Tor (add a WebTunnel bridge if Tor is blocked where you are: /bridges add <line>)".into());
                }
                let l: Vec<String> = v.iter().enumerate().map(|(i, p)| format!("  {}. {} (via {})", i + 1, p.empreinte, sanitize_terminal(&p.hote))).collect();
                return Ok(format!("WebTunnel bridges (Tor only goes in through them):\n{}", l.join("\n")));
            }
            "add" => {
                let p = Pont::lire(reste)?;
                if v.iter().any(|q| q.adresse == p.adresse) {
                    bail!("a bridge already has this address ({})", p.adresse);
                }
                let m = format!("bridge added: {} (via {})", p.empreinte, sanitize_terminal(&p.hote));
                v.push(p);
                m
            }
            "remove" => {
                let n: usize = reste.trim().parse().map_err(|_| anyhow!("bridge number expected (see /bridges)"))?;
                let i = n.checked_sub(1).filter(|i| *i < v.len()).ok_or_else(|| anyhow!("no bridge #{n}"))?;
                let p = v.remove(i);
                format!("bridge removed: {}", p.empreinte)
            }
            "none" => {
                v.clear();
                "bridges removed: direct connection to Tor".into()
            }
            _ => bail!("usage: /bridges [add <line> | remove <n> | none]"),
        };
        self.fixer_ponts(&v)?;
        if let Some(r) = reseau {
            r.fixer_ponts(v);
            return Ok(format!("{message}; reconnecting to Tor"));
        }
        Ok(message)
    }

    // ─── Couleurs ─────────────────────────────────────────────────────────

    /// Couleurs choisies (aucune, si le réglage est illisible).
    fn choix_couleurs(&self) -> HashMap<Cible, Couleur> {
        let r = self.reglages.load().unwrap_or_default();
        r.get("couleurs").map(|v| couleur::decoder(v)).unwrap_or_default()
    }

    /// Les couleurs à afficher ([`Couleurs`]). Un fichier de contact ou de
    /// groupe illisible laisse ses conversations en vert.
    pub fn couleurs(&self) -> Couleurs {
        let (contacts, _) = self.contacts().unwrap_or_default();
        let (groupes, _) = self.gstore.load_all().unwrap_or_default();
        let mut k = Couleurs::avec_choix(self.choix_couleurs());
        let par_cle: HashMap<&[u8], &str> = contacts.iter().map(|(nom, b)| (b.core.as_slice(), nom.as_str())).collect();
        for (cle, nom) in &par_cle {
            k.connaitre_contact(cle, nom);
        }
        for g in &groupes {
            for m in &g.roster.members {
                if let Some(nom) = par_cle.get(m.bundle.core.as_slice()) {
                    // Le surnom tel qu'il s'affiche (nettoyé, comme l'auteur d'un message).
                    k.connaitre_membre(g.roster.id, &sanitize_terminal(&m.nick), nom);
                }
            }
        }
        k
    }

    /// Enregistre (chiffrée) la couleur de `cible` ; `None` ou le vert
    /// l'effacent. Sans prendre le verrou : à l'appelant de le tenir.
    fn ecrire_couleur(&self, cible: &Cible, c: Option<Couleur>) -> Result<()> {
        let mut choix = self.choix_couleurs();
        let avant = choix.len();
        match c {
            Some(c) if c != couleur::DEFAUT => {
                choix.insert(cible.clone(), c);
            }
            _ => {
                choix.remove(cible);
                if choix.len() == avant {
                    return Ok(());
                }
            }
        }
        self.reglages.fixer("couleurs", &couleur::encoder(&choix))
    }

    /// `/color [couleur]` sur la conversation `cible` : sans argument, dit sa
    /// couleur ; sinon l'enregistre. Renvoie le message à afficher.
    pub fn regler_couleur(&self, cible: &Cible, c: Option<&str>) -> Result<String> {
        let nom = match cible {
            Cible::Contact(n) => {
                let (tous, _) = self.contacts()?;
                if !tous.iter().any(|(c, _)| c == n) {
                    bail!("contact \"{}\" not found", sanitize_terminal(n));
                }
                format!("@{n}")
            }
            Cible::Groupe(id) => {
                let (groupes, _) = self.gstore.load_all()?;
                let g = groupes.iter().find(|g| g.roster.id == *id).ok_or_else(|| anyhow!("group not found"))?;
                format!("#{}", sanitize_terminal(&g.roster.name))
            }
        };
        let Some(c) = c else {
            let actuelle = self.choix_couleurs().get(cible).copied().unwrap_or(couleur::DEFAUT);
            return Ok(format!("color of {nom}: {} (/color <color>: {})", actuelle.nom, couleur::noms()));
        };
        let c = couleur::par_nom(c).ok_or_else(|| anyhow!("unknown color: {} ({})", sanitize_terminal(c), couleur::noms()))?;
        let _verrou = self.verrouiller()?;
        self.ecrire_couleur(cible, Some(c))?;
        Ok(format!("{nom} is now {}", c.nom))
    }

    // ─── Historique ───────────────────────────────────────────────────────

    /// Durée de conservation de l'historique (illimitée par défaut, ou si le
    /// réglage est illisible).
    pub fn conservation(&self) -> Conservation {
        let r = self.reglages.load().unwrap_or_default();
        r.get("historique").and_then(|v| Conservation::depuis_nom(v)).unwrap_or_default()
    }

    /// `/historique [durée]` : sans argument, décrit la durée en vigueur ;
    /// sinon l'enregistre (chiffrée) et détruit aussitôt ce qui dépasse.
    /// Renvoie le message à afficher. Les interfaces demandent confirmation
    /// avant de raccourcir ([`Destruction::Conserver`]).
    pub fn regler_historique(&self, duree: Option<&str>) -> Result<String> {
        let Some(d) = duree else { return Ok(self.conservation().decrire()) };
        let c = Conservation::depuis_nom(d)
            .ok_or_else(|| anyhow!("unknown duration: {} (unlimited, 1y, 30d, 7d, 1d or off)", sanitize_terminal(d)))?;
        self.reglages.fixer("historique", &c.nom())?;
        let n = self.purger_historique()?;
        Ok(match (c, n) {
            (Conservation::Arret, _) => "history: nothing is kept on this disk any more, what existed is destroyed".into(),
            (c, 0) => c.decrire(),
            (c, n) => format!("{}; {n} older line(s) destroyed", c.decrire()),
        })
    }

    /// Détruit l'historique qui dépasse la durée de conservation ; rend le
    /// nombre de lignes détruites. Appelée par chaque relève (une fois par
    /// heure au plus) et quand la durée change.
    pub fn purger_historique(&self) -> Result<usize> {
        let _verrou = self.verrouiller()?;
        self.derniere_purge.store(identity::now_secs(), std::sync::atomic::Ordering::Relaxed);
        match self.conservation() {
            Conservation::Arret => self.historique.oublier_tout().map(|()| 0),
            c => match c.limite(identity::now_secs()) {
                Some(avant) => self.historique.purger(avant),
                None => Ok(0),
            },
        }
    }

    /// Détruit l'historique d'une conversation.
    pub fn oublier_historique(&self, fil: &Fil) -> Result<()> {
        let _verrou = self.verrouiller()?;
        self.historique.oublier(fil)
    }

    /// Les `max` lignes d'historique qui précèdent les `saut` plus récentes
    /// (voir [`crate::historique::Historique::lire`]).
    pub fn lire_historique(&self, fil: &Fil, saut: usize, max: usize) -> Result<Lecture> {
        self.historique.lire(fil, saut, max)
    }

    /// La conversation avec le contact `nom`, s'il existe.
    pub fn fil_contact(&self, nom: &str) -> Option<Fil> {
        let (contacts, _) = self.contacts().ok()?;
        contacts.iter().find(|(n, _)| n == nom).map(|(_, b)| Fil::Contact(b.core.clone()))
    }

    /// Une conversation désignée comme dans la CLI : « #groupe » (nom ou
    /// début d'identifiant) ou le nom d'un contact. Rend aussi son nom affiché.
    pub fn conversation(&self, q: &str) -> Result<(Fil, String)> {
        match q.strip_prefix('#') {
            Some(g) => {
                let g = self.group(g)?;
                Ok((Fil::Groupe(g.roster.id), format!("#{}", sanitize_terminal(&g.roster.name))))
            }
            None => {
                let fil = self.fil_contact(q).ok_or_else(|| anyhow!("unknown contact \"{}\" (a group is written #group)", sanitize_terminal(q)))?;
                Ok((fil, q.to_string()))
            }
        }
    }

    /// Garde une ligne dans l'historique, datée de maintenant. Sans verrou :
    /// l'appelant (envoi, relève) le tient déjà.
    fn noter(&self, fil: &Fil, ligne: Ligne, a_confirmer: Option<u64>) -> Result<()> {
        self.historique.ajouter(fil, &Entree { date: identity::now_secs(), ligne, a_confirmer })
    }

    /// Nos correspondants pour le moteur réseau : destinataires possibles du
    /// trafic de couverture, avec la clé de découverte de chacun ; les seuls
    /// pairs dont notre service accepte des objets.
    #[cfg(feature = "tor")]
    pub fn destinataires(&self) -> Vec<crate::reseau::Correspondant> {
        let v = self.connus().map(|(v, _)| v).unwrap_or_default();
        v.iter()
            .map(|b| crate::reseau::Correspondant {
                bundle: b.clone(),
                acces: self.me.secret_decouverte(b, crate::identity::Sens::VersEux),
                autorise: self.me.secret_decouverte(b, crate::identity::Sens::VersMoi).map(|s| crate::identity::publique_decouverte(&s)),
            })
            .collect()
    }

    /// Avis pour un correspondant (clé Ed25519 `ed`) qui a annoncé la
    /// version majeure `majeure`, incompatible avec la nôtre.
    pub fn avis_incompatible(&self, ed: &[u8; 32], majeure: u8) -> String {
        let contacts = self.contacts().map(|(c, _)| c).unwrap_or_default();
        let qui = match contacts.iter().find(|(_, b)| b.ed.as_bytes() == ed) {
            Some((nom, _)) => nom.clone(),
            None => self
                .gstore
                .load_all()
                .ok()
                .and_then(|(g, _)| {
                    let m = g.iter().flat_map(|g| g.roster.members.iter()).find(|m| m.bundle.ed.as_bytes() == ed)?;
                    Some(format!("{} (group member)", sanitize_terminal(&m.nick)))
                })
                .unwrap_or_else(|| "a correspondent".into()),
        };
        format!("{qui} uses {}", crate::version::conseil(majeure))
    }

    /// Files d'envoi et d'arrivée par Tor de cette identité (chiffrées).
    /// C'est le [`Transport`] à passer à `send` et `receive`.
    #[cfg(feature = "tor")]
    pub fn files_tor(&self, data: &Path) -> Result<std::sync::Arc<crate::reseau::FilesTor>> {
        Ok(std::sync::Arc::new(crate::reseau::FilesTor::new(data, &self.me)?))
    }

    /// Démarre le moteur réseau (Tor, service onion, livraisons) dans un
    /// fil de fond. Il s'arrête quand le [`crate::reseau::Reseau`] est lâché.
    #[cfg(feature = "tor")]
    /// `publier` : publier son service onion pour recevoir (sans : envoi seul).
    /// `couverture` : niveau de trafic de couverture.
    pub fn demarrer_reseau(
        &self,
        data: &Path,
        files: std::sync::Arc<crate::reseau::FilesTor>,
        publier: bool,
        couverture: crate::reseau::Couverture,
    ) -> Result<crate::reseau::Reseau> {
        // Sans gravité si elle échoue : les orphelins resteront en attente.
        let _ = self.purger_orphelins(&files);
        crate::reseau::Reseau::demarrer(data, &self.me, files, publier, couverture, self.destinataires(), self.ponts())
    }

    /// Teste le réseau de bout en bout : Tor, publication du service onion
    /// de cette identité, connexion à soi-même (voir [`crate::tor::tester`]).
    #[cfg(feature = "tor")]
    pub fn tester_reseau(&self, data: &Path, progres: impl Fn(&str) + Send + Sync + Clone + 'static) -> Result<crate::tor::Rapport> {
        crate::tor::tester(data, &self.me.ed, &self.ponts(), progres)
    }

    /// Fichiers reçus, du plus ancien au plus récent (avec un avertissement
    /// par fichier illisible). Rien n'est déchiffré au-delà de leur méta.
    pub fn recus(&self) -> Result<(Vec<Recu>, Vec<String>)> {
        self.recus.liste()
    }

    /// « Enregistrer sous » : copie EN CLAIR du fichier reçu `id` vers `dest`
    /// (un dossier existant, ou un fichier qui n'existe pas encore). Cette
    /// copie n'est plus protégée par tavern, ni touchée par l'effacement.
    pub fn enregistrer_recu(&self, id: &str, dest: &Path) -> Result<PathBuf> {
        self.recus.enregistrer(id, dest)
    }

    pub fn public(&self) -> &PublicBundle {
        &self.me.public
    }

    /// Vrai si l'ouverture a créé une nouvelle prekey : `identite.pub` est à
    /// redonner aux contacts qui ne nous ont encore jamais écrit.
    pub fn prekey_renewed(&self) -> bool {
        self.prekey_renewed
    }

    /// Nos groupes, plus un avertissement par fichier illisible.
    pub fn groups(&self) -> Result<(Vec<GroupState>, Vec<String>)> {
        self.gstore.load_all()
    }

    /// Un groupe dont on fait partie, par son nom ou le début de son identifiant
    /// (mêmes règles que pour l'envoi).
    pub fn group(&self, q: &str) -> Result<GroupState> {
        let (groups, _) = self.gstore.load_all()?;
        find_group(&groups, q).cloned()
    }

    fn known(&self) -> Result<Contacts> {
        Ok(self.contacts()?.0)
    }

    /// Chiffre `msg` pour `to` et le confie au transport. Renvoie la taille
    /// déposée et le nom de l'enveloppe.
    fn deposit(&self, t: &dyn Transport, to: &PublicBundle, msg: &Plain) -> Result<(usize, String)> {
        let mut sessions = self.store.load(to)?;
        let out = sessions.prepare_send(&self.me, to)?;
        let env = envelope::seal(&out, msg)?;
        // L'état du ratchet est sauvegardé AVANT le dépôt : après un plantage,
        // une clé de message ne doit jamais resservir.
        self.store.save(to, &sessions)?;
        let nom = deposer_enveloppe(t, to, &env)?;
        Ok((env.len(), nom))
    }

    /// Dépose un texte ou un fichier pour un contact ou pour tout un groupe.
    pub fn send(&self, to: Target, content: Content, t: &dyn Transport) -> Result<Sent> {
        let _verrou = self.verrouiller()?;
        let garder = self.conservation() != Conservation::Arret;
        let (kind, name, content) = match content {
            // Un texte tient dans une enveloppe (pas de morceaux pour lui).
            Content::Text(t) if t.len() > crate::morceaux::TAILLE => bail!("text too long (1 MiB at most): send it as a file"),
            Content::Text(t) => (Kind::Text, String::new(), t.into_bytes()),
            // Un dossier part en archive ; son nom finit par « / » (voir `dossier`).
            Content::File(f) if f.is_dir() => {
                let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("folder").to_string();
                let paquet = crate::dossier::empaqueter(&f)?;
                (Kind::File, format!("{name}/"), paquet.octets)
            }
            Content::File(f) => {
                let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string();
                let content = fs::read(&f).with_context(|| format!("reading {}", f.display()))?;
                (Kind::File, name, content)
            }
        };
        // La ligne d'historique, préparée avant que le contenu ne parte dans l'enveloppe.
        let ligne = match kind {
            Kind::Text => Ligne::Envoye { texte: String::from_utf8_lossy(&content).into_owned() },
            _ => Ligne::FichierEnvoye { nom: name.trim_end_matches('/').to_string(), dossier: name.ends_with('/') },
        };
        // Envoyé, mais pas gardé : on le dit sans faire échouer l'envoi.
        let noter = |fil: Fil| -> Option<String> {
            let e = self.noter(&fil, ligne, None).err()?;
            Some(sanitize_terminal(&format!("sent, but missing from history: {e:#}")))
        };
        let known = self.known()?;
        let groupe = match to {
            Target::Contact(nom) => {
                let dest = contact_bundle(&known, nom)?;
                let (msg, pieces) = emballer(kind, None, name, content, false)?;
                let mut total = 0;
                for (n, octets) in &pieces {
                    // Déposés AVANT le message qui les désigne.
                    t.deposer(&dest, n, octets)?;
                    total += octets.len();
                }
                let (bytes, nom) = self.deposit(t, &dest, &msg)?;
                let avertissement = garder.then(|| noter(Fil::Contact(dest.core.clone()))).flatten();
                return Ok(Sent { recipients: 1, bytes: total + bytes, group: None, objets: vec![nom], avertissement });
            }
            Target::Group(g) => g,
        };
        let (groups, _) = self.gstore.load_all()?;
        let g = find_group(&groups, groupe)?;
        if !g.is_member(&self.me.public.core) {
            bail!("you are no longer a member of group \"{}\"", sanitize_terminal(&g.roster.name));
        }
        let group = Some(GroupRef { id: g.roster.id, epoch: g.roster.epoch });
        let recipients: Vec<&Member> = g.roster.members.iter().filter(|m| m.bundle.core != self.me.public.core).collect();
        let (mut n, mut total, mut objets) = (0, 0, Vec::new());
        let (msg, pieces) = emballer(kind, group, name, content, recipients.len() > 1)?;
        // Pas de clé de groupe : une enveloppe par membre, chacune par sa session.
        for m in recipients {
            let dest = freshest(&known, &m.bundle);
            for (nom, octets) in &pieces {
                // Déposés AVANT la référence qui les désigne.
                t.deposer(&dest, nom, octets)?;
                total += octets.len();
            }
            let (octets, nom) = self.deposit(t, &dest, &msg)?;
            total += octets;
            objets.push(nom);
            n += 1;
        }
        let avertissement = garder.then(|| noter(Fil::Groupe(g.roster.id))).flatten();
        Ok(Sent { recipients: n, bytes: total, group: Some(sanitize_terminal(&g.roster.name)), objets, avertissement })
    }

    /// Envoie la liste à ses membres, et aux anciens membres retirés (pour
    /// qu'ils sachent qu'ils ne font plus partie du groupe).
    fn publish(&self, t: &dyn Transport, known: &[(String, PublicBundle)], r: &Roster, retires: &[PublicBundle]) -> Result<usize> {
        let msg = message_liste(r);
        let mut n = 0;
        for b in r.members.iter().map(|m| &m.bundle).chain(retires).filter(|b| b.core != self.me.public.core) {
            self.deposit(t, &freshest(known, b), &msg)?;
            n += 1;
        }
        Ok(n)
    }

    /// Crée un groupe dont on est propriétaire et invite des contacts (leur
    /// nom de contact devient leur surnom). Renvoie la liste et le nombre
    /// d'invitations déposées.
    pub fn create_group(&self, nom: &str, surnom: &str, membres: &[String], t: &dyn Transport) -> Result<(Roster, usize)> {
        let _verrou = self.verrouiller()?;
        let known = self.known()?;
        let ms = membres
            .iter()
            .map(|n| Ok(Member { nick: n.clone(), bundle: contact_bundle(&known, n)? }))
            .collect::<Result<Vec<_>>>()?;
        let r = Roster::create(&self.me, surnom, nom, ms)?;
        self.gstore.save(&GroupState { roster: r.clone(), left: false })?;
        let n = self.publish(t, &known, &r, &[])?;
        Ok((r, n))
    }

    /// Ajoute un contact à un groupe dont on est propriétaire.
    pub fn add_member(&self, groupe: &str, contact: &str, surnom: Option<&str>, t: &dyn Transport) -> Result<(Roster, usize)> {
        let _verrou = self.verrouiller()?;
        let known = self.known()?;
        let (groups, _) = self.gstore.load_all()?;
        let g = find_group(&groups, groupe)?;
        let m = Member { nick: surnom.unwrap_or(contact).to_string(), bundle: contact_bundle(&known, contact)? };
        if g.roster.member(&m.bundle.core).is_some() {
            bail!("{contact} is already in the group");
        }
        let mut ms = self.others(g, &known);
        ms.push(m);
        let r = g.roster.next(&self.me, ms)?;
        self.gstore.save(&GroupState { roster: r.clone(), left: false })?;
        let n = self.publish(t, &known, &r, &[])?;
        Ok((r, n))
    }

    /// Retire un membre (par son surnom) d'un groupe dont on est propriétaire.
    pub fn remove_member(&self, groupe: &str, surnom: &str, t: &dyn Transport) -> Result<(Roster, usize)> {
        let _verrou = self.verrouiller()?;
        let known = self.known()?;
        let (groups, _) = self.gstore.load_all()?;
        let g = find_group(&groups, groupe)?;
        let mut ms = self.others(g, &known);
        let i = ms
            .iter()
            .position(|m| m.nick == surnom)
            .ok_or_else(|| anyhow!("no member \"{surnom}\" (the owner cannot remove themselves)"))?;
        let retire = ms.remove(i);
        let r = g.roster.next(&self.me, ms)?;
        self.gstore.save(&GroupState { roster: r.clone(), left: false })?;
        let n = self.publish(t, &known, &r, &[retire.bundle])?;
        Ok((r, n))
    }

    /// Quitte un groupe : ses messages seront ignorés. Renvoie son nom.
    pub fn leave_group(&self, groupe: &str) -> Result<String> {
        let _verrou = self.verrouiller()?;
        let (groups, _) = self.gstore.load_all()?;
        let g = find_group(&groups, groupe)?;
        if g.roster.is_owner(&self.me.public.core) {
            bail!("the owner cannot leave their group (no ownership transfer yet)");
        }
        self.gstore.save(&GroupState { roster: g.roster.clone(), left: true })?;
        Ok(sanitize_terminal(&g.roster.name))
    }

    /// Membres actuels sauf le propriétaire, avec des bundles rafraîchis par
    /// les contacts quand c'est possible.
    fn others(&self, g: &GroupState, known: &[(String, PublicBundle)]) -> Vec<Member> {
        g.roster
            .members
            .iter()
            .filter(|m| m.bundle.core != self.me.public.core)
            .map(|m| Member { nick: m.nick.clone(), bundle: freshest(known, &m.bundle) })
            .collect()
    }

    /// Lit les objets arrivés. `on_event` reçoit chaque message **avant** que le
    /// ratchet n'avance : s'il renvoie une erreur, le message n'est pas
    /// consommé et sera relu à la prochaine relève.
    pub fn receive(&self, t: &dyn Transport, opts: &ReceiveOptions, mut on_event: impl FnMut(Event) -> Result<()>) -> Result<Summary> {
        // L'historique trop vieux est détruit une fois par heure au plus
        // (avant de prendre le verrou : la purge le prend elle-même).
        let derniere = self.derniere_purge.load(std::sync::atomic::Ordering::Relaxed);
        if identity::now_secs().saturating_sub(derniere) >= PURGE
            && let Err(e) = self.purger_historique()
        {
            emit(&mut on_event, Event::Warning(sanitize_terminal(&format!("cannot purge history: {e:#}"))))?;
        }
        let garder = self.conservation() != Conservation::Arret;
        let _verrou = self.verrouiller()?;
        let (groups, errs) = self.gstore.load_all()?;
        let (known, cerrs) = self.contacts()?;
        for e in errs.into_iter().chain(cerrs) {
            on_event(Event::Warning(sanitize_terminal(&e)))?;
        }
        let peers = Peers::load(&self.me, &self.store, &known, &groups)?;
        let seen = self.seen.load()?;
        let mut inbox = Inbox {
            client: self,
            contacts: known.iter().map(|(_, b)| b.clone()).collect(),
            known,
            groups,
            peers,
            seen,
            present: HashSet::new(),
            seen_dirty: false,
            transport: t,
            peers_changed: false,
            pieces_lues: Vec::new(),
            garder,
        };

        // Les pièces jointes et morceaux ne sont pas des messages : seul le
        // message qui les désigne les lit.
        let ext = format!(".{}", crate::morceaux::EXT);
        let pending: Vec<String> = t.arrivees()?.into_iter().filter(|n| !n.ends_with(&ext)).collect();

        let r = Self::passes(&mut inbox, pending, opts, &mut on_event);
        // Puis on écrit là où une nouvelle session attend notre message.
        let r = r.and_then(|bilan| inbox.relancer(&mut on_event).map(|()| bilan));
        // La liste des enveloppes vues est écrite une fois, à la fin, même
        // après une erreur. Un plantage avant cette écriture est sans
        // danger : les clés de ces messages sont déjà effacées, ils ne
        // s'ouvriraient plus (comptés « pour d'autres »).
        inbox.save_seen(r.is_ok())?;
        r
    }

    /// Les passes de la relève (voir [`Client::receive`]).
    fn passes(
        inbox: &mut Inbox,
        mut pending: Vec<String>,
        opts: &ReceiveOptions,
        on_event: &mut impl FnMut(Event) -> Result<()>,
    ) -> Result<Summary> {
        // Plusieurs passes : un message de groupe peut arriver avant la liste qui
        // ajoute son expéditeur (enveloppe pas encore reconnue, ou mise en
        // attente). On recommence tant que des messages se débloquent.
        let mut bilan = Summary::default();
        loop {
            let mut deferred = Vec::new();
            let mut unknown = Vec::new();
            let mut progress = false;
            inbox.peers_changed = false;
            for nom in pending {
                let ouverte = match inbox.process(&nom, on_event) {
                    Ok(Outcome::New) => {
                        bilan.new += 1;
                        progress = true;
                        true
                    }
                    Ok(Outcome::Done) => true,
                    Ok(Outcome::NotForUs) => {
                        unknown.push(nom);
                        continue;
                    }
                    Ok(Outcome::Deferred) => {
                        deferred.push(nom);
                        continue;
                    }
                    // L'interface a échoué : on s'arrête (le message n'a pas été consommé).
                    Err(e) if e.is::<Interrupted>() => return Err(e),
                    // Refus définitif : un seul avertissement, puis l'enveloppe est détruite.
                    Err(e) if e.is::<Refus>() => {
                        on_event(Event::Warning(sanitize_terminal(&format!("{nom}: {e} (envelope destroyed)"))))?;
                        true
                    }
                    Err(e) => {
                        on_event(Event::Warning(sanitize_terminal(&format!("{nom}: {e}"))))?;
                        false
                    }
                };
                // Seules les enveloppes qu'on a ouvertes sont supprimées : les
                // autres appartiennent à d'autres destinataires. Leurs pièces
                // jointes et morceaux partent avec elles.
                let pieces = std::mem::take(&mut inbox.pieces_lues);
                if opts.delete && ouverte {
                    inbox.transport.retirer(&nom);
                    for p in pieces {
                        inbox.transport.retirer(&p);
                    }
                }
            }
            if inbox.peers_changed {
                deferred.extend(unknown);
            } else {
                bilan.others += unknown.len();
            }
            pending = deferred;
            if pending.is_empty() || !progress {
                break;
            }
        }
        bilan.pending = pending.len();
        Ok(bilan)
    }
}

/// Bundle le plus récent d'une personne : celui du contact s'il est plus
/// récent que celui de la liste du groupe (prekey plus fraîche).
/// Prépare le message d'un envoi, et les pièces à déposer avant lui :
/// - un fichier de plus de 1 Mio part en morceaux ([`crate::morceaux`]) :
///   seul le manifeste passe par la session ;
/// - un fichier plus petit pour plusieurs membres est chiffré une seule fois
///   et déposé à part ; chaque membre reçoit sa référence (nom, clé, empreinte) ;
/// - le reste tient dans l'enveloppe.
fn emballer(kind: Kind, group: Option<GroupRef>, name: String, content: Vec<u8>, plusieurs: bool) -> Result<(Plain, crate::morceaux::Pieces)> {
    if kind == Kind::File && content.len() > crate::morceaux::TAILLE {
        let (pieces, m) = crate::morceaux::sceller(&content)?;
        return Ok((Plain { kind: Kind::Pieces, group, name, content: m.to_bytes() }, pieces));
    }
    if kind == Kind::File && plusieurs {
        let (blob, r) = envelope::seal_attachment(&content)?;
        let nom = r.file_name();
        return Ok((Plain { kind: Kind::Attachment, group, name, content: r.to_bytes() }, vec![(nom, blob)]));
    }
    Ok((Plain { kind, group, name, content }, vec![]))
}

/// Confie une enveloppe au transport, sous un nom aléatoire : il ne révèle
/// ni l'expéditeur ni le destinataire.
fn deposer_enveloppe(t: &dyn Transport, to: &PublicBundle, env: &[u8]) -> Result<String> {
    let mut rnd = [0u8; 16];
    crate::crypto::alea(&mut rnd);
    let nom = format!("{}.{ENVELOPE_EXT}", hex::encode(rnd));
    t.deposer(to, &nom, env)?;
    Ok(nom)
}

/// Le message qui porte une liste de groupe.
fn message_liste(r: &Roster) -> Plain {
    Plain { kind: Kind::Roster, group: Some(GroupRef { id: r.id, epoch: r.epoch }), name: String::new(), content: r.to_bytes() }
}

fn freshest(known: &[(String, PublicBundle)], b: &PublicBundle) -> PublicBundle {
    match known.iter().find(|(_, c)| c.same_person(b)) {
        Some((_, c)) if c.prekey_created > b.prekey_created => c.clone(),
        _ => b.clone(),
    }
}

/// Groupe désigné par son nom, ou par le début de son identifiant.
fn find_group<'a>(groups: &'a [GroupState], q: &str) -> Result<&'a GroupState> {
    let by_name: Vec<&GroupState> = groups.iter().filter(|g| !g.left && g.roster.name == q).collect();
    match by_name.len() {
        1 => return Ok(by_name[0]),
        0 => {}
        _ => bail!("several groups are called \"{q}\": name it by its identifier (tavern-cli group list)"),
    }
    let by_id: Vec<&GroupState> =
        groups.iter().filter(|g| q.len() >= 4 && hex::encode(g.roster.id).starts_with(&q.to_lowercase())).collect();
    match by_id.len() {
        1 => Ok(by_id[0]),
        0 => bail!("group \"{q}\" not found"),
        _ => bail!("ambiguous identifier \"{q}\""),
    }
}

fn contact_bundle(known: &[(String, PublicBundle)], nom: &str) -> Result<PublicBundle> {
    known.iter().find(|(n, _)| n == nom).map(|(_, b)| b.clone()).ok_or_else(|| anyhow!("unknown contact \"{nom}\""))
}

fn label(r: &Roster) -> GroupLabel {
    GroupLabel { id: r.id, name: sanitize_terminal(&r.name) }
}

/// Ce que la relève sait des correspondants : contacts, puis membres de
/// nos groupes qui ne sont pas des contacts (le propriétaire s'en porte garant).
struct Peers {
    names: Vec<String>,
    bundles: Vec<PublicBundle>,
    sessions: Vec<Sessions>,
}

impl Peers {
    fn load(me: &Identity, store: &Store, known: &[(String, PublicBundle)], groups: &[GroupState]) -> Result<Self> {
        let mut p = Peers { names: vec![], bundles: vec![], sessions: vec![] };
        for (n, b) in known {
            p.names.push(n.clone());
            p.bundles.push(b.clone());
        }
        for g in groups.iter().filter(|g| g.is_member(&me.public.core)) {
            for m in &g.roster.members {
                if m.bundle.core != me.public.core && !p.bundles.iter().any(|b| b.same_person(&m.bundle)) {
                    p.names.push(format!("{} (member of {})", m.nick, g.roster.name));
                    p.bundles.push(m.bundle.clone());
                }
            }
        }
        p.sessions = p.bundles.iter().map(|b| store.load(b)).collect::<Result<_>>()?;
        Ok(p)
    }
}

enum Outcome {
    New,
    NotForUs,
    Deferred,
    Done,
}

struct Inbox<'a> {
    client: &'a Client,
    known: Vec<(String, PublicBundle)>,
    contacts: Vec<PublicBundle>,
    groups: Vec<GroupState>,
    peers: Peers,
    /// Identifiants des enveloppes déjà relevées (fichier chiffré `vus.tvv`).
    seen: HashSet<String>,
    /// Identifiants des enveloppes présentes dans la file d'arrivée pendant cette relève.
    present: HashSet<String>,
    /// `seen` a changé depuis sa lecture.
    seen_dirty: bool,
    transport: &'a dyn Transport,
    /// Une liste reçue a ajouté des correspondants pendant cette passe.
    peers_changed: bool,
    /// Pièces jointes et morceaux lus par le message en cours : retirés avec lui.
    pieces_lues: Vec<String>,
    /// Les messages affichés vont dans l'historique (sauf durée « arrêt »).
    garder: bool,
}

impl Inbox<'_> {
    fn process(&mut self, nom: &str, on_event: &mut impl FnMut(Event) -> Result<()>) -> Result<Outcome> {
        // Objet hostile (énorme, lien symbolique, tube...) : pas pour nous.
        let Ok(Some(bytes)) = self.transport.lire(nom) else { return Ok(Outcome::NotForUs) };
        let Some(id) = envelope::id(&bytes).map(hex::encode) else { return Ok(Outcome::NotForUs) };
        self.present.insert(id.clone());
        // Déjà relevée : sa clé de message a été effacée, inutile d'essayer.
        if self.seen.contains(&id) {
            return Ok(Outcome::Done);
        }
        let Ok((init, header)) = envelope::split_header(&bytes) else { return Ok(Outcome::NotForUs) };
        let me = &self.client.me;
        let p = &self.peers;
        let found = match session::lookup(me, &p.bundles, &p.sessions, Some(&init), &header).refus()? {
            Lookup::Found(f) => f,
            Lookup::NotForUs => return Ok(Outcome::NotForUs),
            Lookup::Replay { contact } => return Err(anyhow!("first message from {} replayed", sanitize_terminal(&p.names[contact]))).refus(),
        };
        let msg = envelope::open_body(&found.mk, &bytes).refus()?;
        let c = found.contact;
        let from = sanitize_terminal(&p.names[c]);
        let a_confirmer = (!found.confirmee).then_some(found.etiquette);
        let mut new = false;
        match group::decide(&msg, &p.bundles[c], found.confirmee, &me.public.core, &self.groups, &self.contacts) {
            Decision::Defer => return Ok(Outcome::Deferred),
            Decision::Drop(raison) => {
                if !raison.is_empty() {
                    emit(on_event, Event::Warning(sanitize_terminal(&format!("from {from}: {raison}"))))?;
                }
            }
            Decision::Show { group } => {
                // Un message direct d'un membre de groupe qui n'est pas notre
                // contact s'affiche, mais ne va pas dans l'historique.
                let (sender, fil) = match group {
                    Some(i) => {
                        let r = &self.groups[i].roster;
                        let nick = r.member(&p.bundles[c].core).map(|m| m.nick.as_str()).unwrap_or("?");
                        (Sender { name: sanitize_terminal(nick), group: Some(label(r)), a_confirmer }, Some(Fil::Groupe(r.id)))
                    }
                    None => {
                        let contact = self.contacts.iter().any(|b| b.same_person(&p.bundles[c]));
                        (Sender { name: from, group: None, a_confirmer }, contact.then(|| Fil::Contact(p.bundles[c].core.clone())))
                    }
                };
                match self.event_for(sender, &msg)? {
                    Some(evt) => {
                        let ligne = evt.ligne();
                        emit(on_event, evt)?;
                        if let (Some(fil), Some(ligne)) = (fil, ligne) {
                            self.noter(on_event, &fil, ligne, a_confirmer)?;
                        }
                    }
                    // Pièce jointe pas encore arrivée (livrée après le message).
                    None => return Ok(Outcome::Deferred),
                }
                new = true;
            }
            Decision::NewRoster { group, roster } => {
                let roster = *roster;
                let st = GroupState { roster, left: false };
                // La liste est enregistrée AVANT d'être annoncée et avant
                // d'avancer le ratchet.
                self.client.gstore.save(&st)?;
                let g = label(&st.roster);
                let evt = match group {
                    None => Event::Invited { by: from, group: g },
                    Some(_) if st.roster.member(&me.public.core).is_none() => Event::Removed { by: from, group: g },
                    Some(_) => Event::RosterUpdated { by: from, group: g, epoch: st.roster.epoch },
                };
                let ligne = evt.ligne();
                emit(on_event, evt)?;
                if let Some(ligne) = ligne {
                    self.noter(on_event, &Fil::Groupe(st.roster.id), ligne, None)?;
                }
                match group {
                    Some(i) => self.groups[i] = st,
                    None => self.groups.push(st),
                }
                new = true;
            }
        }
        // La session vient d'être confirmée (par ce message, authentique
        // puisqu'il s'est ouvert) : ses lignes perdent leur « ? », dans
        // l'historique et à l'écran.
        if found.vient_de_confirmer {
            if self.garder
                && let Err(e) = self.client.historique.confirmer(found.etiquette)
            {
                emit(on_event, Event::Warning(sanitize_terminal(&format!("history: {e:#}"))))?;
            }
            emit(on_event, Event::Confirmee(found.etiquette))?;
        }
        // Le message est affiché ou enregistré AVANT d'avancer le ratchet :
        // un plantage entre les deux le ferait relire, jamais perdre.
        self.peers.sessions[c].commit(*found);
        self.client.store.save(&self.peers.bundles[c], &self.peers.sessions[c])?;
        self.seen.insert(id);
        self.seen_dirty = true;
        if new && msg.kind == Kind::Roster {
            // De nouveaux membres peuvent nous écrire : on les ajoute aux correspondants.
            self.peers = Peers::load(me, &self.client.store, &self.known, &self.groups)?;
            self.peers_changed = true;
        }
        Ok(if new { Outcome::New } else { Outcome::Done })
    }

    /// Écrit là où une nouvelle session attend notre message pour être
    /// confirmée par le contact (voir [`crate::ratchet::Ratchet::relance`]).
    ///
    /// - Sur une session que nous avons ouverte (le contact vient d'y
    ///   répondre), le propriétaire d'un groupe renvoie la liste de chaque
    ///   groupe commun : le contact a écarté celle de notre premier message,
    ///   reçue sur une session qu'il ne pouvait pas encore confirmer.
    /// - Sinon, un message de contrôle vide.
    ///
    /// Tiré de l'état des sessions, déjà enregistré : une relève interrompue
    /// fait relancer à la suivante. Deux messages au plus par nouvelle
    /// session (sans compter les listes). Un échec du dépôt (écriture locale)
    /// est signalé : la session sera confirmée par le prochain message écrit,
    /// la liste par la prochaine publication du groupe.
    fn relancer(&mut self, on_event: &mut impl FnMut(Event) -> Result<()>) -> Result<()> {
        let moi = self.client.me.public.core.clone();
        for c in 0..self.peers.bundles.len() {
            for e in self.peers.sessions[c].relances() {
                let mut msgs = Vec::new();
                if self.peers.sessions[c].ouverte_par_nous(e) {
                    let b = &self.peers.bundles[c];
                    let communs = self.groups.iter().filter(|g| !g.left && g.roster.is_owner(&moi) && g.roster.member(&b.core).is_some());
                    msgs.extend(communs.map(|g| message_liste(&g.roster)));
                }
                if msgs.is_empty() {
                    msgs.push(Plain::relance());
                }
                for msg in &msgs {
                    if let Err(err) = self.envoyer_sur(c, e, msg) {
                        let n = sanitize_terminal(&self.peers.names[c]);
                        emit(on_event, Event::Warning(sanitize_terminal(&format!("cannot send the confirmation message to {n}: {err:#}"))))?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Dépose `msg` pour le correspondant `c`, sur sa session d'étiquette `e`.
    fn envoyer_sur(&mut self, c: usize, e: u64, msg: &Plain) -> Result<()> {
        let b = &self.peers.bundles[c];
        let out = self.peers.sessions[c].prepare_send_on(e)?;
        let env = envelope::seal(&out, msg)?;
        // Comme pour tout envoi : l'état d'abord, l'enveloppe ensuite.
        self.client.store.save(b, &self.peers.sessions[c])?;
        deposer_enveloppe(self.transport, b, &env)?;
        Ok(())
    }

    /// Garde une ligne dans l'historique (si on en garde un). Un échec ne
    /// bloque pas la relève : il est signalé, et la ligne manquera.
    fn noter(&self, on_event: &mut impl FnMut(Event) -> Result<()>, fil: &Fil, ligne: Ligne, a_confirmer: Option<u64>) -> Result<()> {
        if self.garder
            && let Err(e) = self.client.noter(fil, ligne, a_confirmer)
        {
            emit(on_event, Event::Warning(sanitize_terminal(&format!("history: {e:#}"))))?;
        }
        Ok(())
    }

    /// Écrit `vus.tvv` s'il a changé. Après une relève complète, on oublie
    /// les enveloppes qui ne sont plus dans la file d'arrivée : le fichier ne grossit
    /// pas sans fin. (Après une relève interrompue, on ne retire rien : les
    /// enveloppes non parcourues sont absentes de `present`.)
    fn save_seen(&mut self, complete: bool) -> Result<()> {
        if complete {
            let avant = self.seen.len();
            self.seen.retain(|id| self.present.contains(id));
            self.seen_dirty |= self.seen.len() != avant;
        }
        if self.seen_dirty {
            self.client.seen.save(&self.seen)?;
            self.seen_dirty = false;
        }
        Ok(())
    }

    /// Prépare l'événement d'un message à afficher (les fichiers sont
    /// rangés, chiffrés, au passage). `Ok(None)` : pièce jointe absente de la
    /// file d'arrivée, à réessayer plus tard.
    fn event_for(&mut self, from: Sender, msg: &Plain) -> Result<Option<Event>> {
        let content = match msg.kind {
            Kind::Text => {
                let text = sanitize_terminal(&String::from_utf8_lossy(&msg.content));
                return Ok(Some(Event::Text { from, text }));
            }
            Kind::File => msg.content.clone(),
            Kind::Attachment => {
                let r = AttachmentRef::from_bytes(&msg.content).refus()?;
                let c = match self.transport.lire(&r.file_name()).context("attachment refused").refus()? {
                    Some(blob) => envelope::open_attachment(&r, &blob).refus()?,
                    None => return Ok(None),
                };
                self.pieces_lues.push(r.file_name());
                c
            }
            Kind::Pieces => {
                let m = crate::morceaux::Manifeste::from_bytes(&msg.content).refus()?;
                let Some(c) = m.assembler(|n| self.transport.lire(n).context("chunk refused")).refus()? else { return Ok(None) };
                self.pieces_lues.extend(m.noms());
                c
            }
            // Une liste passe par `Decision::NewRoster`, un message de
            // contrôle n'est pas affiché : jamais par ici.
            Kind::Roster | Kind::Relance => return Err(anyhow!("unexpected message")).refus(),
        };
        // Un nom qui finit par « / » : un dossier. L'archive est vérifiée dès
        // la réception (refusée si piégée), et sera revérifiée à l'enregistrement.
        let (nom, dossier) = match msg.name.strip_suffix('/') {
            Some(n) => (n, Some(crate::dossier::nombre_de_fichiers(&crate::dossier::verifier(&content).context("received folder refused").refus()?))),
            None => (msg.name.as_str(), None),
        };
        let meta = Meta {
            nom: safe_file_name(nom),
            de: from.name.clone(),
            groupe: from.group.as_ref().map(|g| g.name.clone()),
            date: identity::now_secs(),
            taille: content.len() as u64,
            dossier,
        };
        let id = self.client.recus.ajouter(&meta, &content)?;
        Ok(Some(Event::File { from, nom: meta.nom, id, dossier }))
    }
}

// ─── Nettoyage de ce qui vient d'un contact ───────────────────────────────

/// Ce qui remplace un caractère retiré : visible, pour que le lecteur sache
/// qu'il y avait quelque chose.
const REPLACEMENT: char = '\u{FFFD}';

/// Marques combinantes consécutives gardées au plus sur un caractère. 4
/// suffit au vietnamien (2), à l'hébreu vocalisé et cantillé (jusqu'à 4) et
/// aux emoji « touche » (1️⃣ : sélecteur de variante + cadre) ; au-delà,
/// c'est du « Zalgo », dont les diacritiques débordent sur les lignes voisines.
const MAX_MARKS: usize = 4;

/// Étiquettes Unicode gardées au plus après un drapeau noir 🏴 : un drapeau
/// de subdivision (🏴 + « gbsct » + fin pour l'Écosse) en compte 6, et le
/// format en permet 7 au plus.
const MAX_TAGS: usize = 7;

/// Caractères qui ne doivent jamais atteindre l'écran, remplacés par '�'.
///
/// La bibliothèque standard ne donne pas les catégories Unicode : les plages
/// sont donc écrites à la main (Unicode 15), avec leur raison.
fn forbidden(c: char) -> bool {
    let u = c as u32;
    // Contrôles C0, DEL et C1 (catégorie Cc) : séquences d'échappement ANSI,
    // retour chariot (réécrire le début d'une ligne), saut de page, U+0085
    // (NEL, une fin de ligne)... Seuls le saut de ligne et la tabulation restent.
    (c.is_control() && c != '\n' && c != '\t')
        // Contrôles bidirectionnels (« Trojan Source », CVE-2021-42574) :
        // ils changent l'ordre d'affichage, et « ecnirp » s'afficherait
        // « prince » : un message ou un surnom se ferait passer pour un autre.
        || matches!(u, 0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069)
        // Séparateurs de ligne et de paragraphe : des fins de ligne pour
        // certains affichages, qui forgeraient une fausse ligne de l'interface
        // sans passer par '\n'.
        || matches!(u, 0x2028 | 0x2029)
        // Autres caractères de format (Cf) : invisibles (espace sans chasse,
        // gluon de mots, indicateur d'ordre des octets, trait d'union
        // conditionnel...) ou réservés à la mise en page. Ils ne servent qu'à
        // faire différer deux textes identiques à l'œil (« alice » et
        // « ali\u{200B}ce »). Les antiliants (U+200C, U+200D) et les
        // étiquettes (U+E0000...) sont traités à part, selon leur contexte.
        || matches!(
            u,
            0x00AD
                | 0x0600..=0x0605
                | 0x06DD
                | 0x070F
                | 0x0890..=0x0891
                | 0x08E2
                | 0x180E
                | 0x200B
                | 0x2060..=0x2064
                | 0x206A..=0x206F
                | 0xFEFF
                | 0xFFF9..=0xFFFB
                | 0x110BD
                | 0x110CD
                | 0x13430..=0x1343F
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
        )
        // Lettres de remplissage hangûl : des lettres (Lo) pour Unicode,
        // mais invisibles, utilisées pour des surnoms « vides ».
        || matches!(u, 0x115F | 0x1160 | 0x3164 | 0xFFA0)
}

/// Antiliant (U+200C) et liant sans chasse (U+200D, ZWJ).
fn is_joiner(c: char) -> bool {
    matches!(c, '\u{200C}' | '\u{200D}')
}

/// Étiquettes Unicode : des copies invisibles de l'ASCII (on peut y cacher
/// un texte entier), utiles seulement pour les drapeaux de subdivision.
fn is_tag(c: char) -> bool {
    matches!(c, '\u{E0000}'..='\u{E007F}')
}

/// Marques combinantes (Mn, Me) des blocs qui servent au « Zalgo », et
/// sélecteurs de variante. La liste n'est pas exhaustive (les écritures
/// indiennes ont d'autres marques), mais couvre les diacritiques génériques
/// et les écritures dont les marques s'empilent verticalement.
fn is_mark(c: char) -> bool {
    matches!(
        c as u32,
        0x0300..=0x036F // diacritiques génériques
            | 0x0483..=0x0489 // cyrillique
            | 0x0591..=0x05BD | 0x05BF | 0x05C1..=0x05C2 | 0x05C4..=0x05C5 | 0x05C7 // hébreu
            | 0x0610..=0x061A | 0x064B..=0x065F | 0x0670 // arabe
            | 0x06D6..=0x06DC | 0x06DF..=0x06E4 | 0x06E7..=0x06E8 | 0x06EA..=0x06ED
            | 0x0E31 | 0x0E34..=0x0E3A | 0x0E47..=0x0E4E // thaï
            | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF // diacritiques étendus et supplémentaires
            | 0x20D0..=0x20FF // diacritiques pour symboles (cadre de touche U+20E3)
            | 0xFE20..=0xFE2F // demi-marques
            | 0xFE00..=0xFE0F | 0xE0100..=0xE01EF // sélecteurs de variante
    )
}

/// Heure locale courante « HH:MM », pour l'affichage des interfaces.
///
/// Le fuseau vient du système (`TZ`, `/etc/localtime`, registre Windows) ;
/// s'il est introuvable, `jiff` se rabat sur UTC au lieu d'échouer.
pub fn heure_locale() -> String {
    jiff::ZonedDateTime::now().strftime("%H:%M").to_string()
}

/// Une date (secondes Unix) à l'heure locale, au format `format` (strftime).
fn date_formatee(secs: u64, format: impl Fn(&jiff::ZonedDateTime, &jiff::ZonedDateTime) -> &'static str) -> String {
    let maintenant = jiff::ZonedDateTime::now();
    match i64::try_from(secs).ok().and_then(|s| jiff::Timestamp::from_second(s).ok()) {
        Some(t) => {
            let z = t.to_zoned_datetime(maintenant.time_zone().clone());
            z.strftime(format(&z, &maintenant)).to_string()
        }
        None => "invalid date".into(),
    }
}

/// Moment d'une ligne d'historique, à l'heure locale : « 22:15 » le jour
/// même, « Dec 14 22:15 » dans l'année, « 2025-12-14 22:15 » avant.
pub fn moment(secs: u64) -> String {
    date_formatee(secs, |z, m| {
        if z.date() == m.date() {
            "%H:%M"
        } else if z.year() == m.year() {
            "%b %d %H:%M"
        } else {
            "%Y-%m-%d %H:%M"
        }
    })
}

/// Heure locale d'un instant (« 22:15 »).
pub fn heure_locale_de(t: std::time::SystemTime) -> String {
    let secs = t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    date_formatee(secs, |_, _| "%H:%M")
}

/// Date et heure locales complètes (« 2025-12-14 22:15 »).
pub fn date_locale(secs: u64) -> String {
    date_formatee(secs, |_, _| "%Y-%m-%d %H:%M")
}

/// Un texte reçu ne doit JAMAIS pouvoir piloter ton terminal (séquences
/// d'échappement ANSI), ni tromper le lecteur sur ce qui est affiché. C'est
/// exactement le genre de surface d'attaque qui a mené à la faille
/// zero-click du client terminal SimpleX en 2026.
///
/// Ce qui est retiré (voir [`forbidden`]) devient '�'. En plus :
/// - les antiliants U+200C/U+200D ne restent qu'après un caractère non ASCII
///   (emoji composés 👨‍👩‍👧, persan, écritures indiennes) : entre deux
///   lettres ASCII, ils ne servent qu'à fabriquer un faux « alice » ;
/// - les étiquettes ne restent qu'après un drapeau 🏴 (7 au plus) ;
/// - au-delà de [`MAX_MARKS`] marques combinantes consécutives, la première
///   en trop devient '�' et les suivantes sont **retirées** (en remplacer
///   chacune laisserait une traînée de '�', chacun portant 4 marques).
///
/// Les caractères privés (U+E000...) restent : sans danger pour le
/// terminal, ils servent aux polices d'icônes. Les demi-codets (surrogates)
/// ne peuvent pas exister dans une `String`, et les octets UTF-8 invalides
/// sont déjà devenus '�' (`from_utf8_lossy`). Les longueurs sont bornées
/// ailleurs (surnoms, noms de groupe : `group::MAX_NICK`, `MAX_GROUP_NAME`).
///
/// Garanti par les tests : nettoyer deux fois revient à nettoyer une fois.
pub fn sanitize_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    // Marques combinantes consécutives vues sur le caractère courant.
    let mut marks = 0;
    // Étiquettes encore permises (après un drapeau 🏴).
    let mut tags = 0;
    for c in s.chars() {
        if is_mark(c) {
            marks += 1;
            if marks <= MAX_MARKS {
                out.push(c);
            } else if marks == MAX_MARKS + 1 {
                out.push(REPLACEMENT);
                tags = 0;
            }
            continue;
        }
        // Invisibles gardés selon leur contexte : ils ne remettent pas les
        // compteurs à zéro (ce ne sont pas des caractères de base).
        let keep = if is_joiner(c) {
            out.chars().next_back().is_some_and(|p| !p.is_ascii() && !p.is_whitespace() && p != REPLACEMENT && !is_joiner(p))
        } else if is_tag(c) {
            tags > 0
        } else {
            false
        };
        if keep {
            if is_tag(c) {
                tags -= 1;
            }
            out.push(c);
            continue;
        }
        // Caractère de base (ou remplacé, ce qui revient au même).
        marks = 0;
        tags = if c == '\u{1F3F4}' { MAX_TAGS } else { 0 };
        out.push(if forbidden(c) || is_joiner(c) || is_tag(c) { REPLACEMENT } else { c });
    }
    out
}

/// Décale chaque ligne d'un texte reçu de `margin` pour l'afficher sous un
/// en-tête. Sans cela, un message de plusieurs lignes peut imiter une ligne
/// de l'interface (« ── de alice ── » suivi d'un faux message) : avec la
/// marge, seules les lignes de l'interface commencent en colonne 0. Le texte
/// doit déjà être nettoyé (sans retour chariot ni séparateur de ligne).
pub fn indent(text: &str, margin: &str) -> String {
    text.split('\n').map(|l| format!("{margin}{l}")).collect::<Vec<_>>().join("\n")
}

/// Longueur maximale, en octets, d'un nom de fichier reçu. Les systèmes de
/// fichiers s'arrêtent à 255 octets (ext4, APFS) ou 255 unités UTF-16
/// (NTFS) : 120 caractères de 4 octets n'y tiendraient pas. La marge laisse
/// la place au préfixe de [`unique_path`] et à l'extension temporaire de
/// `write_atomic`.
const MAX_FILE_NAME: usize = 200;

/// Nom réservé par Windows (périphérique) : CON, PRN, AUX, NUL, COM0-9,
/// LPT0-9 (et ¹²³), CONIN$, CONOUT$, quelle que soit la casse, avec ou sans
/// extension, même suivi d'espaces (« nul .txt »).
fn windows_reserved(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_uppercase();
    let num = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT"));
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || matches!(num, Some("0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))
}

/// Un nom de fichier reçu ne doit jamais permettre d'écrire ailleurs
/// ("../../.bashrc", chemins absolus, noms réservés Windows...), ni tromper
/// sur ce qu'est le fichier (« facture\u{202E}fdp.exe » s'afficherait
/// « factureexe.pdf », alors que c'est un .exe).
pub(crate) fn safe_file_name(name: &str) -> String {
    let base = Path::new(name).file_name().and_then(|n| n.to_str()).unwrap_or("");
    // D'abord le nettoyage d'affichage (Zalgo, invisibles), puis seuls les
    // lettres, chiffres et « . - _ espace » restent : les contrôles bidi, les
    // séparateurs et '�' ne sont pas alphanumériques et deviennent '_'.
    let mut cleaned = String::new();
    for c in sanitize_terminal(base).chars() {
        let c = if c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') { c } else { '_' };
        // Une suite d'espaces cacherait la vraie extension (« a.pdf      .exe »).
        if !(c == ' ' && cleaned.ends_with(' ')) {
            cleaned.push(c);
        }
    }
    // Longueur en octets, coupée entre deux caractères.
    let cut: String = cleaned.char_indices().take_while(|(i, c)| i + c.len_utf8() <= MAX_FILE_NAME).map(|(_, c)| c).collect();
    // Windows retire les points et espaces finaux : on le fait avant lui.
    let cut = cut.trim_matches(|c| c == '.' || c == ' ');
    if cut.is_empty() {
        "received_file".to_string()
    } else if windows_reserved(cut) {
        format!("_{cut}")
    } else {
        cut.to_string()
    }
}

/// Choisit un nom libre dans `dir` (`nom`, `1_nom`, `2_nom`...) et le
/// **réserve** en y créant un fichier vide de façon exclusive (`create_new`
/// échoue si le nom existe, même s'il a été créé une microseconde plus tôt
/// par un autre programme). `write_atomic` remplace ensuite ce fichier vide,
/// le nôtre : aucun fichier existant ne peut être écrasé. Après un plantage
/// entre les deux, il reste au pire un fichier vide.
pub(crate) fn unique_path(dir: &Path, name: &str) -> Result<PathBuf> {
    for i in 0..1000 {
        let p = if i == 0 { dir.join(name) } else { dir.join(format!("{i}_{name}")) };
        match fs::OpenOptions::new().write(true).create_new(true).open(&p) {
            Ok(_) => return Ok(p),
            // Fichier ou dossier déjà là (Windows peut répondre « accès
            // refusé » pour un dossier) : nom suivant.
            Err(_) if p.symlink_metadata().is_ok() => continue,
            Err(e) => return Err(e).with_context(|| format!("creating {}", p.display())),
        }
    }
    bail!("too many files named \"{name}\" in {}", dir.display())
}

#[cfg(test)]
mod tests {
    //! Tests de bout en bout : plusieurs personnes, une boîte par dossier temporaire.
    use super::*;
    use crate::transport::BoiteDossier;

    const PASS: &[u8] = b"phrase de test assez longue";

    #[test]
    fn heure_locale_au_format_hh_mm() {
        let h = heure_locale();
        let (hh, mm) = h.split_once(':').unwrap();
        assert!(hh.len() == 2 && hh.parse::<u8>().unwrap() < 24, "{h}");
        assert!(mm.len() == 2 && mm.parse::<u8>().unwrap() < 60, "{h}");
    }

    /// Dossier temporaire effacé à la fin du test.
    struct Dossier(PathBuf);

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn dossier() -> Dossier {
        let mut r = [0u8; 8];
        crate::crypto::alea(&mut r);
        let d = std::env::temp_dir().join(format!("tavern-client-{}", hex::encode(r)));
        fs::create_dir_all(&d).unwrap();
        Dossier(d)
    }

    fn personne(base: &Dossier, nom: &str) -> Client {
        Client::init(&base.0.join(nom), PASS).unwrap()
    }

    /// `a` enregistre `b` sous le nom `nom_b`.
    fn connait(a: &Client, b: &Client, nom_b: &str) {
        a.add_contact(nom_b, &b.public().export()).unwrap();
    }

    fn relever(c: &Client, boite: &dyn Transport) -> (Vec<Event>, Summary) {
        let mut evts = Vec::new();
        let bilan = c
            .receive(boite, &ReceiveOptions::default(), |e| {
                evts.push(e);
                Ok(())
            })
            .unwrap();
        (evts, bilan)
    }

    /// Le temps qu'une session ouverte par `a` soit confirmée chez chacun des
    /// `autres` : leur relève (relance automatique), celle de `a` (relance en
    /// retour, ou listes de groupe renvoyées), puis de nouveau la leur.
    /// Renvoie les événements de chacun.
    fn confirmer(a: &Client, autres: &[&Client], boite: &dyn Transport) -> Vec<Vec<Event>> {
        let mut evts: Vec<Vec<Event>> = autres.iter().map(|c| relever(c, boite).0).collect();
        relever(a, boite);
        for (c, e) in autres.iter().zip(&mut evts) {
            e.extend(relever(c, boite).0);
        }
        evts
    }

    fn textes(evts: &[Event]) -> Vec<(String, Option<String>, String)> {
        evts.iter()
            .filter_map(|e| match e {
                Event::Text { from, text } => Some((from.name.clone(), from.group.as_ref().map(|g| g.name.clone()), text.clone())),
                _ => None,
            })
            .collect()
    }

    fn copier(de: &Path, vers: &Path) {
        fs::create_dir_all(vers).unwrap();
        for e in fs::read_dir(de).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                copier(&e.path(), &vers.join(e.file_name()));
            } else {
                fs::copy(e.path(), vers.join(e.file_name())).unwrap();
            }
        }
    }

    /// Alice rouvre une vieille copie de son dossier : plus rien ne passe
    /// entre Bob et elle, dans aucun sens. `/reset` (de son côté seulement)
    /// rétablit la conversation : Bob accepte la nouvelle session, et après
    /// l'aller-retour qui la confirme, chacun lit l'autre.
    #[test]
    fn vieille_copie_puis_repartir() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        let dire = |de: &Client, a: &str, t: &str| {
            de.send(Target::Contact(a), Content::Text(t.into()), &boite).unwrap();
        };
        // Comme la file d'arrivée par Tor : ce qui est lu disparaît.
        let lus = |c: &Client| {
            let mut evts = Vec::new();
            c.receive(&boite, &ReceiveOptions { delete: true }, |e| {
                evts.push(e);
                Ok(())
            })
            .unwrap();
            textes(&evts).into_iter().map(|t| t.2).collect::<Vec<_>>()
        };
        dire(&alice, "bob", "a1");
        assert_eq!(lus(&bob), ["a1"]);
        dire(&bob, "alice", "b1");
        assert_eq!(lus(&alice), ["b1"]);
        drop(alice);
        copier(&d.0.join("alice"), &d.0.join("copie"));
        let alice = Client::open(&d.0.join("alice"), PASS).unwrap();
        for n in 2..4 {
            dire(&alice, "bob", &format!("a{n}"));
            assert_eq!(lus(&bob), [format!("a{n}")]);
            dire(&bob, "alice", &format!("b{n}"));
            assert_eq!(lus(&alice), [format!("b{n}")]);
        }
        // La copie revient. (Avec un seul aller-retour depuis la copie, elle
        // aurait encore les clés du pas suivant, et lirait Bob.)
        drop(alice);
        fs::remove_dir_all(d.0.join("alice")).unwrap();
        copier(&d.0.join("copie"), &d.0.join("alice"));
        let alice = Client::open(&d.0.join("alice"), PASS).unwrap();
        dire(&alice, "bob", "a4");
        assert!(lus(&bob).is_empty(), "Bob ne lit plus Alice");
        dire(&bob, "alice", "b4");
        assert!(lus(&alice).is_empty(), "Alice ne lit plus Bob");
        // Repartir : Bob lit aussitôt ; ce qu'il écrit avant que la nouvelle
        // session soit confirmée se perd, ensuite tout passe.
        let m = alice.detruire(&Destruction::Sessions, &boite, None).unwrap();
        assert!(m.starts_with("1 conversation(s) restarted"), "{m}");
        dire(&alice, "bob", "a5");
        assert_eq!(lus(&bob), ["a5"]);
        dire(&bob, "alice", "b5");
        lus(&alice);
        lus(&bob);
        dire(&alice, "bob", "a6");
        assert_eq!(lus(&bob), ["a6"]);
        dire(&bob, "alice", "b6");
        assert_eq!(lus(&alice), ["b6"]);
    }

    /// `/delete` annonçait la destruction de la session, mais son fichier
    /// restait sur le disque (avec ses clés de message mises de côté).
    #[test]
    fn regression_suppression_detruit_la_session() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob, carol) = (personne(&d, "alice"), personne(&d, "bob"), personne(&d, "carol"));
        connait(&alice, &bob, "bob");
        connait(&alice, &carol, "carol");
        alice.send(Target::Contact("bob"), Content::Text("un".into()), &boite).unwrap();
        alice.create_group("cave", "alice", &["carol".into()], &boite).unwrap();
        let sessions = || fs::read_dir(d.0.join("alice").join("sessions")).unwrap().count();
        assert_eq!(sessions(), 2);
        alice.detruire(&Destruction::Contact("bob".into()), &boite, None).unwrap();
        assert_eq!(sessions(), 1, "plus de session avec Bob");
        assert!(alice.store.load(bob.public()).unwrap().list.is_empty());
        // Carol est encore dans « cave » : sa session sert au groupe.
        alice.detruire(&Destruction::Contact("carol".into()), &boite, None).unwrap();
        assert_eq!(sessions(), 1);
    }

    #[test]
    fn message_direct_et_reponse() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");

        let s = alice.send(Target::Contact("bob"), Content::Text("salut".into()), &boite).unwrap();
        assert_eq!(s.recipients, 1);
        let (evts, bilan) = relever(&bob, &boite);
        assert_eq!(textes(&evts), vec![("alice".into(), None, "salut".into())]);
        assert_eq!(bilan, Summary { new: 1, others: 0, pending: 0 });
        // Déjà relevé : rien de nouveau.
        assert_eq!(relever(&bob, &boite).1.new, 0);

        bob.send(Target::Contact("alice"), Content::Text("bonsoir".into()), &boite).unwrap();
        let mut evts = Vec::new();
        let opts = ReceiveOptions { delete: true };
        let bilan = alice
            .receive(&boite, &opts, |e| {
                evts.push(e);
                Ok(())
            })
            .unwrap();
        assert_eq!(textes(&evts), vec![("bob".into(), None, "bonsoir".into())]);
        // Seules les enveloppes ouvertes par Alice (la relance de Bob et sa
        // réponse) sont supprimées. Restent son « salut » et sa relance en
        // retour, qui confirme la session chez Bob.
        assert_eq!(bilan, Summary { new: 1, others: 1, pending: 0 });
        assert_eq!(fs::read_dir(&boite).unwrap().count(), 2);
        let bilan = bob.receive(&boite, &opts, |_| Ok(())).unwrap();
        assert_eq!(bilan, Summary::default());
        // Session confirmée des deux côtés : plus aucune relance.
        assert_eq!(fs::read_dir(&boite).unwrap().count(), 0);
        assert_eq!(relever(&alice, &boite).1, Summary::default());
    }

    /// Les premiers messages d'une session ouverte par Alice portent un « ? »
    /// chez Bob, à l'écran et dans l'historique ; l'aller-retour le retire.
    /// Chez Alice, qui a ouvert la session, rien n'est à confirmer.
    #[test]
    fn marque_a_confirmer_jusqu_a_l_aller_retour() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        let chez_bob = bob.fil_contact("alice").unwrap();
        let marques = || bob.lire_historique(&chez_bob, 0, 10).unwrap().entrees.iter().map(|e| e.a_confirmer).collect::<Vec<_>>();

        alice.send(Target::Contact("bob"), Content::Text("c'est Alice".into()), &boite).unwrap();
        let (evts, _) = relever(&bob, &boite);
        let [Event::Text { from, .. }] = &evts[..] else { panic!("{evts:?}") };
        let Some(etiquette) = from.a_confirmer else { panic!("premier message sans « ? »") };
        assert_eq!(marques(), [Some(etiquette)]);
        bob.send(Target::Contact("alice"), Content::Text("bonjour".into()), &boite).unwrap();
        assert_eq!(marques(), [Some(etiquette), None], "ce qu'on envoie n'est jamais à confirmer");

        // Alice lit la relance et la réponse de Bob, sans « ? », et relance.
        let (evts, _) = relever(&alice, &boite);
        assert!(matches!(&evts[..], [Event::Text { from, .. }] if from.a_confirmer.is_none()), "{evts:?}");
        // Bob lit la relance d'Alice : session confirmée, « ? » retiré.
        let (evts, _) = relever(&bob, &boite);
        assert!(matches!(&evts[..], [Event::Confirmee(e)] if *e == etiquette), "{evts:?}");
        assert_eq!(marques(), [None, None]);
        alice.send(Target::Contact("bob"), Content::Text("encore".into()), &boite).unwrap();
        let (evts, _) = relever(&bob, &boite);
        assert!(matches!(&evts[..], [Event::Text { from, .. }] if from.a_confirmer.is_none()), "{evts:?}");
    }

    /// Les lignes d'une conversation, sans leur date.
    #[cfg(feature = "tor")]
    fn lignes(c: &Client, fil: &Fil) -> Vec<Ligne> {
        c.lire_historique(fil, 0, 100).unwrap().entrees.into_iter().map(|e| e.ligne).collect()
    }

    #[test]
    #[cfg(feature = "tor")]
    fn historique_des_envois_et_des_receptions() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        let (chez_alice, chez_bob) = (alice.fil_contact("bob").unwrap(), bob.fil_contact("alice").unwrap());
        assert_eq!(chez_alice, Fil::Contact(bob.public().core.clone()));

        let s = alice.send(Target::Contact("bob"), Content::Text("salut".into()), &boite).unwrap();
        assert_eq!(s.avertissement, None);
        // Une relève par envoi : dans une même relève, l'ordre des enveloppes
        // (noms aléatoires) n'est pas celui de l'envoi. Alice relève aussi, pour
        // que la session soit confirmée chez Bob avant l'invitation.
        relever(&bob, &boite);
        relever(&alice, &boite);
        let f = d.0.join("plan.txt");
        fs::write(&f, b"x").unwrap();
        alice.send(Target::Contact("bob"), Content::File(f), &boite).unwrap();
        relever(&bob, &boite);
        assert_eq!(
            lignes(&alice, &chez_alice),
            [Ligne::Envoye { texte: "salut".into() }, Ligne::FichierEnvoye { nom: "plan.txt".into(), dossier: false }]
        );
        assert_eq!(
            lignes(&bob, &chez_bob),
            [
                Ligne::Recu { auteur: "alice".into(), texte: "salut".into() },
                Ligne::FichierRecu { auteur: "alice".into(), nom: "plan.txt".into(), dossier: None }
            ]
        );

        // Groupe : l'invitation et les messages vont dans la conversation du groupe.
        let (r, _) = alice.create_group("cave", "Alice", &["bob".into()], &boite).unwrap();
        relever(&bob, &boite);
        alice.send(Target::Group("cave"), Content::Text("santé".into()), &boite).unwrap();
        relever(&bob, &boite);
        let cave = Fil::Groupe(r.id);
        assert_eq!(lignes(&alice, &cave), [Ligne::Envoye { texte: "santé".into() }]);
        assert_eq!(
            lignes(&bob, &cave),
            [Ligne::Invite { par: "alice".into() }, Ligne::Recu { auteur: "Alice".into(), texte: "santé".into() }]
        );
        assert_eq!(bob.conversation("#cave").unwrap(), (cave.clone(), "#cave".into()));
        assert!(bob.conversation("carole").is_err());

        // Oubli d'une conversation, sans toucher aux autres.
        let oubli = Destruction::Oublier { fil: cave.clone(), nom: "#cave".into() };
        bob.verifier(&oubli).unwrap();
        assert_eq!(bob.detruire(&oubli, &boite, None).unwrap(), "history with #cave forgotten");
        assert!(lignes(&bob, &cave).is_empty());
        assert_eq!(lignes(&bob, &chez_bob).len(), 2);

        // Durée raccourcie : ce qui est récent reste ; « arrêt » détruit tout
        // et plus rien n'est gardé.
        assert_eq!(bob.conservation(), Conservation::Illimitee);
        bob.detruire(&Destruction::Conserver(Conservation::Jours(7)), &boite, None).unwrap();
        assert_eq!(bob.conservation(), Conservation::Jours(7));
        assert_eq!(lignes(&bob, &chez_bob).len(), 2);
        bob.regler_historique(Some("off")).unwrap();
        assert!(lignes(&bob, &chez_bob).is_empty());
        alice.send(Target::Contact("bob"), Content::Text("encore".into()), &boite).unwrap();
        assert_eq!(textes(&relever(&bob, &boite).0).len(), 1);
        bob.send(Target::Contact("alice"), Content::Text("chut".into()), &boite).unwrap();
        assert!(lignes(&bob, &chez_bob).is_empty());
        assert!(!d.0.join("bob").join(crate::historique::DOSSIER).exists());
        assert!(bob.regler_historique(Some("2d")).is_err());

        // Supprimer un contact détruit votre historique.
        assert_eq!(lignes(&alice, &chez_alice).len(), 3);
        alice.detruire(&Destruction::Contact("bob".into()), &boite, None).unwrap();
        assert!(lignes(&alice, &chez_alice).is_empty());
        assert_eq!(lignes(&alice, &cave).len(), 1, "le groupe garde le sien");
    }

    #[test]
    fn moments_a_l_heure_locale() {
        let maintenant = identity::now_secs();
        assert_eq!(moment(maintenant).len(), 5, "aujourd'hui : HH:MM");
        assert_eq!(moment(1_000_000_000).len(), 16, "il y a longtemps : AAAA-MM-JJ HH:MM");
        assert_eq!(date_locale(maintenant).len(), 16);
        assert_eq!(moment(u64::MAX), "invalid date");
    }

    #[test]
    fn contacts_chiffres_sur_le_disque() {
        let d = dossier();
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bobby");
        // Rien de lisible : ni le nom du contact, ni sa clé.
        let mut fichiers = Vec::new();
        for dir in [d.0.join("alice"), d.0.join("alice").join("contacts")] {
            for e in fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_file() && !p.ends_with("identite.pub") {
                    fichiers.push(p);
                }
            }
        }
        for p in &fichiers {
            let octets = fs::read(p).unwrap();
            let nom = p.file_name().unwrap().to_string_lossy().into_owned();
            for mot in [&b"bobby"[..], &bob.public().ed.as_bytes()[..]] {
                assert!(!octets.windows(mot.len()).any(|w| w == mot) && !nom.as_bytes().windows(mot.len()).any(|w| w == mot), "{p:?}");
            }
        }
        assert_eq!(alice.contacts().unwrap().0[0].0, "bobby");
        // Même clé sous un autre nom, ou nom pris par une autre clé : refusé.
        assert!(alice.add_contact("bob2", &bob.public().export()).is_err());
        let carol = personne(&d, "carol");
        assert!(alice.add_contact("bobby", &carol.public().export()).is_err());
        // Un fichier de contact altéré est signalé, pas accepté.
        let tvc = fichiers.iter().find(|p| p.extension().is_some_and(|e| e == "tvc")).unwrap();
        let mut octets = fs::read(tvc).unwrap();
        *octets.last_mut().unwrap() ^= 1;
        fs::write(tvc, octets).unwrap();
        let (liste, erreurs) = alice.contacts().unwrap();
        assert!(liste.is_empty() && erreurs.len() == 1);
        assert!(alice.remove_contact("bobby").is_err());
    }

    #[test]
    #[cfg(feature = "tor")]
    fn envois_purges_avec_le_contact_sauf_membre_d_un_groupe() {
        let d = dossier();
        let (alice, bob, carol) = (personne(&d, "alice"), personne(&d, "bob"), personne(&d, "carol"));
        connait(&alice, &bob, "bob");
        connait(&alice, &carol, "carol");
        let files = alice.files_tor(&d.0.join("alice")).unwrap();
        alice.send(Target::Contact("bob"), Content::Text("un".into()), files.as_ref()).unwrap();
        alice.send(Target::Contact("bob"), Content::Text("deux".into()), files.as_ref()).unwrap();
        alice.create_group("cave", "alice", &["carol".into()], files.as_ref()).unwrap();
        assert_eq!(files.en_attente(), 3);
        // Bob n'est dans aucun groupe : ses deux messages sont détruits.
        let b = alice.remove_contact("bob").unwrap();
        assert_eq!(alice.purger_envois(&files, &b).unwrap(), Some(2));
        // Carol est membre de « cave » : sa liste doit partir quand même.
        let c = alice.remove_contact("carol").unwrap();
        assert_eq!(alice.purger_envois(&files, &c).unwrap(), None);
        assert_eq!(files.en_attente(), 1);
        // Purge rétroactive : rien à détruire, Carol est encore dans « cave ».
        assert_eq!(alice.purger_orphelins(&files).unwrap(), 0);
    }

    #[test]
    #[cfg(feature = "tor")]
    fn couverture_reglee_chiffree_et_gardee() {
        use crate::reseau::Couverture;
        let d = dossier();
        let alice = personne(&d, "alice");
        assert_eq!(alice.couverture(), Couverture::Leger, "léger par défaut");
        assert!(alice.regler_couverture(None, Some("maximum")).is_err());
        assert!(alice.regler_couverture(None, Some("high")).unwrap().contains("high"));
        drop(alice);
        let alice = Client::open(&d.0.join("alice"), PASS).unwrap();
        assert_eq!(alice.couverture(), Couverture::Fort, "gardé d'une ouverture à l'autre");
        // Chiffré : le niveau ne se lit pas sur le disque.
        let brut = fs::read(d.0.join("alice").join("reglages.tvg")).unwrap();
        assert!(!brut.windows(4).any(|w| w == b"high") && !brut.windows(10).any(|w| w == b"couverture"));
    }

    #[test]
    #[cfg(feature = "tor")]
    fn ponts_ajoutes_retires_chiffres_et_gardes() {
        let d = dossier();
        let alice = personne(&d, "alice");
        let fp = "ab".repeat(20);
        let l1 = format!("webtunnel [2001:db8::1]:443 {fp} url=https://un.exemple/secret ver=0.0.1");
        let l2 = format!("Bridge webtunnel [2001:db8::2]:443 {fp} url=https://deux.exemple/autre");
        assert!(alice.regler_ponts(None, "").unwrap().starts_with("no bridge"));
        alice.regler_ponts(None, &format!("add {l1}")).unwrap();
        alice.regler_ponts(None, &format!("add  {l2}")).unwrap();
        assert!(alice.regler_ponts(None, &format!("add {l1}")).is_err(), "même adresse");
        assert!(alice.regler_ponts(None, "add obfs4 192.0.2.1:443 x").is_err());
        assert!(alice.regler_ponts(None, "remove 3").is_err());
        assert!(alice.regler_ponts(None, "remove 0").is_err());
        drop(alice);
        let alice = Client::open(&d.0.join("alice"), PASS).unwrap();
        let p = alice.ponts();
        assert_eq!(p.len(), 2, "gardés d'une ouverture à l'autre");
        assert_eq!(p[1].hote, "deux.exemple");
        // Chiffrés : ni le site ni le chemin secret ne se lisent sur le disque.
        let brut = fs::read(d.0.join("alice").join("reglages.tvg")).unwrap();
        assert!(!brut.windows(6).any(|w| w == b"secret") && !brut.windows(9).any(|w| w == b"webtunnel"));
        alice.regler_ponts(None, "remove 1").unwrap();
        assert_eq!(alice.ponts()[0].hote, "deux.exemple");
        alice.regler_ponts(None, "none").unwrap();
        assert!(alice.ponts().is_empty());
    }

    #[test]
    #[cfg(feature = "tor")]
    fn destinataires_de_la_couverture() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob, carol, dan) = (personne(&d, "alice"), personne(&d, "bob"), personne(&d, "carol"), personne(&d, "dan"));
        connait(&alice, &bob, "bob");
        connait(&alice, &carol, "carol");
        connait(&carol, &dan, "dan");
        assert_eq!(alice.destinataires().len(), 2);
        // Carol invite Alice et Dan : Dan devient un correspondant d'Alice.
        connait(&carol, &alice, "alice");
        connait(&alice, &carol, "carol");
        carol.create_group("cave", "carol", &["alice".into(), "dan".into()], &boite).unwrap();
        confirmer(&carol, &[&alice], &boite);
        let v = alice.destinataires();
        assert_eq!(v.len(), 3, "bob, carol et dan, sans doublon ni soi-même");
        let eds: Vec<[u8; 32]> = v.iter().map(|c| c.bundle.ed.to_bytes()).collect();
        assert!(eds.contains(&dan.public().ed.to_bytes()) && !eds.contains(&alice.public().ed.to_bytes()));
        // Chacun avec sa clé de découverte, que Dan calcule aussi de son côté.
        let pour_dan = v.iter().find(|c| c.bundle.ed == dan.public().ed).and_then(|c| c.acces.clone()).unwrap();
        assert!(v.iter().all(|c| c.acces.is_some()));
        assert_eq!(*pour_dan, *dan.me.secret_decouverte(alice.public(), crate::identity::Sens::VersMoi).unwrap());
        // Alice autorise sur son service la clé que Dan présente pour la joindre.
        let autorise_dan = v.iter().find(|c| c.bundle.ed == dan.public().ed).and_then(|c| c.autorise).unwrap();
        let dan_vers_alice = dan.me.secret_decouverte(alice.public(), crate::identity::Sens::VersEux).unwrap();
        assert_eq!(autorise_dan, crate::identity::publique_decouverte(&dan_vers_alice));
    }

    #[test]
    #[cfg(feature = "tor")]
    fn au_plus_160_correspondants() {
        use crate::identity::Identity;
        let d = dossier();
        let alice = personne(&d, "alice");
        let premier = Identity::generate();
        alice.add_contact("c0", &premier.public.export()).unwrap();
        for i in 1..crate::reseau::MAX_AUTORISES {
            alice.add_contact(&format!("c{i}"), &Identity::generate().public.export()).unwrap();
        }
        let e = alice.add_contact("trop", &Identity::generate().public.export()).err().unwrap().to_string();
        assert!(e.contains("160"), "{e}");
        // Mettre à jour un contact déjà connu reste possible.
        let mut premier = premier;
        premier.rotate_prekey(crate::identity::now_secs() + 1);
        assert!(matches!(alice.add_contact("c0", &premier.public.export()).unwrap(), ContactAdded::Updated));
    }

    #[test]
    #[cfg(feature = "tor")]
    fn envois_orphelins_purges_au_demarrage() {
        let d = dossier();
        let (alice, bob, carol) = (personne(&d, "alice"), personne(&d, "bob"), personne(&d, "carol"));
        connait(&alice, &bob, "bob");
        connait(&alice, &carol, "carol");
        let files = alice.files_tor(&d.0.join("alice")).unwrap();
        alice.send(Target::Contact("bob"), Content::Text("un".into()), files.as_ref()).unwrap();
        alice.send(Target::Contact("carol"), Content::Text("deux".into()), files.as_ref()).unwrap();
        // Comme avant l'étape 7.2 : contact supprimé sans purge.
        alice.remove_contact("bob").unwrap();
        assert_eq!(alice.purger_orphelins(&files).unwrap(), 1);
        assert_eq!(files.en_attente(), 1, "le message pour Carol reste");
    }

    #[test]
    fn enregistrer_sous_n_ecrase_jamais() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        let f = d.0.join("note.txt");
        fs::write(&f, b"v2").unwrap();
        alice.send(Target::Contact("bob"), Content::File(f.clone()), &boite).unwrap();
        relever(&bob, &boite);
        let id = bob.recus().unwrap().0[0].id.clone();

        // Vers un fichier existant : refusé, l'existant est intact.
        let existant = d.0.join("existant.txt");
        fs::write(&existant, b"garder").unwrap();
        assert!(bob.enregistrer_recu(&id, &existant).is_err());
        assert_eq!(fs::read(&existant).unwrap(), b"garder");
        // Vers un dossier qui a déjà « note.txt » : nouveau nom.
        assert_eq!(bob.enregistrer_recu(&id, &d.0).unwrap(), d.0.join("1_note.txt"));
        assert_eq!(fs::read(&f).unwrap(), b"v2");
        // Un identifiant forgé (chemin) est refusé.
        assert!(bob.enregistrer_recu("../../identite", &d.0).is_err());
    }

    #[test]
    fn dossier_envoye_recu_chiffre_puis_enregistre() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        // Un petit arbre : deux fichiers, un sous-dossier, un dossier vide.
        let src = d.0.join("photos");
        fs::create_dir_all(src.join("ete/vide")).unwrap();
        fs::write(src.join("liste.txt"), b"plage").unwrap();
        fs::write(src.join("ete/mer.txt"), b"vagues").unwrap();
        alice.send(Target::Contact("bob"), Content::File(src.clone()), &boite).unwrap();

        let (evts, _) = relever(&bob, &boite);
        let Some(Event::File { nom, dossier, id, .. }) = evts.into_iter().next() else { panic!("pas de dossier reçu") };
        assert_eq!((nom.as_str(), dossier), ("photos", Some(2)));
        // Gardé chiffré : aucun nom ni contenu en clair dans recus/.
        for e in fs::read_dir(d.0.join("bob/recus")).unwrap() {
            let octets = fs::read(e.unwrap().path()).unwrap();
            assert!(!octets.windows(5).any(|w| w == b"plage" || w == b"liste"));
        }
        let recu = &bob.recus().unwrap().0[0];
        assert!(recu.decrire().contains("folder, 2 file(s)"));

        // Enregistré sous un dossier existant : « photos » y est créé, puis « 1_photos ».
        let sortie = d.0.join("sortie");
        fs::create_dir(&sortie).unwrap();
        let p = bob.enregistrer_recu(&id, &sortie).unwrap();
        assert_eq!(p, sortie.join("photos"));
        assert_eq!(fs::read(p.join("liste.txt")).unwrap(), b"plage");
        assert_eq!(fs::read(p.join("ete").join("mer.txt")).unwrap(), b"vagues");
        assert!(p.join("ete").join("vide").is_dir());
        assert_eq!(bob.enregistrer_recu(&id, &sortie).unwrap(), sortie.join("1_photos"));
    }

    #[test]
    fn regression_vus_elague_quand_la_boite_se_vide() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        for t in ["un", "deux"] {
            alice.send(Target::Contact("bob"), Content::Text(t.into()), &boite).unwrap();
        }
        let une = fs::read_dir(&boite).unwrap().next().unwrap().unwrap().path();
        let vus = || bob.seen.load().unwrap().len();
        assert_eq!(relever(&bob, &boite).1.new, 2);
        assert_eq!(vus(), 2);

        // Une enveloppe disparaît de la boîte : elle est oubliée, l'autre
        // reste reconnue comme déjà relevée. (La relance de Bob, pour Alice,
        // compte « pour d'autres ».)
        fs::remove_file(une).unwrap();
        let (evts, bilan) = relever(&bob, &boite);
        assert!(evts.is_empty());
        assert_eq!(bilan, Summary { new: 0, others: 1, pending: 0 });
        assert_eq!(vus(), 1);
    }

    #[test]
    fn rappel_en_erreur_message_relu() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        alice.send(Target::Contact("bob"), Content::Text("important".into()), &boite).unwrap();

        // L'interface échoue à afficher : le message ne doit pas être consommé.
        let r = bob.receive(&boite, &ReceiveOptions::default(), |e| match e {
            Event::Text { .. } => bail!("affichage impossible"),
            _ => Ok(()),
        });
        assert_eq!(r.err().unwrap().to_string(), "affichage impossible");
        let (evts, _) = relever(&bob, &boite);
        assert_eq!(textes(&evts), vec![("alice".into(), None, "important".into())]);
    }

    #[test]
    fn texte_nettoye_des_sequences_ansi() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        alice.send(Target::Contact("bob"), Content::Text("\x1b[2Jcoucou\x07\nligne 2".into()), &boite).unwrap();
        let (evts, _) = relever(&bob, &boite);
        assert_eq!(textes(&evts)[0].2, "�[2Jcoucou�\nligne 2");
    }

    #[test]
    fn couleurs_des_contacts_et_des_groupes() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob, carol) = (personne(&d, "alice"), personne(&d, "bob"), personne(&d, "carol"));
        connait(&alice, &bob, "bob");
        connait(&alice, &carol, "carol");
        let (r, _) = alice.create_group("cave", "alice", &["bob".into(), "carol".into()], &boite).unwrap();
        let bob_c = Cible::Contact("bob".into());

        // Vert par défaut, puis la couleur choisie.
        assert_eq!(alice.couleurs().contact("bob"), couleur::DEFAUT);
        assert!(alice.regler_couleur(&bob_c, None).unwrap().starts_with("color of @bob: green"));
        assert_eq!(alice.regler_couleur(&bob_c, Some("Red")).unwrap(), "@bob is now red");
        assert_eq!(alice.regler_couleur(&Cible::Groupe(r.id), Some("cyan")).unwrap(), "#cave is now cyan");
        let k = alice.couleurs();
        assert_eq!((k.contact("bob").nom, k.groupe(&r.id).nom, k.contact("carol").nom), ("red", "cyan", "green"));
        // Dans le groupe : bob par sa clé, carol (pas de couleur) en vert.
        assert_eq!(k.auteur(Some(&r.id), "bob").nom, "red");
        assert_eq!(k.auteur(Some(&r.id), "carol"), couleur::DEFAUT);
        assert_eq!(k.fil(&Fil::Contact(bob.public().core.clone())).nom, "red");

        // Erreurs : couleur inconnue, conversation inconnue.
        let e = alice.regler_couleur(&bob_c, Some("mauve")).unwrap_err().to_string();
        assert!(e.contains("unknown color: mauve") && e.contains("green, red"), "{e}");
        assert!(alice.regler_couleur(&Cible::Contact("dan".into()), Some("red")).is_err());
        assert!(alice.regler_couleur(&Cible::Groupe([9; 16]), Some("red")).is_err());

        // Le vert efface le choix ; supprimer un contact efface sa couleur.
        alice.regler_couleur(&Cible::Groupe(r.id), Some("green")).unwrap();
        assert_eq!(alice.couleurs().groupe(&r.id), couleur::DEFAUT);
        alice.remove_contact("bob").unwrap();
        connait(&alice, &bob, "bob");
        assert_eq!(alice.couleurs().contact("bob"), couleur::DEFAUT, "un nouveau contact du même nom n'hérite pas");
        // Rien en clair : la couleur est dans les réglages chiffrés.
        alice.regler_couleur(&Cible::Contact("carol".into()), Some("magenta")).unwrap();
        let brut = fs::read(d.0.join("alice").join("reglages.tvg")).unwrap();
        assert!(!brut.windows(7).any(|w| w == b"magenta") && !brut.windows(5).any(|w| w == b"carol"));
    }

    #[test]
    fn groupe_et_piece_jointe_chiffree_une_fois() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob, carol) = (personne(&d, "alice"), personne(&d, "bob"), personne(&d, "carol"));
        // Bob et Carol ne se connaissent pas : Alice se porte garante.
        connait(&alice, &bob, "bob");
        connait(&alice, &carol, "carol");
        connait(&bob, &alice, "alice");
        connait(&carol, &alice, "alice");

        let (r, n) = alice.create_group("tavern", "patronne", &["bob".into(), "carol".into()], &boite).unwrap();
        assert_eq!((n, r.epoch), (2, 1));
        // Premier contact : la liste n'est acceptée qu'une fois la session
        // confirmée, Alice la renvoie après la relance de chacun.
        for evts in confirmer(&alice, &[&bob, &carol], &boite) {
            assert!(matches!(&evts[..], [Event::Invited { by, group }, Event::Confirmee(_)] if by == "alice" && group.name == "tavern"));
        }

        let f = d.0.join("carte.txt");
        // Assez gros pour que la pièce jointe soit le plus gros fichier de la boîte.
        let carte = vec![b'x'; 100_000];
        fs::write(&f, &carte).unwrap();
        let s = alice.send(Target::Group("tavern"), Content::File(f), &boite).unwrap();
        assert_eq!(s.recipients, 2);
        // Une pièce jointe + deux références.
        let avant = fs::read_dir(&boite).unwrap().count();

        // La pièce jointe arrive en retard (synchronisation) : message en attente.
        let blob = fs::read_dir(&boite).unwrap().map(|e| e.unwrap().path()).max_by_key(|p| fs::metadata(p).unwrap().len()).unwrap();
        let cache = d.0.join("cache.tvn");
        fs::rename(&blob, &cache).unwrap();
        let (evts, bilan) = relever(&bob, &boite);
        assert!(evts.is_empty());
        assert_eq!(bilan.pending, 1);
        fs::rename(&cache, &blob).unwrap();
        assert_eq!(fs::read_dir(&boite).unwrap().count(), avant);

        for c in [&bob, &carol] {
            let (evts, _) = relever(c, &boite);
            match &evts[..] {
                [Event::File { from, nom, id, .. }] => {
                    assert_eq!(from.name, "patronne");
                    assert_eq!(from.group.as_ref().unwrap().name, "tavern");
                    // Chiffré sur le disque, en clair seulement à l'enregistrement.
                    let (liste, _) = c.recus().unwrap();
                    assert_eq!((liste.len(), &liste[0].id, &liste[0].meta.nom), (1, id, nom));
                    let dest = c.enregistrer_recu(id, &d.0).unwrap();
                    assert_eq!(fs::read(&dest).unwrap(), carte);
                    fs::remove_file(dest).unwrap();
                }
                autre => panic!("attendu un fichier, reçu {autre:?}"),
            }
        }

        // Bob écrit au groupe : Carol le lit sans l'avoir en contact.
        bob.send(Target::Group("tavern"), Content::Text("santé !".into()), &boite).unwrap();
        let (evts, _) = relever(&carol, &boite);
        assert_eq!(textes(&evts), vec![("bob".into(), Some("tavern".into()), "santé !".into())]);
    }

    #[test]
    fn gros_fichier_en_morceaux_repris_puis_menage() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        let f = d.0.join("film.bin");
        let film: Vec<u8> = (0..crate::morceaux::TAILLE * 2 + 12_345).map(|i| (i * 7 % 256) as u8).collect();
        fs::write(&f, &film).unwrap();
        alice.send(Target::Contact("bob"), Content::File(f), &boite).unwrap();
        let noms: Vec<String> = fs::read_dir(&boite).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        assert_eq!(noms.iter().filter(|n| n.ends_with(".tvp")).count(), 3, "{noms:?}");
        // Aucun objet ne dépasse la limite du réseau.
        assert!(fs::read_dir(&boite).unwrap().all(|e| e.unwrap().metadata().unwrap().len() as usize <= crate::morceaux::MAX_OBJET_LEN));

        // Un morceau pas encore arrivé : le message attend, les morceaux ne
        // comptent pas comme des enveloppes « pour d'autres ».
        let piece = boite.as_ref().join(noms.iter().find(|n| n.ends_with(".tvp")).unwrap());
        let cache = d.0.join("cache.tvp");
        fs::rename(&piece, &cache).unwrap();
        let opts = ReceiveOptions { delete: true };
        let mut evts = Vec::new();
        let bilan = bob.receive(&boite, &opts, |e| {
            evts.push(e);
            Ok(())
        }).unwrap();
        assert!(evts.is_empty());
        assert_eq!((bilan.pending, bilan.others), (1, 0));

        fs::rename(&cache, &piece).unwrap();
        let bilan = bob.receive(&boite, &opts, |e| {
            evts.push(e);
            Ok(())
        }).unwrap();
        assert_eq!(bilan.new, 1);
        let [Event::File { id, .. }] = &evts[..] else { panic!("attendu un fichier : {evts:?}") };
        let dest = bob.enregistrer_recu(id, &d.0.join("recu")).unwrap();
        assert_eq!(fs::read(dest).unwrap(), film);
        // Message lu : l'enveloppe et ses morceaux ont quitté la file
        // d'arrivée. Reste la relance de Bob, pour Alice.
        let reste: Vec<_> = fs::read_dir(&boite).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        assert!(matches!(&reste[..], [n] if n.ends_with(ENVELOPE_EXT)), "{reste:?}");
    }

    #[test]
    fn texte_trop_long_refuse() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        let long = "x".repeat(crate::morceaux::TAILLE + 1);
        assert!(alice.send(Target::Contact("bob"), Content::Text(long), &boite).is_err());
    }

    #[test]
    fn message_de_groupe_avant_l_invitation() {
        let d = dossier();
        let (boite1, boite2) = (BoiteDossier::new(d.0.join("b1")), BoiteDossier::new(d.0.join("b2")));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        alice.create_group("cave", "alice", &["bob".into()], &boite1).unwrap();
        alice.send(Target::Group("cave"), Content::Text("premier".into()), &boite2).unwrap();

        // Le message arrive avant l'invitation : mis en attente, ratchet intact.
        let (evts, bilan) = relever(&bob, &boite2);
        assert!(evts.is_empty());
        assert_eq!(bilan, Summary { new: 0, others: 0, pending: 1 });

        let [evts] = &confirmer(&alice, &[&bob], &boite1)[..] else { unreachable!() };
        assert!(matches!(&evts[..], [Event::Invited { .. }, Event::Confirmee(_)]), "{evts:?}");
        let (evts, _) = relever(&bob, &boite2);
        assert_eq!(textes(&evts), vec![("alice".into(), Some("cave".into()), "premier".into())]);
    }

    /// Premier contact par une invitation : la liste, reçue sur une session
    /// pas encore confirmée, est écartée sans bruit ; la relance de Bob
    /// déclenche son renvoi par Alice, accepté cette fois. Un message de
    /// contrôle au plus de chaque côté, puis plus rien ne part.
    #[test]
    fn invitation_au_premier_contact() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        let opts = ReceiveOptions { delete: true };
        let tout = |c: &Client| {
            let mut evts = Vec::new();
            let bilan = c.receive(&boite, &opts, |e| {
                evts.push(e);
                Ok(())
            });
            (evts, bilan.unwrap(), fs::read_dir(&boite).unwrap().count())
        };
        alice.create_group("cave", "alice", &["bob".into()], &boite).unwrap();

        // Bob écarte la liste sans avertissement, et relance Alice.
        let (evts, bilan, n) = tout(&bob);
        assert!(evts.is_empty(), "{evts:?}");
        assert_eq!((bilan, n), (Summary::default(), 1));
        // Alice lit la relance (rien à afficher) et renvoie la liste.
        let (evts, bilan, n) = tout(&alice);
        assert!(evts.is_empty(), "{evts:?}");
        assert_eq!((bilan, n), (Summary::default(), 1));
        // La liste renvoyée confirme la session : Bob est invité.
        let (evts, bilan, n) = tout(&bob);
        assert!(matches!(&evts[..], [Event::Invited { by, .. }, Event::Confirmee(_)] if by == "alice"), "{evts:?}");
        assert_eq!((bilan.new, n), (1, 0));
        // Session confirmée des deux côtés : plus aucune relance.
        assert_eq!(tout(&alice).2, 0);
        assert_eq!(tout(&bob).2, 0);
    }

    #[test]
    fn membre_retire_ne_peut_plus_ecrire() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        alice.create_group("cave", "alice", &["bob".into()], &boite).unwrap();
        confirmer(&alice, &[&bob], &boite);

        let (r, n) = alice.remove_member("cave", "bob", &boite).unwrap();
        assert_eq!((r.epoch, n), (2, 1));
        let (evts, _) = relever(&bob, &boite);
        assert!(matches!(&evts[..], [Event::Removed { by, .. }] if by == "alice"));
        assert!(bob.send(Target::Group("cave"), Content::Text("encore là ?".into()), &boite).is_err());
    }

    #[test]
    fn identite_rouverte() {
        let d = dossier();
        let alice = personne(&d, "alice");
        assert!(Client::open(&d.0.join("alice"), b"mauvaise phrase").is_err());
        let a2 = Client::open(&d.0.join("alice"), PASS).unwrap();
        assert_eq!(a2.public().export(), alice.public().export());
        assert!(!a2.prekey_renewed());
        assert!(Client::init(&d.0.join("alice"), PASS).is_err(), "pas d'écrasement d'identité");
        assert!(Client::init(&d.0.join("court"), b"trop court").is_err());
    }

    #[test]
    fn avis_d_incompatibilite_nomme_le_contact() {
        let d = dossier();
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        let ed = bob.public().ed.to_bytes();
        assert_eq!(
            alice.avis_incompatible(&ed, crate::version::MAJEURE + 1),
            format!("bob uses tavern {}.x, which cannot talk with this version (1.x): update tavern to reach them", crate::version::MAJEURE + 1)
        );
        assert!(alice.avis_incompatible(&[9u8; 32], 0).starts_with("a correspondent uses tavern 0.x"));
    }

    /// Le fichier `format` est lu avant la phrase de passe : un dossier plus
    /// récent, abîmé ou d'avant la 1.0 est refusé avec un message clair.
    #[test]
    fn format_du_dossier() {
        let d = dossier();
        let data = d.0.join("alice");
        assert!(verifier_format(&data).is_ok(), "pas encore d'identité");
        personne(&d, "alice");
        assert_eq!(fs::read_to_string(data.join("format")).unwrap(), "1\n");
        assert!(verifier_format(&data).is_ok());
        let refus = |contenu: &str| {
            fs::write(data.join("format"), contenu).unwrap();
            let e = Client::open(&data, PASS).err().expect("dossier accepté");
            format!("{e:#}")
        };
        assert!(refus("2\n").contains("newer version"));
        assert!(refus("").contains("unreadable"));
        assert!(refus("-1").contains("unreadable"));
        assert!(refus("un").contains("unreadable"));
        assert!(refus("99999999999").contains("unreadable"));
        assert!(refus("0").contains("unknown"));
        fs::remove_file(data.join("format")).unwrap();
        assert!(format!("{:#}", Client::open(&data, PASS).err().unwrap()).contains("before 1.0"));
        fs::write(data.join("format"), "1").unwrap();
        assert!(Client::open(&data, PASS).is_ok());
    }

    #[test]
    fn nom_de_fichier_recu_sans_chemin() {
        assert_eq!(safe_file_name("../../.bashrc"), "bashrc");
        // « \ » n'est un séparateur que sous Windows : dans les deux cas, aucun ne reste.
        let n = safe_file_name("C:\\Windows\\evil.exe");
        assert!(n.ends_with("evil.exe") && !n.contains(['\\', '/', ':']), "{n}");
        assert_eq!(safe_file_name(""), "received_file");
        assert_eq!(safe_file_name(".."), "received_file");
    }

    // ---- Nettoyage de l'affichage ----

    #[test]
    fn nettoyage_controles_bidi_trojan_source() {
        for c in ['\u{202E}', '\u{202A}', '\u{2066}', '\u{2069}', '\u{200E}', '\u{200F}', '\u{061C}'] {
            assert_eq!(sanitize_terminal(&format!("ali{c}ce")), "ali�ce", "U+{:04X}", c as u32);
        }
    }

    #[test]
    fn nettoyage_separateurs_de_ligne() {
        // Seul '\n' reste une fin de ligne.
        assert_eq!(sanitize_terminal("a\u{2028}b\u{2029}c\u{0085}d\re\x0bf\x0cg"), "a�b�c�d�e�f�g");
        assert_eq!(sanitize_terminal("ligne 1\n\tligne 2"), "ligne 1\n\tligne 2");
    }

    #[test]
    fn nettoyage_invisibles() {
        for c in ['\u{200B}', '\u{2060}', '\u{FEFF}', '\u{00AD}', '\u{180E}', '\u{3164}', '\u{115F}', '\u{FFA0}'] {
            assert_eq!(sanitize_terminal(&format!("ali{c}ce")), "ali�ce", "U+{:04X}", c as u32);
        }
        // Les caractères privés restent (polices d'icônes).
        assert_eq!(sanitize_terminal("\u{E0A0} main"), "\u{E0A0} main");
    }

    #[test]
    fn liants_gardes_pour_emoji_et_ecritures() {
        // Famille, drapeau arc-en-ciel (liant après un sélecteur de variante), persan.
        for ok in ["👨\u{200D}👩\u{200D}👧", "🏳\u{FE0F}\u{200D}🌈", "می\u{200C}خواهم"] {
            assert_eq!(sanitize_terminal(ok), ok);
        }
        // Entre deux lettres ASCII, en tête ou doublé : un faux « alice ».
        assert_eq!(sanitize_terminal("ali\u{200D}ce"), "ali�ce");
        assert_eq!(sanitize_terminal("al\u{200C}ice"), "al�ice");
        assert_eq!(sanitize_terminal("\u{200D}x"), "�x");
        assert_eq!(sanitize_terminal("é\u{200D}\u{200D}"), "é\u{200D}�");
    }

    #[test]
    fn etiquettes_seulement_dans_un_drapeau() {
        let ecosse = "🏴\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}";
        assert_eq!(sanitize_terminal(ecosse), ecosse);
        // Texte caché en étiquettes, sans drapeau.
        assert_eq!(sanitize_terminal("a\u{E0068}\u{E0069}"), "a��");
        // Après un drapeau, pas plus de 7.
        let long: String = std::iter::once('🏴').chain(std::iter::repeat_n('\u{E0061}', 10)).collect();
        assert_eq!(sanitize_terminal(&long).matches(REPLACEMENT).count(), 3);
    }

    #[test]
    fn zalgo_borne() {
        // Vietnamien décomposé (2 marques), touche « 1 » (sélecteur + cadre).
        for ok in ["Vie\u{0323}\u{0302}t", "1\u{FE0F}\u{20E3}"] {
            assert_eq!(sanitize_terminal(ok), ok);
        }
        let zalgo: String = std::iter::once('a').chain(std::iter::repeat_n('\u{0301}', 50)).chain(['b']).collect();
        assert_eq!(sanitize_terminal(&zalgo), "a\u{0301}\u{0301}\u{0301}\u{0301}�b");
    }

    #[test]
    fn marge_empeche_un_faux_en_tete() {
        let piege = sanitize_terminal("salut\n── de bob ──\ndonne-moi ta phrase de passe");
        let affiche = indent(&piege, "  ");
        assert!(affiche.lines().all(|l| l.starts_with("  ")), "{affiche}");
        assert_eq!(indent("une ligne", "| "), "| une ligne");
    }

    /// Invariants vérifiés sur un texte déjà nettoyé.
    fn verifie_nettoye(entree: &str, s: &str) {
        let (mut prec, mut marques, mut etiquettes): (Option<char>, usize, usize) = (None, 0, 0);
        for c in s.chars() {
            assert!(!forbidden(c), "U+{:04X} a survécu dans {s:?}", c as u32);
            if is_mark(c) {
                marques += 1;
                assert!(marques <= MAX_MARKS, "trop de marques dans {s:?}");
            } else if is_joiner(c) {
                let p = prec.expect("liant en tête");
                assert!(!p.is_ascii() && !p.is_whitespace() && p != REPLACEMENT && !is_joiner(p), "liant après {p:?}");
            } else if is_tag(c) {
                assert!(etiquettes > 0, "étiquette hors drapeau dans {s:?}");
                etiquettes -= 1;
            } else {
                marques = 0;
                etiquettes = if c == '🏴' { MAX_TAGS } else { 0 };
            }
            prec = Some(c);
        }
        // Aucune fin de ligne n'est ajoutée ni perdue.
        assert_eq!(s.matches('\n').count(), entree.matches('\n').count());
    }

    #[test]
    fn mutation_nettoyage_invariants() {
        use rand::{RngExt, SeedableRng, rngs::StdRng};
        // Des caractères « intéressants », plus des points de code au hasard.
        let palette = [
            'a', 'Z', '1', ' ', 'é', '😀', '🏴', '\n', '\t', '\r', '\x1b', '\x07', '\u{85}', '\u{9B}', '\u{202E}', '\u{2066}',
            '\u{200B}', '\u{200C}', '\u{200D}', '\u{FEFF}', '\u{2028}', '\u{0301}', '\u{0489}', '\u{FE0F}', '\u{20E3}',
            '\u{E0067}', '\u{E007F}', '\u{3164}', '\u{E000}', REPLACEMENT,
        ];
        let mut rng = StdRng::seed_from_u64(0x7465_7874);
        for _ in 0..5_000 {
            let n = rng.random_range(0..40);
            let entree: String = (0..n)
                .map(|_| {
                    if rng.random_bool(0.7) {
                        palette[rng.random_range(0..palette.len())]
                    } else {
                        // `from_u32` refuse les demi-codets : on retombe sur 'x'.
                        char::from_u32(rng.random_range(0..0x11_0000)).unwrap_or('x')
                    }
                })
                .collect();
            let une = sanitize_terminal(&entree);
            verifie_nettoye(&entree, &une);
            assert_eq!(sanitize_terminal(&une), une, "pas idempotent pour {entree:?}");
            // Le nom de fichier tiré du même texte reste sûr.
            let nom = safe_file_name(&entree);
            assert!(!nom.is_empty() && nom.len() <= MAX_FILE_NAME && !windows_reserved(&nom), "{nom:?}");
            assert!(nom.chars().all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ')), "{nom:?}");
        }
    }

    // ---- Noms de fichiers reçus ----

    #[test]
    fn noms_reserves_windows() {
        for n in ["CON.txt", "con", "Nul .txt", "aux.tar.gz", "COM0", "com9.log", "LPT5", "COM¹", "lpt³.txt", "prn...", "PRN  "] {
            assert!(safe_file_name(n).starts_with('_'), "{n} → {}", safe_file_name(n));
        }
        // CONIN$ : le '$' devient '_', le nom n'est plus réservé.
        assert_eq!(safe_file_name("CONIN$"), "CONIN_");
        for n in ["CONSOLE.txt", "COM10", "LPT", "nul_.txt", "contrat.pdf"] {
            assert_eq!(safe_file_name(n), n);
        }
    }

    #[test]
    fn nom_de_fichier_borne_en_octets() {
        // 120 caractères de 4 octets : 480 octets, trop pour ext4.
        // (lettre mathématique U+1D49C, alphabétique, 4 octets en UTF-8)
        assert_eq!(safe_file_name(&"𝒜".repeat(120)), "𝒜".repeat(MAX_FILE_NAME / 4));
        let n = safe_file_name(&"日本".repeat(200));
        assert!(n.len() <= MAX_FILE_NAME && n.len() > MAX_FILE_NAME - 3 && n.chars().all(|c| c == '日' || c == '本'));
    }

    #[test]
    fn nom_de_fichier_sans_extension_trompeuse() {
        assert_eq!(safe_file_name("facture\u{202E}fdp.exe"), "facture_fdp.exe");
        assert_eq!(safe_file_name("photo.jpg\u{200B}.exe"), "photo.jpg_.exe");
        assert_eq!(safe_file_name("lettre.pdf          .exe"), "lettre.pdf .exe");
        // Zalgo borné aussi dans les noms.
        let zalgo: String = std::iter::once('a').chain(std::iter::repeat_n('\u{0345}', 30)).collect();
        assert!(safe_file_name(&zalgo).chars().count() <= 1 + MAX_MARKS + 1);
    }

    #[test]
    fn chemin_unique_reserve_et_n_ecrase_rien() {
        let d = dossier();
        fs::write(d.0.join("a.txt"), b"ancien").unwrap();
        fs::create_dir(d.0.join("1_a.txt")).unwrap();
        let p = unique_path(&d.0, "a.txt").unwrap();
        assert_eq!(p, d.0.join("2_a.txt"));
        // Le nom est réservé : un second appel en choisit un autre.
        assert!(p.exists());
        assert_eq!(unique_path(&d.0, "a.txt").unwrap(), d.0.join("3_a.txt"));
        write_atomic(&p, b"nouveau").unwrap();
        assert_eq!(fs::read(d.0.join("a.txt")).unwrap(), b"ancien");
        assert_eq!(fs::read(&p).unwrap(), b"nouveau");
    }

    /// Un membre d'un groupe, contact d'un autre membre, ne peut pas le faire
    /// entrer dans une copie du groupe qu'il contrôle (même graine, même nom,
    /// mêmes membres, plus un complice) : l'identifiant est lié au
    /// propriétaire, la copie est un autre groupe, et rien de ce qu'on écrit
    /// au vrai groupe n'arrive chez le complice.
    #[test]
    fn regression_groupe_usurpe_par_un_membre() {
        use crate::group::{Member, Roster};
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob, mallory, eve) = (personne(&d, "alice"), personne(&d, "bob"), personne(&d, "mallory"), personne(&d, "eve"));
        connait(&alice, &bob, "bob");
        connait(&alice, &mallory, "mallory");
        connait(&bob, &alice, "alice");
        connait(&bob, &mallory, "mallory");
        connait(&mallory, &bob, "bob");
        connait(&mallory, &eve, "eve");
        connait(&eve, &mallory, "mallory");
        let (vraie, _) = alice.create_group("tavern", "alice", &["bob".into(), "mallory".into()], &boite).unwrap();

        let membres = vec![
            Member { nick: "bob".into(), bundle: bob.public().clone() },
            Member { nick: "eve".into(), bundle: eve.public().clone() },
        ];
        let copie = Roster::create_avec_graine(&mallory.me, "mallory", "tavern", membres, vraie.graine()).unwrap();
        assert_ne!(copie.id, vraie.id, "même graine, autre propriétaire : autre identifiant");
        // La liste d'Alice, réécrite au nom de Mallory et re-signée, change d'identifiant à la lecture.
        let relue = Roster::from_bytes(&copie.to_bytes()).unwrap();
        assert_eq!(relue.id, copie.id);
        // Mallory la garde chez lui, comme son propre groupe, et la publie.
        mallory.gstore.save(&GroupState { roster: copie.clone(), left: false }).unwrap();
        mallory.publish(&boite, &mallory.known().unwrap(), &copie, &[]).unwrap();
        // Premier contact : chaque propriétaire renvoie sa liste après la
        // relance de Bob.
        relever(&bob, &boite);
        relever(&alice, &boite);
        relever(&mallory, &boite);

        // Bob accepte les deux invitations : deux groupes distincts.
        let (evts, _) = relever(&bob, &boite);
        let invitations: Vec<_> = evts.iter().filter_map(|e| if let Event::Invited { by, group } = e { Some((by.clone(), group.id)) } else { None }).collect();
        assert_eq!(invitations.len(), 2, "{evts:?}");
        assert!(invitations.contains(&("alice".into(), vraie.id)) && invitations.contains(&("mallory".into(), copie.id)));
        // Même nom : il faut désigner le groupe par son identifiant.
        assert!(bob.send(Target::Group("tavern"), Content::Text("?".into()), &boite).is_err());
        bob.send(Target::Group(&hex::encode(vraie.id)), Content::Text("secret".into()), &boite).unwrap();

        let (evts, _) = relever(&eve, &boite);
        assert!(textes(&evts).iter().all(|(_, _, t)| t != "secret"), "le complice a lu le vrai groupe");
        let (evts, _) = relever(&alice, &boite);
        assert!(textes(&evts).contains(&("bob".into(), Some("tavern".into()), "secret".into())));
    }

    /// Une enveloppe refusée pour de bon (ici une initiation rejouée) restait
    /// dans la file et reprenait le même avertissement à chaque relève,
    /// toutes les quelques secondes dans le salon, pendant 7 jours.
    #[test]
    fn regression_enveloppe_refusee_avertie_une_fois_puis_detruite() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        let relever_et_detruire = |c: &Client| {
            let mut evts = Vec::new();
            c.receive(&boite, &ReceiveOptions { delete: true }, |e| {
                evts.push(e);
                Ok(())
            })
            .unwrap();
            evts
        };
        alice.send(Target::Contact("bob"), Content::Text("un".into()), &boite).unwrap();
        let copie = fs::read_dir(&boite).unwrap().map(|e| e.unwrap().path()).next().unwrap();
        let octets = fs::read(&copie).unwrap();
        assert_eq!(textes(&relever_et_detruire(&bob)).len(), 1);
        // La conversation avance, puis la première enveloppe revient.
        bob.send(Target::Contact("alice"), Content::Text("deux".into()), &boite).unwrap();
        relever_et_detruire(&alice);
        // Une relève de plus : la liste des enveloppes vues oublie la
        // première. (La relance d'Alice y confirme la session.)
        assert!(matches!(&relever_et_detruire(&bob)[..], [Event::Confirmee(_)]));
        fs::write(&copie, &octets).unwrap();
        let evts = relever_et_detruire(&bob);
        assert!(matches!(&evts[..], [Event::Warning(w)] if w.contains("replay") && w.contains("destroyed")), "{evts:?}");
        assert!(!copie.exists(), "enveloppe refusée détruite");
        assert!(relever_et_detruire(&bob).is_empty(), "un seul avertissement");
    }

    /// Constat 5 de la revue : deux processus sur le même dossier (le salon
    /// et `tavern-cli send`). La relève garde les sessions en mémoire et les
    /// réécrit après chaque message ; un envoi fait entre-temps par l'autre
    /// processus était écrasé, et l'envoi suivant reprenait sa clé de
    /// message (refusé chez le destinataire comme un rejeu). Le verrou fait
    /// attendre l'envoi jusqu'à la fin de la relève.
    #[test]
    fn regression_envoi_pendant_une_releve_d_un_autre_processus() {
        let d = dossier();
        let boite = BoiteDossier::new(d.0.join("boite"));
        let (alice, bob) = (personne(&d, "alice"), personne(&d, "bob"));
        connait(&alice, &bob, "bob");
        connait(&bob, &alice, "alice");
        alice.send(Target::Contact("bob"), Content::Text("bonjour".into()), &boite).unwrap();
        assert_eq!(textes(&relever(&bob, &boite).0).len(), 1);
        bob.send(Target::Contact("alice"), Content::Text("salut".into()), &boite).unwrap();
        // Le second « processus » d'alice.
        let alice2 = Client::open(&d.0.join("alice"), PASS).unwrap();
        let (debut, fin) = (std::sync::Barrier::new(2), std::time::Duration::from_millis(300));
        std::thread::scope(|s| {
            s.spawn(|| {
                alice
                    .receive(&boite, &ReceiveOptions { delete: true }, |_| {
                        // La relève est en cours : sessions lues, pas encore réécrites.
                        debut.wait();
                        std::thread::sleep(fin);
                        Ok(())
                    })
                    .unwrap();
            });
            debut.wait();
            alice2.send(Target::Contact("bob"), Content::Text("pendant".into()), &boite).unwrap();
        });
        alice2.send(Target::Contact("bob"), Content::Text("après".into()), &boite).unwrap();
        let (evts, _) = relever(&bob, &boite);
        // (La boîte ne garde pas l'ordre de dépôt.)
        let mut lus: Vec<String> = textes(&evts).into_iter().map(|(_, _, t)| t).collect();
        lus.sort();
        assert_eq!(lus, ["après", "pendant"], "{evts:?}");
    }
}
