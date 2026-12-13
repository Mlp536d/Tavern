//! taverne : messagerie asynchrone de labo, sans serveur.
//!
//! La "boîte aux lettres" est un simple dossier : clé USB, partage réseau,
//! dossier synchronisé... Chacun y dépose des enveloppes chiffrées et relève
//! celles qu'il peut ouvrir.

mod salon;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use std::fs;
use std::path::{Path, PathBuf};
use taverne::transport::{BoiteDossier, Transport};
use taverne::effacement::{CONFIRMATION, effacer_tout};
use taverne::client::{self, Client, Content, ContactAdded, Event, ReceiveOptions, Target, sanitize_terminal};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "taverne", version, about = "Messagerie asynchrone chiffrée (X25519 + ML-KEM-768, Double Ratchet), sans serveur")]
struct Cli {
    /// Dossier des données (par défaut : "taverne-data" à côté de l'exécutable)
    #[arg(long, global = true, env = "TAVERNE_DATA")]
    data: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Crée ton identité (clés) protégée par une phrase de passe
    Init,
    /// Affiche ton empreinte et ta clé publique à donner à tes contacts
    Moi,
    /// Gère tes contacts
    Contact {
        #[command(subcommand)]
        cmd: ContactCmd,
    },
    /// Gère tes groupes (seul le propriétaire d'un groupe en change les membres)
    Groupe {
        #[command(subcommand)]
        cmd: GroupeCmd,
    },
    /// Envoie un message chiffré : par Tor, ou dans une boîte aux lettres (un dossier) avec --boite
    Envoyer {
        /// Nom du contact
        #[arg(long, conflicts_with = "groupe", required_unless_present = "groupe")]
        a: Option<String>,
        /// Nom (ou début de l'identifiant) du groupe
        #[arg(long)]
        groupe: Option<String>,
        /// Dossier boîte aux lettres (sans : par Tor)
        #[arg(long)]
        boite: Option<PathBuf>,
        /// Texte à envoyer
        #[arg(long, conflicts_with = "fichier", required_unless_present = "fichier")]
        texte: Option<String>,
        /// Fichier à envoyer
        #[arg(long)]
        fichier: Option<PathBuf>,
    },
    /// Lit les messages arrivés par Tor (pendant « taverne en-ligne »), ou ceux d'une boîte aux lettres avec --boite
    Relever {
        #[arg(long)]
        boite: Option<PathBuf>,
        /// Supprime de la boîte les enveloppes ouvertes avec succès
        #[arg(long)]
        supprimer: bool,
    },
    /// Fichiers reçus : ils restent chiffrés, on en sort une copie en clair sur demande
    Recus {
        #[command(subcommand)]
        cmd: RecusCmd,
    },
    /// Effacement d'urgence : détruit identité, contacts, sessions, groupes et fichiers reçus
    Effacer {
        /// Boîte aux lettres à épargner si elle est dans le dossier de données
        #[arg(long)]
        boite: Option<PathBuf>,
    },
    /// Teste le réseau Tor (intégré) : connexion, publication de ton service onion, joignabilité
    #[cfg(feature = "tor")]
    Reseau,
    /// Reste en ligne par Tor : livre ce qui attend, affiche ce qui arrive (Ctrl+C pour quitter)
    #[cfg(feature = "tor")]
    EnLigne,
    /// Ouvre le salon : interface terminal façon IRC, relève toutes les 5 secondes
    Salon {
        /// Dossier boîte aux lettres
        #[arg(long)]
        boite: PathBuf,
    },
}

#[derive(Subcommand)]
enum GroupeCmd {
    /// Crée un groupe dont tu es propriétaire et invite des contacts
    Creer {
        nom: String,
        /// Contacts à inviter, séparés par des virgules (leur nom de contact devient leur surnom)
        #[arg(long, value_delimiter = ',')]
        membres: Vec<String>,
        /// Ton surnom dans le groupe
        #[arg(long)]
        surnom: String,
        #[arg(long)]
        boite: Option<PathBuf>,
    },
    /// Ajoute un contact à un groupe dont tu es propriétaire
    Ajouter {
        groupe: String,
        contact: String,
        /// Surnom dans le groupe (par défaut : le nom du contact)
        #[arg(long)]
        surnom: Option<String>,
        #[arg(long)]
        boite: Option<PathBuf>,
    },
    /// Retire un membre (par son surnom) d'un groupe dont tu es propriétaire
    Retirer {
        groupe: String,
        membre: String,
        #[arg(long)]
        boite: Option<PathBuf>,
    },
    /// Quitte un groupe : ses messages seront ignorés
    Quitter { groupe: String },
    /// Liste tes groupes et leurs membres
    Liste,
}

#[derive(Subcommand)]
enum RecusCmd {
    /// Liste les fichiers reçus, numérotés
    Liste,
    /// Copie EN CLAIR le fichier reçu n° vers un dossier existant ou un nouveau fichier
    Enregistrer { numero: usize, chemin: PathBuf },
}

#[derive(Subcommand)]
enum ContactCmd {
    /// Ajoute un contact à partir de sa clé publique (texte "taverne2:..." ou fichier)
    Ajouter { nom: String, cle: String },
    /// Liste les contacts et leurs empreintes
    Liste,
    /// Supprime un contact
    Supprimer { nom: String },
}


fn main() {
    if let Err(e) = run() {
        eprintln!("erreur : {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let data = client::data_dir(cli.data)?;
    match cli.cmd {
        Cmd::Init => init(&data),
        Cmd::Moi => moi(&data),
        Cmd::Contact { cmd } => contact_cmd(&data, cmd),
        Cmd::Groupe { cmd } => group_cmd(&data, cmd),
        Cmd::Envoyer { a, groupe, boite, texte, fichier } => {
            let content = match (texte, fichier) {
                (Some(t), _) => Content::Text(t),
                (None, Some(f)) => Content::File(f),
                _ => bail!("indique --texte ou --fichier"),
            };
            let to = match (&a, &groupe) {
                (Some(a), _) => Target::Contact(a),
                (None, Some(g)) => Target::Group(g),
                _ => bail!("indique --a ou --groupe"),
            };
            let c = open(&data)?;
            let v = voie(&c, &data, boite)?;
            let s = c.send(to, content, v.transport())?;
            match s.group {
                None => println!("Déposé pour {} ({} octets).", a.unwrap_or_default(), s.bytes),
                Some(g) => println!("Déposé pour {} membre(s) de « {g} » ({} octets).", s.recipients, s.bytes),
            }
            livrer(&c, &data, &v)
        }
        Cmd::Relever { boite, supprimer } => {
            let c = open(&data)?;
            let v = voie(&c, &data, boite)?;
            // Par Tor, ce qui est lu quitte toujours la file d'arrivée.
            let supprimer = supprimer || !matches!(v, Voie::Boite(_));
            receive(&c, v.transport(), supprimer)
        }
        #[cfg(feature = "tor")]
        Cmd::EnLigne => en_ligne(&data),
        Cmd::Recus { cmd } => recus_cmd(&data, cmd),
        #[cfg(feature = "tor")]
        Cmd::Reseau => {
            let c = open(&data)?;
            println!("Connexion au réseau Tor (la première fois, l'annuaire est téléchargé)...");
            let r = c.tester_reseau(&data, |etat| println!("  {etat}"))?;
            println!("Adresse onion : {}", r.adresse);
            println!("Tor rejoint en {:.1} s, service publié en {:.1} s, joignable en {:.1} s.",
                r.amorcage.as_secs_f64(), r.publication.as_secs_f64(), r.aller_retour.as_secs_f64());
            Ok(())
        }
        Cmd::Salon { boite } => {
            // La phrase de passe est demandée AVANT d'entrer dans l'écran du salon.
            let client = open(&data)?;
            let effacer = salon::lancer(salon::Salon { client: &client, boite: &boite })?;
            drop(client);
            if effacer { effacement(&data, Some(&boite)) } else { Ok(()) }
        }
        Cmd::Effacer { boite } => {
            println!("EFFACEMENT D'URGENCE de {}", data.display());
            println!("Identité, contacts, sessions, groupes et fichiers reçus seront détruits. C'est irréversible.");
            println!("Tape {CONFIRMATION} pour confirmer :");
            let mut ligne = String::new();
            std::io::stdin().read_line(&mut ligne)?;
            if ligne.trim() != CONFIRMATION {
                println!("Annulé.");
                return Ok(());
            }
            effacement(&data, boite.as_deref())
        }
    }
}

/// Détruit le dossier de données et affiche le bilan.
fn effacement(data: &Path, boite: Option<&Path>) -> Result<()> {
    let b = effacer_tout(data, boite);
    println!("{} fichier(s) réécrit(s) puis supprimé(s).", b.fichiers);
    if let Some(p) = &b.boite_epargnee {
        println!("Boîte épargnée : {}", sanitize_terminal(&p.display().to_string()));
    }
    for e in &b.erreurs {
        eprintln!("  non détruit : {}", sanitize_terminal(e));
    }
    if !b.identite_detruite {
        bail!("identite.key n'a pas pu être détruit : supprime-le à la main, puis le reste");
    }
    if !b.erreurs.is_empty() {
        bail!("effacement incomplet ({} élément(s) restant(s)), mais l'identité est détruite", b.erreurs.len());
    }
    println!("Effacement terminé.");
    Ok(())
}

fn passphrase(confirm: bool) -> Result<Zeroizing<String>> {
    // Pour les tests automatisés uniquement : une variable d'environnement
    // peut être lue par d'autres processus, à éviter en usage réel.
    if let Ok(p) = std::env::var("TAVERNE_PASSPHRASE") {
        return Ok(Zeroizing::new(p));
    }
    let p = Zeroizing::new(rpassword::prompt_password("Phrase de passe : ")?);
    if confirm {
        let p2 = Zeroizing::new(rpassword::prompt_password("Confirmation : ")?);
        if *p != *p2 {
            bail!("les deux saisies diffèrent");
        }
    }
    Ok(p)
}

/// Ouvre l'identité après avoir demandé la phrase de passe.
fn open(data: &Path) -> Result<Client> {
    let c = Client::open(data, passphrase(false)?.as_bytes())?;
    if c.prekey_renewed() {
        println!("Nouvelle prekey : redonne identite.pub aux contacts qui ne t'ont encore jamais écrit (même empreinte).");
    }
    Ok(c)
}

fn init(data: &Path) -> Result<()> {
    if data.join("identite.key").exists() {
        bail!("une identité existe déjà dans {}", data.display());
    }
    let c = Client::init(data, passphrase(true)?.as_bytes())?;
    println!("Identité créée dans {}", data.display());
    println!("Empreinte : {}", c.public().fingerprint());
    println!("Donne le fichier identite.pub à tes contacts, et vérifiez l'empreinte de vive voix.");
    Ok(())
}

fn moi(data: &Path) -> Result<()> {
    let p = client::public_bundle(data)?;
    println!("Empreinte : {}", p.fingerprint());
    #[cfg(feature = "tor")]
    println!("Adresse onion : {}", taverne::tor::adresse_onion(&p.ed)?);
    println!("Clé publique (fichier {}) :", data.join("identite.pub").display());
    println!("{}", p.export());
    Ok(())
}

fn contact_cmd(data: &Path, cmd: ContactCmd) -> Result<()> {
    // Les contacts sont chiffrés : la phrase de passe est nécessaire.
    let c = open(data)?;
    match cmd {
        ContactCmd::Ajouter { nom, cle } => {
            let text = if cle.trim_start().starts_with("taverne") { cle } else { fs::read_to_string(&cle)? };
            match c.add_contact(&nom, &text)? {
                ContactAdded::New { fingerprint } => {
                    println!("Contact « {nom} » ajouté.");
                    println!("Empreinte : {fingerprint}");
                    println!("Vérifie-la avec {nom} par un autre canal (de vive voix, idéalement).");
                }
                ContactAdded::Updated => println!("Contact « {nom} » mis à jour (nouvelle prekey, même empreinte)."),
                ContactAdded::UpToDate => println!("Contact « {nom} » déjà à jour."),
            }
        }
        ContactCmd::Liste => {
            let (liste, errs) = c.contacts()?;
            for e in errs {
                eprintln!("attention : {}", sanitize_terminal(&e));
            }
            if liste.is_empty() {
                println!("Aucun contact.");
            }
            for (nom, p) in liste {
                println!("{nom:<20} {}", p.fingerprint());
            }
        }
        ContactCmd::Supprimer { nom } => {
            c.remove_contact(&nom)?;
            println!("Contact « {nom} » supprimé.");
        }
    }
    Ok(())
}

fn group_cmd(data: &Path, cmd: GroupeCmd) -> Result<()> {
    let c = open(data)?;
    match cmd {
        GroupeCmd::Creer { nom, membres, surnom, boite } => {
            let v = voie(&c, data, boite)?;
            let (r, n) = c.create_group(&nom, &surnom, &membres, v.transport())?;
            println!("Groupe « {nom} » créé ({}), invitation déposée pour {n} membre(s).", hex::encode(&r.id[..4]));
            livrer(&c, data, &v)?;
        }
        GroupeCmd::Ajouter { groupe, contact, surnom, boite } => {
            let v = voie(&c, data, boite)?;
            let (r, n) = c.add_member(&groupe, &contact, surnom.as_deref(), v.transport())?;
            println!("{contact} ajouté à « {} » (époque {}), liste déposée pour {n} membre(s).", sanitize_terminal(&r.name), r.epoch);
            livrer(&c, data, &v)?;
        }
        GroupeCmd::Retirer { groupe, membre, boite } => {
            let v = voie(&c, data, boite)?;
            let (r, n) = c.remove_member(&groupe, &membre, v.transport())?;
            println!("{membre} retiré de « {} » (époque {}), liste déposée pour {n} personne(s).", sanitize_terminal(&r.name), r.epoch);
            livrer(&c, data, &v)?;
        }
        GroupeCmd::Quitter { groupe } => {
            let nom = c.leave_group(&groupe)?;
            println!("Tu as quitté « {nom} » : ses messages seront ignorés.");
        }
        GroupeCmd::Liste => {
            let (groups, errs) = c.groups()?;
            for e in errs {
                eprintln!("⚠ {e}");
            }
            if groups.is_empty() {
                println!("Aucun groupe.");
            }
            let me = &c.public().core;
            for g in &groups {
                let r = &g.roster;
                let etat = if g.left {
                    " — quitté"
                } else if r.member(me).is_none() {
                    " — tu en as été retiré"
                } else if r.is_owner(me) {
                    " — tu en es propriétaire"
                } else {
                    ""
                };
                println!("{} ({}, époque {}){etat}", sanitize_terminal(&r.name), hex::encode(&r.id[..4]), r.epoch);
                for m in &r.members {
                    let role = if r.is_owner(&m.bundle.core) { " (propriétaire)" } else { "" };
                    println!("  {:<20} {}{role}", sanitize_terminal(&m.nick), m.bundle.fingerprint());
                }
            }
        }
    }
    Ok(())
}

fn recus_cmd(data: &Path, cmd: RecusCmd) -> Result<()> {
    let c = open(data)?;
    let (liste, erreurs) = c.recus()?;
    for e in erreurs {
        eprintln!("⚠ {}", sanitize_terminal(&e));
    }
    match cmd {
        RecusCmd::Liste => {
            if liste.is_empty() {
                println!("Aucun fichier reçu.");
            }
            for (i, r) in liste.iter().enumerate() {
                println!("{:>3}. {}", i + 1, r.decrire());
            }
            Ok(())
        }
        RecusCmd::Enregistrer { numero, chemin } => {
            let r = numero
                .checked_sub(1)
                .and_then(|i| liste.get(i))
                .ok_or_else(|| anyhow::anyhow!("pas de fichier n° {numero} (taverne recus liste)"))?;
            let dest = c.enregistrer_recu(&r.id, &chemin)?;
            println!("Enregistré EN CLAIR : {}", dest.display());
            println!("Cette copie n'est plus protégée par taverne (ni touchée par l'effacement d'urgence).");
            Ok(())
        }
    }
}

/// Par où passent les messages : une boîte aux lettres, ou Tor.
enum Voie {
    Boite(BoiteDossier),
    #[cfg(feature = "tor")]
    Tor(std::sync::Arc<taverne::reseau::FilesTor>),
}

impl Voie {
    fn transport(&self) -> &dyn Transport {
        match self {
            Voie::Boite(b) => b,
            #[cfg(feature = "tor")]
            Voie::Tor(f) => f.as_ref(),
        }
    }
}

/// La boîte si `--boite` est donné, sinon Tor.
fn voie(c: &Client, data: &Path, boite: Option<PathBuf>) -> Result<Voie> {
    match boite {
        Some(b) => Ok(Voie::Boite(BoiteDossier::new(b))),
        #[cfg(feature = "tor")]
        None => Ok(Voie::Tor(c.files_tor(data)?)),
        #[cfg(not(feature = "tor"))]
        None => {
            let _ = (c, data);
            bail!("indique --boite (taverne compilé sans Tor)")
        }
    }
}

/// Après un dépôt par Tor : reste en ligne le temps de livrer (au plus
/// 4 minutes). Ce qui n'est pas livré attend dans la file chiffrée.
fn livrer(c: &Client, data: &Path, v: &Voie) -> Result<()> {
    #[cfg(feature = "tor")]
    if let Voie::Tor(files) = v {
        use taverne::reseau::EtatReseau;
        if files.en_attente() == 0 {
            return Ok(());
        }
        let r = c.demarrer_reseau(data, files.clone(), false)?;
        let debut = std::time::Instant::now();
        let mut dernier = None;
        while debut.elapsed() < std::time::Duration::from_secs(240) {
            let e = r.etat();
            if dernier.as_ref() != Some(&e) {
                match &e {
                    EtatReseau::Demarrage(s) => println!("  {s}"),
                    EtatReseau::EnLigne => println!("  connecté à Tor, livraison…"),
                    EtatReseau::Erreur(s) => println!("  ⚠ {s}"),
                }
                dernier = Some(e);
            }
            if r.en_attente() == 0 {
                println!("Livré.");
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        println!(
            "{} objet(s) pas encore livré(s) (destinataire hors ligne ?) : ils restent chiffrés et partiront dès que \
             vous serez en ligne en même temps (taverne en-ligne).",
            r.en_attente()
        );
    }
    let _ = (c, data, v);
    Ok(())
}

/// Reste en ligne : livre ce qui attend et affiche ce qui arrive.
#[cfg(feature = "tor")]
fn en_ligne(data: &Path) -> Result<()> {
    use taverne::reseau::EtatReseau;
    let c = open(data)?;
    let files = c.files_tor(data)?;
    let r = c.demarrer_reseau(data, files.clone(), true)?;
    println!("En ligne par Tor (Ctrl+C pour quitter). Adresse : {}", taverne::tor::adresse_onion(&client::public_bundle(data)?.ed)?);
    let mut dernier = None;
    loop {
        let e = r.etat();
        if dernier.as_ref() != Some(&e) {
            match &e {
                EtatReseau::Demarrage(s) => println!("  {s}"),
                EtatReseau::EnLigne => println!("  joignable ({} objet(s) en attente d'envoi)", r.en_attente()),
                EtatReseau::Erreur(s) => println!("  ⚠ {s} (nouvel essai dans 30 s)"),
            }
            dernier = Some(e);
        }
        receive_silencieux(&c, files.as_ref())?;
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
}

/// Relève sans bilan quand il n'y a rien de nouveau (pour `en-ligne`).
#[cfg(feature = "tor")]
fn receive_silencieux(c: &Client, t: &dyn Transport) -> Result<()> {
    if t.arrivees()?.is_empty() {
        return Ok(());
    }
    receive(c, t, true)
}

fn receive(c: &Client, t: &dyn Transport, supprimer: bool) -> Result<()> {
    let opts = ReceiveOptions { delete: supprimer };
    // Les textes des événements sont déjà nettoyés par le client.
    let bilan = c.receive(t, &opts, |e| {
        match e {
            // Lignes décalées : un message ne peut pas imiter un en-tête « ── de ... ── ».
            Event::Text { from, text } => println!("── de {} ──\n{}\n", qui(&from), client::indent(&text, "  ")),
            Event::File { from, nom, dossier, .. } => {
                println!("── de {} ── {} reçu, gardé chiffré (taverne recus liste)\n", qui(&from), taverne::recus::etiquette(&nom, dossier))
            }
            Event::Invited { by, group } => println!("── {by} t'invite dans le groupe « {} » ──\n", group.name),
            Event::Removed { by, group } => println!("── {by} t'a retiré du groupe « {} » ──\n", group.name),
            Event::RosterUpdated { by, group, epoch } => {
                println!("── liste du groupe « {} » mise à jour par {by} (époque {epoch}) ──\n", group.name)
            }
            Event::Warning(w) => eprintln!("⚠ {w}"),
        }
        Ok(())
    })?;
    println!("{} nouveau(x) message(s), {} enveloppe(s) pour d'autres destinataires.", bilan.new, bilan.others);
    if bilan.pending > 0 {
        println!(
            "{} message(s) en attente (liste de groupe ou pièce jointe pas encore arrivée), réessayés à la prochaine relève.",
            bilan.pending
        );
    }
    Ok(())
}

/// « alice », ou « bob @ taverne » pour un message de groupe.
fn qui(from: &client::Sender) -> String {
    match &from.group {
        Some(g) => format!("{} @ {}", from.name, g.name),
        None => from.name.clone(),
    }
}
