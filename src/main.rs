//! tavern : messagerie chiffrée de labo, sans serveur.
//!
//! Les messages vont directement d'un ordinateur à l'autre par Tor, de
//! service onion à service onion. Ce qui attend un contact hors ligne reste
//! chiffré dans le dossier de données et part dès que les deux sont en ligne.

mod salon;

use anyhow::{Result, bail};
use clap::error::{ContextKind, ErrorKind};
use clap::{Arg, ArgAction, Command, CommandFactory, FromArgMatches, Parser, Subcommand};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tavern::reseau::{EtatReseau, FilesTor};
use tavern::transport::Transport;
use tavern::effacement::{CONFIRMATION, effacer_tout};
use tavern::client::{self, Client, Content, ContactAdded, Destruction, Event, ReceiveOptions, Target, sanitize_terminal};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "tavern-cli", version, before_help = tavern::LOGO, about = "Messagerie asynchrone chiffrée (X25519 + ML-KEM-768, Double Ratchet), sans serveur")]
struct Cli {
    /// Dossier des données (par défaut : "tavern-data" à côté de l'exécutable)
    #[arg(long, global = true, env = "TAVERN_DATA", value_name = "DOSSIER")]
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
    /// Envoie un message chiffré par Tor ; il part dès que le contact est en ligne
    Envoyer {
        /// Nom du contact
        #[arg(long, conflicts_with = "groupe", required_unless_present = "groupe")]
        a: Option<String>,
        /// Nom (ou début de l'identifiant) du groupe
        #[arg(long)]
        groupe: Option<String>,
        /// Texte à envoyer
        #[arg(long, conflicts_with = "fichier", required_unless_present = "fichier")]
        texte: Option<String>,
        /// Fichier à envoyer
        #[arg(long)]
        fichier: Option<PathBuf>,
    },
    /// Lit les messages arrivés pendant que tavern était en ligne (en-ligne, salon ou fenêtre)
    Relever,
    /// Fichiers reçus : ils restent chiffrés, on en sort une copie en clair sur demande
    Recus {
        #[command(subcommand)]
        cmd: RecusCmd,
    },
    /// Effacement d'urgence : détruit identité, contacts, sessions, groupes, fichiers reçus et messages en attente
    Effacer,
    /// Teste le réseau Tor (intégré) : connexion, publication de ton service onion, joignabilité
    Reseau,
    /// Reste en ligne par Tor : livre ce qui attend, affiche ce qui arrive (Ctrl+C pour quitter)
    EnLigne,
    /// Affiche ou change le trafic de couverture : arret, leger (défaut) ou fort
    Couverture { niveau: Option<String> },
    /// Ponts WebTunnel, si Tor est bloqué : liste, « ajouter <ligne> », « retirer <n> » ou « aucun »
    Ponts {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Ouvre le salon : interface terminal façon IRC, en ligne par Tor
    Salon,
    /// Historique des conversations, chiffré : durée de conservation (sans argument : la durée en vigueur)
    Historique {
        #[command(subcommand)]
        cmd: Option<HistoriqueCmd>,
    },
}

#[derive(Subcommand)]
enum HistoriqueCmd {
    /// Change la durée de conservation, et détruit ce qui dépasse : illimite (défaut), 1an, 30j, 7j, 1j ou arret
    Garder { duree: String },
    /// Affiche la fin d'une conversation : un contact, ou #groupe
    Lire {
        conversation: String,
        /// Nombre de lignes, en partant de la plus récente
        #[arg(long, short, default_value_t = 50)]
        nombre: usize,
    },
    /// Détruit l'historique d'une conversation : un contact, ou #groupe
    Oublier { conversation: String },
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
    },
    /// Ajoute un contact à un groupe dont tu es propriétaire
    Ajouter {
        groupe: String,
        contact: String,
        /// Surnom dans le groupe (par défaut : le nom du contact)
        #[arg(long)]
        surnom: Option<String>,
    },
    /// Retire un membre (par son surnom) d'un groupe dont tu es propriétaire
    Retirer {
        groupe: String,
        membre: String,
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


/// Modèle de l'aide : celui de clap, titres en français.
const MODELE_AIDE: &str = "{before-help}{about-with-newline}\nUtilisation : {usage}\n\n{all-args}{after-help}";

/// La ligne de commande, avec l'aide de clap mise en français : titres,
/// `-h` et `-V` traduits, et pas de sous-commande `help` (anglaise). Clap
/// colle le deux-points au titre : l'espace finale donne « Commandes : ».
fn commande() -> Command {
    fn franciser(c: Command) -> Command {
        let sous: Vec<String> = c.get_subcommands().map(|s| s.get_name().to_string()).collect();
        let mut c = c
            .help_template(MODELE_AIDE)
            .subcommand_help_heading("Commandes ")
            .subcommand_value_name("COMMANDE")
            .disable_help_subcommand(true)
            .disable_help_flag(true)
            .arg(Arg::new("aide").short('h').long("help").action(ArgAction::Help).help("Affiche l'aide"))
            .mut_args(|a| {
                let titre = if a.is_positional() { "Arguments " } else { "Options " };
                if a.get_help_heading().is_none() { a.help_heading(titre) } else { a }
            });
        for n in sous {
            c = c.mut_subcommand(n, franciser);
        }
        c
    }
    franciser(Cli::command())
        .disable_version_flag(true)
        .arg(Arg::new("version").short('V').long("version").action(ArgAction::Version).help("Affiche la version").help_heading("Options "))
}

/// Une erreur de la ligne de commande, en français ; l'aide et la version
/// demandées s'affichent telles quelles.
fn erreur_de_commande(e: clap::Error) -> ! {
    let ctx = |k| e.get(k).map(|v| v.to_string()).unwrap_or_default();
    let message = match e.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => e.exit(),
        ErrorKind::InvalidSubcommand => format!("commande inconnue : {}", ctx(ContextKind::InvalidSubcommand)),
        ErrorKind::UnknownArgument => format!("argument inattendu : {}", ctx(ContextKind::InvalidArg)),
        ErrorKind::MissingRequiredArgument => format!("argument manquant : {}", ctx(ContextKind::InvalidArg)),
        ErrorKind::MissingSubcommand => "commande manquante".to_string(),
        ErrorKind::ArgumentConflict => {
            format!("{} ne va pas avec {}", ctx(ContextKind::InvalidArg), ctx(ContextKind::PriorArg))
        }
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => {
            format!("valeur invalide « {} » pour {}", ctx(ContextKind::InvalidValue), ctx(ContextKind::InvalidArg))
        }
        ErrorKind::TooManyValues | ErrorKind::TooFewValues | ErrorKind::WrongNumberOfValues => {
            format!("nombre de valeurs incorrect pour {}", ctx(ContextKind::InvalidArg))
        }
        ErrorKind::InvalidUtf8 => "un argument n'est pas du texte valide (UTF-8)".to_string(),
        autre => format!("ligne de commande invalide ({autre:?})"),
    };
    eprintln!("erreur : {}", sanitize_terminal(&message));
    for k in [ContextKind::SuggestedSubcommand, ContextKind::SuggestedArg] {
        if let Some(s) = e.get(k) {
            eprintln!("  tu voulais dire « {} » ?", sanitize_terminal(&s.to_string()));
        }
    }
    eprintln!("Aide : tavern-cli --help, ou tavern-cli <commande> --help");
    std::process::exit(2);
}

fn main() {
    if let Err(e) = run() {
        eprintln!("erreur : {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let m = commande().try_get_matches().unwrap_or_else(|e| erreur_de_commande(e));
    let cli = Cli::from_arg_matches(&m).unwrap_or_else(|e| erreur_de_commande(e));
    let data = client::data_dir(cli.data)?;
    match cli.cmd {
        Cmd::Init => init(&data),
        Cmd::Moi => moi(&data),
        Cmd::Contact { cmd } => contact_cmd(&data, cmd),
        Cmd::Groupe { cmd } => group_cmd(&data, cmd),
        Cmd::Envoyer { a, groupe, texte, fichier } => {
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
            let files = c.files_tor(&data)?;
            let s = c.send(to, content, files.as_ref())?;
            match s.group {
                None => println!("Déposé pour {} ({} octets).", a.unwrap_or_default(), s.bytes),
                Some(g) => println!("Déposé pour {} membre(s) de « {g} » ({} octets).", s.recipients, s.bytes),
            }
            if let Some(a) = s.avertissement {
                eprintln!("⚠ {a}");
            }
            livrer(&c, &data, &files)
        }
        Cmd::Relever => {
            let c = open(&data)?;
            receive(&c, c.files_tor(&data)?.as_ref())
        }
        Cmd::EnLigne => en_ligne(&data),
        Cmd::Couverture { niveau } => {
            let c = open(&data)?;
            println!("{}", c.regler_couverture(None, niveau.as_deref())?);
            Ok(())
        }
        Cmd::Ponts { args } => {
            let c = open(&data)?;
            println!("{}", c.regler_ponts(None, &args.join(" "))?);
            Ok(())
        }
        Cmd::Recus { cmd } => recus_cmd(&data, cmd),
        Cmd::Historique { cmd } => historique_cmd(&data, cmd),
        Cmd::Reseau => {
            let c = open(&data)?;
            println!("Connexion au réseau Tor (la première fois, l'annuaire est téléchargé)...");
            let r = c.tester_reseau(&data, |etat| println!("  {etat}"))?;
            println!("Adresse onion : {}", r.adresse);
            println!("Tor rejoint en {:.1} s, service publié en {:.1} s, joignable en {:.1} s.",
                r.amorcage.as_secs_f64(), r.publication.as_secs_f64(), r.aller_retour.as_secs_f64());
            Ok(())
        }
        Cmd::Salon => {
            // La phrase de passe est demandée AVANT d'entrer dans l'écran du salon.
            let client = open(&data)?;
            // Le réseau et le fil de relève (lancés par le salon) sont
            // arrêtés quand il rend la main, donc avant l'effacement.
            let effacer = salon::lancer(std::sync::Arc::new(client), &data)?;
            if effacer { effacement(&data) } else { Ok(()) }
        }
        Cmd::Effacer => {
            println!("EFFACEMENT D'URGENCE de {}", data.display());
            println!("Identité, contacts, sessions, groupes, fichiers reçus et messages en attente seront détruits. C'est irréversible.");
            println!("Tape {CONFIRMATION} pour confirmer :");
            let mut ligne = String::new();
            std::io::stdin().read_line(&mut ligne)?;
            if ligne.trim() != CONFIRMATION {
                println!("Annulé.");
                return Ok(());
            }
            effacement(&data)
        }
    }
}

/// Détruit le dossier de données et affiche le bilan.
fn effacement(data: &Path) -> Result<()> {
    let b = effacer_tout(data);
    println!("{} fichier(s) réécrit(s) puis supprimé(s).", b.fichiers);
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
    if let Ok(p) = std::env::var("TAVERN_PASSPHRASE") {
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
        bail!(
            "une identité existe déjà dans {} (la fenêtre en crée une à son premier lancement, et les deux \
             programmes la partagent) : `tavern-cli moi` l'affiche ; pour repartir de zéro, `tavern-cli effacer` détruit tout",
            data.display()
        );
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
    println!("Adresse onion : {}", tavern::tor::adresse_onion(&p.ed)?);
    println!("Clé publique (fichier {}) :", data.join("identite.pub").display());
    println!("{}", p.export());
    Ok(())
}

fn contact_cmd(data: &Path, cmd: ContactCmd) -> Result<()> {
    // Les contacts sont chiffrés : la phrase de passe est nécessaire.
    let c = open(data)?;
    match cmd {
        ContactCmd::Ajouter { nom, cle } => {
            let text = if cle.trim_start().starts_with("tavern") { cle } else { fs::read_to_string(&cle)? };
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
        // Commande explicite, nom compris : pas de confirmation de plus.
        ContactCmd::Supprimer { nom } => {
            let files = c.files_tor(data)?;
            println!("{}.", c.detruire(&Destruction::Contact(nom), files.as_ref(), Some(files.as_ref()))?);
        }
    }
    Ok(())
}

fn group_cmd(data: &Path, cmd: GroupeCmd) -> Result<()> {
    let c = open(data)?;
    let files = c.files_tor(data)?;
    match cmd {
        GroupeCmd::Creer { nom, membres, surnom } => {
            let (r, n) = c.create_group(&nom, &surnom, &membres, files.as_ref())?;
            println!("Groupe « {nom} » créé ({}), invitation déposée pour {n} membre(s).", hex::encode(&r.id[..4]));
            livrer(&c, data, &files)?;
        }
        GroupeCmd::Ajouter { groupe, contact, surnom } => {
            let (r, n) = c.add_member(&groupe, &contact, surnom.as_deref(), files.as_ref())?;
            println!("{contact} ajouté à « {} » (époque {}), liste déposée pour {n} membre(s).", sanitize_terminal(&r.name), r.epoch);
            livrer(&c, data, &files)?;
        }
        GroupeCmd::Retirer { groupe, membre } => {
            let (r, n) = c.remove_member(&groupe, &membre, files.as_ref())?;
            println!("{membre} retiré de « {} » (époque {}), liste déposée pour {n} personne(s).", sanitize_terminal(&r.name), r.epoch);
            livrer(&c, data, &files)?;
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
                .ok_or_else(|| anyhow::anyhow!("pas de fichier n° {numero} (tavern-cli recus liste)"))?;
            let dest = c.enregistrer_recu(&r.id, &chemin)?;
            println!("Enregistré EN CLAIR : {}", dest.display());
            println!("Cette copie n'est plus protégée par tavern (ni touchée par l'effacement d'urgence).");
            Ok(())
        }
    }
}

fn historique_cmd(data: &Path, cmd: Option<HistoriqueCmd>) -> Result<()> {
    let c = open(data)?;
    match cmd {
        None => println!("{}", c.regler_historique(None)?),
        Some(HistoriqueCmd::Garder { duree }) => println!("{}", c.regler_historique(Some(&duree))?),
        Some(HistoriqueCmd::Oublier { conversation }) => {
            let (fil, nom) = c.conversation(&conversation)?;
            c.oublier_historique(&fil)?;
            println!("Historique de {} oublié.", sanitize_terminal(&nom));
        }
        Some(HistoriqueCmd::Lire { conversation, nombre }) => {
            let (fil, nom) = c.conversation(&conversation)?;
            let l = c.lire_historique(&fil, 0, nombre)?;
            if l.illisibles > 0 {
                eprintln!("⚠ {} tranche(s) d'historique illisible(s) (altérée(s)), sautée(s)", l.illisibles);
            }
            if l.encore {
                println!("(lignes plus anciennes : augmente --nombre)\n");
            }
            for e in &l.entrees {
                println!("{}", ligne_historique(e));
            }
            if l.entrees.is_empty() {
                println!("Rien dans l'historique de {} ({}).", sanitize_terminal(&nom), c.conservation().libelle());
            }
        }
    }
    Ok(())
}

/// Une ligne d'historique, comme la relève l'affiche (tout ce qui vient
/// d'un contact est nettoyé de nouveau).
fn ligne_historique(e: &client::Entree) -> String {
    use client::Ligne;
    let date = client::date_locale(e.date);
    let s = sanitize_terminal;
    match &e.ligne {
        Ligne::Recu { auteur, texte } => format!("── {date} de {} ──\n{}\n", s(auteur), client::indent(&s(texte), "  ")),
        Ligne::Envoye { texte } => format!("── {date} toi ──\n{}\n", client::indent(&s(texte), "  ")),
        Ligne::FichierRecu { auteur, nom, dossier } => {
            format!("── {date} de {} ── {} reçu (tavern-cli recus liste)\n", s(auteur), tavern::recus::etiquette(&s(nom), *dossier))
        }
        Ligne::FichierEnvoye { nom, dossier } => {
            format!("── {date} toi ── {} « {} » envoyé\n", if *dossier { "dossier" } else { "fichier" }, s(nom))
        }
        Ligne::Invite { par } => format!("── {date} {} t'invite dans ce groupe ──\n", s(par)),
        Ligne::Retire { par } => format!("── {date} {} t'a retiré de ce groupe ──\n", s(par)),
        Ligne::Liste { par, epoque } => format!("── {date} liste mise à jour par {} (époque {epoque}) ──\n", s(par)),
    }
}

/// Après un dépôt par Tor : reste en ligne le temps de livrer (au plus
/// 4 minutes). Ce qui n'est pas livré attend dans la file chiffrée.
fn livrer(c: &Client, data: &Path, files: &Arc<FilesTor>) -> Result<()> {
    {
        if files.en_attente() == 0 {
            return Ok(());
        }
        let r = c.demarrer_reseau(data, files.clone(), false, tavern::reseau::Couverture::Arret)?;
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
             vous serez en ligne en même temps (tavern-cli en-ligne).",
            r.en_attente()
        );
    }
    Ok(())
}

/// Reste en ligne : livre ce qui attend et affiche ce qui arrive.
fn en_ligne(data: &Path) -> Result<()> {
    let c = open(data)?;
    let files = c.files_tor(data)?;
    let r = c.demarrer_reseau(data, files.clone(), true, c.couverture())?;
    println!("En ligne par Tor (Ctrl+C pour quitter). Adresse : {}", tavern::tor::adresse_onion(&client::public_bundle(data)?.ed)?);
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
        r.fixer_destinataires(c.destinataires());
        receive_silencieux(&c, files.as_ref())?;
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
}

/// Relève sans bilan quand il n'y a rien de nouveau (pour `en-ligne`).
fn receive_silencieux(c: &Client, t: &dyn Transport) -> Result<()> {
    if t.arrivees()?.is_empty() {
        return Ok(());
    }
    receive(c, t)
}

/// Lit ce qui est arrivé ; ce qui est lu quitte la file d'arrivée.
fn receive(c: &Client, t: &dyn Transport) -> Result<()> {
    let opts = ReceiveOptions { delete: true };
    let mut a_confirmer = false;
    // Les textes des événements sont déjà nettoyés par le client.
    let bilan = c.receive(t, &opts, |e| {
        a_confirmer |= e.a_confirmer().is_some();
        match e {
            // Lignes décalées : un message ne peut pas imiter un en-tête « ── de ... ── ».
            Event::Text { from, text } => println!("── de {} ──\n{}\n", qui(&from), client::indent(&text, "  ")),
            Event::File { from, nom, dossier, .. } => {
                println!("── de {} ── {} reçu, gardé chiffré (tavern-cli recus liste)\n", qui(&from), tavern::recus::etiquette(&nom, dossier))
            }
            Event::Invited { by, group } => println!("── {by} t'invite dans le groupe « {} » ──\n", group.name),
            Event::Removed { by, group } => println!("── {by} t'a retiré du groupe « {} » ──\n", group.name),
            Event::RosterUpdated { by, group, epoch } => {
                println!("── liste du groupe « {} » mise à jour par {by} (époque {epoch}) ──\n", group.name)
            }
            // Les messages déjà affichés ne peuvent plus perdre leur « ? ».
            Event::Confirmee(_) => {}
            Event::Warning(w) => eprintln!("⚠ {w}"),
        }
        Ok(())
    })?;
    println!("{} nouveau(x) message(s), {} enveloppe(s) pour d'autres destinataires.", bilan.new, bilan.others);
    if a_confirmer {
        println!("{}", client::EXPLICATION_A_CONFIRMER);
    }
    if bilan.pending > 0 {
        println!(
            "{} message(s) en attente (liste de groupe ou pièce jointe pas encore arrivée), réessayés à la prochaine relève.",
            bilan.pending
        );
    }
    Ok(())
}

/// « alice », ou « bob @ tavern » pour un message de groupe ; suivi d'un
/// « ? » tant que l'expéditeur n'est pas confirmé.
fn qui(from: &client::Sender) -> String {
    let marque = if from.a_confirmer.is_some() { " ?" } else { "" };
    match &from.group {
        Some(g) => format!("{} @ {}{marque}", from.name, g.name),
        None => format!("{}{marque}", from.name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ligne_de_commande_coherente() {
        commande().debug_assert();
    }

    /// L'aide est en français, à la racine comme dans les sous-commandes.
    #[test]
    fn aide_en_francais() {
        let mut c = commande();
        c.build();
        let racine = c.render_help().to_string();
        let groupe = c.find_subcommand_mut("groupe").unwrap().render_help().to_string();
        let creer = c.find_subcommand_mut("groupe").unwrap().find_subcommand_mut("creer").unwrap().render_help().to_string();
        for aide in [&racine, &groupe, &creer] {
            assert!(aide.contains("Utilisation :") && aide.contains("Affiche l'aide"), "{aide}");
            for anglais in ["Usage", "Print", "Commands", "COMMAND>", "  help  ", "Options:", "Arguments:"] {
                assert!(!aide.contains(anglais), "« {anglais} » dans :\n{aide}");
            }
        }
        assert!(racine.contains("Commandes :") && racine.contains("Options :") && racine.contains("Affiche la version"));
        assert!(racine.contains("<DOSSIER>") && creer.contains("Arguments :"));
        // Plus de sous-commande « help » : -h suffit.
        assert!(commande().try_get_matches_from(["tavern-cli", "help"]).is_err_and(|e| e.kind() == ErrorKind::InvalidSubcommand));
        let e = commande().try_get_matches_from(["tavern-cli", "groupe", "creer", "-h"]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::DisplayHelp);
    }
}
