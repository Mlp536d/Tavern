//! tavern : messagerie chiffrée de labo, sans serveur.
//!
//! Les messages vont directement d'un ordinateur à l'autre par Tor, de
//! service onion à service onion. Ce qui attend un contact hors ligne reste
//! chiffré dans le dossier de données et part dès que les deux sont en ligne.

mod salon;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tavern::reseau::{EtatReseau, FilesTor};
use tavern::transport::Transport;
use tavern::effacement::{CONFIRMATION, effacer_tout};
use tavern::client::{self, Client, Content, ContactAdded, Destruction, Event, ReceiveOptions, Target, sanitize_terminal};
use tavern::identity::PublicBundle;
use tavern::invitation::{self, Etape};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "tavern-cli", version, before_help = tavern::LOGO, about = "Asynchronous encrypted messaging (X25519 + ML-KEM-768, Double Ratchet), no server")]
struct Cli {
    /// Data folder (default: "tavern-data" next to the executable)
    #[arg(long, global = true, env = "TAVERN_DATA", value_name = "FOLDER")]
    data: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create your identity (keys), protected by a passphrase
    Init,
    /// Show your fingerprint and the public key to give to your contacts
    Me,
    /// Manage your contacts
    Contact {
        #[command(subcommand)]
        cmd: ContactCmd,
    },
    /// Manage your groups (only a group's owner changes its members)
    Group {
        #[command(subcommand)]
        cmd: GroupCmd,
    },
    /// Send an encrypted message over Tor; it leaves as soon as the contact is online
    Send {
        /// Contact name
        #[arg(long, conflicts_with = "group", required_unless_present = "group")]
        to: Option<String>,
        /// Group name (or start of its identifier)
        #[arg(long)]
        group: Option<String>,
        /// Text to send
        #[arg(long, conflicts_with = "file", required_unless_present = "file")]
        text: Option<String>,
        /// File or folder to send
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Read the messages that arrived while tavern was online (online, room or window)
    Fetch,
    /// Received files: they stay encrypted, a plaintext copy comes out on request
    Files {
        #[command(subcommand)]
        cmd: FilesCmd,
    },
    /// Restart all conversations: needed once after opening an older copy of your data folder
    ResetSessions,
    /// Emergency wipe: destroys identity, contacts, sessions, groups, received files and pending messages
    Wipe,
    /// Test the (built-in) Tor network: connection, publishing your onion service, reachability
    Network,
    /// Stay online over Tor: deliver what is waiting, show what arrives (Ctrl+C to quit)
    Online,
    /// Show or change cover traffic: off, low (default) or high
    Cover { level: Option<String> },
    /// WebTunnel bridges, if Tor is blocked: list, "add <line>", "remove <n>" or "none"
    Bridges {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Open the room: IRC-like terminal interface, online over Tor
    Room,
    /// Encrypted conversation history: how long it is kept (no argument: the current duration)
    History {
        #[command(subcommand)]
        cmd: Option<HistoryCmd>,
    },
}

#[derive(Subcommand)]
enum HistoryCmd {
    /// Change how long history is kept, and destroy anything older: unlimited (default), 1y, 30d, 7d, 1d or off
    Keep { duration: String },
    /// Show the end of a conversation: a contact, or #group
    Read {
        conversation: String,
        /// Number of lines, starting from the most recent
        #[arg(long, short = 'n', default_value_t = 50)]
        count: usize,
    },
    /// Destroy the history of a conversation: a contact, or #group
    Forget { conversation: String },
}

#[derive(Subcommand)]
enum GroupCmd {
    /// Create a group you own and invite contacts
    Create {
        name: String,
        /// Contacts to invite, separated by commas (their contact name becomes their nickname)
        #[arg(long, value_delimiter = ',')]
        members: Vec<String>,
        /// Your nickname in the group
        #[arg(long)]
        nick: String,
    },
    /// Add a contact to a group you own
    Add {
        group: String,
        contact: String,
        /// Nickname in the group (default: the contact's name)
        #[arg(long)]
        nick: Option<String>,
    },
    /// Remove a member (by nickname) from a group you own
    Remove {
        group: String,
        member: String,
    },
    /// Leave a group: its messages will be ignored
    Leave { group: String },
    /// List your groups and their members
    List,
}

#[derive(Subcommand)]
enum FilesCmd {
    /// List the received files, numbered
    List,
    /// Copy received file n IN PLAINTEXT to an existing folder or a new file
    Save { number: usize, path: PathBuf },
}

#[derive(Subcommand)]
enum ContactCmd {
    /// Add a contact from their public key (text "taverne2:..." or a file)
    Add { name: String, key: String },
    /// Invite a new contact with a one-time code (10 minutes), instead of exchanging keys
    Invite {
        /// The name you give them
        name: String,
    },
    /// Accept a contact's invitation code (e.g. 4127-amber-nylon)
    Accept {
        /// The name you give them
        name: String,
        /// The code, with or without dashes
        #[arg(required = true, num_args = 1..)]
        code: Vec<String>,
    },
    /// List the contacts and their fingerprints
    List,
    /// Delete a contact
    Delete { name: String },
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let data = client::data_dir(cli.data)?;
    match cli.cmd {
        Cmd::Init => init(&data),
        Cmd::Me => me(&data),
        Cmd::Contact { cmd } => contact_cmd(&data, cmd),
        Cmd::Group { cmd } => group_cmd(&data, cmd),
        Cmd::Send { to, group, text, file } => {
            let content = match (text, file) {
                (Some(t), _) => Content::Text(t),
                (None, Some(f)) => Content::File(f),
                _ => bail!("give --text or --file"),
            };
            let cible = match (&to, &group) {
                (Some(a), _) => Target::Contact(a),
                (None, Some(g)) => Target::Group(g),
                _ => bail!("give --to or --group"),
            };
            let c = open(&data)?;
            let files = c.files_tor(&data)?;
            let s = c.send(cible, content, files.as_ref())?;
            match s.group {
                None => println!("Queued for {} ({} bytes).", to.unwrap_or_default(), s.bytes),
                Some(g) => println!("Queued for {} member(s) of \"{g}\" ({} bytes).", s.recipients, s.bytes),
            }
            if let Some(a) = s.avertissement {
                eprintln!("⚠ {a}");
            }
            livrer(&c, &data, &files)
        }
        Cmd::Fetch => {
            let c = open(&data)?;
            receive(&c, c.files_tor(&data)?.as_ref())
        }
        Cmd::Online => en_ligne(&data),
        Cmd::Cover { level } => {
            let c = open(&data)?;
            println!("{}", c.regler_couverture(None, level.as_deref())?);
            Ok(())
        }
        Cmd::Bridges { args } => {
            let c = open(&data)?;
            println!("{}", c.regler_ponts(None, &args.join(" "))?);
            Ok(())
        }
        // Commande explicite : pas de confirmation de plus.
        Cmd::ResetSessions => {
            let c = open(&data)?;
            let files = c.files_tor(&data)?;
            println!("{}.", c.detruire(&Destruction::Sessions, files.as_ref(), Some(files.as_ref()))?);
            Ok(())
        }
        Cmd::Files { cmd } => recus_cmd(&data, cmd),
        Cmd::History { cmd } => historique_cmd(&data, cmd),
        Cmd::Network => {
            let c = open(&data)?;
            println!("Connecting to the Tor network (the first time, the directory is downloaded)...");
            let r = c.tester_reseau(&data, |etat| println!("  {etat}"))?;
            println!("Onion address: {}", r.adresse);
            println!("Tor joined in {:.1} s, service published in {:.1} s, reachable in {:.1} s.",
                r.amorcage.as_secs_f64(), r.publication.as_secs_f64(), r.aller_retour.as_secs_f64());
            Ok(())
        }
        Cmd::Room => {
            // La phrase de passe est demandée AVANT d'entrer dans l'écran du salon.
            let client = open(&data)?;
            // Le réseau et le fil de relève (lancés par le salon) sont
            // arrêtés quand il rend la main, donc avant l'effacement.
            let effacer = salon::lancer(std::sync::Arc::new(client), &data)?;
            if effacer { effacement(&data) } else { Ok(()) }
        }
        Cmd::Wipe => {
            println!("EMERGENCY WIPE of {}", data.display());
            println!("Identity, contacts, sessions, groups, received files and pending messages will be destroyed. This cannot be undone.");
            println!("Type {CONFIRMATION} to confirm:");
            let mut ligne = String::new();
            std::io::stdin().read_line(&mut ligne)?;
            if ligne.trim() != CONFIRMATION {
                println!("Cancelled.");
                return Ok(());
            }
            effacement(&data)
        }
    }
}

/// Détruit le dossier de données et affiche le bilan.
fn effacement(data: &Path) -> Result<()> {
    let b = effacer_tout(data);
    println!("{} file(s) overwritten then deleted.", b.fichiers);
    for e in &b.erreurs {
        eprintln!("  not destroyed: {}", sanitize_terminal(e));
    }
    if !b.identite_detruite {
        bail!("identite.key could not be destroyed: delete it by hand, then the rest");
    }
    if !b.erreurs.is_empty() {
        bail!("incomplete wipe ({} item(s) left), but the identity is destroyed", b.erreurs.len());
    }
    println!("Wipe complete.");
    Ok(())
}

fn passphrase(confirm: bool) -> Result<Zeroizing<String>> {
    // Pour les tests automatisés uniquement : une variable d'environnement
    // peut être lue par d'autres processus, à éviter en usage réel.
    if let Ok(p) = std::env::var("TAVERN_PASSPHRASE") {
        return Ok(Zeroizing::new(p));
    }
    let p = Zeroizing::new(rpassword::prompt_password("Passphrase: ")?);
    if confirm {
        let p2 = Zeroizing::new(rpassword::prompt_password("Confirm passphrase: ")?);
        if *p != *p2 {
            bail!("the two entries differ");
        }
    }
    Ok(p)
}

/// Ouvre l'identité après avoir demandé la phrase de passe.
fn open(data: &Path) -> Result<Client> {
    client::verifier_format(data)?;
    let c = Client::open(data, passphrase(false)?.as_bytes())?;
    if c.prekey_renewed() {
        println!("New prekey: give identite.pub again to contacts who have never written to you yet (same fingerprint).");
    }
    Ok(c)
}

fn init(data: &Path) -> Result<()> {
    if data.join("identite.key").exists() {
        bail!(
            "an identity already exists in {} (the window creates one on its first launch, and both \
             programs share it): `tavern-cli me` shows it; to start from scratch, `tavern-cli wipe` destroys everything",
            data.display()
        );
    }
    let c = Client::init(data, passphrase(true)?.as_bytes())?;
    println!("Identity created in {}", data.display());
    println!("Fingerprint: {}", c.public().fingerprint());
    println!("Give the identite.pub file to your contacts, and check the fingerprint out loud together.");
    Ok(())
}

fn me(data: &Path) -> Result<()> {
    let p = client::public_bundle(data)?;
    println!("Fingerprint: {}", p.fingerprint());
    println!("Onion address: {}", tavern::tor::adresse_onion(&p.ed)?);
    println!("Public key (file {}):", data.join("identite.pub").display());
    println!("{}", p.export());
    Ok(())
}

fn contact_cmd(data: &Path, cmd: ContactCmd) -> Result<()> {
    // Les contacts sont chiffrés : la phrase de passe est nécessaire.
    let c = open(data)?;
    match cmd {
        ContactCmd::Add { name: nom, key: cle } => {
            let text = if cle.trim_start().starts_with("tavern") { cle } else { fs::read_to_string(&cle)? };
            match c.add_contact(&nom, &text)? {
                ContactAdded::New { fingerprint } => {
                    println!("Contact \"{nom}\" added.");
                    println!("Fingerprint: {fingerprint}");
                    println!("Check it with {nom} over another channel (out loud, ideally).");
                }
                ContactAdded::Updated => println!("Contact \"{nom}\" updated (new prekey, same fingerprint)."),
                ContactAdded::UpToDate => println!("Contact \"{nom}\" already up to date."),
            }
        }
        ContactCmd::List => {
            let (liste, errs) = c.contacts()?;
            for e in errs {
                eprintln!("warning: {}", sanitize_terminal(&e));
            }
            if liste.is_empty() {
                println!("No contact.");
            }
            for (nom, p) in liste {
                println!("{nom:<20} {}", p.fingerprint());
            }
        }
        // Commande explicite, nom compris : pas de confirmation de plus.
        ContactCmd::Delete { name: nom } => {
            let files = c.files_tor(data)?;
            println!("{}.", c.detruire(&Destruction::Contact(nom), files.as_ref(), Some(files.as_ref()))?);
        }
        ContactCmd::Invite { name: nom } => {
            c.verifier_nouveau_contact(&nom)?;
            println!("Connecting to the Tor network (the code comes once connected)...");
            let qui = nom.clone();
            let eux = invitation::heberger_seul(data, &c.ponts(), c.public(), move |e| match e {
                Etape::Avancement(t) => println!("  {}", sanitize_terminal(&t)),
                Etape::Code { code, expire } => {
                    println!();
                    println!("  Invitation code: {code}");
                    println!();
                    println!("  Give it to {qui} (out loud, or by message). Valid until {}, for one use.", client::heure_locale_de(expire));
                    println!("  {qui} enters it with \"Accept a code\" (+ contact) in the window, /accept in the room,");
                    println!("  or: tavern-cli contact accept <name> {code}");
                    println!();
                }
                Etape::Prete => println!("  Ready: {qui} can enter the code now. Waiting..."),
            })?;
            contact_invite(&c, &nom, &eux)?;
        }
        ContactCmd::Accept { name: nom, code } => {
            c.verifier_nouveau_contact(&nom)?;
            let code = invitation::Code::lire(&code.join(" "))?;
            println!("Connecting to the Tor network...");
            let eux = invitation::rejoindre_seul(data, &c.ponts(), &code, c.public(), |e| {
                if let Etape::Avancement(t) = e {
                    println!("  {}", sanitize_terminal(&t));
                }
            })?;
            contact_invite(&c, &nom, &eux)?;
        }
    }
    Ok(())
}

/// Enregistre le contact obtenu par une invitation par code.
fn contact_invite(c: &Client, nom: &str, eux: &PublicBundle) -> Result<()> {
    let empreinte = match c.add_contact(nom, &eux.export())? {
        ContactAdded::New { fingerprint } => fingerprint,
        ContactAdded::Updated | ContactAdded::UpToDate => eux.fingerprint(),
    };
    println!("Contact \"{nom}\" added.");
    println!("Fingerprint: {empreinte}");
    println!("Check it with {nom} over another channel (out loud, ideally).");
    Ok(())
}

fn group_cmd(data: &Path, cmd: GroupCmd) -> Result<()> {
    let c = open(data)?;
    let files = c.files_tor(data)?;
    match cmd {
        GroupCmd::Create { name: nom, members: membres, nick: surnom } => {
            let (r, n) = c.create_group(&nom, &surnom, &membres, files.as_ref())?;
            println!("Group \"{nom}\" created ({}), invitation queued for {n} member(s).", hex::encode(&r.id[..4]));
            livrer(&c, data, &files)?;
        }
        GroupCmd::Add { group: groupe, contact, nick: surnom } => {
            let (r, n) = c.add_member(&groupe, &contact, surnom.as_deref(), files.as_ref())?;
            println!("{contact} added to \"{}\" (epoch {}), list queued for {n} member(s).", sanitize_terminal(&r.name), r.epoch);
            livrer(&c, data, &files)?;
        }
        GroupCmd::Remove { group: groupe, member: membre } => {
            let (r, n) = c.remove_member(&groupe, &membre, files.as_ref())?;
            println!("{membre} removed from \"{}\" (epoch {}), list queued for {n} person(s).", sanitize_terminal(&r.name), r.epoch);
            livrer(&c, data, &files)?;
        }
        GroupCmd::Leave { group: groupe } => {
            let nom = c.leave_group(&groupe)?;
            println!("You left \"{nom}\": its messages will be ignored.");
        }
        GroupCmd::List => {
            let (groups, errs) = c.groups()?;
            for e in errs {
                eprintln!("⚠ {e}");
            }
            if groups.is_empty() {
                println!("No group.");
            }
            let me = &c.public().core;
            for g in &groups {
                let r = &g.roster;
                let etat = if g.left {
                    " — left"
                } else if r.member(me).is_none() {
                    " — you were removed"
                } else if r.is_owner(me) {
                    " — you own it"
                } else {
                    ""
                };
                println!("{} ({}, epoch {}){etat}", sanitize_terminal(&r.name), hex::encode(&r.id[..4]), r.epoch);
                for m in &r.members {
                    let role = if r.is_owner(&m.bundle.core) { " (owner)" } else { "" };
                    println!("  {:<20} {}{role}", sanitize_terminal(&m.nick), m.bundle.fingerprint());
                }
            }
        }
    }
    Ok(())
}

fn recus_cmd(data: &Path, cmd: FilesCmd) -> Result<()> {
    let c = open(data)?;
    let (liste, erreurs) = c.recus()?;
    for e in erreurs {
        eprintln!("⚠ {}", sanitize_terminal(&e));
    }
    match cmd {
        FilesCmd::List => {
            if liste.is_empty() {
                println!("No file received.");
            }
            for (i, r) in liste.iter().enumerate() {
                println!("{:>3}. {}", i + 1, r.decrire());
            }
            Ok(())
        }
        FilesCmd::Save { number: numero, path: chemin } => {
            let r = numero
                .checked_sub(1)
                .and_then(|i| liste.get(i))
                .ok_or_else(|| anyhow::anyhow!("no file #{numero} (tavern-cli files list)"))?;
            let dest = c.enregistrer_recu(&r.id, &chemin)?;
            println!("Saved IN PLAINTEXT: {}", dest.display());
            println!("This copy is no longer protected by tavern (nor touched by the emergency wipe).");
            Ok(())
        }
    }
}

fn historique_cmd(data: &Path, cmd: Option<HistoryCmd>) -> Result<()> {
    let c = open(data)?;
    match cmd {
        None => println!("{}", c.regler_historique(None)?),
        Some(HistoryCmd::Keep { duration }) => println!("{}", c.regler_historique(Some(&duration))?),
        Some(HistoryCmd::Forget { conversation }) => {
            let (fil, nom) = c.conversation(&conversation)?;
            c.oublier_historique(&fil)?;
            println!("History with {} forgotten.", sanitize_terminal(&nom));
        }
        Some(HistoryCmd::Read { conversation, count: nombre }) => {
            let (fil, nom) = c.conversation(&conversation)?;
            let l = c.lire_historique(&fil, 0, nombre)?;
            if l.illisibles > 0 {
                eprintln!("⚠ {} unreadable history slice(s) (tampered with), skipped", l.illisibles);
            }
            if l.encore {
                println!("(older lines: increase --count)\n");
            }
            for e in &l.entrees {
                println!("{}", ligne_historique(e));
            }
            if l.entrees.is_empty() {
                println!("Nothing in the history with {} ({}).", sanitize_terminal(&nom), c.conservation().libelle());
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
        Ligne::Recu { auteur, texte } => format!("── {date} from {} ──\n{}\n", s(auteur), client::indent(&s(texte), "  ")),
        Ligne::Envoye { texte } => format!("── {date} you ──\n{}\n", client::indent(&s(texte), "  ")),
        Ligne::FichierRecu { auteur, nom, dossier } => {
            format!("── {date} from {} ── {} received (tavern-cli files list)\n", s(auteur), tavern::recus::etiquette(&s(nom), *dossier))
        }
        Ligne::FichierEnvoye { nom, dossier } => {
            format!("── {date} you ── {} \"{}\" sent\n", if *dossier { "folder" } else { "file" }, s(nom))
        }
        Ligne::Invite { par } => format!("── {date} {} invites you to this group ──\n", s(par)),
        Ligne::Retire { par } => format!("── {date} {} removed you from this group ──\n", s(par)),
        Ligne::Liste { par, epoque } => format!("── {date} list updated by {} (epoch {epoque}) ──\n", s(par)),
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
        let (mut dernier, mut signales) = (None, HashSet::new());
        while debut.elapsed() < std::time::Duration::from_secs(240) {
            signaler_incompatibles(c, &r, &mut signales);
            let e = r.etat();
            if dernier.as_ref() != Some(&e) {
                match &e {
                    EtatReseau::Demarrage(s) => println!("  {s}"),
                    EtatReseau::EnLigne => println!("  connected to Tor, delivering…"),
                    EtatReseau::Erreur(s) => println!("  ⚠ {s}"),
                }
                dernier = Some(e);
            }
            if r.en_attente() == 0 {
                println!("Delivered.");
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        println!(
            "{} object(s) not delivered yet (recipient offline?): they stay encrypted and will leave as soon as \
             you are both online at the same time (tavern-cli online).",
            r.en_attente()
        );
    }
    Ok(())
}

/// Affiche, une fois chacun, les correspondants d'une autre version majeure.
fn signaler_incompatibles(c: &Client, r: &tavern::reseau::Reseau, signales: &mut HashSet<[u8; 32]>) {
    for (ed, majeure) in r.incompatibles() {
        if signales.insert(ed) {
            println!("  ⚠ {}", c.avis_incompatible(&ed, majeure));
        }
    }
}

/// Reste en ligne : livre ce qui attend et affiche ce qui arrive.
fn en_ligne(data: &Path) -> Result<()> {
    let c = open(data)?;
    let files = c.files_tor(data)?;
    let r = c.demarrer_reseau(data, files.clone(), true, c.couverture())?;
    println!("Online over Tor (Ctrl+C to quit). Address: {}", tavern::tor::adresse_onion(&client::public_bundle(data)?.ed)?);
    let (mut dernier, mut signales) = (None, HashSet::new());
    loop {
        signaler_incompatibles(&c, &r, &mut signales);
        let e = r.etat();
        if dernier.as_ref() != Some(&e) {
            match &e {
                EtatReseau::Demarrage(s) => println!("  {s}"),
                EtatReseau::EnLigne => println!("  reachable ({} object(s) waiting to be sent)", r.en_attente()),
                EtatReseau::Erreur(s) => println!("  ⚠ {s} (retrying in 30 s)"),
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
            // Lignes décalées : un message ne peut pas imiter un en-tête « ── from ... ── ».
            Event::Text { from, text } => println!("── from {} ──\n{}\n", qui(&from), client::indent(&text, "  ")),
            Event::File { from, nom, dossier, .. } => {
                println!("── from {} ── {} received, kept encrypted (tavern-cli files list)\n", qui(&from), tavern::recus::etiquette(&nom, dossier))
            }
            Event::Invited { by, group } => println!("── {by} invites you to group \"{}\" ──\n", group.name),
            Event::Removed { by, group } => println!("── {by} removed you from group \"{}\" ──\n", group.name),
            Event::RosterUpdated { by, group, epoch } => {
                println!("── list of group \"{}\" updated by {by} (epoch {epoch}) ──\n", group.name)
            }
            // Les messages déjà affichés ne peuvent plus perdre leur « ? ».
            Event::Confirmee(_) => {}
            Event::Warning(w) => eprintln!("⚠ {w}"),
        }
        Ok(())
    })?;
    println!("{} new message(s), {} envelope(s) for other recipients.", bilan.new, bilan.others);
    if a_confirmer {
        println!("{}", client::EXPLICATION_A_CONFIRMER);
    }
    if bilan.pending > 0 {
        println!(
            "{} message(s) pending (group list or attachment not arrived yet), retried at the next fetch.",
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
    use clap::CommandFactory;

    #[test]
    fn ligne_de_commande_coherente() {
        Cli::command().debug_assert();
    }

    /// L'aide est en anglais, avec les noms de commandes choisis, à la
    /// racine comme dans les sous-commandes.
    #[test]
    fn aide_en_anglais() {
        let mut c = Cli::command();
        c.build();
        let racine = c.render_help().to_string();
        for nom in ["init", "me", "contact", "group", "send", "fetch", "files", "wipe", "network", "online", "cover", "bridges", "room", "history"] {
            assert!(racine.contains(&format!("  {nom} ")), "« {nom} » absent de :\n{racine}");
        }
        let creer = c.find_subcommand_mut("group").unwrap().find_subcommand_mut("create").unwrap().render_help().to_string();
        assert!(creer.contains("Usage:") && creer.contains("--members") && creer.contains("--nick"), "{creer}");
        for francais in ["Utilisation", "Commandes", "Affiche", "Envoie", "groupe", "phrase de passe"] {
            assert!(!racine.contains(francais) && !creer.contains(francais), "« {francais} » dans l'aide");
        }
        let envoi = Cli::try_parse_from(["tavern-cli", "send", "--to", "bob", "--text", "salut"]).unwrap();
        assert!(matches!(envoi.cmd, Cmd::Send { to: Some(ref a), text: Some(ref t), .. } if a == "bob" && t == "salut"));
        assert!(Cli::try_parse_from(["tavern-cli", "envoyer"]).is_err(), "plus de noms français");
    }
}
