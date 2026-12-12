//! taverne : messagerie asynchrone de labo, sans serveur.
//!
//! La "boîte aux lettres" est un simple dossier : clé USB, partage réseau,
//! dossier synchronisé... Chacun y dépose des enveloppes chiffrées et relève
//! celles qu'il peut ouvrir.

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use taverne::envelope::{self, GroupRef, Kind, Plain};
use taverne::group::{self, Decision, GroupState, Member, Roster};
use taverne::identity::{self, Identity, PublicBundle};
use taverne::session::{self, Lookup, Sessions};
use taverne::storage::{GroupStore, Store, write_atomic};
use rand::{RngCore, rngs::OsRng};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const ENVELOPE_EXT: &str = "tvn";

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
    /// Dépose un message chiffré dans une boîte aux lettres (un dossier)
    Envoyer {
        /// Nom du contact
        #[arg(long, conflicts_with = "groupe", required_unless_present = "groupe")]
        a: Option<String>,
        /// Nom (ou début de l'identifiant) du groupe
        #[arg(long)]
        groupe: Option<String>,
        /// Dossier boîte aux lettres
        #[arg(long)]
        boite: PathBuf,
        /// Texte à envoyer
        #[arg(long, conflicts_with = "fichier", required_unless_present = "fichier")]
        texte: Option<String>,
        /// Fichier à envoyer
        #[arg(long)]
        fichier: Option<PathBuf>,
    },
    /// Relève les messages qui te sont destinés dans une boîte aux lettres
    Relever {
        #[arg(long)]
        boite: PathBuf,
        /// Où enregistrer les fichiers reçus (par défaut : <data>/recus)
        #[arg(long)]
        sortie: Option<PathBuf>,
        /// Supprime de la boîte les enveloppes ouvertes avec succès
        #[arg(long)]
        supprimer: bool,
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
        boite: PathBuf,
    },
    /// Ajoute un contact à un groupe dont tu es propriétaire
    Ajouter {
        groupe: String,
        contact: String,
        /// Surnom dans le groupe (par défaut : le nom du contact)
        #[arg(long)]
        surnom: Option<String>,
        #[arg(long)]
        boite: PathBuf,
    },
    /// Retire un membre (par son surnom) d'un groupe dont tu es propriétaire
    Retirer {
        groupe: String,
        membre: String,
        #[arg(long)]
        boite: PathBuf,
    },
    /// Quitte un groupe : ses messages seront ignorés
    Quitter { groupe: String },
    /// Liste tes groupes et leurs membres
    Liste,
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
    let data = data_dir(cli.data)?;
    match cli.cmd {
        Cmd::Init => init(&data),
        Cmd::Moi => moi(&data),
        Cmd::Contact { cmd } => match cmd {
            ContactCmd::Ajouter { nom, cle } => contact_add(&data, &nom, &cle),
            ContactCmd::Liste => contact_list(&data),
            ContactCmd::Supprimer { nom } => {
                let p = contact_path(&data, &nom)?;
                fs::remove_file(&p).with_context(|| format!("contact « {nom} » introuvable"))?;
                println!("Contact « {nom} » supprimé.");
                Ok(())
            }
        },
        Cmd::Groupe { cmd } => group_cmd(&data, cmd),
        Cmd::Envoyer { a, groupe, boite, texte, fichier } => send(&data, a, groupe, &boite, texte, fichier),
        Cmd::Relever { boite, sortie, supprimer } => receive(&data, &boite, sortie, supprimer),
    }
}

/// Mode portable : tout vit à côté de l'exécutable, rien dans le système.
fn data_dir(flag: Option<PathBuf>) -> Result<PathBuf> {
    let dir = match flag {
        Some(d) => d,
        None => {
            let exe = std::env::current_exe().context("emplacement de l'exécutable introuvable")?;
            exe.parent().ok_or_else(|| anyhow!("dossier de l'exécutable introuvable"))?.join("taverne-data")
        }
    };
    fs::create_dir_all(dir.join("contacts"))?;
    Ok(dir)
}

fn passphrase(confirm: bool) -> Result<Zeroizing<String>> {
    // Pour les tests automatisés uniquement : une variable d'environnement
    // peut être lue par d'autres processus, à éviter en usage réel.
    if let Ok(p) = std::env::var("TAVERNE_PASSPHRASE") {
        return Ok(Zeroizing::new(p));
    }
    let p = Zeroizing::new(rpassword::prompt_password("Phrase de passe : ")?);
    if confirm {
        if p.chars().count() < 12 {
            bail!("phrase de passe trop courte (12 caractères minimum)");
        }
        let p2 = Zeroizing::new(rpassword::prompt_password("Confirmation : ")?);
        if *p != *p2 {
            bail!("les deux saisies diffèrent");
        }
    }
    Ok(p)
}

/// Une prekey sert 30 jours, puis une nouvelle la remplace.
const PREKEY_ROTATION: u64 = 30 * 24 * 3600;
/// Une prekey remplacée reste utilisable 90 jours (des contacts peuvent avoir
/// un ancien bundle), puis elle est effacée : les premiers messages qui
/// l'utilisaient deviennent illisibles, même si l'identité fuit plus tard.
const PREKEY_RETENTION: u64 = 90 * 24 * 3600;

fn load_identity(data: &Path) -> Result<Identity> {
    let f = fs::read(data.join("identite.key")).context("aucune identité : lance d'abord « taverne init »")?;
    let pass = passphrase(false)?;
    let mut id = Identity::decrypt(&f, pass.as_bytes())?;
    let now = identity::now_secs();
    let rotated = now.saturating_sub(id.prekeys[0].created) >= PREKEY_ROTATION;
    if rotated {
        id.rotate_prekey(now);
    }
    let pruned = id.prune_prekeys(now, PREKEY_RETENTION);
    if rotated || pruned > 0 {
        write_atomic(&data.join("identite.key"), &id.encrypt(pass.as_bytes())?)?;
        write_atomic(&data.join("identite.pub"), id.public.export().as_bytes())?;
    }
    if rotated {
        println!("Nouvelle prekey : redonne identite.pub aux contacts qui ne t'ont encore jamais écrit (même empreinte).");
    }
    Ok(id)
}

fn init(data: &Path) -> Result<()> {
    let key_path = data.join("identite.key");
    if key_path.exists() {
        bail!("une identité existe déjà dans {}", data.display());
    }
    let pass = passphrase(true)?;
    let id = Identity::generate();
    write_atomic(&key_path, &id.encrypt(pass.as_bytes())?)?;
    write_atomic(&data.join("identite.pub"), id.public.export().as_bytes())?;
    println!("Identité créée dans {}", data.display());
    println!("Empreinte : {}", id.public.fingerprint());
    println!("Donne le fichier identite.pub à tes contacts, et vérifiez l'empreinte de vive voix.");
    Ok(())
}

fn moi(data: &Path) -> Result<()> {
    let s = fs::read_to_string(data.join("identite.pub")).context("aucune identité : lance d'abord « taverne init »")?;
    let p = PublicBundle::import(&s)?;
    println!("Empreinte : {}", p.fingerprint());
    println!("Clé publique (fichier {}) :", data.join("identite.pub").display());
    println!("{}", p.export());
    Ok(())
}

fn contact_path(data: &Path, nom: &str) -> Result<PathBuf> {
    let ok = !nom.is_empty() && nom.len() <= 64 && nom.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !ok {
        bail!("nom de contact invalide (lettres, chiffres, - et _ uniquement)");
    }
    Ok(data.join("contacts").join(format!("{nom}.pub")))
}

fn contact_add(data: &Path, nom: &str, cle: &str) -> Result<()> {
    let text = if cle.trim_start().starts_with("taverne") { cle.to_string() } else { fs::read_to_string(cle)? };
    let p = PublicBundle::import(&text)?;
    let path = contact_path(data, nom)?;
    if path.exists() {
        let old = PublicBundle::import(&fs::read_to_string(&path)?)?;
        if !old.same_person(&p) {
            bail!("le contact « {nom} » existe déjà avec une AUTRE identité (empreinte {})", old.fingerprint());
        }
        if p.prekey_created <= old.prekey_created {
            println!("Contact « {nom} » déjà à jour.");
            return Ok(());
        }
        write_atomic(&path, p.export().as_bytes())?;
        println!("Contact « {nom} » mis à jour (nouvelle prekey, même empreinte).");
        return Ok(());
    }
    if let Some((autre, _)) = contacts(data)?.into_iter().find(|(_, c)| c.same_person(&p)) {
        bail!("cette clé est déjà enregistrée sous le nom « {autre} »");
    }
    write_atomic(&path, p.export().as_bytes())?;
    println!("Contact « {nom} » ajouté.");
    println!("Empreinte : {}", p.fingerprint());
    println!("Vérifie-la avec {nom} par un autre canal (de vive voix, idéalement).");
    Ok(())
}

fn contacts(data: &Path) -> Result<Vec<(String, PublicBundle)>> {
    let mut v = Vec::new();
    for e in fs::read_dir(data.join("contacts"))? {
        let path = e?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("pub") {
            continue;
        }
        let nom = path.file_stem().and_then(|s| s.to_str()).unwrap_or("?").to_string();
        match fs::read_to_string(&path).map_err(anyhow::Error::from).and_then(|s| PublicBundle::import(&s)) {
            Ok(p) => v.push((nom, p)),
            Err(e) => eprintln!("attention : contact « {nom} » illisible ({e})"),
        }
    }
    v.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(v)
}

fn contact_list(data: &Path) -> Result<()> {
    let c = contacts(data)?;
    if c.is_empty() {
        println!("Aucun contact.");
    }
    for (nom, p) in c {
        println!("{nom:<20} {}", p.fingerprint());
    }
    Ok(())
}

/// Contenu à envoyer, à partir des options --texte / --fichier.
fn payload(texte: Option<String>, fichier: Option<PathBuf>) -> Result<(Kind, String, Vec<u8>)> {
    match (texte, fichier) {
        (Some(t), _) => Ok((Kind::Text, String::new(), t.into_bytes())),
        (None, Some(f)) => {
            let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("fichier").to_string();
            let content = fs::read(&f).with_context(|| format!("lecture de {}", f.display()))?;
            Ok((Kind::File, name, content))
        }
        _ => bail!("indique --texte ou --fichier"),
    }
}

/// Chiffre `msg` pour `to` et le dépose dans la boîte. Renvoie la taille déposée.
fn deposit(boite: &Path, me: &Identity, store: &Store, to: &PublicBundle, msg: &Plain) -> Result<usize> {
    let mut sessions = store.load(to)?;
    let out = sessions.prepare_send(me, to)?;
    let env = envelope::seal(&out, msg)?;
    // L'état du ratchet est sauvegardé AVANT le dépôt : après un plantage,
    // une clé de message ne doit jamais resservir.
    store.save(to, &sessions)?;
    fs::create_dir_all(boite)?;
    // Nom de fichier aléatoire : il ne révèle ni l'expéditeur ni le destinataire.
    let mut rnd = [0u8; 16];
    OsRng.fill_bytes(&mut rnd);
    write_atomic(&boite.join(format!("{}.{ENVELOPE_EXT}", hex::encode(rnd))), &env)?;
    Ok(env.len())
}

fn send(data: &Path, to: Option<String>, groupe: Option<String>, boite: &Path, texte: Option<String>, fichier: Option<PathBuf>) -> Result<()> {
    let (kind, name, content) = payload(texte, fichier)?;
    let me = load_identity(data)?;
    let store = Store::open(data.join("sessions"), &me)?;
    if let Some(to) = to {
        let dest = PublicBundle::import(
            &fs::read_to_string(contact_path(data, &to)?).with_context(|| format!("contact « {to} » inconnu"))?,
        )?;
        let n = deposit(boite, &me, &store, &dest, &Plain { kind, group: None, name, content })?;
        println!("Déposé pour {to} ({n} octets).");
        return Ok(());
    }
    let groupe = groupe.ok_or_else(|| anyhow!("indique --a ou --groupe"))?;
    let gstore = GroupStore::open(data.join("groupes"), &me)?;
    let (groups, _) = gstore.load_all()?;
    let g = find_group(&groups, &groupe)?;
    if !g.is_member(&me.public.core) {
        bail!("tu ne fais plus partie du groupe « {} »", g.roster.name);
    }
    let known = contacts(data)?;
    let group = Some(GroupRef { id: g.roster.id, epoch: g.roster.epoch });
    let recipients: Vec<&Member> = g.roster.members.iter().filter(|m| m.bundle.core != me.public.core).collect();
    let (mut n, mut total) = (0, 0);
    // Un fichier pour plusieurs membres est chiffré une seule fois et déposé
    // à part ; chaque membre ne reçoit que sa référence (nom, clé, empreinte).
    let msg = if kind == Kind::File && recipients.len() > 1 {
        let (blob, r) = envelope::seal_attachment(&content)?;
        fs::create_dir_all(boite)?;
        // Déposée AVANT les références qui la désignent.
        write_atomic(&boite.join(r.file_name()), &blob)?;
        total += blob.len();
        Plain { kind: Kind::Attachment, group, name, content: r.to_bytes() }
    } else {
        Plain { kind, group, name, content }
    };
    // Pas de clé de groupe : une enveloppe par membre, chacune par sa session.
    for m in recipients {
        let to = freshest(&known, &m.bundle);
        total += deposit(boite, &me, &store, &to, &msg)?;
        n += 1;
    }
    println!("Déposé pour {n} membre(s) de « {} » ({total} octets).", g.roster.name);
    Ok(())
}

/// Bundle le plus récent d'une personne : celui du contact s'il est plus
/// récent que celui de la liste du groupe (prekey plus fraîche).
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
        _ => bail!("plusieurs groupes s'appellent « {q} » : désigne-le par son identifiant (taverne groupe liste)"),
    }
    let by_id: Vec<&GroupState> =
        groups.iter().filter(|g| q.len() >= 4 && hex::encode(g.roster.id).starts_with(&q.to_lowercase())).collect();
    match by_id.len() {
        1 => Ok(by_id[0]),
        0 => bail!("groupe « {q} » introuvable"),
        _ => bail!("identifiant « {q} » ambigu"),
    }
}

fn contact_bundle(known: &[(String, PublicBundle)], nom: &str) -> Result<PublicBundle> {
    known.iter().find(|(n, _)| n == nom).map(|(_, b)| b.clone()).ok_or_else(|| anyhow!("contact « {nom} » inconnu"))
}

/// Envoie la liste à ses membres, et aux anciens membres retirés (pour
/// qu'ils sachent qu'ils ne font plus partie du groupe).
fn publish(boite: &Path, me: &Identity, store: &Store, known: &[(String, PublicBundle)], r: &Roster, retires: &[PublicBundle]) -> Result<usize> {
    let msg = Plain { kind: Kind::Roster, group: Some(GroupRef { id: r.id, epoch: r.epoch }), name: String::new(), content: r.to_bytes() };
    let mut n = 0;
    for b in r.members.iter().map(|m| &m.bundle).chain(retires).filter(|b| b.core != me.public.core) {
        deposit(boite, me, store, &freshest(known, b), &msg)?;
        n += 1;
    }
    Ok(n)
}

fn group_cmd(data: &Path, cmd: GroupeCmd) -> Result<()> {
    let me = load_identity(data)?;
    let store = Store::open(data.join("sessions"), &me)?;
    let gstore = GroupStore::open(data.join("groupes"), &me)?;
    let (groups, errs) = gstore.load_all()?;
    for e in errs {
        eprintln!("⚠ {e}");
    }
    let known = contacts(data)?;
    let membre = |nom: &str| -> Result<Member> { Ok(Member { nick: nom.to_string(), bundle: contact_bundle(&known, nom)? }) };
    match cmd {
        GroupeCmd::Creer { nom, membres, surnom, boite } => {
            let ms = membres.iter().map(|n| membre(n)).collect::<Result<Vec<_>>>()?;
            let r = Roster::create(&me, &surnom, &nom, ms)?;
            gstore.save(&GroupState { roster: r.clone(), left: false })?;
            let n = publish(&boite, &me, &store, &known, &r, &[])?;
            println!("Groupe « {nom} » créé ({}), invitation déposée pour {n} membre(s).", hex::encode(&r.id[..4]));
        }
        GroupeCmd::Ajouter { groupe, contact, surnom, boite } => {
            let g = find_group(&groups, &groupe)?;
            let mut m = membre(&contact)?;
            if let Some(s) = surnom {
                m.nick = s;
            }
            if g.roster.member(&m.bundle.core).is_some() {
                bail!("{contact} fait déjà partie du groupe");
            }
            let mut ms = others(g, &me, &known);
            ms.push(m);
            let r = g.roster.next(&me, ms)?;
            gstore.save(&GroupState { roster: r.clone(), left: false })?;
            let n = publish(&boite, &me, &store, &known, &r, &[])?;
            println!("{contact} ajouté à « {} » (époque {}), liste déposée pour {n} membre(s).", r.name, r.epoch);
        }
        GroupeCmd::Retirer { groupe, membre: nick, boite } => {
            let g = find_group(&groups, &groupe)?;
            let mut ms = others(g, &me, &known);
            let i = ms.iter().position(|m| m.nick == nick).ok_or_else(|| anyhow!("aucun membre « {nick} » (le propriétaire ne peut pas se retirer)"))?;
            let retire = ms.remove(i);
            let r = g.roster.next(&me, ms)?;
            gstore.save(&GroupState { roster: r.clone(), left: false })?;
            let n = publish(&boite, &me, &store, &known, &r, &[retire.bundle])?;
            println!("{nick} retiré de « {} » (époque {}), liste déposée pour {n} personne(s).", r.name, r.epoch);
        }
        GroupeCmd::Quitter { groupe } => {
            let g = find_group(&groups, &groupe)?;
            if g.roster.is_owner(&me.public.core) {
                bail!("le propriétaire ne peut pas quitter son groupe (il n'y a pas encore de transmission)");
            }
            gstore.save(&GroupState { roster: g.roster.clone(), left: true })?;
            println!("Tu as quitté « {} » : ses messages seront ignorés.", g.roster.name);
        }
        GroupeCmd::Liste => {
            if groups.is_empty() {
                println!("Aucun groupe.");
            }
            for g in &groups {
                let r = &g.roster;
                let etat = if g.left {
                    " — quitté"
                } else if r.member(&me.public.core).is_none() {
                    " — tu en as été retiré"
                } else if r.is_owner(&me.public.core) {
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

/// Membres actuels sauf le propriétaire, avec des bundles rafraîchis par
/// les contacts quand c'est possible.
fn others(g: &GroupState, me: &Identity, known: &[(String, PublicBundle)]) -> Vec<Member> {
    g.roster
        .members
        .iter()
        .filter(|m| m.bundle.core != me.public.core)
        .map(|m| Member { nick: m.nick.clone(), bundle: freshest(known, &m.bundle) })
        .collect()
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
                    p.names.push(format!("{} (membre de {})", m.nick, g.roster.name));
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
    me: &'a Identity,
    store: Store,
    gstore: GroupStore,
    known: Vec<(String, PublicBundle)>,
    contacts: Vec<PublicBundle>,
    groups: Vec<GroupState>,
    peers: Peers,
    seen: HashSet<String>,
    seen_path: PathBuf,
    out_dir: PathBuf,
    boite: PathBuf,
    /// Une liste reçue a ajouté des correspondants pendant cette passe.
    peers_changed: bool,
}

impl Inbox<'_> {
    fn process(&mut self, path: &Path) -> Result<Outcome> {
        // Un fichier hostile de plusieurs Gio ne doit pas épuiser la mémoire :
        // on vérifie la taille AVANT de lire.
        match fs::metadata(path) {
            Ok(m) if m.len() <= envelope::MAX_ENVELOPE_LEN as u64 => {}
            _ => return Ok(Outcome::NotForUs),
        }
        let Ok(bytes) = fs::read(path) else { return Ok(Outcome::NotForUs) };
        let Some(id) = envelope::id(&bytes).map(hex::encode) else { return Ok(Outcome::NotForUs) };
        // Déjà relevée : sa clé de message a été effacée, inutile d'essayer.
        if self.seen.contains(&id) {
            return Ok(Outcome::Done);
        }
        let Ok((init, header)) = envelope::split_header(&bytes) else { return Ok(Outcome::NotForUs) };
        let p = &self.peers;
        let found = match session::lookup(self.me, &p.bundles, &p.sessions, Some(&init), &header)? {
            Lookup::Found(f) => f,
            Lookup::NotForUs => return Ok(Outcome::NotForUs),
            Lookup::Replay { contact } => bail!("premier message de {} rejoué (ignoré)", p.names[contact]),
        };
        let msg = envelope::open_body(&found.mk, &bytes)?;
        let c = found.contact;
        let from = sanitize_terminal(&p.names[c]);
        let mut new = false;
        match group::decide(&msg, &p.bundles[c], &self.me.public.core, &self.groups, &self.contacts) {
            Decision::Defer => return Ok(Outcome::Deferred),
            Decision::Drop(raison) => {
                if !raison.is_empty() {
                    eprintln!("⚠ de {from} : {raison}");
                }
            }
            Decision::Show { group } => {
                let label = match group {
                    Some(i) => {
                        let r = &self.groups[i].roster;
                        let nick = r.member(&p.bundles[c].core).map(|m| m.nick.as_str()).unwrap_or("?");
                        format!("{} @ {}", sanitize_terminal(nick), sanitize_terminal(&r.name))
                    }
                    None => from,
                };
                if !self.show(&label, &msg)? {
                    // Pièce jointe pas encore arrivée dans la boîte (synchro en retard).
                    return Ok(Outcome::Deferred);
                }
                new = true;
            }
            Decision::NewRoster { group, roster } => {
                let roster = *roster;
                let nom = sanitize_terminal(&roster.name);
                match group {
                    None => println!("── {from} t'invite dans le groupe « {nom} » ──\n"),
                    Some(_) if roster.member(&self.me.public.core).is_none() => {
                        println!("── {from} t'a retiré du groupe « {nom} » ──\n")
                    }
                    Some(_) => println!("── liste du groupe « {nom} » mise à jour par {from} (époque {}) ──\n", roster.epoch),
                }
                let st = GroupState { roster, left: false };
                self.gstore.save(&st)?;
                match group {
                    Some(i) => self.groups[i] = st,
                    None => self.groups.push(st),
                }
                new = true;
            }
        }
        // Le message est affiché ou enregistré AVANT d'avancer le ratchet :
        // un plantage entre les deux le ferait relire, jamais perdre.
        self.peers.sessions[c].commit(*found);
        self.store.save(&self.peers.bundles[c], &self.peers.sessions[c])?;
        self.seen.insert(id);
        write_atomic(&self.seen_path, self.seen.iter().cloned().collect::<Vec<_>>().join("\n").as_bytes())?;
        if new && msg.kind == Kind::Roster {
            // De nouveaux membres peuvent nous écrire : on les ajoute aux correspondants.
            self.peers = Peers::load(self.me, &self.store, &self.known, &self.groups)?;
            self.peers_changed = true;
        }
        Ok(if new { Outcome::New } else { Outcome::Done })
    }

    /// `Ok(false)` : pièce jointe absente de la boîte, à réessayer plus tard.
    fn show(&self, label: &str, msg: &Plain) -> Result<bool> {
        match msg.kind {
            Kind::Text => {
                let t = String::from_utf8_lossy(&msg.content);
                println!("── de {label} ──\n{}\n", sanitize_terminal(&t));
            }
            Kind::File => {
                fs::create_dir_all(&self.out_dir)?;
                let dest = unique_path(&self.out_dir, &safe_file_name(&msg.name));
                write_atomic(&dest, &msg.content)?;
                println!("── de {label} ── fichier enregistré : {}\n", dest.display());
            }
            Kind::Attachment => {
                let r = envelope::AttachmentRef::from_bytes(&msg.content)?;
                let path = self.boite.join(r.file_name());
                match fs::metadata(&path) {
                    Ok(m) if m.len() <= envelope::MAX_ENVELOPE_LEN as u64 => {}
                    Ok(_) => bail!("pièce jointe trop grosse"),
                    Err(_) => return Ok(false),
                }
                let content = envelope::open_attachment(&r, &fs::read(&path)?)?;
                fs::create_dir_all(&self.out_dir)?;
                let dest = unique_path(&self.out_dir, &safe_file_name(&msg.name));
                write_atomic(&dest, &content)?;
                println!("── de {label} ── fichier enregistré : {}
", dest.display());
            }
            Kind::Roster => {}
        }
        Ok(true)
    }
}

fn receive(data: &Path, boite: &Path, sortie: Option<PathBuf>, supprimer: bool) -> Result<()> {
    let me = load_identity(data)?;
    let store = Store::open(data.join("sessions"), &me)?;
    let gstore = GroupStore::open(data.join("groupes"), &me)?;
    let (groups, errs) = gstore.load_all()?;
    for e in errs {
        eprintln!("⚠ {e}");
    }
    let known = contacts(data)?;
    let peers = Peers::load(&me, &store, &known, &groups)?;
    let seen_path = data.join("vus.txt");
    let seen = fs::read_to_string(&seen_path).unwrap_or_default().lines().map(str::to_string).collect();
    let mut inbox = Inbox {
        me: &me,
        store,
        gstore,
        contacts: known.iter().map(|(_, b)| b.clone()).collect(),
        known,
        groups,
        peers,
        seen,
        seen_path,
        out_dir: sortie.unwrap_or_else(|| data.join("recus")),
        boite: boite.to_path_buf(),
        peers_changed: false,
    };

    let mut pending: Vec<PathBuf> = fs::read_dir(boite)
        .with_context(|| format!("boîte {} illisible", boite.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some(ENVELOPE_EXT))
        .collect();
    pending.sort();

    // Plusieurs passes : un message de groupe peut arriver avant la liste qui
    // ajoute son expéditeur (enveloppe pas encore reconnue, ou mise en
    // attente). On recommence tant que des messages se débloquent.
    let (mut nouveaux, mut autres) = (0usize, 0usize);
    loop {
        let mut deferred = Vec::new();
        let mut unknown = Vec::new();
        let mut progress = false;
        inbox.peers_changed = false;
        for path in pending {
            let ouverte = match inbox.process(&path) {
                Ok(Outcome::New) => {
                    nouveaux += 1;
                    progress = true;
                    true
                }
                Ok(Outcome::Done) => true,
                Ok(Outcome::NotForUs) => {
                    unknown.push(path);
                    continue;
                }
                Ok(Outcome::Deferred) => {
                    deferred.push(path);
                    continue;
                }
                Err(e) => {
                    eprintln!("⚠ {} : {e}", path.display());
                    false
                }
            };
            // Seules les enveloppes qu'on a ouvertes sont supprimées : les
            // autres appartiennent à d'autres destinataires.
            if supprimer && ouverte {
                let _ = fs::remove_file(&path);
            }
        }
        if inbox.peers_changed {
            deferred.extend(unknown);
        } else {
            autres += unknown.len();
        }
        pending = deferred;
        if pending.is_empty() || !progress {
            break;
        }
    }
    println!("{nouveaux} nouveau(x) message(s), {autres} enveloppe(s) pour d'autres destinataires.");
    if !pending.is_empty() {
        println!(
            "{} message(s) en attente (liste de groupe ou pièce jointe pas encore arrivée), réessayés à la prochaine relève.",
            pending.len()
        );
    }
    Ok(())
}

/// Un texte reçu ne doit JAMAIS pouvoir piloter ton terminal (séquences
/// d'échappement ANSI). C'est exactement le genre de surface d'attaque qui a
/// mené à la faille zero-click du client terminal SimpleX en 2026.
fn sanitize_terminal(s: &str) -> String {
    s.chars().map(|c| if c.is_control() && c != '\n' && c != '\t' { '�' } else { c }).collect()
}

/// Un nom de fichier reçu ne doit jamais permettre d'écrire ailleurs
/// ("../../.bashrc", chemins absolus, noms réservés Windows...).
fn safe_file_name(name: &str) -> String {
    let base = Path::new(name).file_name().and_then(|n| n.to_str()).unwrap_or("");
    let cleaned: String = base
        .chars()
        .map(|c| if c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') { c } else { '_' })
        .collect();
    let cleaned = cleaned.trim_matches(|c| c == '.' || c == ' ').to_string();
    let stem = cleaned.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = ["CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "LPT1", "LPT2", "LPT3"];
    if cleaned.is_empty() || reserved.contains(&stem.as_str()) {
        "fichier_recu".to_string()
    } else {
        cleaned.chars().take(120).collect()
    }
}

fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    if !p.exists() {
        return p;
    }
    (1..).map(|i| dir.join(format!("{i}_{name}"))).find(|p| !p.exists()).unwrap()
}
