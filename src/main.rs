//! taverne : messagerie asynchrone de labo, sans serveur.
//!
//! La "boîte aux lettres" est un simple dossier : clé USB, partage réseau,
//! dossier synchronisé... Chacun y dépose des enveloppes chiffrées et relève
//! celles qu'il peut ouvrir.

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use taverne::envelope::{self, Kind, Plain};
use taverne::identity::{self, Identity, PublicBundle};
use taverne::session::{self, Lookup, Sessions};
use taverne::storage::{Store, write_atomic};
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
    /// Dépose un message chiffré dans une boîte aux lettres (un dossier)
    Envoyer {
        /// Nom du contact
        #[arg(long)]
        a: String,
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
        Cmd::Envoyer { a, boite, texte, fichier } => send(&data, &a, &boite, texte, fichier),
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

fn send(data: &Path, to: &str, boite: &Path, texte: Option<String>, fichier: Option<PathBuf>) -> Result<()> {
    let dest = PublicBundle::import(
        &fs::read_to_string(contact_path(data, to)?).with_context(|| format!("contact « {to} » inconnu"))?,
    )?;
    let me = load_identity(data)?;
    let (kind, name, content) = match (texte, fichier) {
        (Some(t), _) => (Kind::Text, String::new(), t.into_bytes()),
        (None, Some(f)) => {
            let name = f.file_name().and_then(|n| n.to_str()).unwrap_or("fichier").to_string();
            (Kind::File, name, fs::read(&f).with_context(|| format!("lecture de {}", f.display()))?)
        }
        _ => unreachable!(),
    };
    let store = Store::open(data.join("sessions"), &me)?;
    let mut sessions = store.load(&dest)?;
    let out = sessions.prepare_send(&me, &dest)?;
    let env = envelope::seal(&out, &Plain { kind, group: None, name, content })?;
    // L'état du ratchet est sauvegardé AVANT le dépôt : après un plantage,
    // une clé de message ne doit jamais resservir.
    store.save(&dest, &sessions)?;
    fs::create_dir_all(boite)?;
    // Nom de fichier aléatoire : il ne révèle ni l'expéditeur ni le destinataire.
    let mut rnd = [0u8; 16];
    OsRng.fill_bytes(&mut rnd);
    let path = boite.join(format!("{}.{ENVELOPE_EXT}", hex::encode(rnd)));
    write_atomic(&path, &env)?;
    println!("Déposé : {} ({} octets)", path.display(), env.len());
    Ok(())
}

fn receive(data: &Path, boite: &Path, sortie: Option<PathBuf>, supprimer: bool) -> Result<()> {
    let me = load_identity(data)?;
    let store = Store::open(data.join("sessions"), &me)?;
    let (names, bundles): (Vec<String>, Vec<PublicBundle>) = contacts(data)?.into_iter().unzip();
    let mut sessions: Vec<Sessions> = bundles.iter().map(|b| store.load(b)).collect::<Result<_>>()?;
    let seen_path = data.join("vus.txt");
    let mut seen: HashSet<String> =
        fs::read_to_string(&seen_path).unwrap_or_default().lines().map(str::to_string).collect();
    let out_dir = sortie.unwrap_or_else(|| data.join("recus"));

    let mut entries: Vec<PathBuf> = fs::read_dir(boite)
        .with_context(|| format!("boîte {} illisible", boite.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some(ENVELOPE_EXT))
        .collect();
    entries.sort();

    let (mut nouveaux, mut autres) = (0usize, 0usize);
    for path in entries {
        // Un fichier hostile de plusieurs Gio ne doit pas épuiser la mémoire :
        // on vérifie la taille AVANT de lire.
        match fs::metadata(&path) {
            Ok(m) if m.len() <= envelope::MAX_ENVELOPE_LEN as u64 => {}
            Ok(_) => {
                autres += 1;
                continue;
            }
            Err(_) => continue,
        }
        let Ok(bytes) = fs::read(&path) else { continue };
        let Some(id) = envelope::id(&bytes).map(hex::encode) else {
            autres += 1;
            continue;
        };
        // Déjà relevée : sa clé de message a été effacée, inutile d'essayer.
        if seen.contains(&id) {
            if supprimer {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        let Ok((init, header)) = envelope::split_header(&bytes) else {
            autres += 1;
            continue;
        };
        let found = match session::lookup(&me, &bundles, &sessions, Some(&init), &header) {
            Ok(Lookup::Found(f)) => f,
            Ok(Lookup::NotForUs) => {
                autres += 1;
                continue;
            }
            Ok(Lookup::Replay { contact }) => {
                eprintln!("⚠ {} : premier message de {} rejoué (ignoré)", path.display(), names[contact]);
                continue;
            }
            Err(e) => {
                eprintln!("⚠ {} : {e}", path.display());
                continue;
            }
        };
        let msg = match envelope::open_body(&found.mk, &bytes) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("⚠ {} : {e}", path.display());
                continue;
            }
        };
        let c = found.contact;
        let from = &names[c];
        match msg.kind {
            Kind::Text => {
                let t = String::from_utf8_lossy(&msg.content);
                println!("── de {from} ──\n{}\n", sanitize_terminal(&t));
            }
            Kind::File => {
                fs::create_dir_all(&out_dir)?;
                let dest = unique_path(&out_dir, &safe_file_name(&msg.name));
                write_atomic(&dest, &msg.content)?;
                println!("── de {from} ── fichier enregistré : {}\n", dest.display());
            }
            // Les groupes arrivent à l'étape 4.3.
            Kind::Roster => println!("── de {from} ── liste de groupe (pas encore prise en charge)\n"),
        }
        // Le message est affiché ou enregistré AVANT d'avancer le ratchet :
        // un plantage entre les deux le ferait relire, jamais perdre.
        sessions[c].commit(*found);
        store.save(&bundles[c], &sessions[c])?;
        nouveaux += 1;
        seen.insert(id);
        write_atomic(&seen_path, seen.iter().cloned().collect::<Vec<_>>().join("\n").as_bytes())?;
        if supprimer {
            let _ = fs::remove_file(&path);
        }
    }
    println!("{nouveaux} nouveau(x) message(s), {autres} enveloppe(s) pour d'autres destinataires.");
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
