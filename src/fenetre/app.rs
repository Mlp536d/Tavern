//! L'application egui : écrans d'identité et de boîte, puis la messagerie
//! (liste des conversations à gauche, conversation à droite).
//!
//! Tout passe par [`Client`] : aucune logique crypto ni de stockage ici.
//! Comme le salon terminal, la fenêtre relève la boîte toutes les 5 secondes,
//! sur le fil de l'interface (une grosse boîte la fige le temps de la relève).

use super::etat::{Cle, Etat, Genre, InfoGroupe};
use eframe::egui::{self, Color32, FontFamily, RichText};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use taverne::commande::{self, AIDE, Commande};
use taverne::recus::Recu;
use taverne::transport::BoiteDossier;
use taverne::effacement::{CONFIRMATION, effacer_tout};
use taverne::statut::{Niveau, Statut};
use taverne::client::{self, Client, ContactAdded, Content, ReceiveOptions, Target, heure_locale, sanitize_terminal};
use zeroize::Zeroizing;

/// Délai entre deux relèves automatiques.
const RELEVE: Duration = Duration::from_secs(5);

// ─── Couleurs : vert phosphore sur noir, comme le salon terminal ──────────

const VERT: Color32 = Color32::from_rgb(0x33, 0xff, 0x33);
const NOIR: Color32 = Color32::from_rgb(0x05, 0x08, 0x05);
const GRIS: Color32 = Color32::from_rgb(0x80, 0x80, 0x80);
const JAUNE: Color32 = Color32::from_rgb(0xff, 0xd7, 0x00);
const MOI: Color32 = Color32::from_rgb(0xff, 0x87, 0x87);

/// Couleurs des pseudos, lisibles sur noir et distinctes du vert des
/// messages (même palette que le salon terminal).
const PALETTE: [Color32; 8] = [
    Color32::from_rgb(0x5f, 0xd7, 0xff),
    Color32::from_rgb(0xff, 0x87, 0xff),
    Color32::from_rgb(0xff, 0xaf, 0x5f),
    Color32::from_rgb(0x87, 0xaf, 0xff),
    Color32::from_rgb(0xd7, 0xd7, 0x87),
    Color32::from_rgb(0xaf, 0x87, 0xff),
    Color32::from_rgb(0x5f, 0xd7, 0xaf),
    Color32::from_rgb(0xff, 0xff, 0xff),
];

/// Couleur stable d'un pseudo (hachage FNV-1a : la même d'une exécution à l'autre).
fn couleur_pseudo(nom: &str) -> Color32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in nom.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    PALETTE[h as usize % PALETTE.len()]
}

/// Thème : fond noir, texte vert phosphore, police à chasse fixe partout.
pub fn theme(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(VERT);
    v.panel_fill = NOIR;
    v.window_fill = Color32::from_rgb(0x0a, 0x12, 0x0a);
    v.extreme_bg_color = Color32::from_rgb(0x0c, 0x18, 0x0c);
    v.selection.bg_fill = Color32::from_rgb(0x14, 0x4d, 0x14);
    v.selection.stroke.color = VERT;
    v.hyperlink_color = VERT;
    ctx.set_visuals(v);
    // La police à chasse fixe d'egui n'a pas d'emoji : on
    // lui donne en secours les polices de la famille proportionnelle, qui
    // les contiennent. Sinon, ils s'afficheraient en carrés vides.
    let mut polices = egui::FontDefinitions::default();
    let secours = polices.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let fixe = polices.families.entry(FontFamily::Monospace).or_default();
    for p in secours {
        if !fixe.contains(&p) {
            fixe.push(p);
        }
    }
    ctx.set_fonts(polices);
    ctx.all_styles_mut(|s| {
        for f in s.text_styles.values_mut() {
            f.family = FontFamily::Monospace;
        }
    });
}


// ─── Les écrans ───────────────────────────────────────────────────────────

enum Ecran {
    /// Le dossier de données est inutilisable : rien d'autre à faire.
    Erreur(String),
    Creation { pass: Zeroizing<String>, confirmation: Zeroizing<String>, erreur: Option<String> },
    Deverrouillage { pass: Zeroizing<String>, erreur: Option<String> },
    Boite { client: Box<Client>, chemin: String, erreur: Option<String> },
    Messagerie(Box<Messagerie>),
}

/// Ce qu'un écran demande à la fin d'une image.
enum Action {
    Identite(Box<Client>),
    Boite(PathBuf),
}

pub struct App {
    data: PathBuf,
    ecran: Ecran,
    /// Derniers appuis sur Échap (pour le triple Échap de l'effacement d'urgence).
    echap: Vec<Instant>,
    /// Effacement d'urgence demandé : mot de confirmation saisi, et erreur éventuelle.
    effacement: Option<(String, Option<String>)>,
}

/// Trois appuis sur Échap dans ce délai ouvrent l'effacement d'urgence.
const TRIPLE_ECHAP: Duration = Duration::from_secs(2);

impl App {
    pub fn new(data: Result<PathBuf, anyhow::Error>) -> Self {
        match data {
            Ok(data) => {
                let ecran = if client::has_identity(&data) {
                    Ecran::Deverrouillage { pass: Zeroizing::default(), erreur: None }
                } else {
                    Ecran::Creation { pass: Zeroizing::default(), confirmation: Zeroizing::default(), erreur: None }
                };
                App { data, ecran, echap: Vec::new(), effacement: None }
            }
            Err(e) => App { data: PathBuf::new(), ecran: Ecran::Erreur(format!("{e:#}")), echap: Vec::new(), effacement: None },
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Triple Échap, sur tous les écrans (même verrouillé) : effacement d'urgence.
        if self.effacement.is_none() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.echap.retain(|t| t.elapsed() < TRIPLE_ECHAP);
            self.echap.push(Instant::now());
            if self.echap.len() >= 3 {
                self.echap.clear();
                self.effacement = Some((String::new(), None));
            }
        }
        let action = match &mut self.ecran {
            Ecran::Erreur(e) => {
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.colored_label(JAUNE, format!("Dossier de données inutilisable : {e}"));
                });
                None
            }
            Ecran::Creation { pass, confirmation, erreur } => ecran_creation(ui, &self.data, pass, confirmation, erreur),
            Ecran::Deverrouillage { pass, erreur } => ecran_deverrouillage(ui, &self.data, pass, erreur),
            Ecran::Boite { chemin, erreur, .. } => ecran_boite(ui, chemin, erreur),
            Ecran::Messagerie(m) => {
                m.image(ui);
                if std::mem::take(&mut m.demande_effacement) {
                    self.effacement = Some((String::new(), None));
                }
                None
            }
        };
        self.dialogue_effacement(ui.ctx());
        match action {
            Some(Action::Identite(c)) => {
                let chemin = c.boite_memorisee().map(|b| b.display().to_string()).unwrap_or_default();
                self.ecran = Ecran::Boite { client: c, chemin, erreur: None };
            }
            Some(Action::Boite(boite)) => {
                if let Ecran::Boite { client, .. } = std::mem::replace(&mut self.ecran, Ecran::Erreur(String::new())) {
                    let _ = client.memoriser_boite(&boite);
                    self.ecran = Ecran::Messagerie(Box::new(Messagerie::new(*client, boite)));
                }
            }
            None => {}
        }
    }
}

impl App {
    /// Dialogue de l'effacement d'urgence. Une fois confirmé, tout est détruit
    /// et le programme s'arrête aussitôt : plus rien ne doit être écrit
    /// (une relève recréerait des sessions).
    fn dialogue_effacement(&mut self, ctx: &egui::Context) {
        let Some((saisie, erreur)) = &mut self.effacement else { return };
        let mut annuler = false;
        let mut confirmer = false;
        egui::Window::new("Effacement d'urgence")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.colored_label(JAUNE, "Identité, contacts, sessions, groupes et fichiers reçus seront détruits.");
                ui.label("C'est irréversible. La boîte aux lettres n'est pas touchée.");
                ui.add_space(6.0);
                ui.label(format!("Tape {CONFIRMATION} pour confirmer :"));
                let r = ui.add(egui::TextEdit::singleline(saisie).desired_width(200.0));
                r.request_focus();
                let pret = saisie.as_str() == CONFIRMATION;
                if let Some(e) = erreur {
                    ui.colored_label(JAUNE, e.as_str());
                }
                ui.horizontal(|ui| {
                    confirmer = ui.add_enabled(pret, egui::Button::new("Effacer définitivement")).clicked() || (pret && entree(ui, &r));
                    annuler = ui.button("Annuler").clicked();
                });
            });
        if annuler {
            self.effacement = None;
        } else if confirmer {
            // La boîte à épargner, si on la connaît (son chemin retenu est chiffré).
            let boite = match &self.ecran {
                Ecran::Messagerie(m) => Some(m.boite.clone()),
                Ecran::Boite { chemin, .. } if !chemin.trim().is_empty() => Some(PathBuf::from(chemin.trim())),
                _ => None,
            };
            let b = effacer_tout(&self.data, boite.as_deref());
            if b.identite_detruite {
                std::process::exit(0);
            }
            // Le plus grave a échoué : on le dit, sans quitter.
            let detail = b.erreurs.first().map(|e| sanitize_terminal(e)).unwrap_or_default();
            if let Some((_, erreur)) = &mut self.effacement {
                *erreur = Some(format!("identite.key n'a pas pu être détruit : {detail}"));
            }
        }
    }
}

/// Cadre centré des écrans d'accueil.
fn accueil<R>(ui: &mut egui::Ui, titre: &str, contenu: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::CentralPanel::default()
        .show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(ui.available_height() * 0.2);
                ui.heading(RichText::new("taverne").strong());
                ui.label(RichText::new("messagerie chiffrée, sans serveur").color(GRIS));
                ui.add_space(24.0);
                ui.label(RichText::new(titre).strong());
                ui.add_space(8.0);
                contenu(ui)
            })
            .inner
        })
        .inner
}

fn champ_secret(ui: &mut egui::Ui, s: &mut Zeroizing<String>, indice: &str) -> egui::Response {
    ui.add(egui::TextEdit::singleline(&mut **s).password(true).hint_text(indice_gris(indice)).desired_width(320.0))
}

/// Texte d'exemple d'un champ, en gris : en vert, on le prendrait pour une saisie.
fn indice_gris(t: &str) -> RichText {
    RichText::new(t.to_string()).color(GRIS)
}

/// Donne le curseur à ce champ si aucun autre ne l'a (premier champ d'un écran).
/// Pas à un champ qui vient de le perdre : `lost_focus()` est évalué à la
/// demande, et la touche Entrée qui l'a fait perdre serait oubliée.
fn focus_initial(ui: &egui::Ui, r: &egui::Response) {
    if !r.lost_focus() && ui.memory(|m| m.focused().is_none()) {
        r.request_focus();
    }
}

fn erreur(ui: &mut egui::Ui, e: &Option<String>) {
    if let Some(e) = e {
        ui.colored_label(JAUNE, e);
    }
}

fn entree(ui: &egui::Ui, r: &egui::Response) -> bool {
    r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

fn ecran_creation(
    ui: &mut egui::Ui,
    data: &Path,
    pass: &mut Zeroizing<String>,
    confirmation: &mut Zeroizing<String>,
    err: &mut Option<String>,
) -> Option<Action> {
    accueil(ui, "Crée ton identité", |ui| {
        ui.label(RichText::new(format!("Tes clés seront rangées dans {}", data.display())).color(GRIS));
        ui.label(RichText::new("protégées par une phrase de passe (12 caractères au moins).").color(GRIS));
        ui.add_space(8.0);
        let r1 = champ_secret(ui, pass, "phrase de passe");
        focus_initial(ui, &r1);
        let r = champ_secret(ui, confirmation, "confirmation");
        erreur(ui, err);
        if ui.button("Créer").clicked() || entree(ui, &r) {
            if **pass != **confirmation {
                *err = Some("les deux saisies diffèrent".into());
                return None;
            }
            match Client::init(data, pass.as_bytes()) {
                Ok(c) => return Some(Action::Identite(Box::new(c))),
                Err(e) => *err = Some(format!("{e:#}")),
            }
        }
        None
    })
}

fn ecran_deverrouillage(ui: &mut egui::Ui, data: &Path, pass: &mut Zeroizing<String>, err: &mut Option<String>) -> Option<Action> {
    accueil(ui, "Déverrouille ton identité", |ui| {
        let r = champ_secret(ui, pass, "phrase de passe");
        focus_initial(ui, &r);
        erreur(ui, err);
        if ui.button("Ouvrir").clicked() || entree(ui, &r) {
            // Argon2 prend une fraction de seconde : la fenêtre attend.
            match Client::open(data, pass.as_bytes()) {
                Ok(c) => return Some(Action::Identite(Box::new(c))),
                Err(e) => {
                    *err = Some(format!("{e:#}"));
                    pass.clear();
                }
            }
        }
        None
    })
}

fn ecran_boite(ui: &mut egui::Ui, chemin: &mut String, err: &mut Option<String>) -> Option<Action> {
    accueil(ui, "Où est la boîte aux lettres ?", |ui| {
        ui.label(RichText::new("Le dossier partagé où chacun dépose ses enveloppes").color(GRIS));
        ui.label(RichText::new("(clé USB, partage réseau, dossier synchronisé...).").color(GRIS));
        ui.add_space(8.0);
        let exemple = if cfg!(windows) { "ex. E:\\boite" } else { "ex. /media/cle/boite" };
        let r = ui.add(egui::TextEdit::singleline(chemin).hint_text(indice_gris(exemple)).desired_width(420.0));
        focus_initial(ui, &r);
        erreur(ui, err);
        if ui.button("Ouvrir la boîte").clicked() || entree(ui, &r) {
            let p = PathBuf::from(chemin.trim());
            if chemin.trim().is_empty() {
                *err = Some("indique un dossier".into());
            } else if let Err(e) = fs::create_dir_all(&p) {
                *err = Some(format!("dossier impossible à créer : {e}"));
            } else {
                return Some(Action::Boite(p));
            }
        }
        None
    })
}

// ─── La messagerie ────────────────────────────────────────────────────────

/// Petites fenêtres par-dessus la messagerie.
enum Dialogue {
    MaCle,
    AjouterContact { nom: String, cle: String, resultat: Option<Result<String, String>> },
    CreerGroupe { nom: String, surnom: String, choix: Vec<(String, bool)>, erreur: Option<String> },
    Fichier { chemin: String },
    ChangerBoite { chemin: String, erreur: Option<String> },
    Aide,
    /// Fichiers reçus (chiffrés) ; `choisi` : celui qu'on enregistre, vers `chemin`.
    Recus { liste: Vec<Recu>, erreurs: Vec<String>, choisi: Option<usize>, chemin: String, resultat: Option<Result<String, String>> },
}

struct Messagerie {
    client: Client,
    boite: PathBuf,
    etat: Etat,
    /// Contacts et leur empreinte (pour l'en-tête d'une conversation).
    contacts: Vec<(String, String)>,
    /// Membres du groupe affiché, si on a demandé à les voir.
    membres: Option<(Cle, Vec<String>)>,
    saisie: String,
    derniere_releve: Option<Instant>,
    /// État de la relève (pastille sous le titre).
    statut: Statut,
    dialogue: Option<Dialogue>,
    titre: String,
    /// `/effacer` tapé : l'application ouvre le dialogue d'effacement.
    demande_effacement: bool,
}

impl Messagerie {
    fn new(client: Client, boite: PathBuf) -> Self {
        let mut m = Messagerie {
            client,
            boite,
            etat: Etat::default(),
            contacts: Vec::new(),
            membres: None,
            saisie: String::new(),
            derniere_releve: None,
            statut: Statut::default(),
            dialogue: None,
            titre: String::new(),
            demande_effacement: false,
        };
        if m.client.prekey_renewed() {
            m.etat.alerte = Some("nouvelle prekey : redonne ta clé (« ma clé ») aux contacts qui ne t'ont jamais écrit".into());
        }
        m.synchroniser();
        m
    }

    /// Relit contacts et groupes depuis le client.
    fn synchroniser(&mut self) {
        match self.client.contacts() {
            Ok((c, _)) => self.contacts = c.iter().map(|(n, b)| (n.clone(), b.fingerprint())).collect(),
            Err(e) => self.etat.alerte = Some(sanitize_terminal(&format!("contacts illisibles : {e:#}"))),
        }
        let moi = self.client.public().core.clone();
        let groupes = match self.client.groups() {
            Ok((g, _)) => g
                .iter()
                .map(|g| InfoGroupe { id: g.roster.id, nom: sanitize_terminal(&g.roster.name), actif: g.is_member(&moi) })
                .collect(),
            Err(e) => {
                self.etat.alerte = Some(sanitize_terminal(&format!("groupes illisibles : {e:#}")));
                Vec::new()
            }
        };
        let noms: Vec<String> = self.contacts.iter().map(|(n, _)| n.clone()).collect();
        self.etat.synchroniser(&noms, &groupes);
        if let Some((cle, _)) = &self.membres {
            self.membres = Some((cle.clone(), self.liste_membres(cle)));
        }
    }

    fn relever(&mut self) {
        let opts = ReceiveOptions::default();
        let etat = &mut self.etat;
        // Le message est rangé dans l'historique (ce qui ne peut pas échouer)
        // avant que le client ne consomme sa clé.
        let r = self.client.receive(&BoiteDossier::new(&self.boite), &opts, |e| {
            etat.appliquer(&heure_locale(), e);
            Ok(())
        });
        let h = heure_locale();
        match r {
            Ok(_) => {
                self.statut.succes(&h);
            }
            Err(e) => {
                // L'alerte n'est posée que pour une erreur nouvelle : la pastille reste jaune.
                let message = sanitize_terminal(&format!("relève impossible : {e:#}"));
                if self.statut.echec(&h, message.clone()) {
                    self.etat.alerte = Some(format!("{h} {message}"));
                }
            }
        }
        self.derniere_releve = Some(Instant::now());
        self.synchroniser();
    }

    fn envoyer(&mut self, contenu: Content) {
        let Some(cle) = self.etat.choisie.clone() else { return };
        let affiche = match &contenu {
            Content::Text(t) => sanitize_terminal(t),
            Content::File(p) => {
                let genre = if p.is_dir() { "dossier" } else { "fichier" };
                format!("[{genre} envoyé] {}", sanitize_terminal(&p.file_name().unwrap_or_default().to_string_lossy()))
            }
        };
        let id;
        let to = match &cle {
            Cle::Groupe(g) => {
                id = hex::encode(g);
                Target::Group(&id)
            }
            Cle::Contact(n) => Target::Contact(n),
        };
        match self.client.send(to, contenu, &BoiteDossier::new(&self.boite)) {
            Ok(_) => self.etat.noter(&cle, &heure_locale(), Genre::Envoye, affiche),
            Err(e) => self.etat.noter(&cle, &heure_locale(), Genre::Alerte, sanitize_terminal(&format!("envoi impossible : {e:#}"))),
        }
    }

    /// Ouvre la liste des fichiers reçus.
    fn ouvrir_recus(&mut self) {
        let (liste, erreurs) = match self.client.recus() {
            Ok((l, e)) => (l, e.iter().map(|e| sanitize_terminal(e)).collect()),
            Err(e) => (Vec::new(), vec![sanitize_terminal(&format!("{e:#}"))]),
        };
        self.dialogue = Some(Dialogue::Recus { liste, erreurs, choisi: None, chemin: String::new(), resultat: None });
    }

    /// Affiche une information : dans la conversation ouverte, sinon en bas de la fenêtre.
    fn informer(&mut self, texte: String) {
        match self.etat.choisie.clone() {
            Some(cle) => self.etat.noter(&cle, &heure_locale(), Genre::Systeme, texte),
            None => self.etat.alerte = Some(texte),
        }
    }

    /// Affiche un problème : dans la conversation ouverte, sinon en bas de la fenêtre.
    fn signaler(&mut self, texte: String) {
        match self.etat.choisie.clone() {
            Some(cle) => self.etat.noter(&cle, &heure_locale(), Genre::Alerte, texte),
            None => self.etat.alerte = Some(texte),
        }
    }

    /// Exécute une ligne validée : texte pour la conversation ouverte, ou
    /// commande « / » (les mêmes que dans le salon, voir [`taverne::commande`]).
    fn executer(&mut self, ctx: &egui::Context, ligne: &str) {
        let c = match commande::analyser(ligne) {
            Ok(c) => c,
            Err(e) => return self.signaler(sanitize_terminal(&e)),
        };
        match c {
            Commande::Rien => {}
            Commande::Texte(t) => self.envoyer_ici(Content::Text(t)),
            Commande::Fichier(p) => self.envoyer_ici(Content::File(p)),
            Commande::Rejoindre(q) => match self.client.group(&q) {
                Ok(g) if !g.is_member(&self.client.public().core) => {
                    self.signaler(format!("tu ne fais plus partie de #{}", sanitize_terminal(&g.roster.name)))
                }
                Ok(g) => self.ouvrir(Cle::Groupe(g.roster.id)),
                Err(e) => self.signaler(sanitize_terminal(&format!("{e:#}"))),
            },
            Commande::Prive { contact, texte } => self.prive(contact, texte),
            Commande::Repondre(texte) => match self.etat.dernier_prive.clone() {
                Some(contact) => self.prive(contact, texte),
                None => self.signaler("personne ne t'a encore écrit en privé".into()),
            },
            Commande::Qui => match self.etat.choisie.clone() {
                Some(cle @ Cle::Groupe(_)) => self.membres = Some((cle.clone(), self.liste_membres(&cle))),
                Some(Cle::Contact(n)) => {
                    let t = match self.contacts.iter().find(|(nom, _)| *nom == n) {
                        Some((_, e)) => format!("@{n} : empreinte {e}"),
                        None => format!("@{n} n'est pas dans tes contacts"),
                    };
                    self.etat.noter(&Cle::Contact(n), &heure_locale(), Genre::Systeme, t);
                }
                None => self.signaler("aucune conversation ouverte : /j <groupe> ou /m <contact>".into()),
            },
            Commande::Relever => self.relever(),
            Commande::Aide => self.dialogue = Some(Dialogue::Aide),
            Commande::Quitter => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Commande::Effacer => self.demande_effacement = true,
            Commande::Fichiers => self.ouvrir_recus(),
            Commande::Enregistrer { numero, chemin } => {
                let r = self.client.recus().and_then(|(liste, _)| {
                    let recu = numero.checked_sub(1).and_then(|i| liste.get(i)).ok_or_else(|| anyhow::anyhow!("pas de fichier n° {numero} (/fichiers)"))?;
                    self.client.enregistrer_recu(&recu.id, &chemin)
                });
                match r {
                    Ok(dest) => self.informer(format!("enregistré EN CLAIR : {} (plus protégé par taverne)", sanitize_terminal(&dest.display().to_string()))),
                    Err(e) => self.signaler(sanitize_terminal(&format!("enregistrement impossible : {e:#}"))),
                }
            }
        }
    }

    /// `/m` et `/r` : ouvre la conversation du contact, et lui envoie le texte s'il est donné.
    /// Seuls les contacts connus sont acceptés, comme dans le salon.
    fn prive(&mut self, contact: String, texte: Option<String>) {
        if !self.contacts.iter().any(|(n, _)| *n == contact) {
            return self.signaler(format!("contact « {} » inconnu (+ contact pour l'ajouter)", sanitize_terminal(&contact)));
        }
        self.ouvrir(Cle::Contact(contact));
        if let Some(t) = texte {
            self.envoyer(Content::Text(t));
        }
    }

    /// Ouvre une conversation (comme un clic dans la liste de gauche).
    fn ouvrir(&mut self, cle: Cle) {
        self.membres = None;
        self.etat.choisir(cle);
    }

    /// Envoie à la conversation ouverte, si on peut y écrire.
    fn envoyer_ici(&mut self, contenu: Content) {
        match self.etat.choisie.as_ref().and_then(|c| self.etat.trouver(c)) {
            None => self.signaler("aucune conversation ouverte : /j <groupe> ou /m <contact> d'abord".into()),
            Some(c) if !c.actif => self.signaler("tu ne peux plus écrire dans ce groupe".into()),
            Some(_) => self.envoyer(contenu),
        }
    }

    /// Tab : complète la saisie, puis place le curseur en fin de ligne.
    fn completer(&mut self, ctx: &egui::Context, id: egui::Id) {
        let contacts: Vec<String> = self.contacts.iter().map(|(n, _)| n.clone()).collect();
        let groupes: Vec<String> = self
            .etat
            .conversations
            .iter()
            .filter(|c| c.actif && matches!(c.cle, Cle::Groupe(_)))
            .map(|c| c.titre.clone())
            .collect();
        if let Some(suite) = commande::completer(&self.saisie, &contacts, &groupes) {
            self.saisie = suite;
            if let Some(mut etat) = egui::TextEdit::load_state(ctx, id) {
                let fin = egui::text::CCursor::new(self.saisie.chars().count());
                etat.cursor.set_char_range(Some(egui::text::CCursorRange::one(fin)));
                etat.store(ctx, id);
            }
        }
    }

    /// Membres d'un groupe, une ligne chacun, comme `/qui` dans le salon.
    fn liste_membres(&self, cle: &Cle) -> Vec<String> {
        let Cle::Groupe(id) = cle else { return Vec::new() };
        let Ok((groupes, _)) = self.client.groups() else { return Vec::new() };
        let Some(g) = groupes.iter().find(|g| g.roster.id == *id) else { return Vec::new() };
        let moi = &self.client.public().core;
        g.roster
            .members
            .iter()
            .map(|m| {
                let mut role = String::new();
                if g.roster.is_owner(&m.bundle.core) {
                    role.push_str(" (propriétaire)");
                }
                if m.bundle.core == *moi {
                    role.push_str(" (toi)");
                }
                format!("{:<16} {}{role}", sanitize_terminal(&m.nick), m.bundle.fingerprint())
            })
            .collect()
    }

    /// Une image de la messagerie.
    fn image(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        if self.derniere_releve.is_none_or(|t| t.elapsed() >= RELEVE) {
            self.relever();
        }
        ctx.request_repaint_after(Duration::from_secs(1));

        // Titre de la fenêtre : nombre de messages non lus.
        let n = self.etat.total_non_lus();
        let titre = if n > 0 { format!("taverne ({n})") } else { "taverne".to_string() };
        if titre != self.titre {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(titre.clone()));
            self.titre = titre;
        }

        // Fichiers glissés sur la fenêtre : envoyés à la conversation affichée.
        let deposes: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
        for p in deposes {
            if self.etat.choisie.is_some() {
                self.envoyer(Content::File(p));
            } else {
                self.etat.alerte = Some("choisis d'abord une conversation, puis dépose le fichier".into());
            }
        }

        self.panneau_gauche(ui);
        self.panneau_saisie(ui);
        self.panneau_conversation(ui);
        self.dialogues(&ctx);
    }

    fn panneau_gauche(&mut self, ui: &mut egui::Ui) {
        egui::Panel::left("conversations").resizable(true).default_size(230.0).min_size(170.0).show(ui, |ui| {
            ui.add_space(6.0);
            ui.heading(RichText::new("taverne").strong());
            let couleur = match self.statut.niveau() {
                Niveau::Ok => VERT,
                Niveau::Probleme => JAUNE,
                Niveau::Attente => GRIS,
            };
            let pastille = ui.label(RichText::new(format!("● {}", self.statut.resume())).small().color(couleur));
            if let Some(e) = self.statut.erreur() {
                pastille.on_hover_text(e);
            }
            let boite = self.boite.display().to_string();
            ui.add(egui::Label::new(RichText::new(format!("boîte : {boite}")).small().color(GRIS)).truncate()).on_hover_text(boite);
            ui.separator();
            let mut choix = None;
            egui::ScrollArea::vertical().auto_shrink(false).max_height(ui.available_height() - 120.0).show(ui, |ui| {
                let mut section = None;
                for c in &self.etat.conversations {
                    let groupe = matches!(c.cle, Cle::Groupe(_));
                    if section != Some(groupe) {
                        ui.add_space(6.0);
                        ui.label(RichText::new(if groupe { "GROUPES" } else { "CONTACTS" }).small().color(GRIS));
                        section = Some(groupe);
                    }
                    let mut nom = format!("{}{}", if groupe { "#" } else { "@" }, c.titre);
                    if c.non_lus > 0 {
                        nom.push_str(&format!("  ({})", c.non_lus));
                    }
                    let mut texte = RichText::new(nom);
                    if c.non_lus > 0 {
                        texte = texte.strong();
                    }
                    if !c.actif {
                        texte = texte.color(GRIS).strikethrough();
                    }
                    if ui.selectable_label(self.etat.choisie.as_ref() == Some(&c.cle), texte).clicked() {
                        choix = Some(c.cle.clone());
                    }
                }
                if self.etat.conversations.is_empty() {
                    ui.label(RichText::new("Aucun contact : commence par « + contact ».").color(GRIS));
                }
            });
            if let Some(cle) = choix {
                self.ouvrir(cle);
            }
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui.button("+ contact").clicked() {
                    self.dialogue = Some(Dialogue::AjouterContact { nom: String::new(), cle: String::new(), resultat: None });
                }
                if ui.button("+ groupe").clicked() {
                    let choix = self.contacts.iter().map(|(n, _)| (n.clone(), false)).collect();
                    self.dialogue =
                        Some(Dialogue::CreerGroupe { nom: String::new(), surnom: String::new(), choix, erreur: None });
                }
                if ui.button("ma clé").clicked() {
                    self.dialogue = Some(Dialogue::MaCle);
                }
                if ui.button("fichiers reçus").on_hover_text("gardés chiffrés ; « Enregistrer sous » en sort une copie en clair").clicked() {
                    self.ouvrir_recus();
                }
                if ui.button("boîte…").on_hover_text("changer de boîte aux lettres").clicked() {
                    self.dialogue = Some(Dialogue::ChangerBoite { chemin: self.boite.display().to_string(), erreur: None });
                }
                if ui.button("relever").on_hover_text("relève tout de suite (sinon toutes les 5 s)").clicked() {
                    self.relever();
                }
                if ui.button("aide").on_hover_text("les commandes de la ligne de saisie (comme /aide)").clicked() {
                    self.dialogue = Some(Dialogue::Aide);
                }
            });
        });
    }

    fn panneau_saisie(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("saisie").show(ui, |ui| {
            ui.add_space(4.0);
            if let Some(a) = self.etat.alerte.clone() {
                ui.horizontal(|ui| {
                    ui.colored_label(JAUNE, format!("!! {a}"));
                    if ui.small_button("x").on_hover_text("effacer l'alerte").clicked() {
                        self.etat.alerte = None;
                    }
                });
            }
            let actif = self.etat.choisie.as_ref().and_then(|c| self.etat.trouver(c)).is_some_and(|c| c.actif);
            ui.horizontal(|ui| {
                if ui.add_enabled(actif, egui::Button::new("fichier…")).on_hover_text("envoyer un fichier ou un dossier (ou glisse-le sur la fenêtre)").clicked() {
                    self.dialogue = Some(Dialogue::Fichier { chemin: String::new() });
                }
                ui.label(RichText::new(">").color(VERT).strong());
                let indice = match (&self.etat.choisie, actif) {
                    (Some(_), true) => "écrire…  (/aide pour les commandes)",
                    (Some(_), false) => "tu ne peux plus écrire ici : /j <groupe> ou /m <contact>",
                    (None, _) => "/m <contact> ou /j <groupe>, ou choisis à gauche",
                };
                let largeur = ui.available_width() - 100.0;
                // lock_focus : Tab reste dans le champ (complétion) au lieu de passer au bouton suivant.
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.saisie).hint_text(indice_gris(indice)).desired_width(largeur).lock_focus(true),
                );
                if r.has_focus() && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Tab)) {
                    self.completer(ui.ctx(), r.id);
                }
                let valider = ui.button("Envoyer").clicked() || entree(ui, &r);
                if valider {
                    let ligne = std::mem::take(&mut self.saisie);
                    self.executer(ui.ctx(), &ligne);
                }
                if valider || (self.dialogue.is_none() && !r.has_focus() && ui.memory(|m| m.focused().is_none())) {
                    r.request_focus();
                }
            });
            ui.add_space(4.0);
        });
    }

    fn panneau_conversation(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default().show(ui, |ui| {
            let Some(cle) = self.etat.choisie.clone() else {
                ui.centered_and_justified(|ui| {
                    ui.label(RichText::new("Choisis une conversation, ou ajoute un contact avec « + contact ».").color(GRIS));
                });
                return;
            };
            let Some(c) = self.etat.trouver(&cle) else { return };
            // En-tête : nom, et empreinte (contact) ou membres (groupe).
            let mut voir_membres = None;
            ui.horizontal(|ui| {
                match &cle {
                    Cle::Groupe(_) => {
                        ui.label(RichText::new("taverne/").color(GRIS).size(18.0));
                        ui.label(RichText::new(format!("#{}", c.titre)).strong().size(18.0));
                        let ouvert = self.membres.as_ref().is_some_and(|(k, _)| *k == cle);
                        if ui.selectable_label(ouvert, "membres").clicked() {
                            voir_membres = Some(!ouvert);
                        }
                    }
                    Cle::Contact(n) => {
                        ui.label(RichText::new("taverne/").color(GRIS).size(18.0));
                        ui.label(RichText::new(format!("@{}", c.titre)).strong().size(18.0));
                        if let Some((_, e)) = self.contacts.iter().find(|(nom, _)| nom == n) {
                            ui.label(RichText::new(format!("empreinte {e}")).small().color(GRIS))
                                .on_hover_text("à comparer de vive voix avec celle que ton contact voit dans « ma clé »");
                        }
                    }
                }
            });
            if let Some((k, lignes)) = &self.membres
                && *k == cle
            {
                for l in lignes {
                    ui.label(RichText::new(l).small().color(GRIS));
                }
            }
            ui.separator();
            egui::ScrollArea::vertical().auto_shrink(false).stick_to_bottom(true).show(ui, |ui| {
                for m in &c.messages {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.label(RichText::new(&m.heure).color(GRIS));
                        match &m.genre {
                            Genre::Recu { auteur } => {
                                ui.label(RichText::new(format!("<{auteur}>")).color(couleur_pseudo(auteur)).strong());
                                ui.label(RichText::new(&m.texte).color(VERT));
                            }
                            Genre::Envoye => {
                                ui.label(RichText::new("<moi>").color(MOI).strong());
                                ui.label(RichText::new(&m.texte).color(VERT));
                            }
                            Genre::Systeme => {
                                ui.label(RichText::new(format!("-- {}", m.texte)).color(GRIS).italics());
                            }
                            Genre::Alerte => {
                                ui.label(RichText::new(format!("!! {}", m.texte)).color(JAUNE).strong());
                            }
                        }
                    });
                }
                if c.messages.is_empty() {
                    ui.label(RichText::new("Aucun message pour l'instant (l'historique n'est gardé qu'en mémoire).").color(GRIS));
                }
            });
            match voir_membres {
                Some(true) => self.membres = Some((cle.clone(), self.liste_membres(&cle))),
                Some(false) => self.membres = None,
                None => {}
            }
        });
    }

    fn dialogues(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.dialogue.take() else { return };
        let mut fermer = false;
        let fenetre = |titre: &str| {
            egui::Window::new(titre.to_string())
                .collapsible(false)
                .resizable(false)
                .default_width(560.0)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        };
        match &mut d {
            Dialogue::Aide => {
                fenetre("Commandes").show(ctx, |ui| {
                    for l in AIDE {
                        ui.label(RichText::new(*l).monospace());
                    }
                    ui.label(RichText::new("Glisser un fichier sur la fenêtre   l'envoyer à la conversation ouverte").monospace());
                    ui.add_space(6.0);
                    fermer = ui.button("Fermer").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape));
                });
            }
            Dialogue::MaCle => {
                let cle = self.client.public().export();
                let empreinte = self.client.public().fingerprint();
                fenetre("Ma clé").show(ctx, |ui| {
                    ui.label("Donne cette clé à tes contacts (message, fichier, papier...).");
                    ui.label("Puis comparez l'empreinte de vive voix : c'est elle qui garantit qu'aucune clé n'a été remplacée.");
                    ui.add_space(6.0);
                    ui.label(RichText::new(format!("Empreinte : {empreinte}")).strong());
                    let mut lecture = cle.as_str();
                    ui.set_width(560.0);
                    zone_cle(ui, &mut lecture);
                    ui.horizontal(|ui| {
                        if ui.button("Copier la clé").clicked() {
                            ctx.copy_text(cle.clone());
                        }
                        fermer = ui.button("Fermer").clicked();
                    });
                });
            }
            Dialogue::AjouterContact { nom, cle, resultat } => {
                fenetre("Ajouter un contact").show(ctx, |ui| {
                    ui.label("Nom (lettres, chiffres, - et _) :");
                    ui.text_edit_singleline(nom);
                    ui.label("Sa clé publique (taverne2:...) :");
                    ui.set_width(560.0);
                    zone_cle(ui, cle);
                    match resultat {
                        Some(Ok(t)) => {
                            ui.colored_label(VERT, t.as_str());
                        }
                        Some(Err(e)) => {
                            ui.colored_label(JAUNE, e.as_str());
                        }
                        None => {}
                    }
                    ui.horizontal(|ui| {
                        if ui.button("Ajouter").clicked() {
                            *resultat = Some(match self.client.add_contact(nom.trim(), cle.trim()) {
                                Ok(ContactAdded::New { fingerprint }) => Ok(format!(
                                    "{nom} ajouté. Empreinte : {fingerprint}\nVérifie-la avec {nom} de vive voix."
                                )),
                                Ok(ContactAdded::Updated) => Ok(format!("{nom} mis à jour (nouvelle prekey, même empreinte).")),
                                Ok(ContactAdded::UpToDate) => Ok(format!("{nom} est déjà à jour.")),
                                Err(e) => Err(format!("{e:#}")),
                            });
                            self.synchroniser();
                        }
                        fermer = ui.button("Fermer").clicked();
                    });
                });
            }
            Dialogue::CreerGroupe { nom, surnom, choix, erreur } => {
                fenetre("Créer un groupe").show(ctx, |ui| {
                    ui.label("Nom du groupe :");
                    ui.text_edit_singleline(nom);
                    ui.label("Ton surnom dans le groupe :");
                    ui.text_edit_singleline(surnom);
                    ui.label("Membres (tes contacts ; leur nom devient leur surnom) :");
                    for (n, coche) in choix.iter_mut() {
                        ui.checkbox(coche, n.as_str());
                    }
                    if let Some(e) = erreur {
                        ui.colored_label(JAUNE, e.as_str());
                    }
                    ui.horizontal(|ui| {
                        if ui.button("Créer").clicked() {
                            let membres: Vec<String> = choix.iter().filter(|(_, c)| *c).map(|(n, _)| n.clone()).collect();
                            match self.client.create_group(nom.trim(), surnom.trim(), &membres, &BoiteDossier::new(&self.boite)) {
                                Ok((r, n)) => {
                                    self.synchroniser();
                                    let cle = Cle::Groupe(r.id);
                                    let t = format!("groupe créé, invitation déposée pour {n} membre(s)");
                                    self.etat.noter(&cle, &heure_locale(), Genre::Systeme, t);
                                    self.etat.choisir(cle);
                                    fermer = true;
                                }
                                Err(e) => *erreur = Some(format!("{e:#}")),
                            }
                        }
                        if ui.button("Annuler").clicked() {
                            fermer = true;
                        }
                    });
                });
            }
            Dialogue::Fichier { chemin } => {
                let mut envoyer = None;
                fenetre("Envoyer un fichier").show(ctx, |ui| {
                    ui.label("Chemin du fichier ou du dossier (ou glisse-le directement sur la fenêtre) :");
                    let r = ui.add(egui::TextEdit::singleline(chemin).desired_width(420.0));
                    ui.horizontal(|ui| {
                        if ui.button("Envoyer").clicked() || entree(ui, &r) {
                            envoyer = Some(PathBuf::from(chemin.trim().trim_matches('"')));
                        }
                        fermer = ui.button("Annuler").clicked();
                    });
                });
                if let Some(p) = envoyer {
                    self.envoyer(Content::File(p));
                    fermer = true;
                }
            }
            Dialogue::Recus { liste, erreurs, choisi, chemin, resultat } => {
                fenetre("Fichiers reçus").show(ctx, |ui| {
                    ui.label("Ils restent chiffrés dans taverne. « Enregistrer sous » en sort une copie EN CLAIR,");
                    ui.label("qui n'est plus protégée par taverne ni touchée par l'effacement d'urgence.");
                    for e in erreurs.iter() {
                        ui.colored_label(JAUNE, e.as_str());
                    }
                    ui.add_space(6.0);
                    if liste.is_empty() {
                        ui.label(RichText::new("Aucun fichier reçu.").color(GRIS));
                    }
                    egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                        for (i, r) in liste.iter().enumerate() {
                            ui.horizontal(|ui| {
                                if ui.selectable_label(*choisi == Some(i), "Enregistrer sous…").clicked() {
                                    *choisi = Some(i);
                                    *resultat = None;
                                }
                                ui.label(RichText::new(format!("{}. {}", i + 1, r.decrire())).monospace());
                            });
                        }
                    });
                    if let Some(i) = *choisi
                        && let Some(r) = liste.get(i)
                    {
                        ui.separator();
                        ui.label(format!("Enregistrer « {} » vers :", sanitize_terminal(&r.meta.nom)));
                        let rep = ui.add(
                            egui::TextEdit::singleline(chemin)
                                .hint_text(indice_gris("dossier existant, ou chemin complet d'un nouveau fichier"))
                                .desired_width(480.0),
                        );
                        if ui.button("Enregistrer EN CLAIR").clicked() || entree(ui, &rep) {
                            *resultat = Some(match self.client.enregistrer_recu(&r.id, Path::new(chemin.trim())) {
                                Ok(p) => Ok(format!("enregistré : {}", sanitize_terminal(&p.display().to_string()))),
                                Err(e) => Err(sanitize_terminal(&format!("{e:#}"))),
                            });
                        }
                    }
                    match resultat {
                        Some(Ok(t)) => {
                            ui.colored_label(VERT, t.as_str());
                        }
                        Some(Err(t)) => {
                            ui.colored_label(JAUNE, t.as_str());
                        }
                        None => {}
                    }
                    ui.add_space(6.0);
                    fermer = ui.button("Fermer").clicked();
                });
            }
            Dialogue::ChangerBoite { chemin, erreur } => {
                fenetre("Boîte aux lettres").show(ctx, |ui| {
                    ui.label("Dossier de la boîte :");
                    let r = ui.add(egui::TextEdit::singleline(chemin).desired_width(420.0));
                    if let Some(e) = erreur {
                        ui.colored_label(JAUNE, e.as_str());
                    }
                    ui.horizontal(|ui| {
                        if ui.button("Changer").clicked() || entree(ui, &r) {
                            let p = PathBuf::from(chemin.trim());
                            match fs::create_dir_all(&p) {
                                Ok(()) if !chemin.trim().is_empty() => {
                                    let _ = self.client.memoriser_boite(&p);
                                    self.boite = p;
                                    self.relever();
                                    fermer = true;
                                }
                                Ok(()) => *erreur = Some("indique un dossier".into()),
                                Err(e) => *erreur = Some(format!("dossier impossible à créer : {e}")),
                            }
                        }
                        if ui.button("Annuler").clicked() {
                            fermer = true;
                        }
                    });
                });
            }
        }
        if !fermer {
            self.dialogue = Some(d);
        }
    }
}

/// Une clé publique (environ 1,6 Ko à cause de ML-KEM) dans une zone de
/// hauteur fixe qui défile : sinon la fenêtre dépasserait de l'écran.
fn zone_cle(ui: &mut egui::Ui, texte: &mut dyn egui::TextBuffer) {
    egui::ScrollArea::vertical().max_height(140.0).show(ui, |ui| {
        ui.add(egui::TextEdit::multiline(texte).desired_rows(6).desired_width(f32::INFINITY));
    });
}
