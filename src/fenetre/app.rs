//! L'application egui : écrans d'identité et de boîte, puis la messagerie
//! (liste des conversations à gauche, conversation à droite).
//!
//! Tout passe par [`Client`] : aucune logique crypto ni de stockage ici.
//! Comme le salon terminal, la fenêtre relève la boîte toutes les 5 secondes,
//! sur le fil de l'interface (une grosse boîte la fige le temps de la relève).

use super::etat::{Cle, Etat, Genre, InfoGroupe, MAX_MESSAGES};
use eframe::egui::{self, Color32, FontFamily, RichText};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tavern::commande::{self, AIDE, Commande};
use tavern::couleur::{self, Couleur, Couleurs};
use tavern::recus::Recu;
use std::sync::Arc;
use tavern::invitation::Code;
use tavern::reseau::{Couverture, FilesTor, Invitation, Reseau};
use tavern::statut::{Liaison, Livraison};
use tavern::effacement::{CONFIRMATION, effacer_tout};
use tavern::statut::{Niveau, Statut};
use tavern::historique::DUREES;
use tavern::client::{self, Client, Conservation, ContactAdded, Content, Destruction, Fil, Target, heure_locale, sanitize_terminal};
use tavern::releve::{Releveur, Retour};
use zeroize::Zeroizing;

/// Délai entre deux relèves automatiques.
const RELEVE: Duration = Duration::from_secs(5);
/// Pendant une relève, on regarde ce qu'elle a renvoyé au moins aussi souvent.
const RECUEIL: Duration = Duration::from_millis(50);

// ─── Couleurs : vert phosphore sur noir, comme le salon terminal ──────────

const VERT: Color32 = Color32::from_rgb(0x33, 0xff, 0x33);
const NOIR: Color32 = Color32::from_rgb(0x05, 0x08, 0x05);
const GRIS: Color32 = Color32::from_rgb(0x80, 0x80, 0x80);
const JAUNE: Color32 = Color32::from_rgb(0xff, 0xd7, 0x00);
const MOI: Color32 = Color32::from_rgb(0xff, 0x87, 0x87);

/// Une couleur de la palette des contacts et des groupes ([`tavern::couleur`]).
fn c32(c: Couleur) -> Color32 {
    Color32::from_rgb(c.rvb.0, c.rvb.1, c.rvb.2)
}

/// Les 12 pastilles de la palette, `actuelle` entourée ; rend celle cliquée.
fn pastilles(ui: &mut egui::Ui, actuelle: Couleur) -> Option<Couleur> {
    let mut choisie = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for c in couleur::PALETTE {
            let (rect, r) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::click());
            let r = r.on_hover_text(c.nom);
            ui.painter().rect_filled(rect.shrink(3.0), 2.0, c32(c));
            if c == actuelle || r.hovered() {
                let trait_ = if c == actuelle { Color32::WHITE } else { GRIS };
                ui.painter().rect_stroke(rect.shrink(0.5), 3.0, egui::Stroke::new(1.5, trait_), egui::StrokeKind::Inside);
            }
            if r.clicked() {
                choisie = Some(c);
            }
        }
    });
    choisie
}

// ─── Polices ──────────────────────────────────────────────────────────────

/// Minecraft Standard Bold, de Polda18 (FontStruct), dédiée au domaine
/// public (CC0) : le titre « tavern » seulement.
const MINECRAFT_GRAS: &[u8] = include_bytes!("../../assets/polices/MinecraftStandardBold.otf");
/// Tailles en points.
const TAILLE: f32 = 13.0;
const TAILLE_TITRE: f32 = 16.0;
/// Le titre « tavern » : Minecraft Standard est dessinée sur une grille de
/// 1/6 d'em, en multiple de 6 chacun de ses pixels tombe sur des pixels entiers.
const TAILLE_MARQUE: f32 = 18.0;

/// Famille des titres (le gras de la police du terminal).
fn famille_titres() -> FontFamily {
    FontFamily::Name("titres".into())
}

/// Famille du titre « tavern » (Minecraft Standard Bold).
fn famille_marque() -> FontFamily {
    FontFamily::Name("marque".into())
}

/// Un titre : en gras, dans la police du terminal.
fn en_titre(texte: impl Into<String>) -> RichText {
    RichText::new(texte).family(famille_titres())
}

/// Thème : fond noir, texte vert phosphore. Police : celle du terminal du
/// système ([`super::polices`]) pour tout le texte et le logo ASCII, son gras
/// pour les titres ; la chasse fixe d'egui (Hack) si aucune n'est trouvée.
/// Le titre « tavern » est en Minecraft Standard Bold. Les polices d'egui
/// suivent chacune en secours, pour les caractères qui leur manquent (✓, emoji).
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
    let mut polices = egui::FontDefinitions::default();
    polices.font_data.insert("minecraft-gras".into(), Arc::new(egui::FontData::from_static(MINECRAFT_GRAS)));
    let terminal = super::polices::du_terminal();
    // Sans police du terminal : la chasse fixe d'egui (Hack).
    let mut texte = vec!["Hack"];
    if let Some(t) = terminal.texte {
        polices.font_data.insert("terminal".into(), Arc::new(t));
        texte.insert(0, "terminal");
    }
    let mut titres = texte.clone();
    if let Some(g) = terminal.gras {
        polices.font_data.insert("terminal-gras".into(), Arc::new(g));
        titres.insert(0, "terminal-gras");
    }
    // Les polices d'egui en secours : Hack n'a pas d'emoji (sinon, des carrés vides).
    let secours: Vec<String> = polices.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let famille = |premieres: &[&str]| -> Vec<String> {
        let mut f: Vec<String> = premieres.iter().map(|p| p.to_string()).collect();
        f.extend(secours.iter().filter(|s| !f.contains(s)).cloned().collect::<Vec<_>>());
        f
    };
    let marque = [&["minecraft-gras"][..], &titres].concat();
    polices.families.insert(FontFamily::Proportional, famille(&texte));
    polices.families.insert(FontFamily::Monospace, famille(&texte));
    polices.families.insert(famille_titres(), famille(&titres));
    polices.families.insert(famille_marque(), famille(&marque));
    ctx.set_fonts(polices);
    ctx.all_styles_mut(|s| {
        use egui::{FontId, TextStyle};
        s.text_styles = [
            (TextStyle::Small, FontId::new(TAILLE, FontFamily::Proportional)),
            (TextStyle::Body, FontId::new(TAILLE, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(TAILLE, FontFamily::Proportional)),
            (TextStyle::Heading, FontId::new(TAILLE_TITRE, famille_titres())),
            (TextStyle::Monospace, FontId::new(13.0, FontFamily::Monospace)),
        ]
        .into();
    });
}


// ─── Les écrans ───────────────────────────────────────────────────────────

enum Ecran {
    /// Le dossier de données est inutilisable : rien d'autre à faire.
    Erreur(String),
    Creation { pass: Zeroizing<String>, confirmation: Zeroizing<String>, erreur: Option<String> },
    Deverrouillage { pass: Zeroizing<String>, erreur: Option<String> },
    Messagerie(Box<Messagerie>),
}

/// Ce qu'un écran demande à la fin d'une image.
enum Action {
    Identite(Box<Client>),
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
                let ecran = if let Err(e) = client::verifier_format(&data) {
                    Ecran::Erreur(format!("{e:#}"))
                } else if client::has_identity(&data) {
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
                    ui.colored_label(JAUNE, format!("Data folder unusable: {e}"));
                });
                None
            }
            Ecran::Creation { pass, confirmation, erreur } => ecran_creation(ui, &self.data, pass, confirmation, erreur),
            Ecran::Deverrouillage { pass, erreur } => ecran_deverrouillage(ui, &self.data, pass, erreur),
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
            // Identité ouverte : la messagerie démarre, et Tor avec elle.
            Some(Action::Identite(c)) => {
                self.ecran = match Messagerie::new(*c, &self.data) {
                    Ok(m) => Ecran::Messagerie(Box::new(m)),
                    Err(e) => Ecran::Erreur(format!("cannot start the network: {e:#}")),
                };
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
        egui::Window::new("Emergency wipe")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.colored_label(JAUNE, "Identity, contacts, sessions, groups and received files will be destroyed,");
                ui.colored_label(JAUNE, "as well as messages waiting to be sent. This cannot be undone.");
                ui.add_space(6.0);
                ui.label(format!("Type {CONFIRMATION} to confirm:"));
                let r = ui.add(egui::TextEdit::singleline(saisie).desired_width(200.0));
                r.request_focus();
                let pret = saisie.as_str() == CONFIRMATION;
                if let Some(e) = erreur {
                    ui.colored_label(JAUNE, e.as_str());
                }
                ui.horizontal(|ui| {
                    confirmer = ui.add_enabled(pret, egui::Button::new("Wipe for good")).clicked() || (pret && entree(ui, &r));
                    annuler = ui.button("Cancel").clicked();
                });
            });
        if annuler {
            self.effacement = None;
        } else if confirmer {
            // La messagerie est lâchée d'abord : Tor s'arrête et libère ses fichiers.
            self.ecran = Ecran::Erreur(String::new());
            let b = effacer_tout(&self.data);
            if b.identite_detruite {
                std::process::exit(0);
            }
            // Le plus grave a échoué : on le dit, sans quitter.
            let detail = b.erreurs.first().map(|e| sanitize_terminal(e)).unwrap_or_default();
            if let Some((_, erreur)) = &mut self.effacement {
                *erreur = Some(format!("identite.key could not be destroyed: {detail}"));
            }
        }
    }
}

/// Le logo ASCII, en chasse fixe, avec le même dégradé vert-blanc que le salon.
///
/// Il se dessine comme un bloc aligné à gauche ([`logo_centre`]) : un texte
/// centré par egui l'est ligne par ligne, sans compter les espaces du début
/// ni de la fin, et les lignes qui en ont se décaleraient.
fn logo() -> egui::text::LayoutJob {
    let largeur = tavern::LOGO.lines().map(|l| l.chars().count()).max().unwrap_or(1);
    let mut job = egui::text::LayoutJob::default();
    for (i, ligne) in tavern::LOGO.lines().enumerate() {
        if i > 0 {
            job.append("\n", 0.0, egui::TextFormat::default());
        }
        let complete = format!("{ligne:<largeur$}");
        for (x, c) in complete.chars().enumerate() {
            let (r, g, b) = tavern::couleur_logo(x, largeur);
            let format = egui::TextFormat { font_id: egui::FontId::monospace(13.0), color: Color32::from_rgb(r, g, b), ..Default::default() };
            job.append(c.encode_utf8(&mut [0; 4]), 0.0, format);
        }
    }
    job
}

/// Le logo, centré d'un bloc : ses lignes sont alignées à gauche entre
/// elles (espaces gardés), puis le bloc entier est centré. Jamais replié.
fn logo_centre(ui: &mut egui::Ui) {
    ui.add(egui::Label::new(logo()).halign(egui::Align::LEFT).wrap_mode(egui::TextWrapMode::Extend));
}

/// Cadre centré des écrans d'accueil.
fn accueil<R>(ui: &mut egui::Ui, titre: &str, contenu: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::CentralPanel::default()
        .show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(ui.available_height() * 0.2);
                logo_centre(ui);
                ui.label(RichText::new("encrypted messaging, no server").color(GRIS));
                ui.add_space(24.0);
                ui.label(en_titre(titre));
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
    accueil(ui, "Create your identity", |ui| {
        ui.label(RichText::new(format!("Your keys will be stored in {}", data.display())).color(GRIS));
        ui.label(RichText::new("protected by a passphrase (at least 12 characters).").color(GRIS));
        ui.add_space(8.0);
        let r1 = champ_secret(ui, pass, "passphrase");
        focus_initial(ui, &r1);
        let r = champ_secret(ui, confirmation, "confirm passphrase");
        erreur(ui, err);
        if ui.button("Create").clicked() || entree(ui, &r) {
            if **pass != **confirmation {
                *err = Some("the two entries differ".into());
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
    accueil(ui, "Unlock your identity", |ui| {
        let r = champ_secret(ui, pass, "passphrase");
        focus_initial(ui, &r);
        erreur(ui, err);
        if ui.button("Open").clicked() || entree(ui, &r) {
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

// ─── La messagerie ────────────────────────────────────────────────────────

/// Façon d'ajouter un contact.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ajout {
    /// Tirer un code d'invitation et le donner.
    Inviter,
    /// Saisir le code reçu d'un contact.
    Accepter,
    /// Coller sa clé publique.
    Cle,
}

/// Petites fenêtres par-dessus la messagerie.
enum Dialogue {
    MaCle,
    /// Ajout d'un contact, enregistré sous `nom`. `invitation` : celle en
    /// cours (par code) ; fermer le dialogue l'annule.
    AjouterContact {
        nom: String,
        mode: Ajout,
        cle: String,
        code: String,
        invitation: Option<Invitation>,
        resultat: Option<Result<String, String>>,
    },
    CreerGroupe { nom: String, surnom: String, choix: Vec<(String, bool)>, erreur: Option<String> },
    Fichier { chemin: String },
    /// Fichiers reçus (chiffrés) ; `choisi` : celui qu'on enregistre, vers `chemin`.
    Recus { liste: Vec<Recu>, erreurs: Vec<String>, choisi: Option<usize>, chemin: String, resultat: Option<Result<String, String>> },
    /// Membres d'un groupe : en retirer ou en ajouter (propriétaire), le quitter (les autres).
    /// `ajout` : le contact choisi pour entrer dans le groupe, sous `surnom`.
    Membres { vue: VueGroupe, ajout: Option<String>, surnom: String, resultat: Option<Result<String, String>> },
    /// Un contact : son empreinte, et de quoi le supprimer.
    Contact { nom: String },
    /// Trafic de couverture, ponts WebTunnel (une ligne par pont, déjà
    /// nettoyée ; `ligne` : celle qu'on colle pour en ajouter un) et effacement d'urgence.
    Reglages { couverture: Couverture, historique: Conservation, ponts: Vec<String>, ligne: String, resultat: Option<Result<String, String>> },
    /// Une action destructrice qui attend son « oui ».
    Confirmer(Destruction),
}

/// Un groupe tel que le montre le dialogue « membres », relu après chaque action.
struct VueGroupe {
    /// Identifiant en hexadécimal : c'est ainsi que le client le désigne.
    id: String,
    /// Son historique, pour « oublier l'historique ».
    fil: Fil,
    /// Nom affiché (nettoyé).
    nom: String,
    /// Sommes-nous son propriétaire ? En faisons-nous encore partie ?
    proprietaire: bool,
    membre: bool,
    membres: Vec<VueMembre>,
}

struct VueMembre {
    /// Surnom tel que la liste le donne (pour le retirer), et nettoyé pour l'affichage.
    surnom: String,
    affiche: String,
    empreinte: String,
    proprietaire: bool,
    moi: bool,
}

/// Messages relus de l'historique d'un coup par « plus ancien… ».
const LOT: usize = 500;

/// Les niveaux de couverture proposés dans les réglages.
const NIVEAUX: [(Couverture, &str, &str); 3] = [
    (Couverture::Arret, "off", "each message leaves at once: your writing rhythm shows"),
    (Couverture::Leger, "low", "a send every 2 min on average, fake if there is nothing to say; about 6 MB per day"),
    (Couverture::Fort, "high", "a send every 20 s on average, fake if there is nothing to say; about 35 MB per day"),
];

/// Libellé du bouton qui confirme une action destructrice.
fn verbe(d: &Destruction) -> &'static str {
    match d {
        Destruction::Contact(_) => "Delete contact",
        Destruction::Membre { .. } => "Remove from group",
        Destruction::Partir { .. } => "Leave group",
        Destruction::Oublier { .. } => "Forget history",
        Destruction::Conserver(_) => "Destroy what is older",
        Destruction::Sessions => "Restart all conversations",
    }
}

/// La fenêtre d'aide (voir [`Messagerie::fenetre_aide`]).
fn id_aide() -> egui::ViewportId {
    egui::ViewportId::from_hash_of("tavern-aide")
}

/// Contenu de la fenêtre d'aide : les commandes et les raccourcis. Rend
/// `true` quand on la ferme (bouton ou Échap).
fn contenu_aide(ui: &mut egui::Ui) -> bool {
    ui.label(en_titre("Input line commands"));
    ui.add_space(6.0);
    let raccourcis = [
        ("Shift+Enter", "new line (a paste keeps its lines)"),
        ("Drop a file on the window", "send it to the open conversation"),
    ];
    egui::ScrollArea::vertical()
        .max_height(ui.available_height() - 40.0)
        .show(ui, |ui| {
            // La police n'est pas à chasse fixe : une grille aligne les colonnes.
            egui::Grid::new("aide").num_columns(2).spacing([24.0, 4.0]).show(ui, |ui| {
                for (commande, explication) in AIDE.iter().map(|l| colonnes_aide(l)).chain(raccourcis) {
                    ui.label(RichText::new(commande).color(Color32::WHITE));
                    ui.label(explication);
                    ui.end_row();
                }
            });
        });
    ui.add_space(6.0);
    ui.button("Close").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape))
}

/// Une ligne de l'aide commune (`commande::AIDE`), alignée pour un terminal
/// par des espaces : sa commande et son explication.
fn colonnes_aide(ligne: &str) -> (&str, &str) {
    match ligne.split_once("  ") {
        Some((commande, explication)) => (commande, explication.trim_start()),
        None => (ligne, ""),
    }
}

/// Une erreur du client, nettoyée pour l'affichage.
fn texte_erreur(e: anyhow::Error) -> String {
    sanitize_terminal(&format!("{e:#}"))
}

struct Messagerie {
    /// Partagé avec le fil de relève.
    client: Arc<Client>,
    /// Files d'envoi et d'arrivée (chiffrées), partagées avec le moteur réseau.
    files: Arc<FilesTor>,
    /// Le fil de relève (déclaré avant `reseau` : lâché d'abord, on attend
    /// qu'il ait fini d'écrire). Lâché, il s'arrête.
    releveur: Releveur,
    /// Le moteur réseau : Tor, service onion, livraisons. Lâché, il s'arrête.
    reseau: Reseau,
    /// Adresse onion de cette identité (pour l'en-tête).
    adresse: String,
    etat: Etat,
    /// Contacts et leur empreinte (pour l'en-tête d'une conversation).
    contacts: Vec<(String, String)>,
    saisie: String,
    derniere_releve: Option<Instant>,
    /// État du réseau et de la lecture (pastille sous le titre).
    statut: Statut,
    dialogue: Option<Dialogue>,
    /// La fenêtre d'aide est ouverte (à part, voir [`Messagerie::fenetre_aide`]).
    aide: bool,
    titre: String,
    /// `/effacer` tapé : l'application ouvre le dialogue d'effacement.
    demande_effacement: bool,
    /// Couleurs des contacts et des groupes (`/color`), relues avec eux.
    couleurs: Couleurs,
}

impl Messagerie {
    fn new(client: Client, data: &std::path::Path) -> anyhow::Result<Self> {
        let client = Arc::new(client);
        let files = client.files_tor(data)?;
        let reseau = client.demarrer_reseau(data, files.clone(), true, client.couverture())?;
        let releveur = Releveur::lancer(client.clone(), files.clone())?;
        let adresse = tavern::tor::adresse_onion(&client.public().ed)?;
        let mut m = Messagerie {
            client,
            files,
            releveur,
            reseau,
            adresse,
            etat: Etat::default(),
            contacts: Vec::new(),
            saisie: String::new(),
            derniere_releve: None,
            statut: Statut::default(),
            dialogue: None,
            aide: false,
            titre: String::new(),
            demande_effacement: false,
            couleurs: Couleurs::default(),
        };
        if m.client.prekey_renewed() {
            m.etat.alerte = Some("new prekey: give your key again (\"my key\") to contacts who have never written to you".into());
        }
        m.synchroniser();
        // Chaque conversation commence par la fin de son historique.
        let cles: Vec<Cle> = m.etat.conversations.iter().map(|c| c.cle.clone()).collect();
        for cle in cles {
            m.remonter(&cle, MAX_MESSAGES);
        }
        Ok(m)
    }

    /// Relit contacts et groupes depuis le client.
    fn synchroniser(&mut self) {
        let mut fils = Vec::new();
        match self.client.contacts() {
            Ok((c, _)) => {
                self.contacts = c.iter().map(|(n, b)| (n.clone(), b.fingerprint())).collect();
                fils = c.iter().map(|(n, b)| (n.clone(), Fil::Contact(b.core.clone()))).collect();
            }
            Err(e) => self.etat.alerte = Some(sanitize_terminal(&format!("unreadable contacts: {e:#}"))),
        }
        let moi = self.client.public().core.clone();
        let groupes = match self.client.groups() {
            Ok((g, _)) => g
                .iter()
                .map(|g| InfoGroupe { id: g.roster.id, nom: sanitize_terminal(&g.roster.name), actif: g.is_member(&moi) })
                .collect(),
            Err(e) => {
                self.etat.alerte = Some(sanitize_terminal(&format!("unreadable groups: {e:#}")));
                Vec::new()
            }
        };
        self.etat.synchroniser(&fils, &groupes);
        self.couleurs = self.client.couleurs();
        // Le dialogue « membres » suit les changements arrivés entre-temps.
        if let Some(Dialogue::Membres { vue, .. }) = &self.dialogue
            && let Some(v) = self.vue_groupe(&vue.id)
            && let Some(Dialogue::Membres { vue, .. }) = &mut self.dialogue
        {
            *vue = v;
        }
    }

    /// Note l'état du réseau, puis demande une relève à son fil ([`Messagerie::recueillir`]
    /// en range les messages à chaque image).
    fn relever(&mut self) {
        let h = heure_locale();
        let liaison = Liaison::from(self.reseau.etat());
        let panne = matches!(liaison, Liaison::Panne(_));
        if let Some(m) = self.statut.liaison(&h, liaison, self.reseau.en_attente())
            && panne
        {
            self.etat.alerte = Some(format!("{h} {m}"));
        }
        for (ed, majeure) in self.statut.nouveaux_incompatibles(self.reseau.incompatibles()) {
            self.etat.alerte = Some(format!("{h} {}", self.client.avis_incompatible(&ed, majeure)));
        }
        // Nouveaux contacts ou membres : destinataires de la couverture.
        self.reseau.fixer_destinataires(self.client.destinataires());
        // Accusés de livraison : ce qui a quitté la file d'envoi est livré.
        if self.etat.livraisons_en_cours() {
            self.etat.actualiser_livraisons(&self.files.noms_en_attente());
        }
        self.releveur.demander();
        self.derniere_releve = Some(Instant::now());
    }

    /// Range dans l'historique ce que le fil de relève a renvoyé depuis
    /// l'image précédente (le message était déjà confié à la fenêtre quand
    /// le client a consommé sa clé). À la fin d'une relève, son résultat va
    /// dans la pastille, et contacts et groupes sont relus.
    fn recueillir(&mut self) {
        for retour in self.releveur.recevoir() {
            let h = heure_locale();
            match retour {
                Retour::Evenement(e) => self.etat.appliquer(&h, e),
                Retour::Fin(Ok(_)) => {
                    self.statut.succes(&h);
                    self.synchroniser();
                }
                Retour::Fin(Err(e)) => {
                    // L'alerte n'est posée que pour une erreur nouvelle : la pastille reste jaune.
                    let message = sanitize_terminal(&format!("cannot fetch: {e:#}"));
                    if self.statut.echec(&h, message.clone()) {
                        self.etat.alerte = Some(format!("{h} {message}"));
                    }
                    self.synchroniser();
                }
            }
        }
    }

    fn envoyer(&mut self, contenu: Content) {
        let Some(cle) = self.etat.choisie.clone() else { return };
        let affiche = match &contenu {
            Content::Text(t) => sanitize_terminal(t),
            Content::File(p) => {
                let genre = if p.is_dir() { "folder" } else { "file" };
                format!("[{genre} sent] {}", sanitize_terminal(&p.file_name().unwrap_or_default().to_string_lossy()))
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
        match self.client.send(to, contenu, self.files.as_ref()) {
            Ok(envoi) => {
                self.etat.noter_envoi(&cle, &heure_locale(), affiche, Livraison::new(envoi.objets));
                if let Some(a) = envoi.avertissement {
                    self.etat.noter(&cle, &heure_locale(), Genre::Alerte, a);
                }
            }
            Err(e) => self.etat.noter(&cle, &heure_locale(), Genre::Alerte, sanitize_terminal(&format!("cannot send: {e:#}"))),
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
    /// commande « / » (les mêmes que dans le salon, voir [`tavern::commande`]).
    /// Exécute une ligne saisie. Faux si elle n'est pas comprise (l'erreur est signalée).
    fn executer(&mut self, ctx: &egui::Context, ligne: &str) -> bool {
        let c = match commande::analyser(ligne) {
            Ok(c) => c,
            Err(e) => {
                self.signaler(sanitize_terminal(&e));
                return false;
            }
        };
        match c {
            Commande::Rien => {}
            Commande::Texte(t) => self.envoyer_ici(Content::Text(t)),
            Commande::Fichier(p) => self.envoyer_ici(Content::File(p)),
            Commande::Rejoindre(q) => match self.client.group(&q) {
                Ok(g) if !g.is_member(&self.client.public().core) => {
                    self.signaler(format!("you are no longer a member of #{}", sanitize_terminal(&g.roster.name)))
                }
                Ok(g) => self.ouvrir(Cle::Groupe(g.roster.id)),
                Err(e) => self.signaler(sanitize_terminal(&format!("{e:#}"))),
            },
            Commande::Prive { contact, texte } => self.prive(contact, texte),
            Commande::Repondre(texte) => match self.etat.dernier_prive.clone() {
                Some(contact) => self.prive(contact, texte),
                None => self.signaler("nobody has written to you privately yet".into()),
            },
            Commande::Qui => match self.etat.choisie.clone() {
                Some(Cle::Groupe(id)) => self.ouvrir_membres(&hex::encode(id)),
                Some(Cle::Contact(nom)) => self.dialogue = Some(Dialogue::Contact { nom }),
                None => self.signaler("no open conversation: /j <group> or /msg <contact>".into()),
            },
            Commande::Ajouter { contact, surnom } => match self.groupe_choisi() {
                None => self.signaler("choose a group first: /j <group>".into()),
                Some((id, _)) => match self.ajouter_membre(&id, &contact, surnom.as_deref()) {
                    Ok(_) => {}
                    Err(e) => self.signaler(e),
                },
            },
            Commande::Retirer(membre) => match self.groupe_choisi() {
                None => self.signaler("choose a group first: /j <group>".into()),
                Some((groupe, nom)) => self.demander_ou_signaler(Destruction::Membre { groupe, nom, membre }),
            },
            Commande::Partir => match self.groupe_choisi() {
                None => self.signaler("choose a group first: /j <group>".into()),
                Some((groupe, nom)) => self.demander_ou_signaler(Destruction::Partir { groupe, nom }),
            },
            Commande::Supprimer(contact) => self.demander_ou_signaler(Destruction::Contact(contact)),
            Commande::Repartir => self.demander_ou_signaler(Destruction::Sessions),
            Commande::Inviter(nom) => self.inviter_depuis_commande(nom, None),
            Commande::Accepter { contact, code } => self.inviter_depuis_commande(contact, Some(code)),
            Commande::Oublier => match self.oubli_ici() {
                Ok(d) => self.demander_ou_signaler(d),
                Err(e) => self.signaler(e),
            },
            Commande::Historique(None) => self.informer(self.client.conservation().decrire()),
            Commande::Historique(Some(d)) => match self.regler_historique(&d) {
                Ok(m) if m.is_empty() => {}
                Ok(m) => self.informer(m),
                Err(e) => self.signaler(e),
            },
            Commande::Relever => self.relever(),
            Commande::Couleur(c) => match self.etat.choisie.clone() {
                None => self.signaler("no open conversation: /j <group> or /msg <contact>".into()),
                Some(cle) => {
                    let cible = match cle {
                        Cle::Groupe(id) => couleur::Cible::Groupe(id),
                        Cle::Contact(n) => couleur::Cible::Contact(n),
                    };
                    match self.regler_couleur(&cible, c.as_deref()) {
                        Ok(m) => self.informer(m),
                        Err(e) => self.signaler(e),
                    }
                }
            },
            Commande::Couverture(n) => match self.client.regler_couverture(Some(&self.reseau), n.as_deref()) {
                Ok(m) => self.informer(m),
                Err(e) => self.signaler(sanitize_terminal(&format!("{e:#}"))),
            },
            Commande::Ponts(args) => match self.client.regler_ponts(Some(&self.reseau), &args) {
                Ok(m) => m.lines().for_each(|l| self.informer(l.to_string())),
                Err(e) => self.signaler(sanitize_terminal(&format!("{e:#}"))),
            },
            Commande::Aide => self.montrer_aide(ctx),
            Commande::Quitter => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Commande::Effacer => self.demande_effacement = true,
            Commande::Fichiers => self.ouvrir_recus(),
            Commande::Enregistrer { numero, chemin } => {
                let r = self.client.recus().and_then(|(liste, _)| {
                    let recu = numero.checked_sub(1).and_then(|i| liste.get(i)).ok_or_else(|| anyhow::anyhow!("no file #{numero} (/files)"))?;
                    self.client.enregistrer_recu(&recu.id, &chemin)
                });
                match r {
                    Ok(dest) => self.informer(format!("saved IN PLAINTEXT: {} (no longer protected by tavern)", sanitize_terminal(&dest.display().to_string()))),
                    Err(e) => self.signaler(sanitize_terminal(&format!("cannot save: {e:#}"))),
                }
            }
        }
        true
    }

    /// `/m` et `/r` : ouvre la conversation du contact, et lui envoie le texte s'il est donné.
    /// Seuls les contacts connus sont acceptés, comme dans le salon.
    fn prive(&mut self, contact: String, texte: Option<String>) {
        if !self.contacts.iter().any(|(n, _)| *n == contact) {
            return self.signaler(format!("unknown contact \"{}\" (+ contact to add them)", sanitize_terminal(&contact)));
        }
        self.ouvrir(Cle::Contact(contact));
        if let Some(t) = texte {
            self.envoyer(Content::Text(t));
        }
    }

    /// Ouvre une conversation (comme un clic dans la liste de gauche).
    fn ouvrir(&mut self, cle: Cle) {
        self.etat.choisir(cle);
    }

    /// Groupe de la conversation ouverte : identifiant (hexadécimal) et nom affiché.
    fn groupe_choisi(&self) -> Option<(String, String)> {
        let cle @ Cle::Groupe(id) = self.etat.choisie.as_ref()? else { return None };
        Some((hex::encode(id), self.etat.trouver(cle)?.titre.clone()))
    }

    /// Lance une invitation par code pour un contact enregistré sous `nom` :
    /// hôte sans `code`, invité avec. L'erreur est un message à afficher.
    fn lancer_invitation(&self, nom: &str, code: Option<&str>) -> Result<Invitation, String> {
        self.client.verifier_nouveau_contact(nom).map_err(texte_erreur)?;
        let moi = self.client.public().clone();
        Ok(match code {
            None => self.reseau.inviter(moi),
            Some(c) => self.reseau.accepter(Code::lire(c).map_err(texte_erreur)?, moi),
        })
    }

    /// `/invite` et `/accept` : le dialogue d'ajout, l'invitation lancée.
    fn inviter_depuis_commande(&mut self, nom: String, code: Option<String>) {
        let mode = if code.is_some() { Ajout::Accepter } else { Ajout::Inviter };
        let lancee = self.lancer_invitation(&nom, code.as_deref());
        let mut d = ajout_contact(nom, mode);
        if let Dialogue::AjouterContact { code: saisi, invitation, resultat, .. } = &mut d {
            *saisi = code.unwrap_or_default();
            match lancee {
                Ok(i) => *invitation = Some(i),
                Err(e) => *resultat = Some(Err(e)),
            }
        }
        self.dialogue = Some(d);
    }

    /// Ajoute un contact au groupe `groupe` (identifiant) ; le compte rendu
    /// va aussi dans la conversation ouverte.
    fn ajouter_membre(&mut self, groupe: &str, contact: &str, surnom: Option<&str>) -> Result<String, String> {
        let (r, n) = self.client.add_member(groupe, contact, surnom, self.files.as_ref()).map_err(texte_erreur)?;
        let qui = sanitize_terminal(surnom.unwrap_or(contact));
        let m = format!("{qui} added to #{} (epoch {}), list queued for {n} member(s)", sanitize_terminal(&r.name), r.epoch);
        // Le nouveau membre peut joindre notre service onion dès maintenant.
        self.reseau.fixer_destinataires(self.client.destinataires());
        self.synchroniser();
        self.informer(m.clone());
        Ok(m)
    }

    /// Ouvre la confirmation d'une action destructrice, si elle peut aboutir.
    fn demander(&mut self, d: Destruction) -> Result<(), String> {
        self.client.verifier(&d).map_err(texte_erreur)?;
        self.dialogue = Some(Dialogue::Confirmer(d));
        Ok(())
    }

    fn demander_ou_signaler(&mut self, d: Destruction) {
        if let Err(e) = self.demander(d) {
            self.signaler(e);
        }
    }

    /// Exécute une action destructrice confirmée. La conversation d'un
    /// contact supprimé disparaît ; un groupe quitté reste, barré. Après un
    /// retrait, le dialogue « membres » revient, à jour.
    fn detruire(&mut self, d: Destruction) {
        match self.client.detruire(&d, self.files.as_ref(), Some(self.files.as_ref())) {
            Ok(m) => {
                // Un retiré perd aussitôt l'accès à notre service onion.
                self.reseau.fixer_destinataires(self.client.destinataires());
                match &d {
                    Destruction::Contact(n) => self.etat.oublier(&Cle::Contact(n.clone())),
                    Destruction::Oublier { fil, .. } => self.etat.vider(fil),
                    _ => {}
                }
                self.synchroniser();
                self.informer(m.clone());
                if let Destruction::Membre { groupe, .. } = &d
                    && let Some(vue) = self.vue_groupe(groupe)
                {
                    self.dialogue = Some(Dialogue::Membres { vue, ajout: None, surnom: String::new(), resultat: Some(Ok(m)) });
                }
            }
            Err(e) => self.signaler(texte_erreur(e)),
        }
    }

    /// Le groupe `q` (identifiant ou nom) vu par le dialogue « membres ».
    fn vue_groupe(&self, q: &str) -> Option<VueGroupe> {
        let g = self.client.group(q).ok()?;
        let moi = &self.client.public().core;
        let membres = g
            .roster
            .members
            .iter()
            .map(|m| VueMembre {
                surnom: m.nick.clone(),
                affiche: sanitize_terminal(&m.nick),
                empreinte: m.bundle.fingerprint(),
                proprietaire: g.roster.is_owner(&m.bundle.core),
                moi: m.bundle.core == *moi,
            })
            .collect();
        Some(VueGroupe {
            id: hex::encode(g.roster.id),
            fil: Fil::Groupe(g.roster.id),
            nom: sanitize_terminal(&g.roster.name),
            proprietaire: g.roster.is_owner(moi),
            membre: g.is_member(moi),
            membres,
        })
    }

    /// Change (ou, sans couleur, dit) la couleur d'une conversation, et
    /// relit les couleurs pour qu'elle s'affiche tout de suite.
    fn regler_couleur(&mut self, cible: &couleur::Cible, c: Option<&str>) -> Result<String, String> {
        let r = self.client.regler_couleur(cible, c).map_err(texte_erreur);
        self.couleurs = self.client.couleurs();
        r
    }

    fn ouvrir_membres(&mut self, id: &str) {
        match self.vue_groupe(id) {
            Some(vue) => self.dialogue = Some(Dialogue::Membres { vue, ajout: None, surnom: String::new(), resultat: None }),
            None => self.signaler("group not found".into()),
        }
    }

    fn ouvrir_reglages(&mut self) {
        self.dialogue = Some(Dialogue::Reglages {
            couverture: self.client.couverture(),
            historique: self.client.conservation(),
            ponts: self.liste_ponts(),
            ligne: String::new(),
            resultat: None,
        });
    }

    /// Relit de l'historique les `lot` messages d'avant ceux déjà affichés
    /// dans la conversation `cle`.
    fn remonter(&mut self, cle: &Cle, lot: usize) {
        let Some(c) = self.etat.trouver(cle) else { return };
        let Some(fil) = c.fil.clone() else { return };
        match self.client.lire_historique(&fil, c.saut(), lot) {
            Ok(l) => {
                if l.illisibles > 0 {
                    let t = format!("{} unreadable history slice(s) (tampered with), skipped", l.illisibles);
                    self.etat.noter(cle, &heure_locale(), Genre::Alerte, t);
                }
                self.etat.charger(cle, l);
            }
            Err(e) => self.etat.noter(cle, &heure_locale(), Genre::Alerte, texte_erreur(e)),
        }
    }

    /// `/historique [durée]` et les réglages : raccourcir la durée demande
    /// confirmation (ce qui dépasse sera détruit), l'allonger non.
    fn regler_historique(&mut self, duree: &str) -> Result<String, String> {
        match Conservation::depuis_nom(duree) {
            Some(c) if self.client.conservation().raccourcie_par(c) => {
                self.dialogue = Some(Dialogue::Confirmer(Destruction::Conserver(c)));
                Ok(String::new())
            }
            _ => self.client.regler_historique(Some(duree)).map_err(texte_erreur),
        }
    }

    /// La conversation ouverte, pour `/oublier`.
    fn oubli_ici(&self) -> Result<Destruction, String> {
        let c = self.etat.choisie.as_ref().and_then(|c| self.etat.trouver(c)).ok_or("no open conversation: /j <group> or /msg <contact>")?;
        let fil = c.fil.clone().ok_or("this conversation is not kept (not a contact)")?;
        let nom = match c.cle {
            Cle::Groupe(_) => format!("#{}", c.titre),
            Cle::Contact(_) => c.titre.clone(),
        };
        Ok(Destruction::Oublier { fil, nom })
    }

    /// Les ponts enregistrés, une ligne chacun.
    fn liste_ponts(&self) -> Vec<String> {
        self.client.ponts().iter().map(|p| format!("{} (via {})", p.empreinte, sanitize_terminal(&p.hote))).collect()
    }

    /// Envoie à la conversation ouverte, si on peut y écrire.
    fn envoyer_ici(&mut self, contenu: Content) {
        match self.etat.choisie.as_ref().and_then(|c| self.etat.trouver(c)) {
            None => self.signaler("no open conversation: /j <group> or /msg <contact> first".into()),
            Some(c) if !c.actif => self.signaler("you can no longer write in this group".into()),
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
        // Membres du groupe ouvert (pour /retirer), sans nous.
        let membres = match self.groupe_choisi().and_then(|(id, _)| self.vue_groupe(&id)) {
            Some(v) => v.membres.into_iter().filter(|m| !m.moi).map(|m| m.surnom).collect(),
            None => Vec::new(),
        };
        let noms = commande::Noms { contacts, groupes, membres };
        if let Some(suite) = commande::completer(&self.saisie, &noms) {
            self.saisie = suite;
            if let Some(mut etat) = egui::TextEdit::load_state(ctx, id) {
                let fin = egui::text::CCursor::new(self.saisie.chars().count());
                etat.cursor.set_char_range(Some(egui::text::CCursorRange::one(fin)));
                etat.store(ctx, id);
            }
        }
    }

    /// Une image de la messagerie.
    fn image(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        self.recueillir();
        if self.derniere_releve.is_none_or(|t| t.elapsed() >= RELEVE) {
            self.relever();
        }
        // Pendant une relève, on revient vite recueillir ce qu'elle renvoie.
        ctx.request_repaint_after(if self.releveur.en_cours() { RECUEIL } else { Duration::from_secs(1) });

        // Titre de la fenêtre : nombre de messages non lus.
        let n = self.etat.total_non_lus();
        let titre = if n > 0 { format!("tavern ({n})") } else { "tavern".to_string() };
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
                self.etat.alerte = Some("choose a conversation first, then drop the file".into());
            }
        }

        self.panneau_gauche(ui);
        self.panneau_saisie(ui);
        self.panneau_conversation(ui);
        self.dialogues(&ctx);
        self.fenetre_aide(&ctx);
    }

    /// Ouvre la fenêtre d'aide, ou la ramène devant si elle l'est déjà.
    fn montrer_aide(&mut self, ctx: &egui::Context) {
        if self.aide {
            ctx.send_viewport_cmd_to(id_aide(), egui::ViewportCommand::Focus);
        }
        self.aide = true;
    }

    /// L'aide, dans une fenêtre du système à elle, séparée de celle de
    /// l'application : elle reste ouverte à côté de la conversation. Si le
    /// système ne permet qu'une fenêtre, egui la dessine dans la principale.
    fn fenetre_aide(&mut self, ctx: &egui::Context) {
        if !self.aide {
            return;
        }
        let fenetre = egui::ViewportBuilder::default()
            .with_title("tavern: help")
            .with_inner_size([780.0, 620.0])
            .with_min_inner_size([420.0, 240.0]);
        let fermer = ctx.show_viewport_immediate(id_aide(), fenetre, |ui, classe| {
            if classe == egui::ViewportClass::EmbeddedWindow {
                return contenu_aide(ui);
            }
            let bouton = egui::CentralPanel::default().show(ui, contenu_aide).inner;
            bouton || ui.input(|i| i.viewport().close_requested())
        });
        if fermer {
            self.aide = false;
        }
    }

    fn panneau_gauche(&mut self, ui: &mut egui::Ui) {
        egui::Panel::left("conversations").resizable(true).default_size(230.0).min_size(170.0).show(ui, |ui| {
            ui.add_space(6.0);
            ui.label(RichText::new("tavern").family(famille_marque()).size(TAILLE_MARQUE));
            let couleur = match self.statut.niveau() {
                Niveau::Ok => VERT,
                Niveau::Probleme => JAUNE,
                Niveau::Attente => GRIS,
            };
            let pastille = ui.label(RichText::new(format!("● {}", self.statut.resume())).small().color(couleur));
            if let Some(e) = self.statut.erreur() {
                pastille.on_hover_text(e);
            }
            ui.add(egui::Label::new(RichText::new(format!("onion: {}", self.adresse)).small().color(GRIS)).truncate())
                .on_hover_text(format!("{}\nyour address, computed by your contacts from your key", self.adresse));
            ui.separator();
            let mut choix = None;
            egui::ScrollArea::vertical().auto_shrink(false).max_height(ui.available_height() - 120.0).show(ui, |ui| {
                let mut section = None;
                for c in &self.etat.conversations {
                    let groupe = matches!(c.cle, Cle::Groupe(_));
                    if section != Some(groupe) {
                        ui.add_space(6.0);
                        ui.label(RichText::new(if groupe { "GROUPS" } else { "CONTACTS" }).small().color(GRIS));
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
                    texte = texte.color(c32(match &c.cle {
                        Cle::Groupe(id) => self.couleurs.groupe(id),
                        Cle::Contact(n) => self.couleurs.contact(n),
                    }));
                    if !c.actif {
                        texte = texte.color(GRIS).strikethrough();
                    }
                    if ui.selectable_label(self.etat.choisie.as_ref() == Some(&c.cle), texte).clicked() {
                        choix = Some(c.cle.clone());
                    }
                }
                if self.etat.conversations.is_empty() {
                    ui.label(RichText::new("No contact yet: start with \"+ contact\".").color(GRIS));
                }
            });
            if let Some(cle) = choix {
                self.ouvrir(cle);
            }
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui.button("+ contact").clicked() {
                    self.dialogue = Some(ajout_contact(String::new(), Ajout::Inviter));
                }
                if ui.button("+ group").clicked() {
                    let choix = self.contacts.iter().map(|(n, _)| (n.clone(), false)).collect();
                    self.dialogue =
                        Some(Dialogue::CreerGroupe { nom: String::new(), surnom: String::new(), choix, erreur: None });
                }
                if ui.button("my key").clicked() {
                    self.dialogue = Some(Dialogue::MaCle);
                }
                if ui.button("received files").on_hover_text("kept encrypted; \"Save as\" takes a plaintext copy out").clicked() {
                    self.ouvrir_recus();
                }
                if ui.button("fetch").on_hover_text("reads what has arrived right now (otherwise every 5 s)").clicked() {
                    self.relever();
                }
                if ui.button("settings").on_hover_text("cover traffic, WebTunnel bridges, emergency wipe").clicked() {
                    self.ouvrir_reglages();
                }
                if ui.button("help").on_hover_text("the input line commands (like /help), in a separate window").clicked() {
                    self.montrer_aide(ui.ctx());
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
                    if ui.small_button("x").on_hover_text("dismiss the alert").clicked() {
                        self.etat.alerte = None;
                    }
                });
            }
            let actif = self.etat.choisie.as_ref().and_then(|c| self.etat.trouver(c)).is_some_and(|c| c.actif);
            ui.horizontal(|ui| {
                if ui.add_enabled(actif, egui::Button::new("file…")).on_hover_text("send a file or a folder (or drop it on the window)").clicked() {
                    self.dialogue = Some(Dialogue::Fichier { chemin: String::new() });
                }
                ui.label(RichText::new(">").color(VERT).strong());
                let indice = match (&self.etat.choisie, actif) {
                    (Some(_), true) => "write…  (/help for the commands)",
                    (Some(_), false) => "you can no longer write here: /j <group> or /msg <contact>",
                    (None, _) => "/msg <contact> or /j <group>, or pick on the left",
                };
                let largeur = ui.available_width() - 100.0;
                // Tab complète : pris avant la zone de saisie, qui y mettrait une tabulation.
                let id = egui::Id::unique("saisie");
                if ui.memory(|m| m.has_focus(id)) && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Tab)) {
                    self.completer(ui.ctx(), id);
                }
                // Plusieurs lignes : Maj+Entrée en ajoute une, un collage garde
                // les siennes ; Entrée envoie. La zone grandit jusqu'à 5 lignes,
                // puis défile. lock_focus : Tab reste dans le champ.
                let hauteur = 5.0 * ui.text_style_height(&egui::TextStyle::Body) + 8.0;
                let r = egui::ScrollArea::vertical()
                    .max_height(hauteur)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut self.saisie)
                                .id(id)
                                .desired_rows(1)
                                .return_key(egui::KeyboardShortcut::new(egui::Modifiers::SHIFT, egui::Key::Enter))
                                .hint_text(indice_gris(indice))
                                .desired_width(largeur)
                                .lock_focus(true),
                        )
                    })
                    .inner;
                let entree = r.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter) && !i.modifiers.shift);
                let valider = ui.button("Send").clicked() || entree;
                if valider {
                    let ligne = std::mem::take(&mut self.saisie);
                    // Une ligne incomprise reste dans la saisie, à corriger.
                    if !self.executer(ui.ctx(), &ligne) {
                        self.saisie = ligne;
                    }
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
                    ui.label(RichText::new("Choose a conversation, or add a contact with \"+ contact\".").color(GRIS));
                });
                return;
            };
            let Some(c) = self.etat.trouver(&cle) else { return };
            // En-tête : nom (en sa couleur), et le bouton qui ouvre le détail (membres ou contact).
            let couleur_ici = match &cle {
                Cle::Groupe(id) => self.couleurs.groupe(id),
                Cle::Contact(n) => self.couleurs.contact(n),
            };
            let mut detail = false;
            ui.horizontal(|ui| {
                ui.label(RichText::new("tavern/").color(GRIS).size(TAILLE_TITRE));
                match &cle {
                    Cle::Groupe(_) => {
                        ui.label(en_titre(format!("#{}", c.titre)).size(TAILLE_TITRE).color(c32(couleur_ici)));
                        detail = ui.button("members").on_hover_text("see, add or remove members; leave the group").clicked();
                    }
                    Cle::Contact(n) => {
                        ui.label(en_titre(format!("@{}", c.titre)).size(TAILLE_TITRE).color(c32(couleur_ici)));
                        if let Some((_, e)) = self.contacts.iter().find(|(nom, _)| nom == n) {
                            ui.label(RichText::new(format!("fingerprint {e}")).small().color(GRIS))
                                .on_hover_text("compare it out loud with the one your contact sees in \"my key\"");
                        }
                        detail = ui.button("contact").on_hover_text("fingerprint; delete this contact").clicked();
                    }
                }
            });
            ui.separator();
            let mut remonter = false;
            egui::ScrollArea::vertical().auto_shrink(false).stick_to_bottom(true).show(ui, |ui| {
                if c.plus_ancien && c.fil.is_some() {
                    remonter = ui.small_button("older…").on_hover_text("reloads earlier messages from history").clicked();
                }
                for m in &c.messages {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.label(RichText::new(&m.heure).color(GRIS));
                        if m.a_confirmer.is_some() {
                            ui.label(RichText::new("?").color(JAUNE).strong()).on_hover_text(tavern::client::EXPLICATION_A_CONFIRMER);
                        }
                        match &m.genre {
                            Genre::Recu { auteur } => {
                                // Dans un groupe, l'auteur est reconnu par sa clé (pas par son surnom).
                                let k = match &cle {
                                    Cle::Groupe(id) => self.couleurs.auteur(Some(id), auteur),
                                    Cle::Contact(n) => self.couleurs.contact(n),
                                };
                                ui.label(RichText::new(format!("<{auteur}>")).color(c32(k)).strong());
                                ui.label(RichText::new(&m.texte).color(VERT));
                            }
                            Genre::Envoye => {
                                ui.label(RichText::new("<me>").color(MOI).strong());
                                ui.label(RichText::new(&m.texte).color(VERT));
                                if let Some(l) = &m.livraison {
                                    let couleur = if l.complete() { VERT } else { GRIS };
                                    ui.label(RichText::new(l.marque()).color(couleur).small()).on_hover_text(l.detail());
                                }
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
                    ui.label(RichText::new("No message yet.").color(GRIS));
                }
            });
            if remonter {
                self.remonter(&cle, LOT);
            }
            if detail {
                match cle {
                    Cle::Groupe(id) => self.ouvrir_membres(&hex::encode(id)),
                    Cle::Contact(nom) => self.dialogue = Some(Dialogue::Contact { nom }),
                }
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
            Dialogue::MaCle => {
                let cle = self.client.public().export();
                let empreinte = self.client.public().fingerprint();
                fenetre("My key").show(ctx, |ui| {
                    ui.label("Give this key to your contacts (message, file, paper...), or simpler: invite them with a one-time code (\"+ contact\").");
                    ui.label("Then compare the fingerprint out loud: it guarantees that no key was swapped.");
                    ui.add_space(6.0);
                    ui.label(RichText::new(format!("Fingerprint: {empreinte}")).strong());
                    let mut lecture = cle.as_str();
                    ui.set_width(560.0);
                    zone_cle(ui, &mut lecture);
                    ui.horizontal(|ui| {
                        if ui.button("Copy key").clicked() {
                            ctx.copy_text(cle.clone());
                        }
                        fermer = ui.button("Close").clicked();
                    });
                });
            }
            Dialogue::AjouterContact { nom, mode, cle, code, invitation, resultat } => {
                // Fin de l'invitation en cours : le contact obtenu est enregistré.
                let suivi = invitation.as_ref().map(Invitation::suivi);
                if let Some(fin) = suivi.as_ref().and_then(|s| s.fin.clone()) {
                    *invitation = None;
                    *resultat = Some(fin.and_then(|eux| {
                        self.client.add_contact(nom.trim(), &eux.export()).map_err(|e| format!("{e:#}"))?;
                        Ok(format!("{nom} added. Fingerprint: {}\nCompare it with {nom} out loud.", eux.fingerprint()))
                    }));
                    self.synchroniser();
                }
                let en_cours = invitation.is_some();
                fenetre("Add a contact").show(ctx, |ui| {
                    ui.set_width(560.0);
                    ui.add_enabled_ui(!en_cours, |ui| {
                        ui.horizontal(|ui| {
                            for (m, t) in [(Ajout::Inviter, "Invite with a code"), (Ajout::Accepter, "Accept a code"), (Ajout::Cle, "Paste their key")] {
                                if ui.selectable_value(mode, m, t).clicked() {
                                    *resultat = None;
                                }
                            }
                        });
                        ui.add_space(6.0);
                        ui.label("Name you give them (letters, digits, - and _):");
                        ui.text_edit_singleline(nom);
                    });
                    ui.add_space(6.0);
                    match mode {
                        Ajout::Inviter => {
                            ui.label("tavern draws a one-time code, valid 10 minutes. Give it to your contact, out loud or by message: they enter it under \"Accept a code\". No key to exchange.");
                            if let Some((c, expire)) = suivi.as_ref().and_then(|s| s.code.clone()) {
                                ui.add_space(6.0);
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(c.as_str()).monospace().size(28.0).strong().color(VERT));
                                    if ui.button("Copy code").clicked() {
                                        ctx.copy_text(c.clone());
                                    }
                                });
                                ui.label(format!("Valid until {}, for one use.", client::heure_locale_de(expire)));
                            }
                        }
                        Ajout::Accepter => {
                            ui.label("Code your contact gave you (for example 4127-amber-nylon):");
                            ui.add_enabled(!en_cours, egui::TextEdit::singleline(code).hint_text("4127-amber-nylon"));
                        }
                        Ajout::Cle => {
                            ui.label("Their public key (taverne2:...):");
                            zone_cle(ui, cle);
                        }
                    }
                    if let Some(s) = &suivi {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(sanitize_terminal(&s.etape));
                        });
                    }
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
                        if en_cours {
                            if ui.button("Cancel").clicked() {
                                *invitation = None;
                                *resultat = Some(Err("invitation cancelled".into()));
                            }
                        } else {
                            match mode {
                                Ajout::Inviter if ui.button("Create a code").clicked() => match self.lancer_invitation(nom.trim(), None) {
                                    Ok(i) => (*invitation, *resultat) = (Some(i), None),
                                    Err(e) => *resultat = Some(Err(e)),
                                },
                                Ajout::Accepter if ui.button("Accept").clicked() => match self.lancer_invitation(nom.trim(), Some(code.as_str())) {
                                    Ok(i) => (*invitation, *resultat) = (Some(i), None),
                                    Err(e) => *resultat = Some(Err(e)),
                                },
                                Ajout::Cle if ui.button("Add").clicked() => {
                                    *resultat = Some(match self.client.add_contact(nom.trim(), cle.trim()) {
                                        Ok(ContactAdded::New { fingerprint }) => Ok(format!(
                                            "{nom} added. Fingerprint: {fingerprint}\nCheck it with {nom} out loud."
                                        )),
                                        Ok(ContactAdded::Updated) => Ok(format!("{nom} updated (new prekey, same fingerprint).")),
                                        Ok(ContactAdded::UpToDate) => Ok(format!("{nom} is already up to date.")),
                                        Err(e) => Err(format!("{e:#}")),
                                    });
                                    self.synchroniser();
                                }
                                _ => {}
                            }
                        }
                        fermer = ui.button("Close").clicked();
                    });
                });
            }
            Dialogue::CreerGroupe { nom, surnom, choix, erreur } => {
                fenetre("Create a group").show(ctx, |ui| {
                    ui.label("Group name:");
                    ui.text_edit_singleline(nom);
                    ui.label("Your nickname in the group:");
                    ui.text_edit_singleline(surnom);
                    ui.label("Members (your contacts; their name becomes their nickname):");
                    for (n, coche) in choix.iter_mut() {
                        ui.checkbox(coche, n.as_str());
                    }
                    if let Some(e) = erreur {
                        ui.colored_label(JAUNE, e.as_str());
                    }
                    ui.horizontal(|ui| {
                        if ui.button("Create").clicked() {
                            let membres: Vec<String> = choix.iter().filter(|(_, c)| *c).map(|(n, _)| n.clone()).collect();
                            match self.client.create_group(nom.trim(), surnom.trim(), &membres, self.files.as_ref()) {
                                Ok((r, n)) => {
                                    self.synchroniser();
                                    let cle = Cle::Groupe(r.id);
                                    let t = format!("group created, invitation queued for {n} member(s)");
                                    self.etat.noter(&cle, &heure_locale(), Genre::Systeme, t);
                                    self.etat.choisir(cle);
                                    fermer = true;
                                }
                                Err(e) => *erreur = Some(format!("{e:#}")),
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            fermer = true;
                        }
                    });
                });
            }
            Dialogue::Fichier { chemin } => {
                let mut envoyer = None;
                fenetre("Send a file").show(ctx, |ui| {
                    ui.label("Path of the file or folder (or drop it straight on the window):");
                    let r = ui.add(egui::TextEdit::singleline(chemin).desired_width(420.0));
                    ui.horizontal(|ui| {
                        if ui.button("Send").clicked() || entree(ui, &r) {
                            envoyer = Some(PathBuf::from(chemin.trim().trim_matches('"')));
                        }
                        fermer = ui.button("Cancel").clicked();
                    });
                });
                if let Some(p) = envoyer {
                    self.envoyer(Content::File(p));
                    fermer = true;
                }
            }
            Dialogue::Recus { liste, erreurs, choisi, chemin, resultat } => {
                fenetre("Received files").show(ctx, |ui| {
                    ui.label("They stay encrypted in tavern. \"Save as\" takes a PLAINTEXT copy out,");
                    ui.label("which is no longer protected by tavern nor touched by the emergency wipe.");
                    for e in erreurs.iter() {
                        ui.colored_label(JAUNE, e.as_str());
                    }
                    ui.add_space(6.0);
                    if liste.is_empty() {
                        ui.label(RichText::new("No file received.").color(GRIS));
                    }
                    egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                        for (i, r) in liste.iter().enumerate() {
                            ui.horizontal(|ui| {
                                if ui.selectable_label(*choisi == Some(i), "Save as…").clicked() {
                                    *choisi = Some(i);
                                    *resultat = None;
                                }
                                ui.label(format!("{}. {}", i + 1, r.decrire()));
                            });
                        }
                    });
                    if let Some(i) = *choisi
                        && let Some(r) = liste.get(i)
                    {
                        ui.separator();
                        ui.label(format!("Save \"{}\" to:", sanitize_terminal(&r.meta.nom)));
                        let rep = ui.add(
                            egui::TextEdit::singleline(chemin)
                                .hint_text(indice_gris("existing folder, or full path of a new file"))
                                .desired_width(480.0),
                        );
                        if ui.button("Save IN PLAINTEXT").clicked() || entree(ui, &rep) {
                            *resultat = Some(match self.client.enregistrer_recu(&r.id, Path::new(chemin.trim())) {
                                Ok(p) => Ok(format!("saved: {}", sanitize_terminal(&p.display().to_string()))),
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
                    fermer = ui.button("Close").clicked();
                });
            }
            Dialogue::Membres { vue, ajout, surnom, resultat } => {
                let mut demande = None;
                let mut entrer = None;
                // Nos contacts qui ne sont pas encore membres (comparés par empreinte).
                let candidats: Vec<&str> = self
                    .contacts
                    .iter()
                    .filter(|(_, e)| !vue.membres.iter().any(|m| m.empreinte == *e))
                    .map(|(n, _)| n.as_str())
                    .collect();
                let gerer = vue.proprietaire && vue.membre;
                let gid = match vue.fil {
                    Fil::Groupe(id) => Some(id),
                    Fil::Contact(_) => None,
                };
                let couleurs = &self.couleurs;
                let mut nouvelle = None;
                fenetre(&format!("#{}: members", vue.nom)).show(ctx, |ui| {
                    if !vue.membre {
                        ui.colored_label(JAUNE, "You are no longer a member of this group.");
                    }
                    egui::Grid::new("membres").num_columns(4).spacing([12.0, 4.0]).show(ui, |ui| {
                        for m in &vue.membres {
                            let k = if m.moi { MOI } else { c32(couleurs.auteur(gid.as_ref(), &m.affiche)) };
                            ui.label(RichText::new(&m.affiche).color(k).strong());
                            ui.label(RichText::new(&m.empreinte).small().color(GRIS));
                            let role = match (m.proprietaire, m.moi) {
                                (true, true) => "owner, you",
                                (true, false) => "owner",
                                (false, true) => "you",
                                (false, false) => "",
                            };
                            ui.label(RichText::new(role).small().color(GRIS));
                            if gerer && !m.moi && ui.small_button("remove…").clicked() {
                                demande = Some(Destruction::Membre { groupe: vue.id.clone(), nom: vue.nom.clone(), membre: m.surnom.clone() });
                            }
                            ui.end_row();
                        }
                    });
                    if gerer {
                        ui.separator();
                        if candidats.is_empty() {
                            ui.label(RichText::new("All your contacts are in it (\"+ contact\" to add one).").color(GRIS));
                        } else {
                            ui.label("Bring in one of your contacts:");
                            ui.horizontal(|ui| {
                                egui::ComboBox::from_id_salt("entrant").selected_text(ajout.as_deref().unwrap_or("choose…")).show_ui(ui, |ui| {
                                    for n in &candidats {
                                        ui.selectable_value(ajout, Some(n.to_string()), *n);
                                    }
                                });
                                ui.add(egui::TextEdit::singleline(surnom).hint_text(indice_gris("nickname (otherwise their name)")).desired_width(160.0));
                                if ui.add_enabled(ajout.is_some(), egui::Button::new("Add")).clicked() {
                                    entrer = ajout.clone();
                                }
                            });
                        }
                    }
                    if let Some(id) = &gid {
                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.label("Color of the group:");
                            nouvelle = pastilles(ui, couleurs.groupe(id));
                        });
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
                    ui.horizontal(|ui| {
                        if vue.membre && !vue.proprietaire && ui.button("Leave group…").clicked() {
                            demande = Some(Destruction::Partir { groupe: vue.id.clone(), nom: vue.nom.clone() });
                        }
                        if ui.button("Forget history…").on_hover_text("destroys what this disk keeps of the conversation").clicked() {
                            demande = Some(Destruction::Oublier { fil: vue.fil.clone(), nom: format!("#{}", vue.nom) });
                        }
                        fermer = ui.button("Close").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape));
                    });
                });
                if let (Some(c), Some(id)) = (nouvelle, gid) {
                    *resultat = Some(self.regler_couleur(&couleur::Cible::Groupe(id), Some(c.nom)));
                }
                if let Some(contact) = entrer {
                    let s = surnom.trim().to_string();
                    let r = self.ajouter_membre(&vue.id, &contact, Some(s.as_str()).filter(|s| !s.is_empty()));
                    if r.is_ok() {
                        *ajout = None;
                        surnom.clear();
                        if let Some(v) = self.vue_groupe(&vue.id) {
                            *vue = v;
                        }
                    }
                    *resultat = Some(r);
                }
                if let Some(d) = demande
                    && let Err(e) = self.demander(d)
                {
                    *resultat = Some(Err(e));
                }
            }
            Dialogue::Contact { nom } => {
                let empreinte = self.contacts.iter().find(|(n, _)| n == nom).map(|(_, e)| e.clone());
                let mut supprimer = false;
                let mut oublier = false;
                let mut nouvelle = None;
                let actuelle = self.couleurs.contact(nom);
                fenetre(&format!("@{nom}")).show(ctx, |ui| {
                    match &empreinte {
                        Some(e) => {
                            ui.label(RichText::new(format!("Fingerprint: {e}")).strong());
                            ui.label(RichText::new("Compare it out loud with the one your contact sees in \"my key\".").color(GRIS));
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label("Color:");
                                nouvelle = pastilles(ui, actuelle);
                            });
                        }
                        None => {
                            ui.colored_label(JAUNE, format!("{nom} is not in your contacts."));
                        }
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        supprimer = ui.add_enabled(empreinte.is_some(), egui::Button::new("Delete this contact…")).clicked();
                        oublier = ui
                            .add_enabled(empreinte.is_some(), egui::Button::new("Forget history…"))
                            .on_hover_text("destroys what this disk keeps of the conversation; the contact stays")
                            .clicked();
                        fermer = ui.button("Close").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape));
                    });
                });
                if let Some(c) = nouvelle
                    && let Err(e) = self.regler_couleur(&couleur::Cible::Contact(nom.clone()), Some(c.nom))
                {
                    self.signaler(e);
                }
                if supprimer {
                    self.demander_ou_signaler(Destruction::Contact(nom.clone()));
                }
                if oublier && let Some(fil) = self.client.fil_contact(nom) {
                    self.demander_ou_signaler(Destruction::Oublier { fil, nom: nom.clone() });
                }
            }
            Dialogue::Reglages { couverture, historique, ponts, ligne, resultat } => {
                let mut niveau = None;
                let mut duree = None;
                let mut ordre = None;
                let mut effacer = false;
                let mut repartir = false;
                fenetre("Settings").show(ctx, |ui| {
                    ui.label(en_titre("Cover traffic"));
                    ui.label(RichText::new("Fake messages, indistinguishable from real ones, hide when you write.").color(GRIS));
                    ui.horizontal(|ui| {
                        for (c, titre, detail) in NIVEAUX {
                            if ui.radio(*couverture == c, titre).on_hover_text(detail).clicked() && *couverture != c {
                                niveau = Some(c);
                            }
                        }
                    });
                    ui.separator();
                    ui.label(en_titre("History"));
                    ui.label(RichText::new("Encrypted on this disk. A shorter duration at once destroys anything older.").color(GRIS));
                    ui.horizontal(|ui| {
                        for (_, c) in DUREES {
                            if ui.radio(*historique == c, c.libelle()).on_hover_text(c.decrire()).clicked() && *historique != c {
                                duree = Some(c);
                            }
                        }
                    });
                    ui.separator();
                    ui.label(en_titre("WebTunnel bridges"));
                    ui.label(RichText::new("If Tor is blocked where you are: it then only goes in through these bridges.").color(GRIS));
                    if ponts.is_empty() {
                        ui.label(RichText::new("No bridge: direct connection to Tor.").color(GRIS));
                    }
                    let dernier = ponts.len() == 1;
                    for (i, p) in ponts.iter().enumerate() {
                        ui.horizontal(|ui| {
                            let aide = if dernier { "last bridge: tavern will connect to Tor directly" } else { "Tor will no longer go in through this bridge" };
                            if ui.small_button("remove").on_hover_text(aide).clicked() {
                                ordre = Some(format!("remove {}", i + 1));
                            }
                            ui.label(RichText::new(p).monospace());
                        });
                    }
                    ui.horizontal(|ui| {
                        let r = ui.add(
                            egui::TextEdit::singleline(ligne)
                                .hint_text(indice_gris("paste a \"webtunnel …\" line (bridges.torproject.org)"))
                                .desired_width(420.0),
                        );
                        let pret = !ligne.trim().is_empty();
                        if ui.add_enabled(pret, egui::Button::new("Add")).clicked() || (pret && entree(ui, &r)) {
                            ordre = Some(format!("add {}", ligne.trim()));
                        }
                    });
                    match resultat {
                        Some(Ok(t)) => {
                            ui.colored_label(VERT, t.as_str());
                        }
                        Some(Err(t)) => {
                            ui.colored_label(JAUNE, t.as_str());
                        }
                        None => {}
                    }
                    ui.separator();
                    ui.horizontal(|ui| {
                        repartir = ui
                            .button("Restart all conversations…")
                            .on_hover_text("once, after opening an older copy of your data folder (also: /reset)")
                            .clicked();
                        effacer = ui
                            .button(RichText::new("Emergency wipe…").color(JAUNE))
                            .on_hover_text("destroys identity, contacts, sessions, groups and received files (also: Esc three times)")
                            .clicked();
                        fermer = ui.button("Close").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape));
                    });
                });
                if let Some(c) = niveau {
                    let r = self.client.regler_couverture(Some(&self.reseau), Some(c.nom())).map_err(texte_erreur);
                    if r.is_ok() {
                        *couverture = c;
                    }
                    *resultat = Some(r);
                }
                // Raccourcir passe par une confirmation, qui prend la place des réglages.
                if let Some(c) = duree {
                    let r = self.regler_historique(&c.nom());
                    if self.dialogue.is_none() {
                        if r.is_ok() {
                            *historique = c;
                        }
                        *resultat = Some(r);
                    }
                }
                if let Some(o) = ordre {
                    let r = self.client.regler_ponts(Some(&self.reseau), &o).map_err(texte_erreur);
                    if r.is_ok() && o.starts_with("add ") {
                        ligne.clear();
                    }
                    *ponts = self.liste_ponts();
                    *resultat = Some(r);
                }
                if effacer {
                    self.demande_effacement = true;
                    fermer = true;
                }
                // La confirmation prend la place des réglages.
                if repartir {
                    self.demander_ou_signaler(Destruction::Sessions);
                }
            }
            Dialogue::Confirmer(action) => {
                let mut oui = false;
                fenetre("Confirm").show(ctx, |ui| {
                    ui.colored_label(JAUNE, action.question());
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        oui = ui.button(RichText::new(verbe(action)).color(JAUNE)).clicked();
                        fermer = ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape));
                    });
                });
                if oui {
                    fermer = true;
                    self.detruire(action.clone());
                }
            }
        }
        // Un dialogue qui en a ouvert un autre lui cède la place.
        if !fermer && self.dialogue.is_none() {
            self.dialogue = Some(d);
        }
    }
}

/// Une clé publique (environ 3,4 Ko de texte, à cause des deux clés ML-KEM) dans une zone de
/// hauteur fixe qui défile : sinon la fenêtre dépasserait de l'écran.
/// Dialogue d'ajout d'un contact, vide, dans le mode `mode`.
fn ajout_contact(nom: String, mode: Ajout) -> Dialogue {
    Dialogue::AjouterContact { nom, mode, cle: String::new(), code: String::new(), invitation: None, resultat: None }
}

fn zone_cle(ui: &mut egui::Ui, texte: &mut dyn egui::TextBuffer) {
    egui::ScrollArea::vertical().max_height(140.0).show(ui, |ui| {
        ui.add(egui::TextEdit::multiline(texte).desired_rows(6).desired_width(f32::INFINITY));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// L'aide commune est alignée par des espaces pour le terminal ; la
    /// fenêtre en tire deux colonnes, jamais vides.
    #[test]
    fn aide_en_deux_colonnes() {
        for l in AIDE {
            let (commande, explication) = colonnes_aide(l);
            assert!(!commande.is_empty() && !commande.ends_with(' '), "{l:?}");
            assert!(!explication.is_empty() && !explication.starts_with(' '), "{l:?}");
        }
    }

    /// Régression : « Copy key » ne copiait rien hors de la fenêtre, et
    /// Ctrl+V n'y collait rien d'ailleurs. Sans l'option `arboard`
    /// d'egui-winit, egui garde un presse-papiers interne à chaque instance.
    /// Ici, ce qu'une instance écrit doit se relire par une autre, donc
    /// passer par celui du système. Demande un bureau (lancé à la main :
    /// `cargo test --release --features fenetre --bin tavern-gui -- --ignored`).
    #[test]
    #[ignore = "demande le presse-papiers d'un bureau"]
    fn regression_presse_papiers_du_systeme() {
        use egui_winit::clipboard::Clipboard;
        // SAFETY : sans poignée d'affichage, rien ne doit rester valide.
        let (mut a, mut b) = unsafe { (Clipboard::new(None), Clipboard::new(None)) };
        let avant = b.get();
        let texte = format!("tavern-{}", std::process::id());
        a.set_text(texte.clone());
        assert_eq!(b.get().as_deref(), Some(texte.as_str()), "le presse-papiers n'est pas celui du système");
        // On rend ce qu'on a pris.
        if let Some(t) = avant {
            a.set_text(t);
        }
    }
}
