//! État du salon, sans terminal : fil des messages borné, cible courante,
//! ligne en cours de saisie, défilement.
//!
//! Le fil mêle toutes les conversations. Chaque ligne gardée dans
//! l'historique (chiffré, voir [`tavern::historique`]) retient sa
//! conversation : on sait ainsi, pour chacune, combien de ses lignes sont
//! déjà dans le fil, et où reprendre pour remonter plus loin.

use std::collections::{HashMap, VecDeque};
use tavern::client::{Destruction, Event, Fil, Sender, sanitize_terminal};
use tavern::historique::Ligne as Trace;
use tavern::statut::{Livraison, Statut};

/// Nombre maximal de lignes gardées dans le fil (les plus anciennes partent).
pub const MAX_FIL: usize = 2000;
/// Longueur maximale de la ligne de saisie, en caractères.
pub const MAX_SAISIE: usize = 4000;

/// À qui part ce qu'on tape.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Cible {
    #[default]
    Aucune,
    /// Un groupe : identifiant complet en hexadécimal (sans ambiguïté pour
    /// l'envoi) et nom nettoyé (pour l'affichage).
    Groupe { id: String, nom: String },
    /// Un contact, par son nom.
    Contact(String),
}

impl Cible {
    /// « #cave », « @alice », ou « aucune ».
    pub fn etiquette(&self) -> String {
        match self {
            Cible::Aucune => "none".to_string(),
            Cible::Groupe { nom, .. } => format!("#{nom}"),
            Cible::Contact(nom) => format!("@{nom}"),
        }
    }
}

/// Ce que contient une ligne du fil.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Genre {
    /// Un message : provenance (« #cave », « @alice »), auteur, texte.
    Message { provenance: String, auteur: String, texte: String },
    /// Information du salon (gris).
    Systeme(String),
    /// Erreur ou avertissement (jaune).
    Alerte(String),
    /// Ligne du logo (dégradé vert-blanc, sans heure).
    Banniere(String),
}

/// Ce que la prochaine ligne validée doit confirmer ; toute autre ligne annule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirmation {
    /// `/effacer` : le mot exact [`tavern::effacement::CONFIRMATION`].
    Effacement,
    /// Suppression d'un contact, retrait d'un membre, départ d'un groupe : « oui ».
    Action(Destruction),
}

/// Une ligne du fil, horodatée (« HH:MM », ou avec la date si elle vient
/// d'un autre jour).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ligne {
    pub heure: String,
    pub genre: Genre,
    /// Pour un message envoyé : où en est sa livraison.
    pub livraison: Option<Livraison>,
    /// La conversation d'une ligne gardée dans l'historique.
    pub origine: Option<Fil>,
    /// Message reçu par une session pas encore confirmée (son étiquette) :
    /// marqué « ? » jusqu'à sa confirmation.
    pub a_confirmer: Option<u64>,
}

#[derive(Default)]
pub struct Etat {
    /// Fil des messages, du plus ancien au plus récent, borné à [`MAX_FIL`].
    pub fil: VecDeque<Ligne>,
    pub cible: Cible,
    pub saisie: String,
    /// Nombre de lignes d'écran remontées depuis le bas du fil (0 = on suit le fil).
    pub defilement: usize,
    /// Messages reçus depuis la dernière ligne validée.
    pub nouveaux: usize,
    /// Passe à vrai quand l'utilisateur demande à quitter.
    pub quitter: bool,
    /// État de la relève, pour l'en-tête ; il évite aussi de répéter la même
    /// erreur à chaque relève automatique.
    pub statut: Statut,
    /// Dernier contact qui a écrit en privé (texte ou fichier), pour `/r`.
    pub dernier_prive: Option<String>,
    /// Action destructrice demandée : la ligne suivante doit la confirmer.
    pub confirmer: Option<Confirmation>,
    /// Effacement confirmé : le salon se ferme, puis tout est détruit.
    pub effacer: bool,
    /// La relève en cours (dans son fil) a été demandée par `/relever` : son
    /// bilan sera affiché.
    pub releve_manuelle: bool,
    /// Conversation de chaque contact, par nom (pour l'origine des messages directs).
    pub fils: HashMap<String, Fil>,
    /// L'historique a des lignes plus anciennes que le haut du fil.
    pub plus_ancien: bool,
    /// Le haut du fil est à l'écran (fixé au dessin) : PageHaut remonte l'historique.
    pub au_sommet: bool,
    /// Couleurs des contacts et des groupes (`/color`), relues avec les contacts.
    pub couleurs: tavern::couleur::Couleurs,
    /// Invitation par code en cours (`/invite` ou `/accept`).
    pub invitation: Option<InvitationEnCours>,
}

/// Invitation par code en cours, et ce qui en est déjà affiché.
pub struct InvitationEnCours {
    /// Nom sous lequel le contact sera enregistré.
    pub nom: String,
    pub invitation: tavern::reseau::Invitation,
    /// Dernière étape affichée, code et publication déjà annoncés.
    pub etape: String,
    pub code_affiche: bool,
    pub prete_affichee: bool,
}

impl Etat {
    /// Ajoute une ligne au fil ; au-delà de [`MAX_FIL`], la plus ancienne disparaît.
    /// Ne peut pas échouer.
    pub fn ajouter(&mut self, heure: &str, genre: Genre) {
        self.pousser(Ligne { heure: heure.to_string(), genre, livraison: None, origine: None, a_confirmer: None });
    }

    /// Ajoute une ligne à la fin du fil. La plus ancienne qui part, si elle
    /// était dans l'historique, pourra y être relue.
    fn pousser(&mut self, l: Ligne) {
        if self.fil.len() >= MAX_FIL
            && let Some(partie) = self.fil.pop_front()
        {
            self.plus_ancien |= partie.origine.is_some();
        }
        self.fil.push_back(l);
    }

    /// Ajoute un message envoyé (gardé dans l'historique de `origine`), et
    /// sa livraison s'il faut la suivre.
    pub fn ajouter_envoi(&mut self, heure: &str, genre: Genre, livraison: Option<Livraison>, origine: Option<Fil>) {
        self.pousser(Ligne { heure: heure.to_string(), genre, livraison, origine, a_confirmer: None });
    }

    /// Nombre de lignes de la conversation `fil` déjà dans le fil.
    pub fn saut(&self, fil: &Fil) -> usize {
        self.fil.iter().filter(|l| l.origine.as_ref() == Some(fil)).count()
    }

    /// Insère des lignes d'historique plus anciennes que tout le fil, sous
    /// le logo. `encore` : il en reste de plus anciennes.
    pub fn inserer_historique(&mut self, lignes: Vec<Ligne>, encore: bool) {
        let i = self.fil.iter().take_while(|l| matches!(l.genre, Genre::Banniere(_))).count();
        for (k, l) in lignes.into_iter().enumerate() {
            self.fil.insert(i + k, l);
        }
        self.plus_ancien = encore;
    }

    /// Retire du fil les lignes d'une conversation dont l'historique est détruit.
    pub fn oublier(&mut self, fil: &Fil) {
        self.fil.retain(|l| l.origine.as_ref() != Some(fil));
    }

    /// Vrai s'il reste des messages pas encore livrés à tous leurs destinataires.
    pub fn livraisons_en_cours(&self) -> bool {
        self.fil.iter().filter_map(|l| l.livraison.as_ref()).any(|l| !l.complete())
    }

    /// Met à jour les marques de livraison d'après la file d'envoi.
    pub fn actualiser_livraisons(&mut self, en_attente: &std::collections::HashSet<String>) {
        for l in self.fil.iter_mut().filter_map(|l| l.livraison.as_mut()).filter(|l| !l.complete()) {
            l.actualiser(en_attente);
        }
    }

    pub fn systeme(&mut self, heure: &str, texte: impl Into<String>) {
        self.ajouter(heure, Genre::Systeme(texte.into()));
    }

    pub fn alerte(&mut self, heure: &str, texte: impl Into<String>) {
        self.ajouter(heure, Genre::Alerte(texte.into()));
    }

    /// Note le résultat d'une relève (`erreur` : son message, déjà nettoyé).
    /// Une erreur ne s'affiche que si elle est nouvelle, ou si la relève a
    /// été demandée (`/relever`) ; le retour à la normale est signalé.
    pub fn resultat_releve(&mut self, heure: &str, erreur: Option<String>, manuelle: bool) {
        match erreur {
            Some(e) => {
                if self.statut.echec(heure, e.clone()) || manuelle {
                    self.alerte(heure, e);
                }
            }
            None => {
                if self.statut.succes(heure) {
                    self.systeme(heure, "fetching restored");
                }
            }
        }
    }

    /// Affiche un événement de la relève (ses textes sont déjà nettoyés par
    /// le client), comme il sera relu de l'historique (voir [`genre_de`]).
    pub fn appliquer(&mut self, heure: &str, e: Event) {
        let (provenance, origine) = match &e {
            Event::Text { from, .. } | Event::File { from, .. } => {
                self.nouveaux += 1;
                let origine = match &from.group {
                    Some(g) => Some(Fil::Groupe(g.id)),
                    None => {
                        self.dernier_prive = Some(from.name.clone());
                        // Un membre de groupe qui n'est pas un contact : pas d'historique.
                        self.fils.get(&from.name).cloned()
                    }
                };
                (provenance(from), origine)
            }
            Event::Invited { group, .. } | Event::Removed { group, .. } | Event::RosterUpdated { group, .. } => {
                (format!("#{}", group.name), Some(Fil::Groupe(group.id)))
            }
            Event::Confirmee(etiquette) => return self.confirmer(*etiquette),
            Event::Warning(w) => return self.alerte(heure, w.clone()),
        };
        if let Some(trace) = e.ligne() {
            let genre = genre_de(&provenance, &trace);
            self.pousser(Ligne { heure: heure.to_string(), genre, livraison: None, origine, a_confirmer: e.a_confirmer() });
        }
    }

    /// Une session vient d'être confirmée : ses messages perdent leur « ? ».
    pub fn confirmer(&mut self, etiquette: u64) {
        for l in self.fil.iter_mut().filter(|l| l.a_confirmer == Some(etiquette)) {
            l.a_confirmer = None;
        }
    }

    /// Ajoute un caractère à la saisie (au-delà de [`MAX_SAISIE`], il est ignoré).
    pub fn taper(&mut self, c: char) {
        if !c.is_control() && self.saisie.chars().count() < MAX_SAISIE {
            self.saisie.push(c);
        }
    }

    /// Saut de ligne dans la saisie (Ctrl+J, ou Entrée au milieu d'un collage).
    pub fn saut_de_ligne(&mut self) {
        if self.saisie.chars().count() < MAX_SAISIE {
            self.saisie.push('\n');
        }
    }

    /// Colle un texte dans la saisie, sans rien valider : un texte collé ne
    /// déclenche jamais de commande. Ses lignes sont gardées (« \r\n » et
    /// « \r » deviennent « \n »), une tabulation devient quatre espaces, les
    /// autres caractères de contrôle sont ignorés. Renvoie faux si le texte
    /// a été coupé à [`MAX_SAISIE`] caractères.
    pub fn coller(&mut self, texte: &str) -> bool {
        let mut n = self.saisie.chars().count();
        let mut apres_cr = false;
        for c in texte.chars() {
            let (ajout, fois) = match c {
                // « \r\n » : le « \n » suit un « \r » déjà compté.
                '\n' if apres_cr => ('\n', 0),
                '\r' | '\n' => ('\n', 1),
                '\t' => (' ', 4),
                c if c.is_control() => (c, 0),
                c => (c, 1),
            };
            apres_cr = c == '\r';
            for _ in 0..fois {
                if n >= MAX_SAISIE {
                    return false;
                }
                self.saisie.push(ajout);
                n += 1;
            }
        }
        true
    }

    pub fn effacer(&mut self) {
        self.saisie.pop();
    }

    /// Vide la saisie et la renvoie : l'utilisateur a validé sa ligne.
    /// On revient en bas du fil et le compteur de nouveaux messages repart de zéro.
    pub fn valider(&mut self) -> String {
        self.defilement = 0;
        self.nouveaux = 0;
        std::mem::take(&mut self.saisie)
    }

    /// Remonte dans le fil (la borne haute est fixée au dessin, voir [`Etat::borner_defilement`]).
    pub fn defiler_haut(&mut self, lignes: usize) {
        self.defilement = self.defilement.saturating_add(lignes);
    }

    pub fn defiler_bas(&mut self, lignes: usize) {
        self.defilement = self.defilement.saturating_sub(lignes);
    }

    /// Empêche de remonter plus haut que le début du fil.
    pub fn borner_defilement(&mut self, max: usize) {
        self.defilement = self.defilement.min(max);
    }
}

/// Ce qu'affiche une ligne d'historique de la conversation `provenance`
/// (« #cave » ou « @alice ») : la même chose qu'à son arrivée. Tout ce qui
/// vient d'un contact est nettoyé de nouveau.
pub fn genre_de(provenance: &str, t: &Trace) -> Genre {
    let s = sanitize_terminal;
    let message = |auteur: &str, texte: String| Genre::Message { provenance: provenance.to_string(), auteur: s(auteur), texte };
    match t {
        Trace::Recu { auteur, texte } => message(auteur, s(texte)),
        Trace::Envoye { texte } => message("me", s(texte)),
        Trace::FichierRecu { auteur, nom, dossier } => {
            message(auteur, format!("{} received (encrypted) — /files", tavern::recus::etiquette(nom, *dossier)))
        }
        Trace::FichierEnvoye { nom, dossier } => {
            message("me", format!("{} sent: {}", if *dossier { "folder" } else { "file" }, s(nom)))
        }
        Trace::Invite { par } => {
            let nom = provenance.strip_prefix('#').unwrap_or(provenance);
            Genre::Systeme(format!("{} invites you to {provenance} (/j {nom} to write there)", s(par)))
        }
        Trace::Retire { par } => Genre::Alerte(format!("{} removed you from {provenance}", s(par))),
        Trace::Liste { par, epoque } => Genre::Systeme(format!("members of {provenance} updated by {} (epoch {epoque})", s(par))),
    }
}

/// « #cave » pour un message de groupe, « @alice » pour un message direct.
fn provenance(from: &Sender) -> String {
    match &from.group {
        Some(g) => format!("#{}", g.name),
        None => format!("@{}", from.name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tavern::client::GroupLabel;

    fn texte(nom: &str, groupe: Option<&str>, t: &str) -> Event {
        let group = groupe.map(|g| GroupLabel { id: [7; 16], name: g.to_string() });
        Event::Text { from: Sender { name: nom.to_string(), group, a_confirmer: None }, text: t.to_string() }
    }

    /// Une ligne relue de l'historique s'affiche comme à son arrivée.
    #[test]
    fn historique_affiche_comme_a_l_arrivee() {
        let g = GroupLabel { id: [1; 16], name: "cave".into() };
        let fichier = |group| Event::File { from: Sender { name: "bob".into(), group, a_confirmer: None }, nom: "a.txt".into(), id: String::new(), dossier: None };
        let evenements = [
            texte("bob", Some("cave"), "salut"),
            texte("alice", None, "coucou"),
            fichier(Some(g.clone())),
            Event::Invited { by: "bob".into(), group: g.clone() },
            Event::Removed { by: "bob".into(), group: g.clone() },
            Event::RosterUpdated { by: "bob".into(), group: g, epoch: 3 },
        ];
        for ev in evenements {
            let mut e = Etat::default();
            let provenance = match &ev {
                Event::Text { from, .. } | Event::File { from, .. } => provenance(from),
                _ => "#cave".to_string(),
            };
            let trace = ev.ligne().unwrap();
            e.appliquer("10:00", ev);
            assert_eq!(e.fil.back().unwrap().genre, genre_de(&provenance, &trace));
        }
        // Ce qui vient d'un contact est nettoyé de nouveau.
        let piege = Trace::Recu { auteur: "a\u{1b}[2J".into(), texte: "b\u{202e}c".into() };
        let Genre::Message { auteur, texte, .. } = genre_de("@a", &piege) else { panic!() };
        assert!(!auteur.contains('\u{1b}') && !texte.contains('\u{202e}'));
    }

    #[test]
    fn historique_sous_le_logo_et_compte_par_conversation() {
        let mut e = Etat::default();
        let alice = Fil::Contact(vec![1]);
        e.fils.insert("alice".into(), alice.clone());
        e.ajouter("09:00", Genre::Banniere("logo".into()));
        e.appliquer("10:00", texte("alice", None, "en direct"));
        e.appliquer("10:01", texte("carole", None, "pas un contact"));
        assert_eq!((e.saut(&alice), e.fil[2].origine.clone()), (1, None));
        let vieille = |t: &str| Ligne { heure: "08:00".into(), genre: Genre::Systeme(t.into()), livraison: None, origine: Some(alice.clone()), a_confirmer: None };
        e.inserer_historique(vec![vieille("a"), vieille("b")], true);
        let genres: Vec<&Genre> = e.fil.iter().map(|l| &l.genre).collect();
        assert_eq!(genres[0], &Genre::Banniere("logo".into()));
        assert_eq!((genres[1], genres[2]), (&Genre::Systeme("a".into()), &Genre::Systeme("b".into())));
        assert_eq!((e.saut(&alice), e.plus_ancien), (3, true));
        e.oublier(&alice);
        assert_eq!(e.fil.len(), 2, "le logo et le message de carole restent");
    }

    #[test]
    fn ligne_d_historique_qui_part_peut_etre_relue() {
        let mut e = Etat::default();
        e.ajouter_envoi("10:00", Genre::Systeme("gardée".into()), None, Some(Fil::Groupe([1; 16])));
        for i in 0..MAX_FIL - 1 {
            e.systeme("10:00", format!("ligne {i}"));
        }
        assert!(!e.plus_ancien);
        e.systeme("10:00", "une de plus");
        assert!(e.plus_ancien, "la ligne gardée est partie du fil");
    }

    #[test]
    fn erreur_de_releve_affichee_une_seule_fois() {
        let mut e = Etat::default();
        let panne = || Some("relève impossible : boîte absente".to_string());
        e.resultat_releve("10:00", panne(), false);
        e.resultat_releve("10:00", panne(), false);
        e.resultat_releve("10:00", panne(), false);
        assert_eq!(e.fil.len(), 1, "pas de répétition toutes les 5 secondes");
        e.resultat_releve("10:01", panne(), true);
        assert_eq!(e.fil.len(), 2, "/relever la réaffiche");
        e.resultat_releve("10:02", None, false);
        assert!(matches!(&e.fil[2].genre, Genre::Systeme(t) if t == "fetching restored"));
        e.resultat_releve("10:03", None, false);
        assert_eq!(e.fil.len(), 3);
        e.resultat_releve("10:04", panne(), false);
        assert_eq!(e.fil.len(), 4, "une nouvelle panne s'affiche");
    }

    #[test]
    fn fil_borne_garde_les_plus_recents() {
        let mut e = Etat::default();
        for i in 0..MAX_FIL + 10 {
            e.systeme("12:00", format!("ligne {i}"));
        }
        assert_eq!(e.fil.len(), MAX_FIL);
        assert_eq!(e.fil.front().unwrap().genre, Genre::Systeme("ligne 10".into()));
        assert_eq!(e.fil.back().unwrap().genre, Genre::Systeme(format!("ligne {}", MAX_FIL + 9)));
    }

    #[test]
    fn message_de_groupe_prefixe_par_le_groupe() {
        let mut e = Etat::default();
        e.appliquer("09:30", texte("bob", Some("cave"), "salut"));
        let l = e.fil.back().unwrap();
        assert_eq!(l.heure, "09:30");
        assert_eq!(l.genre, Genre::Message { provenance: "#cave".into(), auteur: "bob".into(), texte: "salut".into() });
        assert_eq!(e.nouveaux, 1);
    }

    #[test]
    fn message_direct_prefixe_par_le_contact() {
        let mut e = Etat::default();
        e.appliquer("09:30", texte("alice", None, "coucou"));
        assert_eq!(
            e.fil.back().unwrap().genre,
            Genre::Message { provenance: "@alice".into(), auteur: "alice".into(), texte: "coucou".into() }
        );
    }

    #[test]
    fn avertissement_affiche_en_alerte() {
        let mut e = Etat::default();
        e.appliquer("10:00", Event::Warning("enveloppe refusée".into()));
        assert_eq!(e.fil.back().unwrap().genre, Genre::Alerte("enveloppe refusée".into()));
        assert_eq!(e.nouveaux, 0);
    }

    #[test]
    fn invitation_et_liste_en_message_systeme() {
        let mut e = Etat::default();
        let g = GroupLabel { id: [1; 16], name: "cave".into() };
        e.appliquer("10:00", Event::Invited { by: "bob".into(), group: g.clone() });
        e.appliquer("10:01", Event::RosterUpdated { by: "bob".into(), group: g, epoch: 2 });
        assert!(matches!(&e.fil[0].genre, Genre::Systeme(t) if t.contains("#cave")));
        assert!(matches!(&e.fil[1].genre, Genre::Systeme(t) if t.contains("epoch 2")));
    }

    #[test]
    fn etiquette_de_la_cible() {
        assert_eq!(Cible::Aucune.etiquette(), "none");
        assert_eq!(Cible::Groupe { id: "00".into(), nom: "cave".into() }.etiquette(), "#cave");
        assert_eq!(Cible::Contact("alice".into()).etiquette(), "@alice");
    }

    #[test]
    fn saisie_puis_validation() {
        let mut e = Etat::default();
        e.appliquer("10:00", texte("alice", None, "coucou"));
        e.defiler_haut(5);
        for c in "salux".chars() {
            e.taper(c);
        }
        e.effacer();
        e.taper('t');
        e.taper('\u{1b}'); // un caractère de contrôle n'entre pas dans la saisie
        assert_eq!(e.saisie, "salut");
        assert_eq!(e.valider(), "salut");
        assert!(e.saisie.is_empty());
        assert_eq!((e.defilement, e.nouveaux), (0, 0));
    }

    #[test]
    fn saisie_bornee() {
        let mut e = Etat::default();
        for _ in 0..MAX_SAISIE + 5 {
            e.taper('a');
        }
        assert_eq!(e.saisie.chars().count(), MAX_SAISIE);
    }

    #[test]
    fn collage_garde_les_lignes() {
        let mut e = Etat::default();
        e.taper('>');
        assert!(e.coller("un\r\ndeux\rtrois\nquatre\tfin\u{1b}[31m\u{7}"));
        assert_eq!(e.saisie, ">un\ndeux\ntrois\nquatre    fin[31m");
        e.saut_de_ligne();
        assert!(e.saisie.ends_with("[31m\n"));
    }

    #[test]
    fn collage_borne() {
        let mut e = Etat::default();
        // Un très gros collage s'arrête net à la borne (sans parcourir le reste).
        assert!(!e.coller(&"ab\n".repeat(1_000_000)));
        assert_eq!(e.saisie.chars().count(), MAX_SAISIE);
        e.saut_de_ligne();
        assert_eq!(e.saisie.chars().count(), MAX_SAISIE);
    }

    #[test]
    fn defilement_borne() {
        let mut e = Etat::default();
        e.defiler_bas(3);
        assert_eq!(e.defilement, 0);
        e.defiler_haut(10);
        e.defiler_haut(10);
        assert_eq!(e.defilement, 20);
        e.borner_defilement(12);
        assert_eq!(e.defilement, 12);
        e.defiler_bas(5);
        assert_eq!(e.defilement, 7);
    }
}
