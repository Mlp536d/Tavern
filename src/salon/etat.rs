//! État du salon, sans terminal : fil des messages borné, cible courante,
//! ligne en cours de saisie, défilement.
//!
//! L'historique ne vit qu'en mémoire : rien de lisible n'est écrit sur le disque.

use std::collections::VecDeque;
use tavern::client::{Destruction, Event, Sender};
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
            Cible::Aucune => "aucune".to_string(),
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

/// Une ligne du fil, horodatée (« HH:MM »).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ligne {
    pub heure: String,
    pub genre: Genre,
    /// Pour un message envoyé : où en est sa livraison.
    pub livraison: Option<Livraison>,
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
}

impl Etat {
    /// Ajoute une ligne au fil ; au-delà de [`MAX_FIL`], la plus ancienne disparaît.
    /// Ne peut pas échouer.
    pub fn ajouter(&mut self, heure: &str, genre: Genre) {
        if self.fil.len() >= MAX_FIL {
            self.fil.pop_front();
        }
        self.fil.push_back(Ligne { heure: heure.to_string(), genre, livraison: None });
    }

    /// Ajoute un message envoyé, dont on suivra la livraison.
    pub fn ajouter_envoi(&mut self, heure: &str, genre: Genre, livraison: Livraison) {
        self.ajouter(heure, genre);
        if let Some(l) = self.fil.back_mut() {
            l.livraison = Some(livraison);
        }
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
                    self.systeme(heure, "relève rétablie");
                }
            }
        }
    }

    /// Affiche un événement de la relève (ses textes sont déjà nettoyés par le client).
    pub fn appliquer(&mut self, heure: &str, e: Event) {
        if let Event::Text { from, .. } | Event::File { from, .. } = &e
            && from.group.is_none()
        {
            self.dernier_prive = Some(from.name.clone());
        }
        match e {
            Event::Text { from, text } => {
                self.nouveaux += 1;
                self.ajouter(heure, Genre::Message { provenance: provenance(&from), auteur: from.name, texte: text });
            }
            Event::File { from, nom, dossier, .. } => {
                self.nouveaux += 1;
                let texte = format!("{} reçu (chiffré) — /fichiers", tavern::recus::etiquette(&nom, dossier));
                self.ajouter(heure, Genre::Message { provenance: provenance(&from), auteur: from.name, texte });
            }
            Event::Invited { by, group } => self.systeme(heure, format!("{by} t'invite dans #{} (/j {} pour y écrire)", group.name, group.name)),
            Event::Removed { by, group } => self.alerte(heure, format!("{by} t'a retiré de #{}", group.name)),
            Event::RosterUpdated { by, group, epoch } => {
                self.systeme(heure, format!("membres de #{} mis à jour par {by} (époque {epoch})", group.name))
            }
            Event::Warning(w) => self.alerte(heure, w),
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
        Event::Text { from: Sender { name: nom.to_string(), group }, text: t.to_string() }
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
        assert!(matches!(&e.fil[2].genre, Genre::Systeme(t) if t == "relève rétablie"));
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
        assert!(matches!(&e.fil[1].genre, Genre::Systeme(t) if t.contains("époque 2")));
    }

    #[test]
    fn etiquette_de_la_cible() {
        assert_eq!(Cible::Aucune.etiquette(), "aucune");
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
