//! État de la fenêtre, sans egui : les conversations (une par groupe et par
//! contact), leurs messages en mémoire et les compteurs de non-lus.
//!
//! Comme dans le salon, l'historique ne vit qu'en mémoire : rien de lisible
//! n'est écrit sur le disque. Tous les textes reçus sont déjà nettoyés par
//! le client ([`tavern::client::Event`]).

use tavern::client::Event;
use tavern::group::GroupId;
use tavern::statut::Livraison;

/// Messages gardés au plus par conversation (les plus anciens disparaissent).
pub const MAX_MESSAGES: usize = 2000;

/// Ce qui désigne une conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cle {
    Groupe(GroupId),
    /// Nom du contact (ou « surnom (membre de groupe) » pour un membre
    /// d'un groupe qui n'est pas dans nos contacts).
    Contact(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Genre {
    /// Message reçu, de `auteur`.
    Recu { auteur: String },
    /// Message que nous avons envoyé.
    Envoye,
    /// Information (invitation, liste mise à jour...).
    Systeme,
    /// Problème (enveloppe refusée, envoi impossible...).
    Alerte,
}

#[derive(Clone, Debug)]
pub struct Message {
    pub heure: String,
    pub genre: Genre,
    pub texte: String,
    /// Pour un message envoyé : où en est sa livraison.
    pub livraison: Option<Livraison>,
}

pub struct Conversation {
    pub cle: Cle,
    /// Nom affiché (déjà nettoyé) : « cave » pour un groupe, « alice » pour un contact.
    pub titre: String,
    pub messages: Vec<Message>,
    pub non_lus: usize,
    /// Faux pour un groupe quitté ou dont on a été retiré : on ne peut plus y écrire.
    pub actif: bool,
}

impl Conversation {
    fn ajouter(&mut self, m: Message) {
        if self.messages.len() >= MAX_MESSAGES {
            self.messages.remove(0);
        }
        self.messages.push(m);
    }
}

/// Un groupe tel que le client le décrit, pour [`Etat::synchroniser`].
pub struct InfoGroupe {
    pub id: GroupId,
    pub nom: String,
    pub actif: bool,
}

#[derive(Default)]
pub struct Etat {
    /// Groupes d'abord, puis contacts, chacun par ordre alphabétique.
    pub conversations: Vec<Conversation>,
    /// Conversation affichée.
    pub choisie: Option<Cle>,
    /// Dernière alerte qui ne concerne aucune conversation (affichée en bas).
    pub alerte: Option<String>,
    /// Dernier contact qui a écrit en privé (texte ou fichier), pour `/r`.
    pub dernier_prive: Option<String>,
}

impl Etat {
    pub fn trouver(&self, cle: &Cle) -> Option<&Conversation> {
        self.conversations.iter().find(|c| c.cle == *cle)
    }

    /// La conversation de `cle`, créée si besoin.
    fn conversation(&mut self, cle: &Cle, titre: &str) -> &mut Conversation {
        let i = match self.conversations.iter().position(|c| c.cle == *cle) {
            Some(i) => i,
            None => {
                self.conversations.push(Conversation {
                    cle: cle.clone(),
                    titre: titre.to_string(),
                    messages: Vec::new(),
                    non_lus: 0,
                    actif: true,
                });
                self.trier();
                self.conversations.iter().position(|c| c.cle == *cle).unwrap_or(0)
            }
        };
        &mut self.conversations[i]
    }

    fn trier(&mut self) {
        self.conversations.sort_by(|a, b| {
            let rang = |c: &Conversation| matches!(c.cle, Cle::Contact(_)) as u8;
            (rang(a), a.titre.to_lowercase()).cmp(&(rang(b), b.titre.to_lowercase()))
        });
    }

    /// Aligne la liste sur les contacts et groupes connus du client : les
    /// nouveaux apparaissent, les messages déjà là sont gardés.
    pub fn synchroniser(&mut self, contacts: &[String], groupes: &[InfoGroupe]) {
        for g in groupes {
            let c = self.conversation(&Cle::Groupe(g.id), &g.nom);
            c.titre = g.nom.clone();
            c.actif = g.actif;
        }
        for nom in contacts {
            self.conversation(&Cle::Contact(nom.clone()), nom);
        }
    }

    /// Oublie une conversation et ses messages (contact supprimé) : elle
    /// n'est plus affichée, ni la cible de `/r`.
    pub fn oublier(&mut self, cle: &Cle) {
        self.conversations.retain(|c| c.cle != *cle);
        if self.choisie.as_ref() == Some(cle) {
            self.choisie = None;
        }
        if let Cle::Contact(n) = cle
            && self.dernier_prive.as_ref() == Some(n)
        {
            self.dernier_prive = None;
        }
    }

    /// Affiche une conversation : ses messages sont lus.
    pub fn choisir(&mut self, cle: Cle) {
        if let Some(c) = self.conversations.iter_mut().find(|c| c.cle == cle) {
            c.non_lus = 0;
        }
        self.choisie = Some(cle);
    }

    /// Range un message dans sa conversation ; compté non lu si elle n'est
    /// pas affichée.
    fn deposer(&mut self, cle: Cle, titre: &str, m: Message) {
        let affichee = self.choisie.as_ref() == Some(&cle);
        let compte = matches!(m.genre, Genre::Recu { .. });
        let c = self.conversation(&cle, titre);
        if compte && !affichee {
            c.non_lus += 1;
        }
        c.ajouter(m);
    }

    /// Applique un événement de la relève.
    pub fn appliquer(&mut self, heure: &str, e: Event) {
        let message = |genre, texte| Message { heure: heure.to_string(), genre, texte, livraison: None };
        if let Event::Text { from, .. } | Event::File { from, .. } = &e
            && from.group.is_none()
        {
            self.dernier_prive = Some(from.name.clone());
        }
        match e {
            Event::Text { from, text } => {
                let (cle, titre) = match from.group {
                    Some(g) => (Cle::Groupe(g.id), g.name),
                    None => (Cle::Contact(from.name.clone()), from.name.clone()),
                };
                self.deposer(cle, &titre, message(Genre::Recu { auteur: from.name }, text));
            }
            Event::File { from, nom, dossier, .. } => {
                let (cle, titre) = match from.group {
                    Some(g) => (Cle::Groupe(g.id), g.name),
                    None => (Cle::Contact(from.name.clone()), from.name.clone()),
                };
                // Gardé chiffré : on l'enregistre depuis « fichiers reçus ».
                let texte = format!("[{} reçu] (« fichiers reçus » pour l'enregistrer)", tavern::recus::etiquette(&nom, dossier));
                self.deposer(cle, &titre, message(Genre::Recu { auteur: from.name }, texte));
            }
            Event::Invited { by, group } => {
                let t = format!("{by} t'a invité dans ce groupe");
                self.deposer(Cle::Groupe(group.id), &group.name, message(Genre::Systeme, t));
            }
            Event::Removed { by, group } => {
                let t = format!("{by} t'a retiré de ce groupe");
                self.deposer(Cle::Groupe(group.id), &group.name, message(Genre::Alerte, t));
                if let Some(c) = self.conversations.iter_mut().find(|c| c.cle == Cle::Groupe(group.id)) {
                    c.actif = false;
                }
            }
            Event::RosterUpdated { by, group, epoch } => {
                let t = format!("membres mis à jour par {by} (époque {epoch})");
                self.deposer(Cle::Groupe(group.id), &group.name, message(Genre::Systeme, t));
            }
            Event::Warning(w) => self.alerte = Some(format!("{heure} {w}")),
        }
    }

    /// Note un message envoyé (ou une information) dans une conversation.
    pub fn noter(&mut self, cle: &Cle, heure: &str, genre: Genre, texte: String) {
        let titre = match cle {
            Cle::Contact(n) => n.clone(),
            Cle::Groupe(_) => String::new(),
        };
        self.deposer(cle.clone(), &titre, Message { heure: heure.to_string(), genre, texte, livraison: None });
    }

    /// Note un message envoyé, dont on suivra la livraison.
    pub fn noter_envoi(&mut self, cle: &Cle, heure: &str, texte: String, livraison: Livraison) {
        self.noter(cle, heure, Genre::Envoye, texte);
        if let Some(m) = self.conversations.iter_mut().find(|c| c.cle == *cle).and_then(|c| c.messages.last_mut()) {
            m.livraison = Some(livraison);
        }
    }

    /// Vrai s'il reste des messages pas encore livrés à tous leurs destinataires.
    pub fn livraisons_en_cours(&self) -> bool {
        self.en_cours().next().is_some()
    }

    /// Met à jour les marques de livraison d'après la file d'envoi.
    pub fn actualiser_livraisons(&mut self, en_attente: &std::collections::HashSet<String>) {
        for m in self.conversations.iter_mut().flat_map(|c| c.messages.iter_mut()) {
            if let Some(l) = m.livraison.as_mut().filter(|l| !l.complete()) {
                l.actualiser(en_attente);
            }
        }
    }

    fn en_cours(&self) -> impl Iterator<Item = &Livraison> {
        self.conversations.iter().flat_map(|c| &c.messages).filter_map(|m| m.livraison.as_ref()).filter(|l| !l.complete())
    }

    /// Non-lus de toutes les conversations (pour le titre de la fenêtre).
    pub fn total_non_lus(&self) -> usize {
        self.conversations.iter().map(|c| c.non_lus).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tavern::client::{GroupLabel, Sender};

    const CAVE: GroupId = [7; 16];

    fn texte(nom: &str, groupe: bool, t: &str) -> Event {
        let group = groupe.then(|| GroupLabel { id: CAVE, name: "cave".into() });
        Event::Text { from: Sender { name: nom.into(), group }, text: t.into() }
    }

    fn titres(e: &Etat) -> Vec<&str> {
        e.conversations.iter().map(|c| c.titre.as_str()).collect()
    }

    #[test]
    fn groupes_puis_contacts_par_ordre_alphabetique() {
        let mut e = Etat::default();
        let g = |id: u8, nom: &str| InfoGroupe { id: [id; 16], nom: nom.into(), actif: true };
        e.synchroniser(&["bob".into(), "Alice".into()], &[g(1, "zinc"), g(2, "cave")]);
        assert_eq!(titres(&e), ["cave", "zinc", "Alice", "bob"]);
        // Une seconde synchronisation ne duplique rien.
        e.synchroniser(&["bob".into(), "Alice".into()], &[g(1, "zinc"), g(2, "cave")]);
        assert_eq!(e.conversations.len(), 4);
    }

    #[test]
    fn message_range_dans_sa_conversation() {
        let mut e = Etat::default();
        e.synchroniser(&["alice".into()], &[InfoGroupe { id: CAVE, nom: "cave".into(), actif: true }]);
        e.appliquer("10:00", texte("alice", false, "salut"));
        e.appliquer("10:01", texte("bob", true, "santé"));
        let alice = e.trouver(&Cle::Contact("alice".into())).unwrap();
        assert_eq!(alice.messages[0].texte, "salut");
        assert_eq!(alice.non_lus, 1);
        let cave = e.trouver(&Cle::Groupe(CAVE)).unwrap();
        assert_eq!(cave.messages[0].genre, Genre::Recu { auteur: "bob".into() });
        assert_eq!(e.total_non_lus(), 2);
    }

    #[test]
    fn conversation_affichee_pas_de_non_lus() {
        let mut e = Etat::default();
        e.appliquer("10:00", texte("alice", false, "un"));
        e.choisir(Cle::Contact("alice".into()));
        assert_eq!(e.total_non_lus(), 0, "choisir lit les messages");
        e.appliquer("10:01", texte("alice", false, "deux"));
        assert_eq!(e.total_non_lus(), 0);
        e.noter(&Cle::Contact("alice".into()), "10:02", Genre::Envoye, "trois".into());
        assert_eq!(e.trouver(&Cle::Contact("alice".into())).unwrap().messages.len(), 3);
    }

    #[test]
    fn livraison_suivie_jusqu_au_bout() {
        let mut e = Etat::default();
        let alice = Cle::Contact("alice".into());
        e.noter_envoi(&alice, "10:00", "salut".into(), Livraison::new(vec!["0a.tvn".into()]));
        assert!(e.livraisons_en_cours());
        e.actualiser_livraisons(&["0a.tvn".to_string()].into());
        assert!(e.livraisons_en_cours(), "toujours dans la file d'envoi");
        e.actualiser_livraisons(&Default::default());
        assert!(!e.livraisons_en_cours());
        let m = e.trouver(&alice).unwrap().messages.last().unwrap();
        assert_eq!((m.genre.clone(), m.livraison.as_ref().unwrap().marque()), (Genre::Envoye, "✓".to_string()));
    }

    #[test]
    fn dernier_prive_ignore_les_groupes() {
        let mut e = Etat::default();
        assert_eq!(e.dernier_prive, None);
        e.appliquer("10:00", texte("alice", false, "psst"));
        e.appliquer("10:01", texte("bob", true, "santé"));
        assert_eq!(e.dernier_prive.as_deref(), Some("alice"), "un message de groupe ne compte pas");
        e.appliquer("10:02", texte("carol", false, "hé"));
        assert_eq!(e.dernier_prive.as_deref(), Some("carol"));
    }

    #[test]
    fn inconnu_cree_sa_conversation() {
        // Un membre d'un groupe qui n'est pas dans nos contacts nous écrit directement.
        let mut e = Etat::default();
        e.appliquer("10:00", texte("carol (membre de cave)", false, "coucou"));
        assert_eq!(titres(&e), ["carol (membre de cave)"]);
    }

    #[test]
    fn retrait_rend_le_groupe_inactif() {
        let mut e = Etat::default();
        let g = GroupLabel { id: CAVE, name: "cave".into() };
        e.appliquer("10:00", Event::Invited { by: "alice".into(), group: g.clone() });
        assert!(e.trouver(&Cle::Groupe(CAVE)).unwrap().actif);
        e.appliquer("10:01", Event::Removed { by: "alice".into(), group: g });
        let cave = e.trouver(&Cle::Groupe(CAVE)).unwrap();
        assert!(!cave.actif);
        assert_eq!(cave.messages.len(), 2);
        assert_eq!(cave.non_lus, 0, "les messages système ne comptent pas");
    }

    #[test]
    fn contact_supprime_oublie() {
        let mut e = Etat::default();
        e.synchroniser(&["alice".into(), "bob".into()], &[]);
        e.appliquer("10:00", texte("alice", false, "psst"));
        let alice = Cle::Contact("alice".into());
        e.choisir(alice.clone());
        e.oublier(&alice);
        assert_eq!(titres(&e), ["bob"]);
        assert_eq!((e.choisie.clone(), e.dernier_prive.clone()), (None, None));
        // Une synchronisation sans lui ne le fait pas revenir.
        e.synchroniser(&["bob".into()], &[]);
        assert_eq!(titres(&e), ["bob"]);
    }

    #[test]
    fn alerte_sans_conversation() {
        let mut e = Etat::default();
        e.appliquer("10:00", Event::Warning("enveloppe refusée".into()));
        assert_eq!(e.alerte.as_deref(), Some("10:00 enveloppe refusée"));
        assert!(e.conversations.is_empty());
    }

    #[test]
    fn historique_borne() {
        let mut e = Etat::default();
        for i in 0..MAX_MESSAGES + 5 {
            e.appliquer("10:00", texte("alice", false, &i.to_string()));
        }
        let c = e.trouver(&Cle::Contact("alice".into())).unwrap();
        assert_eq!(c.messages.len(), MAX_MESSAGES);
        assert_eq!(c.messages[0].texte, "5");
    }
}
