//! État de la fenêtre, sans egui : les conversations (une par groupe et par
//! contact), leurs messages en mémoire et les compteurs de non-lus.
//!
//! Chaque conversation commence par la fin de son historique (chiffré, voir
//! [`tavern::historique`]). Ses messages gardés dans l'historique sont
//! marqués : leur nombre dit où reprendre pour remonter plus loin.

use tavern::client::{Event, Fil, Lecture, moment, sanitize_terminal};
use tavern::group::GroupId;
use tavern::historique::Ligne as Trace;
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
    /// Le message est (aussi) dans l'historique de sa conversation.
    pub persiste: bool,
    /// Message reçu par une session pas encore confirmée (son étiquette) :
    /// marqué « ? » jusqu'à sa confirmation.
    pub a_confirmer: Option<u64>,
}

pub struct Conversation {
    pub cle: Cle,
    /// Nom affiché (déjà nettoyé) : « cave » pour un groupe, « alice » pour un contact.
    pub titre: String,
    pub messages: Vec<Message>,
    pub non_lus: usize,
    /// Faux pour un groupe quitté ou dont on a été retiré : on ne peut plus y écrire.
    pub actif: bool,
    /// Son historique, pour un groupe ou un contact (pas pour un membre de
    /// groupe qui n'est pas un contact).
    pub fil: Option<Fil>,
    /// L'historique a des messages plus anciens que le premier affiché.
    pub plus_ancien: bool,
}

impl Conversation {
    fn ajouter(&mut self, m: Message) {
        if self.messages.len() >= MAX_MESSAGES {
            // Le plus ancien part ; s'il était dans l'historique, il pourra y être relu.
            self.plus_ancien |= self.messages.remove(0).persiste;
        }
        self.messages.push(m);
    }

    /// Nombre de ses messages déjà affichés qui sont dans l'historique.
    pub fn saut(&self) -> usize {
        self.messages.iter().filter(|m| m.persiste).count()
    }
}

/// Ce qu'affiche une ligne d'historique : la même chose qu'à son arrivée.
/// Tout ce qui vient d'un contact est nettoyé de nouveau.
pub fn rendu(t: &Trace) -> (Genre, String) {
    let s = sanitize_terminal;
    match t {
        Trace::Recu { auteur, texte } => (Genre::Recu { auteur: s(auteur) }, s(texte)),
        Trace::Envoye { texte } => (Genre::Envoye, s(texte)),
        Trace::FichierRecu { auteur, nom, dossier } => (
            Genre::Recu { auteur: s(auteur) },
            format!("[{} reçu] (« fichiers reçus » pour l'enregistrer)", tavern::recus::etiquette(nom, *dossier)),
        ),
        Trace::FichierEnvoye { nom, dossier } => (Genre::Envoye, format!("[{} envoyé] {}", if *dossier { "dossier" } else { "fichier" }, s(nom))),
        Trace::Invite { par } => (Genre::Systeme, format!("{} t'a invité dans ce groupe", s(par))),
        Trace::Retire { par } => (Genre::Alerte, format!("{} t'a retiré de ce groupe", s(par))),
        Trace::Liste { par, epoque } => (Genre::Systeme, format!("membres mis à jour par {} (époque {epoque})", s(par))),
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
                // Un groupe a toujours son historique ; un contact le reçoit à la synchronisation.
                let fil = match cle {
                    Cle::Groupe(id) => Some(Fil::Groupe(*id)),
                    Cle::Contact(_) => None,
                };
                self.conversations.push(Conversation {
                    cle: cle.clone(),
                    titre: titre.to_string(),
                    messages: Vec::new(),
                    non_lus: 0,
                    actif: true,
                    fil,
                    plus_ancien: false,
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
    pub fn synchroniser(&mut self, contacts: &[(String, Fil)], groupes: &[InfoGroupe]) {
        for g in groupes {
            let c = self.conversation(&Cle::Groupe(g.id), &g.nom);
            c.titre = g.nom.clone();
            c.actif = g.actif;
        }
        for (nom, fil) in contacts {
            self.conversation(&Cle::Contact(nom.clone()), nom).fil = Some(fil.clone());
        }
    }

    /// Place des messages relus de l'historique avant ceux de la
    /// conversation (sans les compter comme non lus).
    pub fn charger(&mut self, cle: &Cle, l: Lecture) {
        let Some(c) = self.conversations.iter_mut().find(|c| c.cle == *cle) else { return };
        let anciens = l.entrees.into_iter().map(|e| {
            let (genre, texte) = rendu(&e.ligne);
            Message { heure: moment(e.date), genre, texte, livraison: None, persiste: true, a_confirmer: e.a_confirmer }
        });
        c.messages.splice(0..0, anciens);
        c.plus_ancien = l.encore;
    }

    /// Vide une conversation dont l'historique vient d'être détruit.
    pub fn vider(&mut self, fil: &Fil) {
        for c in self.conversations.iter_mut().filter(|c| c.fil.as_ref() == Some(fil)) {
            c.messages.clear();
            c.plus_ancien = false;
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

    /// Applique un événement de la relève, affiché comme il sera relu de
    /// l'historique (voir [`rendu`]).
    pub fn appliquer(&mut self, heure: &str, e: Event) {
        let (cle, titre) = match &e {
            Event::Text { from, .. } | Event::File { from, .. } => match &from.group {
                Some(g) => (Cle::Groupe(g.id), g.name.clone()),
                None => {
                    self.dernier_prive = Some(from.name.clone());
                    (Cle::Contact(from.name.clone()), from.name.clone())
                }
            },
            Event::Invited { group, .. } | Event::Removed { group, .. } | Event::RosterUpdated { group, .. } => {
                (Cle::Groupe(group.id), group.name.clone())
            }
            Event::Confirmee(etiquette) => return self.confirmer(*etiquette),
            Event::Warning(w) => return self.alerte = Some(format!("{heure} {w}")),
        };
        let Some(trace) = e.ligne() else { return };
        let (genre, texte) = rendu(&trace);
        let a_confirmer = e.a_confirmer();
        self.deposer(cle.clone(), &titre, Message { heure: heure.to_string(), genre, texte, livraison: None, persiste: true, a_confirmer });
        if let Event::Removed { .. } = e
            && let Some(c) = self.conversations.iter_mut().find(|c| c.cle == cle)
        {
            c.actif = false;
        }
    }

    /// Note une information (ou une alerte) dans une conversation.
    pub fn noter(&mut self, cle: &Cle, heure: &str, genre: Genre, texte: String) {
        self.noter_message(cle, Message { heure: heure.to_string(), genre, texte, livraison: None, persiste: false, a_confirmer: None });
    }

    fn noter_message(&mut self, cle: &Cle, m: Message) {
        let titre = match cle {
            Cle::Contact(n) => n.clone(),
            Cle::Groupe(_) => String::new(),
        };
        self.deposer(cle.clone(), &titre, m);
    }

    /// Note un message envoyé (gardé dans l'historique), dont on suivra la livraison.
    pub fn noter_envoi(&mut self, cle: &Cle, heure: &str, texte: String, livraison: Livraison) {
        let m = Message { heure: heure.to_string(), genre: Genre::Envoye, texte, livraison: Some(livraison), persiste: true, a_confirmer: None };
        self.noter_message(cle, m);
    }

    /// Une session vient d'être confirmée : ses messages perdent leur « ? ».
    pub fn confirmer(&mut self, etiquette: u64) {
        for m in self.conversations.iter_mut().flat_map(|c| c.messages.iter_mut()) {
            if m.a_confirmer == Some(etiquette) {
                m.a_confirmer = None;
            }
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
        Event::Text { from: Sender { name: nom.into(), group, a_confirmer: None }, text: t.into() }
    }

    fn titres(e: &Etat) -> Vec<&str> {
        e.conversations.iter().map(|c| c.titre.as_str()).collect()
    }

    /// Des contacts et leur conversation (une clé fictive par nom).
    fn contacts(noms: &[&str]) -> Vec<(String, Fil)> {
        noms.iter().map(|n| (n.to_string(), Fil::Contact(n.as_bytes().to_vec()))).collect()
    }

    use tavern::client::Entree;

    fn entree(date: u64, t: &str) -> tavern::client::Entree {
        tavern::client::Entree::new(date, Trace::Recu { auteur: "alice".into(), texte: t.into() })
    }

    #[test]
    fn historique_charge_avant_les_messages_du_moment() {
        let mut e = Etat::default();
        e.synchroniser(&contacts(&["alice"]), &[]);
        let alice = Cle::Contact("alice".into());
        assert_eq!(e.trouver(&alice).unwrap().fil, Some(Fil::Contact(b"alice".to_vec())));
        e.appliquer("10:00", texte("alice", false, "en direct"));
        e.noter(&alice, "10:01", Genre::Systeme, "info".into());
        e.charger(&alice, Lecture { entrees: vec![entree(1, "un"), entree(2, "deux")], encore: true, illisibles: 0 });
        let c = e.trouver(&alice).unwrap();
        let textes: Vec<&str> = c.messages.iter().map(|m| m.texte.as_str()).collect();
        assert_eq!(textes, ["un", "deux", "en direct", "info"]);
        assert_eq!((c.saut(), c.plus_ancien), (3, true), "l'info n'est pas dans l'historique");
        assert_eq!(c.messages[0].heure.len(), 16, "date complète pour un vieux message");
        assert_eq!(c.non_lus, 1, "seul le message du moment compte");
        e.vider(&Fil::Contact(b"alice".to_vec()));
        assert!(e.trouver(&alice).unwrap().messages.is_empty());
    }

    #[test]
    fn un_groupe_a_toujours_son_historique() {
        let mut e = Etat::default();
        e.appliquer("10:00", Event::Invited { by: "alice".into(), group: GroupLabel { id: CAVE, name: "cave".into() } });
        assert_eq!(e.trouver(&Cle::Groupe(CAVE)).unwrap().fil, Some(Fil::Groupe(CAVE)));
        // Un membre de groupe qui n'est pas un contact : pas d'historique.
        e.appliquer("10:01", texte("carol (membre de cave)", false, "psst"));
        assert_eq!(e.trouver(&Cle::Contact("carol (membre de cave)".into())).unwrap().fil, None);
    }

    #[test]
    fn message_d_historique_qui_part_peut_etre_relu() {
        let mut e = Etat::default();
        let alice = Cle::Contact("alice".into());
        e.noter(&alice, "10:00", Genre::Systeme, "info".into());
        for i in 0..MAX_MESSAGES {
            e.appliquer("10:00", texte("alice", false, &i.to_string()));
        }
        assert!(!e.trouver(&alice).unwrap().plus_ancien, "seule l'info est partie");
        e.appliquer("10:00", texte("alice", false, "encore"));
        assert!(e.trouver(&alice).unwrap().plus_ancien);
    }

    /// Une ligne relue de l'historique s'affiche comme à son arrivée.
    #[test]
    fn historique_affiche_comme_a_l_arrivee() {
        let g = GroupLabel { id: CAVE, name: "cave".into() };
        let fichier = Event::File { from: Sender { name: "bob".into(), group: None, a_confirmer: None }, nom: "a.txt".into(), id: String::new(), dossier: Some(2) };
        let evenements = [
            texte("bob", true, "salut"),
            fichier,
            Event::Invited { by: "bob".into(), group: g.clone() },
            Event::Removed { by: "bob".into(), group: g.clone() },
            Event::RosterUpdated { by: "bob".into(), group: g, epoch: 3 },
        ];
        for ev in evenements {
            let mut e = Etat::default();
            let trace = ev.ligne().unwrap();
            e.appliquer("10:00", ev);
            let m = e.conversations[0].messages.last().unwrap();
            assert_eq!((m.genre.clone(), m.texte.clone()), rendu(&trace));
        }
    }

    #[test]
    fn groupes_puis_contacts_par_ordre_alphabetique() {
        let mut e = Etat::default();
        let g = |id: u8, nom: &str| InfoGroupe { id: [id; 16], nom: nom.into(), actif: true };
        e.synchroniser(&contacts(&["bob", "Alice"]), &[g(1, "zinc"), g(2, "cave")]);
        assert_eq!(titres(&e), ["cave", "zinc", "Alice", "bob"]);
        // Une seconde synchronisation ne duplique rien.
        e.synchroniser(&contacts(&["bob", "Alice"]), &[g(1, "zinc"), g(2, "cave")]);
        assert_eq!(e.conversations.len(), 4);
    }

    #[test]
    fn message_range_dans_sa_conversation() {
        let mut e = Etat::default();
        e.synchroniser(&contacts(&["alice"]), &[InfoGroupe { id: CAVE, nom: "cave".into(), actif: true }]);
        e.appliquer("10:00", texte("alice", false, "salut"));
        e.appliquer("10:01", texte("bob", true, "santé"));
        let alice = e.trouver(&Cle::Contact("alice".into())).unwrap();
        assert_eq!(alice.messages[0].texte, "salut");
        assert_eq!(alice.non_lus, 1);
        let cave = e.trouver(&Cle::Groupe(CAVE)).unwrap();
        assert_eq!(cave.messages[0].genre, Genre::Recu { auteur: "bob".into() });
        assert_eq!(e.total_non_lus(), 2);
    }

    /// Le « ? » d'un message reçu par une session à confirmer, à l'arrivée
    /// comme relu de l'historique, disparaît à la confirmation de sa session.
    #[test]
    fn marque_a_confirmer_jusqu_a_la_confirmation() {
        let mut e = Etat::default();
        e.synchroniser(&contacts(&["alice"]), &[InfoGroupe { id: CAVE, nom: "cave".into(), actif: true }]);
        let de = |nom: &str, group, a_confirmer| Sender { name: nom.into(), group, a_confirmer };
        e.appliquer("10:00", Event::Text { from: de("alice", None, Some(3)), text: "un".into() });
        let g = GroupLabel { id: CAVE, name: "cave".into() };
        e.appliquer("10:01", Event::Text { from: de("bob", Some(g), Some(3)), text: "deux".into() });
        let alice = Cle::Contact("alice".into());
        e.charger(&alice, Lecture { entrees: vec![Entree { a_confirmer: Some(4), ..entree(1, "vieux") }], encore: false, illisibles: 0 });
        let marques = |e: &Etat, cle: &Cle| e.trouver(cle).unwrap().messages.iter().map(|m| m.a_confirmer).collect::<Vec<_>>();
        assert_eq!(marques(&e, &alice), [Some(4), Some(3)]);
        e.appliquer("10:02", Event::Confirmee(3));
        assert_eq!(marques(&e, &alice), [Some(4), None]);
        assert_eq!(marques(&e, &Cle::Groupe(CAVE)), [None], "toutes les conversations");
        assert!(e.trouver(&alice).unwrap().messages.len() == 2, "la confirmation n'ajoute rien");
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
        e.synchroniser(&contacts(&["alice", "bob"]), &[]);
        e.appliquer("10:00", texte("alice", false, "psst"));
        let alice = Cle::Contact("alice".into());
        e.choisir(alice.clone());
        e.oublier(&alice);
        assert_eq!(titres(&e), ["bob"]);
        assert_eq!((e.choisie.clone(), e.dernier_prive.clone()), (None, None));
        // Une synchronisation sans lui ne le fait pas revenir.
        e.synchroniser(&contacts(&["bob"]), &[]);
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
