//! État du réseau et de la lecture des messages, affiché par les interfaces
//! (pastille de l'en-tête).
//!
//! Deux sources : la liaison Tor (connexion, service onion publié, panne),
//! que le moteur réseau fait connaître, et la lecture locale des messages
//! arrivés (qui peut échouer : disque plein, fichier abîmé...).
//!
//! Aucune entrée/sortie : les interfaces appellent [`Statut::liaison`] et
//! [`Statut::succes`] / [`Statut::echec`], puis lisent [`Statut::niveau`] et
//! [`Statut::resume`].

/// Couleur de la pastille.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Niveau {
    /// Pas encore joignable (gris).
    Attente,
    /// Tout va bien (vert).
    Ok,
    /// Panne du réseau ou de la lecture (jaune).
    Probleme,
}

/// État de la liaison Tor, tel que l'interface le voit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Liaison {
    /// Réseau pas lancé.
    #[default]
    Arret,
    /// Connexion à Tor ou publication du service (détail de l'étape).
    Demarrage(String),
    /// Joignable par ses contacts.
    EnLigne,
    /// Panne (message déjà nettoyé) ; une nouvelle tentative suit.
    Panne(String),
}

#[derive(Debug, Default)]
pub struct Statut {
    liaison: Liaison,
    /// Heure (« HH:MM ») du début de la panne en cours.
    panne_depuis: Option<String>,
    /// Messages en attente de leur destinataire.
    en_attente: usize,
    /// Échec de lecture en cours : heure du premier échec de la série, et dernier message.
    echec: Option<(String, String)>,
    /// Correspondants d'une autre version majeure déjà signalés (clé Ed25519).
    incompatibles: std::collections::HashSet<[u8; 32]>,
}

impl Statut {
    /// Parmi les correspondants d'une autre version majeure que signale le
    /// moteur réseau, ceux qui ne l'ont pas encore été : un avis chacun.
    pub fn nouveaux_incompatibles(&mut self, v: Vec<([u8; 32], u8)>) -> Vec<([u8; 32], u8)> {
        v.into_iter().filter(|(ed, _)| self.incompatibles.insert(*ed)).collect()
    }

    /// Note l'état de la liaison et le nombre de messages en attente.
    /// Renvoie un message à afficher quand la liaison change de nature
    /// (en ligne, panne) ; les étapes du démarrage ne s'annoncent pas.
    pub fn liaison(&mut self, heure: &str, l: Liaison, en_attente: usize) -> Option<String> {
        self.en_attente = en_attente;
        let meme_nature = std::mem::discriminant(&l) == std::mem::discriminant(&self.liaison);
        let message = match (&l, meme_nature) {
            (Liaison::EnLigne, false) => Some("online via Tor: your contacts can reach you".to_string()),
            (Liaison::Panne(e), _) if self.liaison != l => Some(format!("network: {e} (retrying in 30 s)")),
            _ => None,
        };
        match &l {
            Liaison::Panne(_) => {
                if self.panne_depuis.is_none() {
                    self.panne_depuis = Some(heure.to_string());
                }
            }
            _ => self.panne_depuis = None,
        }
        self.liaison = l;
        message
    }

    /// Note une lecture réussie. Renvoie vrai si elle met fin à une série
    /// d'échecs (l'interface peut annoncer « lecture rétablie »).
    pub fn succes(&mut self, _heure: &str) -> bool {
        self.echec.take().is_some()
    }

    /// Note une lecture en échec (`message` déjà nettoyé). Renvoie vrai si
    /// l'erreur est nouvelle : la lecture automatique toutes les 5 secondes
    /// ne doit pas répéter la même alerte.
    pub fn echec(&mut self, heure: &str, message: String) -> bool {
        match &mut self.echec {
            Some((_, m)) if *m == message => false,
            // Message différent : on garde l'heure du début de la série.
            Some((_, m)) => {
                *m = message;
                true
            }
            None => {
                self.echec = Some((heure.to_string(), message));
                true
            }
        }
    }

    pub fn niveau(&self) -> Niveau {
        match (&self.echec, &self.liaison) {
            (Some(_), _) | (None, Liaison::Panne(_)) => Niveau::Probleme,
            (None, Liaison::EnLigne) => Niveau::Ok,
            (None, _) => Niveau::Attente,
        }
    }

    /// Texte court de la pastille.
    pub fn resume(&self) -> String {
        let attente = match self.en_attente {
            0 => String::new(),
            n => format!(" · {n} pending"),
        };
        if let Some((depuis, _)) = &self.echec {
            return format!("cannot fetch since {depuis}");
        }
        match &self.liaison {
            Liaison::Arret => format!("offline{attente}"),
            Liaison::Demarrage(_) => format!("connecting to Tor…{attente}"),
            Liaison::EnLigne => format!("online{attente}"),
            Liaison::Panne(_) => format!("offline since {}{attente}", self.panne_depuis.as_deref().unwrap_or("?")),
        }
    }

    /// Détail à montrer au survol : l'erreur en cours, ou l'étape du démarrage.
    pub fn erreur(&self) -> Option<&str> {
        if let Some((_, m)) = &self.echec {
            return Some(m);
        }
        match &self.liaison {
            Liaison::Panne(m) | Liaison::Demarrage(m) => Some(m),
            _ => None,
        }
    }
}

/// Livraison d'un message envoyé : ses enveloppes (une par destinataire)
/// et combien sont arrivées chez leur destinataire.
///
/// L'accusé est celui du transport : le pair a accepté l'objet (octet
/// `ACCEPTE` du protocole) et l'a rangé dans sa file d'arrivée. Rien n'est
/// envoyé en plus sur le réseau, et rien ne dit s'il a été lu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Livraison {
    objets: Vec<String>,
    livres: usize,
}

impl Livraison {
    /// `objets` : noms des enveloppes déposées par l'envoi.
    pub fn new(objets: Vec<String>) -> Self {
        Livraison { objets, livres: 0 }
    }

    /// Recompte les enveloppes livrées : celles qui ne sont plus dans la
    /// file d'envoi (`en_attente`). Renvoie vrai si le compte a changé.
    pub fn actualiser(&mut self, en_attente: &std::collections::HashSet<String>) -> bool {
        let livres = self.objets.iter().filter(|n| !en_attente.contains(*n)).count();
        let change = livres != self.livres;
        self.livres = livres;
        change
    }

    /// Vrai quand toutes les enveloppes sont livrées : plus rien à suivre.
    pub fn complete(&self) -> bool {
        self.livres >= self.objets.len()
    }

    /// Marque affichée après le message : `…` en attente, `✓` livré,
    /// `✓ 2/3` livré à une partie d'un groupe.
    pub fn marque(&self) -> String {
        match (self.livres, self.objets.len()) {
            (_, 0) => String::new(),
            (0, _) => "…".to_string(),
            (l, n) if l >= n => "✓".to_string(),
            (l, n) => format!("✓ {l}/{n}"),
        }
    }

    /// Explication de la marque (survol).
    pub fn detail(&self) -> String {
        match (self.livres, self.objets.len()) {
            (_, 0) => String::new(),
            (0, _) => "pending: leaves at the next send (random delay, cover traffic), once the recipient is online".to_string(),
            (l, n) if l >= n => "delivered (reached the recipient, not necessarily read)".to_string(),
            (l, n) => format!("delivered to {l} of {n} members, the others once they are online"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incompatibles_signales_une_fois() {
        let mut s = Statut::default();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(s.nouveaux_incompatibles(vec![(a, 2)]), vec![(a, 2)]);
        assert_eq!(s.nouveaux_incompatibles(vec![(a, 2), (b, 3)]), vec![(b, 3)]);
        assert!(s.nouveaux_incompatibles(vec![(a, 2), (b, 3)]).is_empty());
    }

    #[test]
    fn livraison_comptee_par_enveloppe() {
        let mut l = Livraison::new(vec!["a.tvn".into(), "b.tvn".into(), "c.tvn".into()]);
        let mut attente: std::collections::HashSet<String> = ["a.tvn", "b.tvn", "c.tvn"].map(String::from).into();
        assert!(!l.actualiser(&attente));
        assert_eq!(l.marque(), "…");
        attente.remove("b.tvn");
        assert!(l.actualiser(&attente), "une enveloppe livrée");
        assert_eq!((l.marque(), l.complete()), ("✓ 1/3".to_string(), false));
        attente.clear();
        assert!(l.actualiser(&attente));
        assert_eq!((l.marque(), l.complete()), ("✓".to_string(), true));
        assert_eq!(Livraison::new(vec![]).marque(), "", "envoi sans enveloppe : pas de marque");
    }

    #[test]
    fn demarrage_puis_en_ligne() {
        let mut s = Statut::default();
        assert_eq!((s.niveau(), s.resume()), (Niveau::Attente, "offline".to_string()));
        assert_eq!(s.liaison("07:40", Liaison::Demarrage("45 %".into()), 0), None);
        assert_eq!(s.liaison("07:40", Liaison::Demarrage("80 %".into()), 0), None, "étapes du démarrage : silencieuses");
        assert_eq!(s.resume(), "connecting to Tor…");
        assert_eq!(s.erreur(), Some("80 %"));
        assert!(s.liaison("07:41", Liaison::EnLigne, 2).is_some());
        assert_eq!(s.liaison("07:41", Liaison::EnLigne, 2), None, "pas répété");
        assert_eq!((s.niveau(), s.resume()), (Niveau::Ok, "online · 2 pending".to_string()));
    }

    #[test]
    fn panne_signalee_une_fois_avec_son_heure() {
        let mut s = Statut::default();
        s.liaison("07:00", Liaison::EnLigne, 0);
        assert!(s.liaison("07:01", Liaison::Panne("Tor injoignable".into()), 0).is_some());
        assert_eq!(s.liaison("07:02", Liaison::Panne("Tor injoignable".into()), 0), None);
        assert!(s.liaison("07:03", Liaison::Panne("autre".into()), 0).is_some(), "autre erreur : signalée");
        assert_eq!((s.niveau(), s.resume()), (Niveau::Probleme, "offline since 07:01".to_string()));
        assert!(s.liaison("07:05", Liaison::EnLigne, 0).is_some(), "retour en ligne annoncé");
        assert_eq!(s.niveau(), Niveau::Ok);
    }

    #[test]
    fn echec_de_lecture_signale_une_seule_fois() {
        let mut s = Statut::default();
        s.liaison("07:00", Liaison::EnLigne, 0);
        assert!(s.echec("07:01", "disque plein".into()));
        assert!(!s.echec("07:02", "disque plein".into()), "même erreur : pas répétée");
        assert_eq!((s.niveau(), s.resume()), (Niveau::Probleme, "cannot fetch since 07:01".to_string()));
        assert!(s.echec("07:03", "accès refusé".into()));
        assert_eq!(s.erreur(), Some("accès refusé"));
        assert!(s.succes("07:05"), "fin de la série d'échecs");
        assert_eq!(s.niveau(), Niveau::Ok);
    }
}
