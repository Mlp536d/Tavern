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
}

impl Statut {
    /// Note l'état de la liaison et le nombre de messages en attente.
    /// Renvoie un message à afficher quand la liaison change de nature
    /// (en ligne, panne) ; les étapes du démarrage ne s'annoncent pas.
    pub fn liaison(&mut self, heure: &str, l: Liaison, en_attente: usize) -> Option<String> {
        self.en_attente = en_attente;
        let meme_nature = std::mem::discriminant(&l) == std::mem::discriminant(&self.liaison);
        let message = match (&l, meme_nature) {
            (Liaison::EnLigne, false) => Some("en ligne par Tor : tes contacts peuvent te joindre".to_string()),
            (Liaison::Panne(e), _) if self.liaison != l => Some(format!("réseau : {e} (nouvel essai dans 30 s)")),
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
            n => format!(" · {n} en attente"),
        };
        if let Some((depuis, _)) = &self.echec {
            return format!("lecture impossible depuis {depuis}");
        }
        match &self.liaison {
            Liaison::Arret => format!("hors ligne{attente}"),
            Liaison::Demarrage(_) => format!("connexion à Tor…{attente}"),
            Liaison::EnLigne => format!("en ligne{attente}"),
            Liaison::Panne(_) => format!("hors ligne depuis {}{attente}", self.panne_depuis.as_deref().unwrap_or("?")),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demarrage_puis_en_ligne() {
        let mut s = Statut::default();
        assert_eq!((s.niveau(), s.resume()), (Niveau::Attente, "hors ligne".to_string()));
        assert_eq!(s.liaison("07:40", Liaison::Demarrage("45 %".into()), 0), None);
        assert_eq!(s.liaison("07:40", Liaison::Demarrage("80 %".into()), 0), None, "étapes du démarrage : silencieuses");
        assert_eq!(s.resume(), "connexion à Tor…");
        assert_eq!(s.erreur(), Some("80 %"));
        assert!(s.liaison("07:41", Liaison::EnLigne, 2).is_some());
        assert_eq!(s.liaison("07:41", Liaison::EnLigne, 2), None, "pas répété");
        assert_eq!((s.niveau(), s.resume()), (Niveau::Ok, "en ligne · 2 en attente".to_string()));
    }

    #[test]
    fn panne_signalee_une_fois_avec_son_heure() {
        let mut s = Statut::default();
        s.liaison("07:00", Liaison::EnLigne, 0);
        assert!(s.liaison("07:01", Liaison::Panne("Tor injoignable".into()), 0).is_some());
        assert_eq!(s.liaison("07:02", Liaison::Panne("Tor injoignable".into()), 0), None);
        assert!(s.liaison("07:03", Liaison::Panne("autre".into()), 0).is_some(), "autre erreur : signalée");
        assert_eq!((s.niveau(), s.resume()), (Niveau::Probleme, "hors ligne depuis 07:01".to_string()));
        assert!(s.liaison("07:05", Liaison::EnLigne, 0).is_some(), "retour en ligne annoncé");
        assert_eq!(s.niveau(), Niveau::Ok);
    }

    #[test]
    fn echec_de_lecture_signale_une_seule_fois() {
        let mut s = Statut::default();
        s.liaison("07:00", Liaison::EnLigne, 0);
        assert!(s.echec("07:01", "disque plein".into()));
        assert!(!s.echec("07:02", "disque plein".into()), "même erreur : pas répétée");
        assert_eq!((s.niveau(), s.resume()), (Niveau::Probleme, "lecture impossible depuis 07:01".to_string()));
        assert!(s.echec("07:03", "accès refusé".into()));
        assert_eq!(s.erreur(), Some("accès refusé"));
        assert!(s.succes("07:05"), "fin de la série d'échecs");
        assert_eq!(s.niveau(), Niveau::Ok);
    }
}
