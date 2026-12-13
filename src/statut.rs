//! État du réseau, affiché par les interfaces (pastille de l'en-tête).
//!
//! Aujourd'hui, le « réseau » est la boîte aux lettres : on retient la
//! dernière relève réussie et l'échec en cours. À l'étape 6, les états de Tor
//! (connexion, service onion publié) viendront s'ajouter ici.
//!
//! Aucune entrée/sortie : les interfaces appellent [`Statut::succes`] ou
//! [`Statut::echec`] après chaque relève, puis lisent [`Statut::niveau`] et
//! [`Statut::resume`].

/// Couleur de la pastille.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Niveau {
    /// Pas encore de relève (gris).
    Attente,
    /// Tout va bien (vert).
    Ok,
    /// La dernière relève a échoué (jaune).
    Probleme,
}

#[derive(Debug, Default)]
pub struct Statut {
    /// Heure (« HH:MM ») de la dernière relève réussie.
    derniere: Option<String>,
    /// Échec en cours : heure du premier échec de la série, et dernier message.
    echec: Option<(String, String)>,
}

impl Statut {
    /// Note une relève réussie. Renvoie vrai si elle met fin à une série
    /// d'échecs (l'interface peut annoncer « relève rétablie »).
    pub fn succes(&mut self, heure: &str) -> bool {
        self.derniere = Some(heure.to_string());
        self.echec.take().is_some()
    }

    /// Note une relève en échec (`message` déjà nettoyé). Renvoie vrai si
    /// l'erreur est nouvelle : la relève automatique toutes les 5 secondes ne
    /// doit pas répéter la même alerte.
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
        match (&self.echec, &self.derniere) {
            (Some(_), _) => Niveau::Probleme,
            (None, Some(_)) => Niveau::Ok,
            (None, None) => Niveau::Attente,
        }
    }

    /// Texte court de la pastille.
    pub fn resume(&self) -> String {
        match (&self.echec, &self.derniere) {
            (Some((depuis, _)), _) => format!("relève impossible depuis {depuis}"),
            (None, Some(h)) => format!("relève {h} · boîte OK"),
            (None, None) => "relève en attente".to_string(),
        }
    }

    /// Message de l'échec en cours (à montrer au survol, ou dans l'alerte).
    pub fn erreur(&self) -> Option<&str> {
        self.echec.as_ref().map(|(_, m)| m.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attente_puis_succes() {
        let mut s = Statut::default();
        assert_eq!(s.niveau(), Niveau::Attente);
        assert_eq!(s.resume(), "relève en attente");
        assert!(!s.succes("07:42"), "pas d'échec avant : rien de rétabli");
        assert_eq!(s.niveau(), Niveau::Ok);
        assert_eq!(s.resume(), "relève 07:42 · boîte OK");
        assert_eq!(s.erreur(), None);
    }

    #[test]
    fn echec_signale_une_seule_fois() {
        let mut s = Statut::default();
        s.succes("07:00");
        assert!(s.echec("07:01", "boîte introuvable".into()));
        assert!(!s.echec("07:02", "boîte introuvable".into()), "même erreur : pas répétée");
        assert_eq!(s.niveau(), Niveau::Probleme);
        assert_eq!(s.resume(), "relève impossible depuis 07:01");
        // Une autre erreur est signalée, mais la série garde son heure de début.
        assert!(s.echec("07:03", "accès refusé".into()));
        assert_eq!(s.resume(), "relève impossible depuis 07:01");
        assert_eq!(s.erreur(), Some("accès refusé"));
    }

    #[test]
    fn succes_retablit() {
        let mut s = Statut::default();
        s.echec("07:01", "boîte introuvable".into());
        assert!(s.succes("07:05"), "fin de la série d'échecs");
        assert_eq!(s.niveau(), Niveau::Ok);
        assert!(s.echec("07:06", "boîte introuvable".into()), "nouvelle série : signalée à nouveau");
        assert_eq!(s.resume(), "relève impossible depuis 07:06");
    }
}
