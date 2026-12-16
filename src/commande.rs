//! Commandes « / » communes au salon terminal et à la fenêtre : analyse des
//! lignes saisies ([`analyser`]) et complétion avec Tab ([`completer`]).
//!
//! Aucune entrée/sortie ici : tout est testable sans terminal ni fenêtre.

use std::path::PathBuf;

/// Ce que l'utilisateur demande en validant sa ligne.
#[derive(Debug, PartialEq, Eq)]
pub enum Commande {
    /// Ligne vide (ou faite d'espaces) : rien à faire.
    Rien,
    /// Texte à envoyer à la cible courante.
    Texte(String),
    /// `/j <groupe>` : le groupe devient la cible (nom ou début d'identifiant).
    Rejoindre(String),
    /// `/m <contact> [texte]` : le contact devient la cible, et reçoit le texte s'il est donné.
    Prive { contact: String, texte: Option<String> },
    /// `/r [texte]` : comme `/m`, vers le dernier contact qui a écrit en privé.
    Repondre(Option<String>),
    /// `/qui` : membres du groupe courant, ou empreinte du contact courant.
    Qui,
    /// `/fichier <chemin>` : envoie un fichier à la cible courante.
    Fichier(PathBuf),
    /// `/relever` : lit tout de suite les messages arrivés.
    Relever,
    /// `/couverture [arret|leger|fort]` : affiche ou change le niveau de trafic de couverture.
    Couverture(Option<String>),
    /// `/ponts [ajouter <ligne> | retirer <n> | aucun]` : ponts WebTunnel (arguments tels quels).
    Ponts(String),
    /// `/aide`
    Aide,
    /// `/quitter`
    Quitter,
    /// `/fichiers` : liste numérotée des fichiers reçus.
    Fichiers,
    /// `/enregistrer <n°> <chemin>` : copie en clair du fichier reçu n° vers le chemin.
    Enregistrer { numero: usize, chemin: PathBuf },
    /// `/effacer` : effacement d'urgence (une confirmation est demandée ensuite).
    Effacer,
    /// `/ajouter <contact> [surnom]` : ajoute un contact au groupe courant
    /// (son propriétaire seulement) ; sans surnom, son nom de contact.
    Ajouter { contact: String, surnom: Option<String> },
    /// `/retirer <membre>` : retire un membre (par son surnom) du groupe
    /// courant (son propriétaire seulement ; confirmation demandée).
    Retirer(String),
    /// `/partir` : quitter le groupe courant (confirmation demandée).
    Partir,
    /// `/supprimer <contact>` : supprimer un contact (confirmation demandée).
    Supprimer(String),
    /// `/oublier` : détruire l'historique de la conversation courante (confirmation demandée).
    Oublier,
    /// `/historique [durée]` : affiche ou change la durée de conservation de
    /// l'historique (confirmation demandée si elle raccourcit).
    Historique(Option<String>),
}

/// Noms des commandes, dans l'ordre de l'aide (pour la complétion).
const NOMS: &[&str] = &[
    "j", "m", "r", "qui", "fichier", "relever", "ajouter", "retirer", "partir", "supprimer", "oublier", "historique", "couverture",
    "ponts", "aide", "quitter", "fichiers", "enregistrer", "effacer",
];

/// Rappel des commandes, affiché par `/aide` (chaque interface y ajoute ses touches).
pub const AIDE: &[&str] = &[
    "/j <groupe>            choisir un groupe comme cible",
    "/m <contact> [texte]   choisir un contact comme cible (et lui envoyer le texte)",
    "/r [texte]             répondre au dernier message privé reçu",
    "/qui                   membres du groupe courant, ou empreinte du contact",
    "/fichier <chemin>      envoyer un fichier ou un dossier à la cible courante",
    "/fichiers              fichiers reçus (chiffrés), numérotés",
    "/enregistrer <n°> <chemin>  copie EN CLAIR du fichier reçu n° (dossier ou fichier)",
    "/relever               lire les messages arrivés maintenant (sinon toutes les 5 s)",
    "/ajouter <contact> [surnom]  ajouter un contact au groupe courant (son propriétaire)",
    "/retirer <membre>      retirer un membre du groupe courant (son propriétaire)",
    "/partir                quitter le groupe courant",
    "/supprimer <contact>   supprimer un contact : il perd aussitôt l'accès",
    "/oublier               détruire l'historique de la conversation courante",
    "/historique [durée]    durée de l'historique : illimite, 1an, 30j, 7j, 1j ou arret",
    "/couverture [niveau]   trafic de couverture : arret, leger (défaut) ou fort",
    "/ponts [ajouter <ligne> | retirer <n> | aucun]   ponts WebTunnel, si Tor est bloqué",
    "/aide                  cette aide",
    "/quitter               quitter",
    "/effacer               effacement d'urgence : détruit identité, contacts, messages",
    "//texte                envoyer un texte qui commence par « / »",
    "Tab                    compléter une commande, un contact, un groupe ou une durée",
    "« ? » après l'heure    expéditeur pas encore confirmé (nouvelle session) : il le sera au prochain aller-retour",
];

/// Analyse une ligne saisie. L'erreur est un message à afficher tel quel.
///
/// Une saisie de plusieurs lignes (un collage, ou des sauts de ligne tapés)
/// n'est jamais une commande : un texte collé ne doit rien pouvoir
/// déclencher, pas même s'il finit par un saut de ligne. Elle part comme
/// texte, sauf si elle commence par « / » : refusée, sans rien exécuter.
pub fn analyser(ligne: &str) -> Result<Commande, String> {
    if ligne.trim().is_empty() {
        return Ok(Commande::Rien);
    }
    if ligne.contains('\n') && ligne.starts_with('/') && !ligne.starts_with("//") {
        return Err("une commande tient sur une ligne ; //texte pour envoyer un texte qui commence par « / »".to_string());
    }
    // Les sauts de ligne de la fin (souvent ceux d'un collage) ne partent pas.
    let ligne = ligne.trim_end_matches('\n');
    // « //texte » envoie « /texte » : échappement pour les textes qui commencent par « / ».
    if let Some(reste) = ligne.strip_prefix("//") {
        return Ok(Commande::Texte(format!("/{reste}")));
    }
    let Some(commande) = ligne.strip_prefix('/') else {
        // Le texte part tel quel (espaces compris).
        return Ok(Commande::Texte(ligne.to_string()));
    };
    // Le nom de la commande, puis le reste de la ligne (sans les espaces autour).
    let (nom, reste) = match commande.split_once(char::is_whitespace) {
        Some((nom, reste)) => (nom, reste.trim()),
        None => (commande, ""),
    };
    let sans_argument = |c: Commande| if reste.is_empty() { Ok(c) } else { Err(format!("/{nom} ne prend pas d'argument")) };
    match nom {
        // Un nom de groupe peut contenir des espaces : on prend toute la fin de ligne.
        "j" if reste.is_empty() => Err("usage : /j <groupe>".to_string()),
        "j" => Ok(Commande::Rejoindre(reste.to_string())),
        "m" => {
            // Un nom de contact n'a pas d'espace : le premier mot, puis le texte éventuel.
            let (contact, texte) = match reste.split_once(char::is_whitespace) {
                Some((c, t)) => (c, Some(t.trim_start().to_string())),
                None => (reste, None),
            };
            if contact.is_empty() {
                return Err("usage : /m <contact> [texte]".to_string());
            }
            let texte = texte.filter(|t| !t.is_empty());
            Ok(Commande::Prive { contact: contact.to_string(), texte })
        }
        // Le texte part tel quel (sans les espaces autour, comme pour /m).
        "r" => Ok(Commande::Repondre(Some(reste.to_string()).filter(|t| !t.is_empty()))),
        "fichier" if reste.is_empty() => Err("usage : /fichier <chemin>".to_string()),
        // Un chemin peut contenir des espaces : toute la fin de ligne.
        "fichier" => Ok(Commande::Fichier(PathBuf::from(reste))),
        "qui" => sans_argument(Commande::Qui),
        "relever" => sans_argument(Commande::Relever),
        "couverture" => Ok(Commande::Couverture(Some(reste.to_string()).filter(|r| !r.is_empty()))),
        "ponts" => Ok(Commande::Ponts(reste.trim().to_string())),
        "aide" => sans_argument(Commande::Aide),
        "quitter" => sans_argument(Commande::Quitter),
        "effacer" => sans_argument(Commande::Effacer),
        "partir" => sans_argument(Commande::Partir),
        "oublier" => sans_argument(Commande::Oublier),
        "historique" => Ok(Commande::Historique(Some(reste.to_string()).filter(|r| !r.is_empty()))),
        // Un nom de contact n'a pas d'espace ; le surnom, s'il est donné, est toute la suite.
        "ajouter" => match reste.split_once(char::is_whitespace) {
            _ if reste.is_empty() => Err("usage : /ajouter <contact> [surnom]".to_string()),
            Some((c, s)) => Ok(Commande::Ajouter { contact: c.to_string(), surnom: Some(s.trim().to_string()) }),
            None => Ok(Commande::Ajouter { contact: reste.to_string(), surnom: None }),
        },
        // Un surnom de groupe peut contenir des espaces : toute la fin de ligne.
        "retirer" if reste.is_empty() => Err("usage : /retirer <membre> (voir /qui)".to_string()),
        "retirer" => Ok(Commande::Retirer(reste.to_string())),
        "supprimer" if reste.is_empty() || reste.contains(char::is_whitespace) => Err("usage : /supprimer <contact>".to_string()),
        "supprimer" => Ok(Commande::Supprimer(reste.to_string())),
        "fichiers" => sans_argument(Commande::Fichiers),
        // Le numéro, puis le chemin (toute la fin de ligne : il peut contenir des espaces).
        "enregistrer" => {
            let usage = || "usage : /enregistrer <n°> <chemin> (voir /fichiers)".to_string();
            let (n, chemin) = reste.split_once(char::is_whitespace).ok_or_else(usage)?;
            let numero = n.parse::<usize>().ok().filter(|&n| n >= 1).ok_or_else(usage)?;
            let chemin = chemin.trim();
            if chemin.is_empty() {
                return Err(usage());
            }
            Ok(Commande::Enregistrer { numero, chemin: PathBuf::from(chemin) })
        }
        _ => Err(format!("commande inconnue : /{nom} (voir /aide)")),
    }
}

/// Noms que Tab peut compléter : contacts, groupes, et surnoms des membres
/// du groupe courant (vide hors d'un groupe).
#[derive(Default)]
pub struct Noms {
    pub contacts: Vec<String>,
    pub groupes: Vec<String>,
    pub membres: Vec<String>,
}

/// Complète la ligne saisie avec Tab : le nom de la commande (« /rel » donne
/// « /relever »), le contact après `/m`, `/ajouter` et `/supprimer`, le
/// groupe après `/j`, le membre après `/retirer`, la durée après `/historique`.
///
/// Une seule possibilité : elle est complétée, suivie d'une espace. Plusieurs :
/// la ligne avance jusqu'à leur début commun. `None` si rien ne change.
pub fn completer(ligne: &str, noms: &Noms) -> Option<String> {
    if ligne.contains('\n') {
        return None;
    }
    let commande = ligne.strip_prefix('/')?;
    fn liste(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }
    let (debut, mot, candidats): (String, &str, Vec<&str>) = match commande.split_once(' ') {
        None => ("/".into(), commande, NOMS.to_vec()),
        // Un nom de groupe ou un surnom peut contenir des espaces : toute la fin de ligne.
        Some(("j", g)) => ("/j ".into(), g, liste(&noms.groupes)),
        Some(("retirer", m)) => ("/retirer ".into(), m, liste(&noms.membres)),
        Some(("historique", d)) => ("/historique ".into(), d, crate::historique::DUREES.iter().map(|(n, _)| *n).collect()),
        // Un nom de contact n'en a pas : seulement le premier mot.
        Some((c @ ("m" | "ajouter" | "supprimer"), nom)) if !nom.contains(' ') => (format!("/{c} "), nom, liste(&noms.contacts)),
        Some(_) => return None,
    };
    let possibles: Vec<&str> = candidats.into_iter().filter(|c| c.starts_with(mot)).collect();
    let complete = match possibles.as_slice() {
        [] => return None,
        [seul] => format!("{debut}{seul} "),
        [premier, autres @ ..] => {
            // Début commun, caractère par caractère (jamais au milieu d'un caractère UTF-8).
            let mut commun = premier.len();
            for a in autres {
                commun = premier.char_indices().zip(a.chars()).take_while(|((_, x), y)| x == y).map(|((i, x), _)| i + x.len_utf8()).last().unwrap_or(0).min(commun);
            }
            format!("{debut}{}", &premier[..commun])
        }
    };
    (complete != ligne).then_some(complete)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plusieurs_lignes_jamais_une_commande() {
        for piege in ["/effacer\nEFFACER", "/quitter\n", "/m bob\nsecret", "/j cave\n\n"] {
            assert!(analyser(piege).is_err(), "{piege:?}");
        }
        assert_eq!(analyser("salut\nça va ?\n\n"), Ok(Commande::Texte("salut\nça va ?".into())));
        assert_eq!(analyser("//x\ny"), Ok(Commande::Texte("/x\ny".into())));
        assert_eq!(analyser("\n\n"), Ok(Commande::Rien));
        assert_eq!(completer("/rel\n", &Noms::default()), None);
    }

    #[test]
    fn oubli_et_duree_de_l_historique() {
        assert_eq!(analyser("/oublier"), Ok(Commande::Oublier));
        assert!(analyser("/oublier cave").is_err());
        assert_eq!(analyser("/historique"), Ok(Commande::Historique(None)));
        assert_eq!(analyser("/historique  30j "), Ok(Commande::Historique(Some("30j".into()))));
        let n = Noms::default();
        assert_eq!(completer("/ou", &n), Some("/oublier ".into()));
        assert_eq!(completer("/hi", &n), Some("/historique ".into()));
        assert_eq!(completer("/historique ar", &n), Some("/historique arret ".into()));
        assert_eq!(completer("/historique 3", &n), Some("/historique 30j ".into()));
        // « 1an » et « 1j » : seulement le début commun.
        assert_eq!(completer("/historique 1", &n), None);
    }

    #[test]
    fn texte_simple_envoye_tel_quel() {
        assert_eq!(analyser("salut tout le monde"), Ok(Commande::Texte("salut tout le monde".into())));
        assert_eq!(analyser("  avec espaces  "), Ok(Commande::Texte("  avec espaces  ".into())));
    }

    #[test]
    fn ligne_vide_ne_fait_rien() {
        assert_eq!(analyser(""), Ok(Commande::Rien));
        assert_eq!(analyser("   \t "), Ok(Commande::Rien));
    }

    #[test]
    fn double_barre_echappe_le_texte() {
        assert_eq!(analyser("//j pas une commande"), Ok(Commande::Texte("/j pas une commande".into())));
    }

    #[test]
    fn repondre_avec_ou_sans_texte() {
        assert_eq!(analyser("/r"), Ok(Commande::Repondre(None)));
        assert_eq!(analyser("/r   "), Ok(Commande::Repondre(None)));
        assert_eq!(analyser("/r  d'accord "), Ok(Commande::Repondre(Some("d'accord".into()))));
    }

    #[test]
    fn rejoindre_un_groupe() {
        assert_eq!(analyser("/j cave"), Ok(Commande::Rejoindre("cave".into())));
        assert_eq!(analyser("/j   la cave  "), Ok(Commande::Rejoindre("la cave".into())));
    }

    #[test]
    fn rejoindre_sans_groupe_refuse() {
        assert!(analyser("/j").is_err());
        assert!(analyser("/j    ").is_err());
    }

    #[test]
    fn message_prive_avec_et_sans_texte() {
        assert_eq!(analyser("/m alice"), Ok(Commande::Prive { contact: "alice".into(), texte: None }));
        assert_eq!(analyser("/m alice  "), Ok(Commande::Prive { contact: "alice".into(), texte: None }));
        assert_eq!(
            analyser("/m alice   coucou toi "),
            Ok(Commande::Prive { contact: "alice".into(), texte: Some("coucou toi".into()) })
        );
    }

    #[test]
    fn message_prive_sans_contact_refuse() {
        assert!(analyser("/m").is_err());
        assert!(analyser("/m   ").is_err());
    }

    #[test]
    fn fichier_avec_espaces_dans_le_chemin() {
        assert_eq!(analyser("/fichier  mes photos/chat.jpg "), Ok(Commande::Fichier(PathBuf::from("mes photos/chat.jpg"))));
        assert!(analyser("/fichier").is_err());
    }

    #[test]
    fn commandes_sans_argument() {
        assert_eq!(analyser("/qui"), Ok(Commande::Qui));
        assert_eq!(analyser("/relever"), Ok(Commande::Relever));
        assert_eq!(analyser("/couverture"), Ok(Commande::Couverture(None)));
        assert_eq!(analyser("/couverture  fort "), Ok(Commande::Couverture(Some("fort".into()))));
        assert_eq!(analyser("/ponts"), Ok(Commande::Ponts(String::new())));
        assert_eq!(analyser("/ponts ajouter webtunnel 192.0.2.1:443 AB url=https://a/b "), Ok(Commande::Ponts("ajouter webtunnel 192.0.2.1:443 AB url=https://a/b".into())));
        assert_eq!(analyser("/aide "), Ok(Commande::Aide));
        assert_eq!(analyser("/quitter"), Ok(Commande::Quitter));
        assert_eq!(analyser("/effacer"), Ok(Commande::Effacer));
        assert_eq!(analyser("/fichiers"), Ok(Commande::Fichiers));
        assert!(analyser("/effacer tout").is_err());
        assert!(analyser("/qui donc").is_err());
    }

    fn noms(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    fn tous(contacts: &[&str], groupes: &[&str], membres: &[&str]) -> Noms {
        Noms { contacts: noms(contacts), groupes: noms(groupes), membres: noms(membres) }
    }

    #[test]
    fn completion_des_commandes() {
        let rien = Noms::default();
        assert_eq!(completer("/rel", &rien), Some("/relever ".into()));
        // « relever » et « retirer » : rien de commun après « re ».
        assert_eq!(completer("/re", &rien), None);
        // « qui » est le début de « quitter » : on s'arrête là, l'espace se tape à la main.
        assert_eq!(completer("/q", &rien), Some("/qui".into()));
        assert_eq!(completer("/qui", &rien), None, "rien de plus à compléter");
        assert_eq!(completer("/quit", &rien), Some("/quitter ".into()));
        assert_eq!(completer("/su", &rien), Some("/supprimer ".into()));
        assert_eq!(completer("/x", &rien), None);
        assert_eq!(completer("texte", &rien), None);
        // Chaque nom complété s'analyse bien en commande.
        for n in NOMS {
            assert!(AIDE.iter().any(|l| l.starts_with(&format!("/{n} "))), "/{n} absent de l'aide");
        }
    }

    #[test]
    fn completion_des_contacts_et_groupes() {
        let n = tous(&["alice", "albert", "bob"], &["la cave", "le grenier", "élan"], &["Ali Baba", "bob"]);
        assert_eq!(completer("/m b", &n), Some("/m bob ".into()));
        assert_eq!(completer("/m a", &n), Some("/m al".into()));
        assert_eq!(completer("/m al", &n), None);
        assert_eq!(completer("/m bob salut", &n), None, "le texte ne se complète pas");
        assert_eq!(completer("/j la", &n), Some("/j la cave ".into()));
        assert_eq!(completer("/j l", &n), None, "« la » et « le » : rien de commun après « l »");
        assert_eq!(completer("/j é", &n), Some("/j élan ".into()));
        assert_eq!(completer("/fichier a", &n), None);
        // Contacts après /ajouter et /supprimer, membres du groupe courant après /retirer.
        assert_eq!(completer("/ajouter alb", &n), Some("/ajouter albert ".into()));
        assert_eq!(completer("/supprimer b", &n), Some("/supprimer bob ".into()));
        assert_eq!(completer("/retirer A", &n), Some("/retirer Ali Baba ".into()));
        assert_eq!(completer("/ajouter bob Bo", &n), None, "le surnom ne se complète pas");
    }

    #[test]
    fn completion_debut_commun_en_utf8() {
        let n = tous(&["éloi", "éloïse"], &[], &[]);
        assert_eq!(completer("/m é", &n), Some("/m élo".into()));
    }

    #[test]
    fn enregistrer_numero_et_chemin() {
        assert_eq!(
            analyser("/enregistrer 2  mes documents/a.pdf "),
            Ok(Commande::Enregistrer { numero: 2, chemin: PathBuf::from("mes documents/a.pdf") })
        );
        for faux in ["/enregistrer", "/enregistrer 2", "/enregistrer 0 x", "/enregistrer deux x", "/enregistrer -1 x"] {
            assert!(analyser(faux).is_err(), "{faux}");
        }
    }

    #[test]
    fn gestion_des_groupes_et_des_contacts() {
        assert_eq!(analyser("/ajouter alice"), Ok(Commande::Ajouter { contact: "alice".into(), surnom: None }));
        assert_eq!(
            analyser("/ajouter  alice   Ali Baba "),
            Ok(Commande::Ajouter { contact: "alice".into(), surnom: Some("Ali Baba".into()) })
        );
        assert_eq!(analyser("/retirer  Ali Baba "), Ok(Commande::Retirer("Ali Baba".into())));
        assert_eq!(analyser("/partir"), Ok(Commande::Partir));
        assert_eq!(analyser("/supprimer bob "), Ok(Commande::Supprimer("bob".into())));
        for faux in ["/ajouter", "/ajouter   ", "/retirer", "/partir maintenant", "/supprimer", "/supprimer bob et alice"] {
            assert!(analyser(faux).is_err(), "{faux}");
        }
        // Collée avec d'autres lignes, une commande destructrice n'est jamais exécutée.
        assert!(analyser("/supprimer bob\noui").is_err());
    }

    #[test]
    fn commande_inconnue_refusee() {
        assert!(analyser("/rejoindre cave").is_err());
        assert!(analyser("/").is_err());
    }
}
