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
    /// `/j <group>` : le groupe devient la cible (nom ou début d'identifiant).
    Rejoindre(String),
    /// `/msg <contact> [text]` : le contact devient la cible, et reçoit le texte s'il est donné.
    Prive { contact: String, texte: Option<String> },
    /// `/r [text]` : comme `/msg`, vers le dernier contact qui a écrit en privé.
    Repondre(Option<String>),
    /// `/who` : membres du groupe courant, ou empreinte du contact courant.
    Qui,
    /// `/file <path>` : envoie un fichier à la cible courante.
    Fichier(PathBuf),
    /// `/fetch` : lit tout de suite les messages arrivés.
    Relever,
    /// `/cover [off|low|high]` : affiche ou change le niveau de trafic de couverture.
    Couverture(Option<String>),
    /// `/bridges [add <line> | remove <n> | none]` : ponts WebTunnel (arguments tels quels).
    Ponts(String),
    /// `/help`
    Aide,
    /// `/quit`
    Quitter,
    /// `/files` : liste numérotée des fichiers reçus.
    Fichiers,
    /// `/save <n> <path>` : copie en clair du fichier reçu n° vers le chemin.
    Enregistrer { numero: usize, chemin: PathBuf },
    /// `/wipe` : effacement d'urgence (une confirmation est demandée ensuite).
    Effacer,
    /// `/add <contact> [nickname]` : ajoute un contact au groupe courant
    /// (son propriétaire seulement) ; sans surnom, son nom de contact.
    Ajouter { contact: String, surnom: Option<String> },
    /// `/remove <member>` : retire un membre (par son surnom) du groupe
    /// courant (son propriétaire seulement ; confirmation demandée).
    Retirer(String),
    /// `/leave` : quitter le groupe courant (confirmation demandée).
    Partir,
    /// `/delete <contact>` : supprimer un contact (confirmation demandée).
    Supprimer(String),
    /// `/invite <name>` : invite un nouveau contact par un code à usage
    /// unique (10 minutes) ; il sera enregistré sous `name`.
    Inviter(String),
    /// `/accept <name> <code>` : accepte l'invitation d'un contact, enregistré sous `name`.
    Accepter { contact: String, code: String },
    /// `/forget` : détruire l'historique de la conversation courante (confirmation demandée).
    Oublier,
    /// `/history [duration]` : affiche ou change la durée de conservation de
    /// l'historique (confirmation demandée si elle raccourcit).
    Historique(Option<String>),
    /// `/color [color]` : affiche ou change la couleur de la conversation courante.
    Couleur(Option<String>),
    /// `/reset` : repartir de zéro avec tous les contacts, après avoir rouvert
    /// une vieille copie du dossier de données (confirmation demandée).
    Repartir,
}

/// Noms des commandes, dans l'ordre de l'aide (pour la complétion).
const NOMS: &[&str] = &[
    "j", "msg", "r", "who", "file", "fetch", "add", "remove", "leave", "delete", "invite", "accept", "forget", "history", "color", "cover", "bridges",
    "help", "quit", "files", "save", "reset", "wipe",
];

/// Rappel des commandes, affiché par `/help` (chaque interface y ajoute ses touches).
pub const AIDE: &[&str] = &[
    "/j <group>             pick a group as the target",
    "/msg <contact> [text]  pick a contact as the target (and send them the text)",
    "/r [text]              reply to the last private message received",
    "/who                   members of the current group, or the contact's fingerprint",
    "/file <path>           send a file or a folder to the current target",
    "/files                 received files (encrypted), numbered",
    "/save <n> <path>       PLAINTEXT copy of received file n (folder or file)",
    "/fetch                 read the messages that arrived, now (otherwise every 5 s)",
    "/add <contact> [nickname]  add a contact to the current group (owner only)",
    "/remove <member>       remove a member from the current group (owner only)",
    "/leave                 leave the current group",
    "/delete <contact>      delete a contact: they lose access at once",
    "/invite <name>         invite a new contact with a one-time code (10 min); saved as <name>",
    "/accept <name> <code>  accept a contact's invitation code; they are saved as <name>",
    "/forget                destroy the history of the current conversation",
    "/history [duration]    keep history for: unlimited, 1y, 30d, 7d, 1d or off",
    "/color [color]         color of the current contact or group: green (default), red, cyan…",
    "/cover [level]         cover traffic: off, low (default) or high",
    "/bridges [add <line> | remove <n> | none]   WebTunnel bridges, if Tor is blocked",
    "/help                  this help",
    "/quit                  quit",
    "/reset                 restart all conversations (once, after opening an older copy of your data)",
    "/wipe                  emergency wipe: destroys identity, contacts, messages",
    "//text                 send a text that starts with \"/\"",
    "Tab                    complete a command, contact, group or duration",
    "\"?\" after the time    sender not confirmed yet (new session): will be after the next round trip",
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
        return Err("a command fits on one line; //text sends a text that starts with \"/\"".to_string());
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
    let sans_argument = |c: Commande| if reste.is_empty() { Ok(c) } else { Err(format!("/{nom} takes no argument")) };
    match nom {
        // Un nom de groupe peut contenir des espaces : on prend toute la fin de ligne.
        "j" if reste.is_empty() => Err("usage: /j <group>".to_string()),
        "j" => Ok(Commande::Rejoindre(reste.to_string())),
        "msg" => {
            // Un nom de contact n'a pas d'espace : le premier mot, puis le texte éventuel.
            let (contact, texte) = match reste.split_once(char::is_whitespace) {
                Some((c, t)) => (c, Some(t.trim_start().to_string())),
                None => (reste, None),
            };
            if contact.is_empty() {
                return Err("usage: /msg <contact> [text]".to_string());
            }
            let texte = texte.filter(|t| !t.is_empty());
            Ok(Commande::Prive { contact: contact.to_string(), texte })
        }
        // Le texte part tel quel (sans les espaces autour, comme pour /msg).
        "r" => Ok(Commande::Repondre(Some(reste.to_string()).filter(|t| !t.is_empty()))),
        "file" if reste.is_empty() => Err("usage: /file <path>".to_string()),
        // Un chemin peut contenir des espaces : toute la fin de ligne.
        "file" => Ok(Commande::Fichier(PathBuf::from(reste))),
        "who" => sans_argument(Commande::Qui),
        "fetch" => sans_argument(Commande::Relever),
        "cover" => Ok(Commande::Couverture(Some(reste.to_string()).filter(|r| !r.is_empty()))),
        "bridges" => Ok(Commande::Ponts(reste.trim().to_string())),
        "help" => sans_argument(Commande::Aide),
        "quit" => sans_argument(Commande::Quitter),
        "wipe" => sans_argument(Commande::Effacer),
        "reset" => sans_argument(Commande::Repartir),
        "leave" => sans_argument(Commande::Partir),
        "forget" => sans_argument(Commande::Oublier),
        "history" => Ok(Commande::Historique(Some(reste.to_string()).filter(|r| !r.is_empty()))),
        // Un nom de couleur est un seul mot.
        "color" if reste.contains(char::is_whitespace) => Err("usage: /color [color]".to_string()),
        "color" => Ok(Commande::Couleur(Some(reste.to_string()).filter(|r| !r.is_empty()))),
        // Un nom de contact n'a pas d'espace ; le surnom, s'il est donné, est toute la suite.
        "add" => match reste.split_once(char::is_whitespace) {
            _ if reste.is_empty() => Err("usage: /add <contact> [nickname]".to_string()),
            Some((c, s)) => Ok(Commande::Ajouter { contact: c.to_string(), surnom: Some(s.trim().to_string()) }),
            None => Ok(Commande::Ajouter { contact: reste.to_string(), surnom: None }),
        },
        // Un surnom de groupe peut contenir des espaces : toute la fin de ligne.
        "remove" if reste.is_empty() => Err("usage: /remove <member> (see /who)".to_string()),
        "remove" => Ok(Commande::Retirer(reste.to_string())),
        "delete" if reste.is_empty() || reste.contains(char::is_whitespace) => Err("usage: /delete <contact>".to_string()),
        "delete" => Ok(Commande::Supprimer(reste.to_string())),
        "invite" if reste.is_empty() || reste.contains(char::is_whitespace) => Err("usage: /invite <name> (the name you give them)".to_string()),
        "invite" => Ok(Commande::Inviter(reste.to_string())),
        // Le nom, puis le code (toute la fin de ligne : « 4127 amber nylon » passe aussi).
        "accept" => match reste.split_once(char::is_whitespace) {
            Some((c, code)) if !code.trim().is_empty() => Ok(Commande::Accepter { contact: c.to_string(), code: code.trim().to_string() }),
            _ => Err("usage: /accept <name> <code> (the code your contact gave you)".to_string()),
        },
        "files" => sans_argument(Commande::Fichiers),
        // Le numéro, puis le chemin (toute la fin de ligne : il peut contenir des espaces).
        "save" => {
            let usage = || "usage: /save <n> <path> (see /files)".to_string();
            let (n, chemin) = reste.split_once(char::is_whitespace).ok_or_else(usage)?;
            let numero = n.parse::<usize>().ok().filter(|&n| n >= 1).ok_or_else(usage)?;
            let chemin = chemin.trim();
            if chemin.is_empty() {
                return Err(usage());
            }
            Ok(Commande::Enregistrer { numero, chemin: PathBuf::from(chemin) })
        }
        _ => Err(format!("unknown command: /{nom} (see /help)")),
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

/// Complète la ligne saisie avec Tab : le nom de la commande (« /fe » donne
/// « /fetch »), le contact après `/msg`, `/add` et `/delete`, le groupe
/// après `/j`, le membre après `/remove`, la durée après `/history`, la
/// couleur après `/color`.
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
        Some(("remove", m)) => ("/remove ".into(), m, liste(&noms.membres)),
        Some(("history", d)) => ("/history ".into(), d, crate::historique::DUREES.iter().map(|(n, _)| *n).collect()),
        Some(("color", c)) => ("/color ".into(), c, crate::couleur::PALETTE.iter().map(|c| c.nom).collect()),
        // Un nom de contact n'en a pas : seulement le premier mot.
        Some((c @ ("msg" | "add" | "delete"), nom)) if !nom.contains(' ') => (format!("/{c} "), nom, liste(&noms.contacts)),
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
        for piege in ["/wipe\nWIPE", "/quit\n", "/msg bob\nsecret", "/j cave\n\n"] {
            assert!(analyser(piege).is_err(), "{piege:?}");
        }
        assert_eq!(analyser("salut\nça va ?\n\n"), Ok(Commande::Texte("salut\nça va ?".into())));
        assert_eq!(analyser("//x\ny"), Ok(Commande::Texte("/x\ny".into())));
        assert_eq!(analyser("\n\n"), Ok(Commande::Rien));
        assert_eq!(completer("/fe\n", &Noms::default()), None);
    }

    #[test]
    fn oubli_et_duree_de_l_historique() {
        assert_eq!(analyser("/forget"), Ok(Commande::Oublier));
        assert!(analyser("/forget cave").is_err());
        assert_eq!(analyser("/history"), Ok(Commande::Historique(None)));
        assert_eq!(analyser("/history  30d "), Ok(Commande::Historique(Some("30d".into()))));
        let n = Noms::default();
        assert_eq!(completer("/fo", &n), Some("/forget ".into()));
        assert_eq!(completer("/hi", &n), Some("/history ".into()));
        assert_eq!(completer("/history o", &n), Some("/history off ".into()));
        assert_eq!(completer("/history 3", &n), Some("/history 30d ".into()));
        // « 1y » et « 1d » : seulement le début commun.
        assert_eq!(completer("/history 1", &n), None);
    }

    #[test]
    fn couleur_de_la_conversation() {
        assert_eq!(analyser("/color"), Ok(Commande::Couleur(None)));
        assert_eq!(analyser("/color  red "), Ok(Commande::Couleur(Some("red".into()))));
        assert!(analyser("/color dark red").is_err());
        let n = Noms::default();
        assert_eq!(completer("/col", &n), Some("/color ".into()));
        assert_eq!(completer("/color c", &n), Some("/color cyan ".into()));
        // « purple » et « pink » : seulement le début commun.
        assert_eq!(completer("/color p", &n), None);
        assert_eq!(completer("/color pu", &n), Some("/color purple ".into()));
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
        assert_eq!(analyser("/msg alice"), Ok(Commande::Prive { contact: "alice".into(), texte: None }));
        assert_eq!(analyser("/msg alice  "), Ok(Commande::Prive { contact: "alice".into(), texte: None }));
        assert_eq!(
            analyser("/msg alice   coucou toi "),
            Ok(Commande::Prive { contact: "alice".into(), texte: Some("coucou toi".into()) })
        );
    }

    #[test]
    fn message_prive_sans_contact_refuse() {
        assert!(analyser("/msg").is_err());
        assert!(analyser("/msg   ").is_err());
    }

    #[test]
    fn fichier_avec_espaces_dans_le_chemin() {
        assert_eq!(analyser("/file  mes photos/chat.jpg "), Ok(Commande::Fichier(PathBuf::from("mes photos/chat.jpg"))));
        assert!(analyser("/file").is_err());
    }

    #[test]
    fn commandes_sans_argument() {
        assert_eq!(analyser("/who"), Ok(Commande::Qui));
        assert_eq!(analyser("/fetch"), Ok(Commande::Relever));
        assert_eq!(analyser("/cover"), Ok(Commande::Couverture(None)));
        assert_eq!(analyser("/cover  high "), Ok(Commande::Couverture(Some("high".into()))));
        assert_eq!(analyser("/bridges"), Ok(Commande::Ponts(String::new())));
        assert_eq!(analyser("/bridges add webtunnel 192.0.2.1:443 AB url=https://a/b "), Ok(Commande::Ponts("add webtunnel 192.0.2.1:443 AB url=https://a/b".into())));
        assert_eq!(analyser("/help "), Ok(Commande::Aide));
        assert_eq!(analyser("/quit"), Ok(Commande::Quitter));
        assert_eq!(analyser("/wipe"), Ok(Commande::Effacer));
        assert_eq!(analyser("/files"), Ok(Commande::Fichiers));
        assert!(analyser("/wipe all").is_err());
        assert_eq!(analyser("/reset"), Ok(Commande::Repartir));
        assert!(analyser("/reset bob").is_err());
        assert!(analyser("/who else").is_err());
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
        assert_eq!(completer("/fe", &rien), Some("/fetch ".into()));
        // « fetch », « file », « files » et « forget » : rien de commun après « f ».
        assert_eq!(completer("/f", &rien), None);
        // « file » est le début de « files » : on s'arrête là, l'espace se tape à la main.
        assert_eq!(completer("/fi", &rien), Some("/file".into()));
        assert_eq!(completer("/file", &rien), None, "rien de plus à compléter");
        assert_eq!(completer("/files", &rien), Some("/files ".into()));
        assert_eq!(completer("/de", &rien), Some("/delete ".into()));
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
        assert_eq!(completer("/msg b", &n), Some("/msg bob ".into()));
        assert_eq!(completer("/msg a", &n), Some("/msg al".into()));
        assert_eq!(completer("/msg al", &n), None);
        assert_eq!(completer("/msg bob salut", &n), None, "le texte ne se complète pas");
        assert_eq!(completer("/j la", &n), Some("/j la cave ".into()));
        assert_eq!(completer("/j l", &n), None, "« la » et « le » : rien de commun après « l »");
        assert_eq!(completer("/j é", &n), Some("/j élan ".into()));
        assert_eq!(completer("/file a", &n), None);
        // Contacts après /add et /delete, membres du groupe courant après /remove.
        assert_eq!(completer("/add alb", &n), Some("/add albert ".into()));
        assert_eq!(completer("/delete b", &n), Some("/delete bob ".into()));
        assert_eq!(completer("/remove A", &n), Some("/remove Ali Baba ".into()));
        assert_eq!(completer("/add bob Bo", &n), None, "le surnom ne se complète pas");
    }

    #[test]
    fn completion_debut_commun_en_utf8() {
        let n = tous(&["éloi", "éloïse"], &[], &[]);
        assert_eq!(completer("/msg é", &n), Some("/msg élo".into()));
    }

    #[test]
    fn enregistrer_numero_et_chemin() {
        assert_eq!(
            analyser("/save 2  mes documents/a.pdf "),
            Ok(Commande::Enregistrer { numero: 2, chemin: PathBuf::from("mes documents/a.pdf") })
        );
        for faux in ["/save", "/save 2", "/save 0 x", "/save two x", "/save -1 x"] {
            assert!(analyser(faux).is_err(), "{faux}");
        }
    }

    #[test]
    fn gestion_des_groupes_et_des_contacts() {
        assert_eq!(analyser("/add alice"), Ok(Commande::Ajouter { contact: "alice".into(), surnom: None }));
        assert_eq!(
            analyser("/add  alice   Ali Baba "),
            Ok(Commande::Ajouter { contact: "alice".into(), surnom: Some("Ali Baba".into()) })
        );
        assert_eq!(analyser("/remove  Ali Baba "), Ok(Commande::Retirer("Ali Baba".into())));
        assert_eq!(analyser("/leave"), Ok(Commande::Partir));
        assert_eq!(analyser("/delete bob "), Ok(Commande::Supprimer("bob".into())));
        for faux in ["/add", "/add   ", "/remove", "/leave now", "/delete", "/delete bob and alice"] {
            assert!(analyser(faux).is_err(), "{faux}");
        }
        // Collée avec d'autres lignes, une commande destructrice n'est jamais exécutée.
        assert!(analyser("/delete bob\nyes").is_err());
    }

    #[test]
    fn invitation_par_code() {
        assert_eq!(analyser("/invite bob"), Ok(Commande::Inviter("bob".into())));
        assert!(analyser("/invite").is_err());
        assert!(analyser("/invite bob dupont").is_err());
        assert_eq!(
            analyser("/accept alice 4127-amber-nylon"),
            Ok(Commande::Accepter { contact: "alice".into(), code: "4127-amber-nylon".into() })
        );
        assert_eq!(
            analyser("/accept alice  4127 amber nylon "),
            Ok(Commande::Accepter { contact: "alice".into(), code: "4127 amber nylon".into() })
        );
        assert!(analyser("/accept").is_err());
        assert!(analyser("/accept alice").is_err());
        assert!(analyser("/accept alice   ").is_err());
        assert_eq!(completer("/inv", &Noms::default()), Some("/invite ".into()));
    }

    #[test]
    fn commande_inconnue_refusee() {
        assert!(analyser("/join cave").is_err());
        assert!(analyser("/").is_err());
    }
}
