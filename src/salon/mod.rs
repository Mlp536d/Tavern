//! Le salon : interface terminal façon IRC par-dessus [`tavern::client`].
//!
//! Une seule colonne : en-tête, fil des messages, ligne de saisie. Tout passe
//! par [`Client`] : aucune logique crypto ni de stockage ici.
//!
//! Boucle d'événements : on attend une touche au plus jusqu'à la prochaine
//! relève automatique (toutes les 5 secondes), puis on redessine. La relève
//! tourne dans son fil ([`Releveur`]) : le salon reste réactif pendant
//! qu'elle lit, et recueille ses événements à chaque tour de boucle.
//!
//! Un collage n'exécute jamais rien : il arrive d'un bloc dans la saisie
//! (mode « collage encadré » du terminal) ; sous Windows, où crossterm ne
//! le connaît pas, un Entrée suivi de touches déjà arrivées est un saut de
//! ligne. Une saisie de plusieurs lignes n'est jamais une commande.
//!
//! - [`tavern::commande`] : analyse et complétion des lignes saisies (communes avec la fenêtre) ;
//! - `etat` : fil borné, cible, saisie, défilement (pur) ;
//! - `rendu` : dessin ratatui.

mod etat;
mod rendu;

use anyhow::Result;
use tavern::commande::{self, AIDE, Commande};
use tavern::couleur;
use tavern::reseau::{FilesTor, Reseau};
use tavern::transport::Transport;
use tavern::effacement::CONFIRMATION;
use etat::{Cible, Confirmation, Etat, Genre};
use ratatui::Terminal;
use ratatui::backend::Backend;
use ratatui::crossterm::event::{self, Event as EvenementClavier, KeyCode, KeyEventKind, KeyModifiers};
use std::path::Path;
use std::time::{Duration, Instant};
use tavern::client::{Client, Conservation, Content, Destruction, Fil, ReceiveOptions, Summary, Target, heure_locale, sanitize_terminal};
use tavern::releve::{Releveur, Retour};
use std::sync::Arc;

/// Délai entre deux relèves automatiques.
const RELEVE: Duration = Duration::from_secs(5);
/// Pendant une relève, on regarde ce qu'elle a renvoyé au moins aussi souvent.
const RECUEIL: Duration = Duration::from_millis(50);
/// Pendant une invitation par code, on regarde où elle en est.
const SUIVI_INVITATION: Duration = Duration::from_millis(500);
/// Lignes parcourues par PageHaut / PageBas.
const PAGE: usize = 10;
/// Lignes d'historique relues d'un coup quand on remonte au-delà du haut du fil.
const LOT: usize = 500;

/// Un écran pour le salon : le vrai terminal (crossterm) ou, dans les
/// tests, un `TestBackend` de ratatui. Ses erreurs doivent pouvoir passer
/// dans un `anyhow::Error`.
pub trait Ecran: Backend<Error: Send + Sync + 'static> {}
impl<B: Backend<Error: Send + Sync + 'static>> Ecran for B {}

/// Ce dont le salon a besoin : l'identité ouverte, ses files, le moteur
/// réseau et le fil de relève (absents dans les tests, qui partagent un
/// dossier ; sans fil de relève, elle se fait dans la boucle).
pub struct Salon<'a> {
    pub client: &'a Client,
    pub transport: &'a dyn Transport,
    /// Files Tor (sans réseau, en test : `None`) : supprimer un contact
    /// détruit ce qui l'y attend encore.
    pub files: Option<&'a FilesTor>,
    pub reseau: Option<&'a Reseau>,
    pub releveur: Option<&'a Releveur>,
}

/// Lance le salon, en ligne par Tor. Renvoie vrai si l'effacement
/// d'urgence a été confirmé : l'appelant détruit alors les données, une
/// fois le terminal rendu, le fil de relève et le réseau arrêtés.
///
/// Le terminal est restauré dans tous les cas : les erreurs remontent
/// jusqu'ici avant `restore`, et `ratatui` installe un crochet de panique
/// qui le restaure aussi (le profil release a `panic = "abort"`).
pub fn lancer(client: Arc<Client>, data: &Path) -> Result<bool> {
    let files = client.files_tor(data)?;
    let reseau = client.demarrer_reseau(data, files.clone(), true, client.couverture())?;
    let releveur = Releveur::lancer(client.clone(), files.clone())?;
    let salon = Salon { client: &client, transport: files.as_ref(), files: Some(files.as_ref()), reseau: Some(&reseau), releveur: Some(&releveur) };
    let r = match ratatui::try_init() {
        Ok(mut terminal) => {
            collage_encadre(true);
            let r = boucle(&mut terminal, &salon);
            collage_encadre(false);
            r
        }
        Err(e) => Err(e.into()),
    };
    ratatui::restore();
    // Attend la fin de la relève en cours, puis arrête Tor (plus rien ne
    // doit écrire, et ses fichiers doivent être libres pour un effacement).
    drop(releveur);
    drop(reseau);
    r
}

/// Mode « collage encadré » du terminal : un collage arrive d'un bloc
/// (`Event::Paste`), et non touche par touche. Pas sous Windows : crossterm
/// y lit le clavier par l'API de la console, qui ne le connaît pas (les
/// marques du mode y arriveraient comme des touches, Échap compris).
fn collage_encadre(actif: bool) {
    #[cfg(not(windows))]
    {
        use ratatui::crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
        let mut sortie = std::io::stdout();
        // Un terminal qui ne le connaît pas l'ignore : rien à signaler.
        let _ = if actif {
            ratatui::crossterm::execute!(sortie, EnableBracketedPaste)
        } else {
            ratatui::crossterm::execute!(sortie, DisableBracketedPaste)
        };
    }
    #[cfg(windows)]
    let _ = actif;
}

/// Ouvre le salon : message d'accueil, première relève.
fn ouvrir<B: Ecran>(terminal: &mut Terminal<B>, salon: &Salon) -> Result<Etat> {
    let mut etat = Etat::default();
    let h = heure_locale();
    for l in tavern::LOGO.lines() {
        etat.ajouter(&h, Genre::Banniere(l.to_string()));
    }
    etat.systeme(&h, format!("welcome; your fingerprint: {}", salon.client.public().fingerprint()));
    if salon.reseau.is_some() {
        etat.systeme(&h, "connecting to Tor: the dot turns green when your contacts can reach you");
    }
    etat.systeme(&h, "/j <group> or /msg <contact> to choose who to write to, /help for the list of commands");
    // La fin de l'historique, toutes conversations mêlées, sous le logo.
    connaitre_contacts(salon, &mut etat);
    let n = remonter(salon, &mut etat, etat::MAX_FIL);
    if n > 0 {
        let suite = if etat.plus_ancien { "; PageUp at the top of the thread to go further back" } else { "" };
        etat.systeme(&h, format!("history: {n} line(s) reloaded, above{suite}"));
    }
    relever(terminal, salon, &mut etat, false)?;
    Ok(etat)
}

/// Retient la conversation de chaque contact (pour l'origine des messages directs).
fn connaitre_contacts(salon: &Salon, etat: &mut Etat) {
    if let Ok((contacts, _)) = salon.client.contacts() {
        etat.fils = contacts.iter().map(|(n, b)| (n.clone(), Fil::Contact(b.core.clone()))).collect();
    }
    etat.couleurs = salon.client.couleurs();
}

/// La conversation d'une cible, si elle est gardée dans l'historique.
fn fil_de(etat: &Etat, cible: &Cible) -> Option<Fil> {
    match cible {
        Cible::Aucune => None,
        Cible::Groupe { id, .. } => hex::decode(id).ok().and_then(|v| v.try_into().ok()).map(Fil::Groupe),
        Cible::Contact(nom) => etat.fils.get(nom).cloned(),
    }
}

/// Remonte l'historique : les `lot` lignes qui précèdent celles déjà dans le
/// fil, toutes conversations mêlées par date. Chaque conversation en donne
/// au plus `lot` (celles d'avant ses lignes déjà affichées) ; on garde les
/// `lot` plus récentes de l'ensemble. Rend le nombre de lignes ajoutées.
fn remonter(salon: &Salon, etat: &mut Etat, lot: usize) -> usize {
    let h = heure_locale();
    let mut conversations: Vec<(Fil, String)> = etat.fils.iter().map(|(n, f)| (f.clone(), format!("@{n}"))).collect();
    match salon.client.groups() {
        Ok((groupes, _)) => {
            conversations.extend(groupes.iter().map(|g| (Fil::Groupe(g.roster.id), format!("#{}", sanitize_terminal(&g.roster.name)))));
        }
        Err(e) => etat.alerte(&h, sanitize_terminal(&format!("unreadable groups: {e:#}"))),
    }
    let (mut lues, mut encore, mut illisibles) = (Vec::new(), false, 0);
    for (fil, provenance) in conversations {
        match salon.client.lire_historique(&fil, etat.saut(&fil), lot) {
            Ok(l) => {
                encore |= l.encore;
                illisibles += l.illisibles;
                lues.extend(l.entrees.into_iter().map(|e| (fil.clone(), provenance.clone(), e)));
            }
            Err(e) => etat.alerte(&h, sanitize_terminal(&format!("unreadable history of {provenance}: {e:#}"))),
        }
    }
    if illisibles > 0 {
        etat.alerte(&h, format!("{illisibles} unreadable history slice(s) (tampered with), skipped"));
    }
    // Tri stable : deux lignes d'une même conversation à la même seconde gardent leur ordre.
    lues.sort_by_key(|(_, _, e)| e.date);
    if lues.len() > lot {
        encore = true;
        lues.drain(..lues.len() - lot);
    }
    let n = lues.len();
    let lignes = lues
        .into_iter()
        .map(|(fil, provenance, e)| etat::Ligne {
            heure: tavern::client::moment(e.date),
            genre: etat::genre_de(&provenance, &e.ligne),
            livraison: None,
            origine: Some(fil),
            a_confirmer: e.a_confirmer,
        })
        .collect();
    etat.inserer_historique(lignes, encore);
    n
}

fn boucle<B: Ecran>(terminal: &mut Terminal<B>, salon: &Salon) -> Result<bool> {
    let mut etat = ouvrir(terminal, salon)?;
    let mut derniere = Instant::now();

    while !etat.quitter {
        recueillir(salon, &mut etat);
        suivre_invitation(salon, &mut etat);
        terminal.draw(|f| rendu::dessiner(f, &mut etat))?;
        // On attend une touche, au plus jusqu'à la prochaine relève (ou au
        // prochain recueil, si une relève est en cours ; ou au prochain
        // regard sur l'invitation en cours).
        let mut attente = RELEVE.saturating_sub(derniere.elapsed());
        if salon.releveur.is_some_and(Releveur::en_cours) {
            attente = attente.min(RECUEIL);
        }
        if etat.invitation.is_some() {
            attente = attente.min(SUIVI_INVITATION);
        }
        if event::poll(attente)? {
            evenement(terminal, salon, &mut etat, event::read()?, &mut deja_arrive)?;
        }
        if derniere.elapsed() >= RELEVE {
            relever(terminal, salon, &mut etat, false)?;
            derniere = Instant::now();
        }
    }
    Ok(etat.effacer)
}

/// Prochain événement déjà arrivé, sans attendre (relâchements de touche sautés).
fn deja_arrive() -> Result<Option<EvenementClavier>> {
    while event::poll(Duration::ZERO)? {
        match event::read()? {
            EvenementClavier::Key(k) if k.kind != KeyEventKind::Press => continue,
            e => return Ok(Some(e)),
        }
    }
    Ok(None)
}

/// Réagit à un événement du terminal. `suivant` donne l'événement déjà
/// arrivé derrière celui-ci, s'il y en a un (voir [`deja_arrive`]).
fn evenement<B: Ecran>(
    terminal: &mut Terminal<B>,
    salon: &Salon,
    etat: &mut Etat,
    mut e: EvenementClavier,
    suivant: &mut impl FnMut() -> Result<Option<EvenementClavier>>,
) -> Result<()> {
    loop {
        match e {
            // Windows signale aussi les relâchements de touche : on les ignore.
            EvenementClavier::Key(k) if k.kind == KeyEventKind::Press => {
                // Entrée aussitôt suivi d'autres touches : un collage que le
                // terminal n'a pas encadré (Windows). Saut de ligne, pas validation.
                if k.code == KeyCode::Enter
                    && k.modifiers.is_empty()
                    && let Some(apres) = suivant()?
                {
                    etat.saut_de_ligne();
                    e = apres;
                    continue;
                }
                return touche(terminal, salon, etat, k.code, k.modifiers);
            }
            EvenementClavier::Paste(texte) => {
                if !etat.coller(&texte) {
                    etat.alerte(&heure_locale(), format!("paste cut at {} characters", etat::MAX_SAISIE));
                }
                return Ok(());
            }
            // Un redimensionnement n'a rien à faire : la boucle redessine.
            _ => return Ok(()),
        }
    }
}

/// Réagit à une touche. Seule une erreur du terminal remonte.
fn touche<B: Ecran>(terminal: &mut Terminal<B>, salon: &Salon, etat: &mut Etat, code: KeyCode, mods: KeyModifiers) -> Result<()> {
    match code {
        KeyCode::Esc => etat.quitter = true,
        KeyCode::Char('c') if mods.contains(KeyModifiers::CONTROL) => etat.quitter = true,
        // Saut de ligne : Ctrl+J partout ; Maj, Alt ou Ctrl+Entrée là où le
        // terminal les distingue d'Entrée (Windows).
        KeyCode::Char('j') if mods.contains(KeyModifiers::CONTROL) => etat.saut_de_ligne(),
        KeyCode::Enter if !mods.is_empty() => etat.saut_de_ligne(),
        KeyCode::Char(c) if !mods.contains(KeyModifiers::CONTROL) => etat.taper(c),
        KeyCode::Backspace => etat.effacer(),
        KeyCode::Tab => completer(salon, etat),
        KeyCode::PageUp => {
            // Déjà en haut du fil : on relit l'historique d'avant.
            if etat.au_sommet && etat.plus_ancien && remonter(salon, etat, LOT) == 0 {
                etat.plus_ancien = false;
            }
            etat.defiler_haut(PAGE)
        }
        KeyCode::PageDown => etat.defiler_bas(PAGE),
        KeyCode::Enter => {
            let ligne = etat.valider();
            // Réponse à une confirmation : seule la réponse exacte confirme,
            // toute autre ligne annule.
            match etat.confirmer.take() {
                Some(Confirmation::Effacement) if ligne == CONFIRMATION => {
                    etat.effacer = true;
                    etat.quitter = true;
                }
                Some(Confirmation::Effacement) => etat.systeme(&heure_locale(), "wipe cancelled"),
                Some(Confirmation::Action(d)) if ligne.trim().eq_ignore_ascii_case("yes") => detruire(salon, etat, &d),
                Some(Confirmation::Action(_)) => etat.systeme(&heure_locale(), "cancelled"),
                None => match commande::analyser(&ligne) {
                    Ok(c) => executer(terminal, salon, etat, c)?,
                    Err(e) => etat.alerte(&heure_locale(), sanitize_terminal(&e)),
                },
            }
        }
        _ => {}
    }
    Ok(())
}

/// Tab : complète la saisie (commande, contact après `/m`, groupe après `/j`,
/// membre du groupe courant après `/retirer`...). La complétion prolonge
/// toujours la saisie : on tape la suite, caractère par caractère, ce qui
/// respecte la longueur maximale.
fn completer(salon: &Salon, etat: &mut Etat) {
    let contacts: Vec<String> = salon.client.contacts().map(|(c, _)| c.into_iter().map(|(n, _)| n).collect()).unwrap_or_default();
    let moi = &salon.client.public().core;
    let (groupes, membres) = match salon.client.groups() {
        Ok((g, _)) => {
            let courant = match &etat.cible {
                Cible::Groupe { id, .. } => g.iter().find(|g| hex::encode(g.roster.id) == *id),
                _ => None,
            };
            let membres = courant.map(|g| g.roster.members.iter().map(|m| m.nick.clone()).collect()).unwrap_or_default();
            (g.iter().filter(|g| g.is_member(moi)).map(|g| sanitize_terminal(&g.roster.name)).collect(), membres)
        }
        Err(_) => (Vec::new(), Vec::new()),
    };
    let noms = commande::Noms { contacts, groupes, membres };
    if let Some(suite) = commande::completer(&etat.saisie, &noms)
        && let Some(ajout) = suite.strip_prefix(etat.saisie.as_str())
    {
        for c in ajout.chars() {
            etat.taper(c);
        }
    }
}

/// Exécute une commande. Une erreur d'envoi ou de relève devient une alerte
/// dans le fil : seule une erreur du terminal fait quitter le salon.
fn executer<B: Ecran>(terminal: &mut Terminal<B>, salon: &Salon, etat: &mut Etat, c: Commande) -> Result<()> {
    let h = heure_locale();
    match c {
        Commande::Rien => {}
        Commande::Texte(t) => envoyer(salon, etat, Content::Text(t)),
        Commande::Rejoindre(q) => match salon.client.group(&q) {
            Ok(g) if !g.is_member(&salon.client.public().core) => {
                etat.alerte(&h, format!("you are no longer a member of #{}", sanitize_terminal(&g.roster.name)))
            }
            Ok(g) => {
                etat.cible = Cible::Groupe { id: hex::encode(g.roster.id), nom: sanitize_terminal(&g.roster.name) };
                etat.systeme(&h, format!("you are now writing in {}", etat.cible.etiquette()));
            }
            Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
        },
        Commande::Prive { contact, texte } => {
            let contact = sanitize_terminal(&contact);
            match salon.client.contacts() {
                Ok((c, _)) if c.iter().any(|(n, _)| *n == contact) => {
                    etat.cible = Cible::Contact(contact);
                    etat.systeme(&h, format!("you are now writing to {}", etat.cible.etiquette()));
                    if let Some(t) = texte {
                        envoyer(salon, etat, Content::Text(t));
                    }
                }
                Ok(_) => etat.alerte(&h, format!("unknown contact \"{contact}\" (tavern-cli contact list)")),
                Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
            }
        }
        Commande::Repondre(texte) => match etat.dernier_prive.clone() {
            Some(contact) => return executer(terminal, salon, etat, Commande::Prive { contact, texte }),
            None => etat.alerte(&h, "nobody has written to you privately yet"),
        },
        Commande::Qui => qui(salon, etat),
        Commande::Fichier(p) => envoyer(salon, etat, Content::File(p)),
        Commande::Relever => relever(terminal, salon, etat, true)?,
        Commande::Couleur(c) => {
            let h = heure_locale();
            let cible = match &etat.cible {
                Cible::Aucune => None,
                Cible::Groupe { id, .. } => hex::decode(id).ok().and_then(|v| v.try_into().ok()).map(couleur::Cible::Groupe),
                Cible::Contact(n) => Some(couleur::Cible::Contact(n.clone())),
            };
            match cible.map(|cible| salon.client.regler_couleur(&cible, c.as_deref())) {
                None => etat.alerte(&h, "no target: /j <group> or /msg <contact> first"),
                Some(Ok(m)) => {
                    etat.systeme(&h, m);
                    etat.couleurs = salon.client.couleurs();
                }
                Some(Err(e)) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
            }
        }
        Commande::Couverture(n) => {
            let h = heure_locale();
            match salon.client.regler_couverture(salon.reseau, n.as_deref()) {
                Ok(m) => etat.systeme(&h, m),
                Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
            }
        }
        Commande::Ponts(args) => {
            let h = heure_locale();
            match salon.client.regler_ponts(salon.reseau, &args) {
                Ok(m) => m.lines().for_each(|l| etat.systeme(&h, l.to_string())),
                Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
            }
        }
        Commande::Aide => {
            let touches = [
                "Ctrl+J                 new line (a paste keeps its lines)",
                "Esc, Ctrl+C            quit",
                "PageUp / PageDown     scroll the thread",
            ];
            for l in AIDE.iter().chain(&touches) {
                etat.systeme(&h, *l);
            }
        }
        Commande::Quitter => etat.quitter = true,
        Commande::Fichiers => match salon.client.recus() {
            Ok((liste, erreurs)) => {
                for e in erreurs {
                    etat.alerte(&h, sanitize_terminal(&e));
                }
                if liste.is_empty() {
                    etat.systeme(&h, "no file received");
                }
                for (i, r) in liste.iter().enumerate() {
                    etat.systeme(&h, format!("{:>3}. {}", i + 1, r.decrire()));
                }
                if !liste.is_empty() {
                    etat.systeme(&h, "/save <n> <path> to take a PLAINTEXT copy out");
                }
            }
            Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
        },
        Commande::Enregistrer { numero, chemin } => {
            let r = salon.client.recus().and_then(|(liste, _)| {
                let recu = numero.checked_sub(1).and_then(|i| liste.get(i)).ok_or_else(|| anyhow::anyhow!("no file #{numero} (/files)"))?;
                salon.client.enregistrer_recu(&recu.id, &chemin)
            });
            match r {
                Ok(dest) => {
                    etat.systeme(&h, sanitize_terminal(&format!("saved IN PLAINTEXT: {}", dest.display())));
                    etat.systeme(&h, "this copy is no longer protected by tavern (nor touched by /wipe)");
                }
                Err(e) => etat.alerte(&h, sanitize_terminal(&format!("cannot save: {e:#}"))),
            }
        }
        Commande::Effacer => {
            etat.confirmer = Some(Confirmation::Effacement);
            etat.alerte(&h, "EMERGENCY WIPE: identity, contacts, sessions, groups and received files will be destroyed.");
            etat.alerte(&h, format!("Type {CONFIRMATION} then Enter to confirm; any other line cancels."));
        }
        Commande::Ajouter { contact, surnom } => match groupe_courant(etat) {
            None => etat.alerte(&h, "choose a group first: /j <group>"),
            Some((groupe, nom)) => match salon.client.add_member(&groupe, &contact, surnom.as_deref(), salon.transport) {
                Ok((r, n)) => {
                    let qui = sanitize_terminal(surnom.as_deref().unwrap_or(&contact));
                    etat.systeme(&h, format!("{qui} added to #{nom} (epoch {}), list queued for {n} member(s)", r.epoch));
                    autoriser(salon);
                }
                Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
            },
        },
        Commande::Retirer(membre) => match groupe_courant(etat) {
            None => etat.alerte(&h, "choose a group first: /j <group>"),
            Some((groupe, nom)) => demander(salon, etat, Destruction::Membre { groupe, nom, membre }),
        },
        Commande::Partir => match groupe_courant(etat) {
            None => etat.alerte(&h, "choose a group first: /j <group>"),
            Some((groupe, nom)) => demander(salon, etat, Destruction::Partir { groupe, nom }),
        },
        Commande::Supprimer(contact) => demander(salon, etat, Destruction::Contact(contact)),
        Commande::Repartir => demander(salon, etat, Destruction::Sessions),
        Commande::Inviter(nom) => inviter(salon, etat, nom, None),
        Commande::Accepter { contact, code } => match tavern::invitation::Code::lire(&code) {
            Ok(code) => inviter(salon, etat, contact, Some(code)),
            Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
        },
        Commande::Oublier => match fil_de(etat, &etat.cible) {
            Some(fil) => {
                let nom = etat.cible.etiquette();
                demander(salon, etat, Destruction::Oublier { fil, nom })
            }
            None if etat.cible == Cible::Aucune => etat.alerte(&h, "no target: /j <group> or /msg <contact> first"),
            None => etat.alerte(&h, "this conversation is not kept (not a contact)"),
        },
        Commande::Historique(None) => etat.systeme(&h, salon.client.conservation().decrire()),
        Commande::Historique(Some(d)) => match Conservation::depuis_nom(&d) {
            Some(c) if salon.client.conservation().raccourcie_par(c) => demander(salon, etat, Destruction::Conserver(c)),
            _ => match salon.client.regler_historique(Some(&d)) {
                Ok(m) => etat.systeme(&h, m),
                Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
            },
        },
    }
    Ok(())
}

/// `/invite` (sans code) ou `/accept` (avec) : lance l'invitation par code
/// sur le moteur réseau. Une nouvelle invitation remplace celle en cours.
fn inviter(salon: &Salon, etat: &mut Etat, nom: String, code: Option<tavern::invitation::Code>) {
    let h = heure_locale();
    let Some(r) = salon.reseau else {
        return etat.alerte(&h, "not connected to Tor");
    };
    if let Err(e) = salon.client.verifier_nouveau_contact(&nom) {
        return etat.alerte(&h, sanitize_terminal(&format!("{e:#}")));
    }
    if etat.invitation.take().is_some() {
        etat.systeme(&h, "previous invitation cancelled");
    }
    let moi = salon.client.public().clone();
    let qui = sanitize_terminal(&nom);
    let invitation = match code {
        None => {
            etat.systeme(&h, format!("invitation for {qui}: the code comes once connected to Tor"));
            r.inviter(moi)
        }
        Some(c) => {
            etat.systeme(&h, format!("accepting the invitation; {qui} must keep their code shown"));
            r.accepter(c, moi)
        }
    };
    etat.invitation = Some(etat::InvitationEnCours { nom, invitation, etape: String::new(), code_affiche: false, prete_affichee: false });
}

/// Suit l'invitation en cours : annonce le code, la publication, chaque
/// étape, puis enregistre le contact obtenu.
fn suivre_invitation(salon: &Salon, etat: &mut Etat) {
    let Some(mut en_cours) = etat.invitation.take() else { return };
    let s = en_cours.invitation.suivi();
    let h = heure_locale();
    let qui = sanitize_terminal(&en_cours.nom);
    if let Some((code, expire)) = s.code.as_ref().filter(|_| !en_cours.code_affiche) {
        en_cours.code_affiche = true;
        etat.alerte(&h, format!("invitation code for {qui}: {code}  (valid until {}, one use)", tavern::client::heure_locale_de(*expire)));
        etat.systeme(&h, format!("give it to {qui}; they enter it with /accept <name> {code}, or \"Accept a code\" (+ contact) in the window"));
    }
    if s.prete && !en_cours.prete_affichee {
        en_cours.prete_affichee = true;
        etat.systeme(&h, format!("invitation ready: {qui} can enter the code now"));
    } else if s.etape != en_cours.etape && !s.prete && s.fin.is_none() {
        etat.systeme(&h, sanitize_terminal(&s.etape));
    }
    en_cours.etape = s.etape.clone();
    match s.fin {
        None => etat.invitation = Some(en_cours),
        Some(Err(e)) => etat.alerte(&h, sanitize_terminal(&format!("invitation failed: {e}"))),
        Some(Ok(eux)) => match salon.client.add_contact(&en_cours.nom, &eux.export()) {
            Ok(_) => {
                etat.systeme(&h, format!("{qui} added as a contact; fingerprint: {}", eux.fingerprint()));
                etat.systeme(&h, format!("compare it out loud with {qui}; /msg {qui} to write to them"));
                connaitre_contacts(salon, etat);
                autoriser(salon);
            }
            Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{qui} could not be saved: {e:#}"))),
        },
    }
}

/// Groupe courant : identifiant (hexadécimal) et nom affiché.
fn groupe_courant(etat: &Etat) -> Option<(String, String)> {
    match &etat.cible {
        Cible::Groupe { id, nom } => Some((id.clone(), nom.clone())),
        _ => None,
    }
}

/// Redonne nos correspondants au moteur réseau tout de suite (sinon à la
/// relève suivante) : un retiré perd aussitôt l'accès à notre service.
fn autoriser(salon: &Salon) {
    if let Some(r) = salon.reseau {
        r.fixer_destinataires(salon.client.destinataires());
    }
}

/// Demande confirmation d'une action destructrice, si elle est possible.
fn demander(salon: &Salon, etat: &mut Etat, d: Destruction) {
    let h = heure_locale();
    match salon.client.verifier(&d) {
        Ok(()) => {
            etat.alerte(&h, d.question());
            etat.alerte(&h, "Type yes then Enter to confirm; any other line cancels.");
            etat.confirmer = Some(Confirmation::Action(d));
        }
        Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
    }
}

/// Exécute une action destructrice confirmée. La cible qui disparaît
/// (contact supprimé, groupe quitté) n'est plus la cible courante.
fn detruire(salon: &Salon, etat: &mut Etat, d: &Destruction) {
    let h = heure_locale();
    match salon.client.detruire(d, salon.transport, salon.files) {
        Ok(m) => {
            // Historique détruit : ses lignes quittent aussi le fil.
            match d {
                Destruction::Oublier { fil, .. } => etat.oublier(fil),
                Destruction::Contact(n) => {
                    if let Some(fil) = etat.fils.remove(n) {
                        etat.oublier(&fil);
                    }
                }
                _ => {}
            }
            etat.systeme(&h, m);
            let disparue = match (d, &etat.cible) {
                (Destruction::Contact(n), Cible::Contact(c)) => n == c,
                (Destruction::Partir { groupe, .. }, Cible::Groupe { id, .. }) => groupe == id,
                _ => false,
            };
            if disparue {
                etat.cible = Cible::Aucune;
            }
            autoriser(salon);
        }
        Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
    }
}

/// Envoie à la cible courante ; le message envoyé s'affiche dans le fil.
fn envoyer(salon: &Salon, etat: &mut Etat, contenu: Content) {
    let h = heure_locale();
    let to = match &etat.cible {
        Cible::Aucune => return etat.alerte(&h, "no target: /j <group> or /msg <contact> first"),
        Cible::Groupe { id, .. } => Target::Group(id),
        Cible::Contact(nom) => Target::Contact(nom),
    };
    // Ce qu'on affichera si l'envoi réussit.
    let affiche = match &contenu {
        Content::Text(t) => sanitize_terminal(t),
        Content::File(p) => {
            let nom = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let genre = if p.is_dir() { "folder" } else { "file" };
            format!("{genre} sent: {}", sanitize_terminal(&nom))
        }
    };
    let origine = fil_de(etat, &etat.cible);
    match salon.client.send(to, contenu, salon.transport) {
        Ok(envoi) => {
            let provenance = etat.cible.etiquette();
            let genre = Genre::Message { provenance, auteur: "me".to_string(), texte: affiche };
            let livraison = salon.reseau.is_some().then(|| tavern::statut::Livraison::new(envoi.objets));
            etat.ajouter_envoi(&h, genre, livraison, origine);
            if let Some(a) = envoi.avertissement {
                etat.alerte(&h, a);
            }
        }
        Err(e) => etat.alerte(&h, sanitize_terminal(&format!("cannot send: {e:#}"))),
    }
}

/// `/qui` : membres du groupe courant, ou empreinte du contact courant.
fn qui(salon: &Salon, etat: &mut Etat) {
    let h = heure_locale();
    match etat.cible.clone() {
        Cible::Aucune => etat.alerte(&h, "no target: /j <group> or /msg <contact> first"),
        Cible::Groupe { id, nom } => match salon.client.group(&id) {
            Ok(g) => {
                let r = &g.roster;
                etat.systeme(&h, format!("#{nom}: {} member(s), epoch {}", r.members.len(), r.epoch));
                let moi = &salon.client.public().core;
                for m in &r.members {
                    let mut role = String::new();
                    if r.is_owner(&m.bundle.core) {
                        role.push_str(" (owner)");
                    }
                    if m.bundle.core == *moi {
                        role.push_str(" (you)");
                    }
                    etat.systeme(&h, format!("  {:<20} {}{role}", sanitize_terminal(&m.nick), m.bundle.fingerprint()));
                }
            }
            Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
        },
        Cible::Contact(nom) => match salon.client.contacts() {
            Ok((c, _)) => match c.iter().find(|(n, _)| *n == nom) {
                Some((_, p)) => etat.systeme(&h, format!("@{nom}: fingerprint {}", p.fingerprint())),
                None => etat.alerte(&h, format!("contact \"{nom}\" not found")),
            },
            Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
        },
    }
}

/// Note l'état du réseau (pastille) et lit les messages arrivés. Chaque
/// événement est ajouté au fil puis l'écran est redessiné **avant** que le
/// client ne consomme le message : si le dessin échoue, le rappel renvoie
/// l'erreur et le message sera relu plus tard. Une erreur de lecture devient
/// une alerte.
fn relever<B: Ecran>(terminal: &mut Terminal<B>, salon: &Salon, etat: &mut Etat, manuelle: bool) -> Result<()> {
    // Un contact ajouté entre-temps (par la CLI) : ses messages vont dans l'historique.
    connaitre_contacts(salon, etat);
    if let Some(r) = salon.reseau {
        let h = heure_locale();
        let liaison = tavern::statut::Liaison::from(r.etat());
        let panne = matches!(liaison, tavern::statut::Liaison::Panne(_));
        if let Some(m) = etat.statut.liaison(&h, liaison, r.en_attente()) {
            if panne { etat.alerte(&h, m) } else { etat.systeme(&h, m) }
        }
        for (ed, majeure) in etat.statut.nouveaux_incompatibles(r.incompatibles()) {
            etat.alerte(&h, salon.client.avis_incompatible(&ed, majeure));
        }
        // Nouveaux contacts ou membres : destinataires de la couverture.
        r.fixer_destinataires(salon.client.destinataires());
        // Accusés de livraison : ce qui a quitté la file d'envoi est livré.
        if etat.livraisons_en_cours() {
            etat.actualiser_livraisons(&r.noms_en_attente());
        }
    }
    // Dans son fil : ses événements sont recueillis par la boucle.
    if let Some(r) = salon.releveur {
        etat.releve_manuelle |= manuelle;
        r.demander();
        return Ok(());
    }
    // Ce qui est lu quitte la file d'arrivée.
    let opts = ReceiveOptions { delete: true };
    let r = salon.client.receive(salon.transport, &opts, |e| {
        etat.appliquer(&heure_locale(), e);
        terminal.draw(|f| rendu::dessiner(f, etat))?;
        Ok(())
    });
    fin_releve(etat, r, manuelle);
    Ok(())
}

/// Ajoute au fil ce que le fil de relève a renvoyé depuis le dernier tour.
/// L'événement était déjà confié au salon quand son message a été consommé.
fn recueillir(salon: &Salon, etat: &mut Etat) {
    let Some(r) = salon.releveur else { return };
    for retour in r.recevoir() {
        match retour {
            Retour::Evenement(e) => etat.appliquer(&heure_locale(), e),
            Retour::Fin(bilan) => {
                let manuelle = std::mem::take(&mut etat.releve_manuelle);
                fin_releve(etat, bilan, manuelle);
            }
        }
    }
}

/// Note le résultat d'une relève (bilan détaillé si elle était demandée).
fn fin_releve(etat: &mut Etat, r: Result<Summary>, manuelle: bool) {
    let h = heure_locale();
    match r {
        Ok(bilan) => {
            etat.resultat_releve(&h, None, manuelle);
            if manuelle {
                etat.systeme(&h, format!("fetch: {} new, {} for other recipients", bilan.new, bilan.others));
                if bilan.pending > 0 {
                    etat.systeme(&h, format!("{} message(s) pending (list or attachment not arrived yet)", bilan.pending));
                }
            }
        }
        Err(e) => etat.resultat_releve(&h, Some(sanitize_terminal(&format!("cannot fetch: {e:#}"))), manuelle),
    }
}


#[cfg(test)]
mod tests {
    //! Deux salons complets (Alice et Bob) sur un écran simulé : on tape au
    //! clavier, on relève, on lit ce qui est dessiné. Seule l'attente des
    //! touches (`boucle`) n'est pas couverte.
    use super::*;
        use std::path::PathBuf;
    use ratatui::backend::TestBackend;
    use std::fs;

    const PASS: &[u8] = b"phrase de test assez longue";

    /// Dossier temporaire effacé à la fin du test.
    struct Dossier(PathBuf);

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn dossier() -> Dossier {
        let mut r = [0u8; 8];
        tavern::crypto::alea(&mut r);
        Dossier(std::env::temp_dir().join(format!("tavern-salon-{}", hex::encode(r))))
    }

    fn ecran() -> Terminal<TestBackend> {
        Terminal::new(TestBackend::new(120, 40)).unwrap()
    }

    /// Tape une ligne puis Entrée.
    fn taper(t: &mut Terminal<TestBackend>, s: &Salon, e: &mut Etat, ligne: &str) {
        for c in ligne.chars() {
            touche(t, s, e, KeyCode::Char(c), KeyModifiers::NONE).unwrap();
        }
        touche(t, s, e, KeyCode::Enter, KeyModifiers::NONE).unwrap();
    }

    /// Ce qui est à l'écran, ligne par ligne.
    fn ecran_texte(t: &mut Terminal<TestBackend>, e: &mut Etat) -> String {
        t.draw(|f| rendu::dessiner(f, e)).unwrap();
        let buf = t.backend().buffer();
        let largeur = usize::from(buf.area.width);
        let cases: Vec<&str> = buf.content().iter().map(|c| c.symbol()).collect();
        cases.chunks(largeur).map(|l| l.concat().trim_end().to_string()).collect::<Vec<_>>().join("\n")
    }

    /// Un dossier partagé par les deux salons : chacun y dépose et y lit
    /// (le réseau Tor n'est pas lancé dans les tests).
    struct Partage(PathBuf);

    impl Transport for Partage {
        fn deposer(&self, _dest: &tavern::identity::PublicBundle, nom: &str, octets: &[u8]) -> Result<()> {
            fs::create_dir_all(&self.0)?;
            Ok(fs::write(self.0.join(nom), octets)?)
        }
        fn arrivees(&self) -> Result<Vec<String>> {
            let mut v: Vec<String> = match fs::read_dir(&self.0) {
                Ok(e) => e.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect(),
                Err(_) => Vec::new(),
            };
            v.sort();
            Ok(v)
        }
        fn lire(&self, nom: &str) -> Result<Option<Vec<u8>>> {
            Ok(fs::read(self.0.join(nom)).ok())
        }
        fn retirer(&self, nom: &str) {
            let _ = fs::remove_file(self.0.join(nom));
        }
    }

    #[test]
    fn deux_salons_conversation_groupe_et_fichier() {
        let d = dossier();
        let (da, db) = (d.0.join("alice"), d.0.join("bob"));
        let partage = Partage(d.0.join("partage"));
        let (alice, bob) = (Client::init(&da, PASS).unwrap(), Client::init(&db, PASS).unwrap());
        alice.add_contact("bob", &bob.public().export()).unwrap();
        bob.add_contact("alice", &alice.public().export()).unwrap();
        let sa = Salon { client: &alice, transport: &partage, files: None, reseau: None, releveur: None };
        let sb = Salon { client: &bob, transport: &partage, files: None, reseau: None, releveur: None };
        let (mut ta, mut tb) = (ecran(), ecran());

        let mut ea = ouvrir(&mut ta, &sa).unwrap();
        assert!(ecran_texte(&mut ta, &mut ea).contains("welcome"));

        // Sans cible, rien ne part.
        taper(&mut ta, &sa, &mut ea, "bonjour ?");
        assert!(ecran_texte(&mut ta, &mut ea).contains("!! no target"));
        // /r sans message privé reçu : rien ne part.
        taper(&mut ta, &sa, &mut ea, "/r ohé");
        assert!(ecran_texte(&mut ta, &mut ea).contains("nobody has written to you privately yet"));

        // Message direct : Alice écrit, Bob le voit dès l'ouverture.
        taper(&mut ta, &sa, &mut ea, "/msg bob salut");
        let a = ecran_texte(&mut ta, &mut ea);
        assert!(a.contains("tavern · @bob"), "{a}");
        assert!(a.contains("@bob <me> salut"), "{a}");
        assert!(a.contains("[@bob] >"), "{a}");
        let mut eb = ouvrir(&mut tb, &sb).unwrap();
        let b = ecran_texte(&mut tb, &mut eb);
        assert!(b.contains("@alice <alice> salut"), "{b}");
        assert!(b.contains("1 new"), "{b}");

        // Réponse avec /r, relevée par Alice avec /relever.
        taper(&mut tb, &sb, &mut eb, "/r coucou");
        assert!(ecran_texte(&mut tb, &mut eb).contains("@alice <me> coucou"));
        assert!(!ecran_texte(&mut tb, &mut eb).contains(" new"), "le compteur repart de zéro");
        taper(&mut ta, &sa, &mut ea, "/fetch");
        let a = ecran_texte(&mut ta, &mut ea);
        assert!(a.contains("@bob <bob> coucou"), "{a}");
        assert!(a.contains("fetch: 1 new"), "{a}");

        // Groupe : créé par Alice, Bob reçoit l'invitation et y écrit.
        alice.create_group("cave", "alice", &["bob".into()], &partage).unwrap();
        taper(&mut tb, &sb, &mut eb, "/fetch");
        assert!(ecran_texte(&mut tb, &mut eb).contains("alice invites you to #cave"));
        taper(&mut tb, &sb, &mut eb, "/j cave");
        taper(&mut tb, &sb, &mut eb, "santé !");
        assert!(ecran_texte(&mut tb, &mut eb).contains("#cave <me> santé !"));
        taper(&mut ta, &sa, &mut ea, "/j cave");
        taper(&mut ta, &sa, &mut ea, "/fetch");
        assert!(ecran_texte(&mut ta, &mut ea).contains("#cave <bob> santé !"));
        // Un message de groupe ne change pas la cible de /r.
        assert_eq!(ea.dernier_prive.as_deref(), Some("bob"));

        // Tab complète la commande, puis le contact et le groupe.
        for (saisi, attendu) in [("/msg b", "/msg bob "), ("/j c", "/j cave "), ("/fe", "/fetch ")] {
            for c in saisi.chars() {
                touche(&mut ta, &sa, &mut ea, KeyCode::Char(c), KeyModifiers::NONE).unwrap();
            }
            touche(&mut ta, &sa, &mut ea, KeyCode::Tab, KeyModifiers::NONE).unwrap();
            assert_eq!(ea.saisie, attendu);
            ea.valider();
        }

        // /qui : les membres et le propriétaire.
        taper(&mut ta, &sa, &mut ea, "/who");
        let a = ecran_texte(&mut ta, &mut ea);
        assert!(a.contains("#cave: 2 member(s), epoch 1"), "{a}");
        assert!(a.contains("(owner) (you)"), "{a}");

        // Fichier envoyé par Bob au groupe, enregistré chez Alice.
        let f = d.0.join("menu.txt");
        fs::write(&f, b"soupe").unwrap();
        taper(&mut tb, &sb, &mut eb, &format!("/file {}", f.display()));
        assert!(ecran_texte(&mut tb, &mut eb).contains("file sent: menu.txt"));
        taper(&mut ta, &sa, &mut ea, "/fetch");
        assert!(ecran_texte(&mut ta, &mut ea).contains("#cave <bob> file menu.txt received (encrypted)"));
        // Rien en clair dans recus/ : on le liste, puis on l'enregistre.
        assert!(fs::read_dir(da.join("recus")).unwrap().all(|e| e.unwrap().path().extension().unwrap() == "tvr"));
        taper(&mut ta, &sa, &mut ea, "/files");
        assert!(ecran_texte(&mut ta, &mut ea).contains("1. menu.txt · 5 B · from bob (#cave)"));
        let dest = d.0.join("sortie");
        fs::create_dir(&dest).unwrap();
        taper(&mut ta, &sa, &mut ea, &format!("/save 1 {}", dest.display()));
        assert!(ecran_texte(&mut ta, &mut ea).contains("saved IN PLAINTEXT"));
        assert_eq!(fs::read(dest.join("menu.txt")).unwrap(), b"soupe");
        taper(&mut ta, &sa, &mut ea, &format!("/save 2 {}", dest.display()));
        assert!(ecran_texte(&mut ta, &mut ea).contains("no file #2"));

        // Erreurs : elles s'affichent sans faire quitter le salon.
        taper(&mut ta, &sa, &mut ea, "/zut");
        taper(&mut ta, &sa, &mut ea, "/j inconnu");
        taper(&mut ta, &sa, &mut ea, "/msg personne");
        let a = ecran_texte(&mut ta, &mut ea);
        assert!(a.contains("unknown command: /zut"), "{a}");
        assert!(a.contains("group \"inconnu\" not found"), "{a}");
        assert!(a.contains("unknown contact \"personne\""), "{a}");
        assert!(!ea.quitter);

        // /effacer : toute autre ligne que le mot exact annule (et n'est pas envoyée).
        taper(&mut ta, &sa, &mut ea, "/wipe");
        assert!(ecran_texte(&mut ta, &mut ea).contains("Type WIPE then Enter"));
        taper(&mut ta, &sa, &mut ea, "wipe");
        assert!(ecran_texte(&mut ta, &mut ea).contains("wipe cancelled"));
        assert!(!ea.effacer && !ea.quitter && ea.confirmer.is_none());
        taper(&mut ta, &sa, &mut ea, "/wipe");
        taper(&mut ta, &sa, &mut ea, "WIPE");
        assert!(ea.effacer && ea.quitter, "confirmé : le salon se ferme pour effacer");
        ea.effacer = false;
        ea.quitter = false;

        // Échap quitte.
        touche(&mut ta, &sa, &mut ea, KeyCode::Esc, KeyModifiers::NONE).unwrap();
        assert!(ea.quitter);
    }

    /// Membres et contacts gérés depuis le salon : une action destructrice
    /// n'est demandée que si elle est possible, attend « oui », et toute
    /// autre ligne l'annule.
    #[test]
    fn gestion_des_membres_et_des_contacts() {
        let d = dossier();
        let partage = Partage(d.0.join("partage"));
        let [alice, bob, carole] = ["alice", "bob", "carole"].map(|n| Client::init(&d.0.join(n), PASS).unwrap());
        alice.add_contact("bob", &bob.public().export()).unwrap();
        alice.add_contact("carole", &carole.public().export()).unwrap();
        bob.add_contact("alice", &alice.public().export()).unwrap();
        let sa = Salon { client: &alice, transport: &partage, files: None, reseau: None, releveur: None };
        let sb = Salon { client: &bob, transport: &partage, files: None, reseau: None, releveur: None };
        let (mut ta, mut tb) = (ecran(), ecran());
        let mut ea = ouvrir(&mut ta, &sa).unwrap();
        alice.create_group("cave", "alice", &["bob".into()], &partage).unwrap();
        let membres = |c: &Client| c.group("cave").unwrap().roster.members.len();

        // Hors d'un groupe, rien à ajouter ni à retirer.
        taper(&mut ta, &sa, &mut ea, "/remove bob");
        assert!(ecran_texte(&mut ta, &mut ea).contains("choose a group first"));
        // Pas de couleur sans conversation ; puis celle du groupe, vue tout de suite.
        taper(&mut ta, &sa, &mut ea, "/color red");
        assert!(ecran_texte(&mut ta, &mut ea).contains("!! no target"));
        taper(&mut ta, &sa, &mut ea, "/j cave");
        taper(&mut ta, &sa, &mut ea, "/color purple");
        assert!(ecran_texte(&mut ta, &mut ea).contains("#cave is now purple"));
        let id = alice.group("cave").unwrap().roster.id;
        assert_eq!(ea.couleurs.groupe(&id).nom, "purple");
        taper(&mut ta, &sa, &mut ea, "/color mauve");
        assert!(ecran_texte(&mut ta, &mut ea).contains("unknown color: mauve"));
        taper(&mut ta, &sa, &mut ea, "/add carole Caro");
        assert!(ecran_texte(&mut ta, &mut ea).contains("Caro added to #cave (epoch 2)"));
        assert_eq!(membres(&alice), 3);
        // Tab complète le membre du groupe courant.
        for c in "/remove C".chars() {
            touche(&mut ta, &sa, &mut ea, KeyCode::Char(c), KeyModifiers::NONE).unwrap();
        }
        touche(&mut ta, &sa, &mut ea, KeyCode::Tab, KeyModifiers::NONE).unwrap();
        assert_eq!(ea.saisie, "/remove Caro ");
        ea.valider();

        // Retrait : annulé par toute autre ligne, fait avec « oui ».
        taper(&mut ta, &sa, &mut ea, "/remove Caro");
        let a = ecran_texte(&mut ta, &mut ea);
        assert!(a.contains("Remove \"Caro\" from #cave?") && a.contains("Type yes"), "{a}");
        taper(&mut ta, &sa, &mut ea, "yes !");
        assert!(ecran_texte(&mut ta, &mut ea).contains("-- cancelled"));
        assert_eq!(membres(&alice), 3);
        taper(&mut ta, &sa, &mut ea, "/remove Caro");
        taper(&mut ta, &sa, &mut ea, "YES");
        assert!(ecran_texte(&mut ta, &mut ea).contains("Caro removed from #cave (epoch 3)"));
        assert_eq!(membres(&alice), 2);

        // Impossible : refusé tout de suite, sans question.
        taper(&mut ta, &sa, &mut ea, "/remove personne");
        assert!(ecran_texte(&mut ta, &mut ea).contains("no member \"personne\" in #cave"));
        taper(&mut ta, &sa, &mut ea, "/leave");
        assert!(ecran_texte(&mut ta, &mut ea).contains("you own #cave"));
        taper(&mut ta, &sa, &mut ea, "/delete personne");
        assert!(ecran_texte(&mut ta, &mut ea).contains("contact \"personne\" not found"));
        assert!(ea.confirmer.is_none());

        // Premier contact : Bob écarte la liste et relance Alice, qui la renvoie.
        for c in [&bob, &alice] {
            c.receive(&partage, &ReceiveOptions::default(), |_| Ok(())).unwrap();
        }
        // Bob quitte le groupe, puis supprime Alice : la cible disparaît avec eux.
        let mut eb = ouvrir(&mut tb, &sb).unwrap();
        taper(&mut tb, &sb, &mut eb, "/j cave");
        taper(&mut tb, &sb, &mut eb, "/leave");
        assert!(ecran_texte(&mut tb, &mut eb).contains("Leave #cave?"));
        taper(&mut tb, &sb, &mut eb, "yes");
        assert!(ecran_texte(&mut tb, &mut eb).contains("you left #cave"));
        assert_eq!(eb.cible, Cible::Aucune);
        taper(&mut tb, &sb, &mut eb, "/j cave");
        let b = ecran_texte(&mut tb, &mut eb);
        assert!(b.contains("group \"cave\" not found"), "{b}");
        taper(&mut tb, &sb, &mut eb, "/msg alice");
        taper(&mut tb, &sb, &mut eb, "/delete alice");
        assert!(ecran_texte(&mut tb, &mut eb).contains("Delete contact \"alice\"?"));
        taper(&mut tb, &sb, &mut eb, "yes");
        assert!(ecran_texte(&mut tb, &mut eb).contains("contact \"alice\" deleted"));
        assert_eq!(eb.cible, Cible::Aucune);
        assert!(bob.contacts().unwrap().0.is_empty());
    }

    /// L'historique est relu à l'ouverture, se remonte par lots, s'oublie
    /// par conversation ; raccourcir sa durée demande confirmation.
    #[test]
    fn historique_relu_remonte_et_oublie() {
        let d = dossier();
        let partage = Partage(d.0.join("partage"));
        let [alice, bob] = ["alice", "bob"].map(|n| Client::init(&d.0.join(n), PASS).unwrap());
        alice.add_contact("bob", &bob.public().export()).unwrap();
        bob.add_contact("alice", &alice.public().export()).unwrap();
        for t in ["un", "deux", "trois", "quatre", "cinq"] {
            alice.send(Target::Contact("bob"), Content::Text(t.into()), &partage).unwrap();
            // Une relève par message : l'ordre d'arrivée est celui de l'envoi.
            bob.receive(&partage, &ReceiveOptions::default(), |_| Ok(())).unwrap();
        }
        let sb = Salon { client: &bob, transport: &partage, files: None, reseau: None, releveur: None };
        let chez_bob = bob.fil_contact("alice").unwrap();
        let textes = |e: &Etat| -> Vec<String> {
            e.fil
                .iter()
                .filter_map(|l| match &l.genre {
                    Genre::Message { texte, .. } => Some(texte.clone()),
                    _ => None,
                })
                .collect()
        };

        // À l'ouverture : tout l'historique, sous le logo.
        let mut tb = ecran();
        let mut eb = ouvrir(&mut tb, &sb).unwrap();
        assert_eq!(textes(&eb), ["un", "deux", "trois", "quatre", "cinq"]);
        assert_eq!((eb.saut(&chez_bob), eb.plus_ancien), (5, false));
        let b = ecran_texte(&mut tb, &mut eb);
        assert!(b.contains("@alice <alice> cinq") && b.contains("history: 5 line(s) reloaded"), "{b}");

        // Par lots : chaque lot vient au-dessus du précédent.
        let mut e = Etat::default();
        connaitre_contacts(&sb, &mut e);
        assert_eq!(remonter(&sb, &mut e, 2), 2);
        assert_eq!((textes(&e), e.plus_ancien), (vec!["quatre".to_string(), "cinq".into()], true));
        remonter(&sb, &mut e, 2);
        assert_eq!(remonter(&sb, &mut e, 2), 1);
        assert_eq!((textes(&e), e.plus_ancien), (["un", "deux", "trois", "quatre", "cinq"].map(String::from).to_vec(), false));
        assert_eq!(remonter(&sb, &mut e, 2), 0);

        // Un message envoyé depuis le salon compte dans la conversation.
        taper(&mut tb, &sb, &mut eb, "/msg alice six");
        assert_eq!(eb.saut(&chez_bob), 6);

        // Raccourcir la durée : confirmation ; l'allonger : sans question.
        taper(&mut tb, &sb, &mut eb, "/history 7d");
        assert!(ecran_texte(&mut tb, &mut eb).contains("Keep history for 7 days only?"));
        taper(&mut tb, &sb, &mut eb, "no");
        assert_eq!(bob.conservation(), Conservation::Illimitee);
        taper(&mut tb, &sb, &mut eb, "/history 30d");
        taper(&mut tb, &sb, &mut eb, "yes");
        assert_eq!(bob.conservation(), Conservation::Jours(30));
        taper(&mut tb, &sb, &mut eb, "/history unlimited");
        assert!(eb.confirmer.is_none());
        assert_eq!(bob.conservation(), Conservation::Illimitee);

        // Oublier : l'historique et les lignes du fil disparaissent.
        taper(&mut tb, &sb, &mut eb, "/forget");
        assert!(ecran_texte(&mut tb, &mut eb).contains("Forget the history with @alice?"));
        taper(&mut tb, &sb, &mut eb, "yes");
        assert!(textes(&eb).is_empty());
        assert!(bob.lire_historique(&chez_bob, 0, 10).unwrap().entrees.is_empty());
        assert!(ecran_texte(&mut tb, &mut eb).contains("history with @alice forgotten"));
    }

    /// Attend la fin de la relève demandée au fil, en recueillant ce qu'il renvoie.
    fn attendre_releve(s: &Salon, e: &mut Etat) {
        let debut = std::time::Instant::now();
        while s.releveur.unwrap().en_cours() {
            assert!(debut.elapsed() < Duration::from_secs(30), "relève trop longue");
            recueillir(s, e);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// La relève dans son fil : demandée à l'ouverture et par /relever, ses
    /// messages et son bilan arrivent dans le fil du salon.
    #[test]
    fn releve_dans_son_fil() {
        let d = dossier();
        let partage = Arc::new(Partage(d.0.join("partage")));
        let alice = Client::init(&d.0.join("alice"), PASS).unwrap();
        let bob = Arc::new(Client::init(&d.0.join("bob"), PASS).unwrap());
        alice.add_contact("bob", &bob.public().export()).unwrap();
        bob.add_contact("alice", &alice.public().export()).unwrap();
        let releveur = Releveur::lancer(bob.clone(), partage.clone()).unwrap();
        let sa = Salon { client: &alice, transport: partage.as_ref(), files: None, reseau: None, releveur: None };
        let sb = Salon { client: &bob, transport: partage.as_ref(), files: None, reseau: None, releveur: Some(&releveur) };
        let (mut ta, mut tb) = (ecran(), ecran());
        let mut ea = ouvrir(&mut ta, &sa).unwrap();
        let mut eb = ouvrir(&mut tb, &sb).unwrap();
        assert!(releveur.en_cours(), "première relève demandée à l'ouverture");
        attendre_releve(&sb, &mut eb);

        taper(&mut ta, &sa, &mut ea, "/msg bob salut par le fil");
        taper(&mut tb, &sb, &mut eb, "/fetch");
        attendre_releve(&sb, &mut eb);
        let b = ecran_texte(&mut tb, &mut eb);
        assert!(b.contains("@alice <alice> salut par le fil"), "{b}");
        assert!(b.contains("fetch: 1 new"), "{b}");
        assert!(!eb.releve_manuelle);
    }

    /// Un texte piégé collé dans le salon (« /effacer ⏎ EFFACER ⏎ ») était
    /// exécuté ligne par ligne : il effaçait tout. Un collage n'exécute plus
    /// rien, qu'il arrive encadré (Linux, macOS) ou touche par touche (Windows).
    #[test]
    fn regression_collage_piege_n_execute_rien() {
        let d = dossier();
        let partage = Partage(d.0.join("partage"));
        let (alice, bob) = (Client::init(&d.0.join("alice"), PASS).unwrap(), Client::init(&d.0.join("bob"), PASS).unwrap());
        alice.add_contact("bob", &bob.public().export()).unwrap();
        let sa = Salon { client: &alice, transport: &partage, files: None, reseau: None, releveur: None };
        let mut t = ecran();
        let mut e = ouvrir(&mut t, &sa).unwrap();
        let piege = "/wipe\nWIPE\n";
        let rien = &mut || Ok(None);
        let entree = || EvenementClavier::Key(KeyCode::Enter.into());

        // Collage encadré, puis Entrée : refusé, rien d'exécuté.
        evenement(&mut t, &sa, &mut e, EvenementClavier::Paste(piege.into()), rien).unwrap();
        assert!(e.confirmer.is_none(), "le collage seul ne valide rien");
        evenement(&mut t, &sa, &mut e, entree(), rien).unwrap();
        assert!(ecran_texte(&mut t, &mut e).contains("a command fits on one line"));
        assert!(!e.effacer && !e.quitter && e.confirmer.is_none());

        // Touche par touche, toutes déjà arrivées (Windows).
        let mut file: std::collections::VecDeque<EvenementClavier> = piege
            .chars()
            .map(|c| EvenementClavier::Key(if c == '\n' { KeyCode::Enter } else { KeyCode::Char(c) }.into()))
            .collect();
        while let Some(ev) = file.pop_front() {
            evenement(&mut t, &sa, &mut e, ev, &mut || Ok(file.pop_front())).unwrap();
        }
        assert!(!e.effacer && !e.quitter && e.confirmer.is_none());
        assert!(e.saisie.is_empty());

        // Un texte collé de plusieurs lignes part d'un seul message.
        taper(&mut t, &sa, &mut e, "/msg bob");
        evenement(&mut t, &sa, &mut e, EvenementClavier::Paste("ligne 1\r\nligne 2\n".into()), rien).unwrap();
        evenement(&mut t, &sa, &mut e, entree(), rien).unwrap();
        let ecrit = ecran_texte(&mut t, &mut e);
        assert!(ecrit.contains("<me> ligne 1\n      ligne 2"), "{ecrit}");
        // Ctrl+J : saut de ligne tapé.
        for c in "a".chars() {
            touche(&mut t, &sa, &mut e, KeyCode::Char(c), KeyModifiers::NONE).unwrap();
        }
        touche(&mut t, &sa, &mut e, KeyCode::Char('j'), KeyModifiers::CONTROL).unwrap();
        touche(&mut t, &sa, &mut e, KeyCode::Char('b'), KeyModifiers::NONE).unwrap();
        assert_eq!(e.saisie, "a\nb");
    }
}
