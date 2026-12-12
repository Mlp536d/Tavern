//! Le salon : interface terminal façon IRC par-dessus [`taverne::client`].
//!
//! Une seule colonne : en-tête, fil des messages, ligne de saisie. Tout passe
//! par [`Client`] : aucune logique crypto ni de stockage ici.
//!
//! Boucle d'événements à un seul fil : on attend une touche au plus jusqu'à
//! la prochaine relève automatique (toutes les 5 secondes), puis on redessine.
//!
//! - `commande` : analyse des lignes saisies (pur) ;
//! - `etat` : fil borné, cible, saisie, défilement (pur) ;
//! - `rendu` : dessin ratatui.

mod commande;
mod etat;
mod rendu;

use anyhow::Result;
use commande::{AIDE, Commande};
use etat::{Cible, Etat, Genre};
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event as Terminal, KeyCode, KeyEventKind, KeyModifiers};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use taverne::client::{self, Client, Content, ReceiveOptions, Target, sanitize_terminal};

/// Délai entre deux relèves automatiques.
const RELEVE: Duration = Duration::from_secs(5);
/// Lignes parcourues par PageHaut / PageBas.
const PAGE: usize = 10;

/// Ce dont le salon a besoin : l'identité ouverte et les dossiers.
pub struct Salon<'a> {
    pub client: &'a Client,
    pub data: &'a Path,
    pub boite: &'a Path,
    pub sortie: Option<PathBuf>,
}

/// Lance le salon. Le terminal est restauré dans tous les cas : les erreurs
/// remontent jusqu'ici avant `restore`, et `ratatui` installe un crochet de
/// panique qui le restaure aussi (le profil release a `panic = "abort"`).
pub fn lancer(salon: Salon) -> Result<()> {
    let r = match ratatui::try_init() {
        Ok(mut terminal) => boucle(&mut terminal, &salon),
        Err(e) => Err(e.into()),
    };
    ratatui::restore();
    r
}

fn boucle(terminal: &mut DefaultTerminal, salon: &Salon) -> Result<()> {
    let mut etat = Etat::default();
    let h = heure();
    etat.systeme(&h, format!("bienvenue ; ton empreinte : {}", salon.client.public().fingerprint()));
    etat.systeme(&h, "/j <groupe> ou /m <contact> pour choisir à qui écrire, /aide pour la liste des commandes");
    // Comme pour l'envoi, une boîte absente est créée (dossier vide).
    if !salon.boite.exists() {
        match std::fs::create_dir_all(salon.boite) {
            Ok(()) => etat.systeme(&h, sanitize_terminal(&format!("boîte créée : {}", salon.boite.display()))),
            Err(e) => etat.alerte(&h, sanitize_terminal(&format!("boîte {} impossible à créer : {e}", salon.boite.display()))),
        }
    }
    relever(terminal, salon, &mut etat, false)?;
    let mut derniere = Instant::now();

    while !etat.quitter {
        terminal.draw(|f| rendu::dessiner(f, &mut etat))?;
        // On attend une touche, au plus jusqu'à la prochaine relève.
        let attente = RELEVE.saturating_sub(derniere.elapsed());
        // Windows signale aussi les relâchements de touche : on les ignore.
        // Un redimensionnement n'a rien à faire : la boucle redessine.
        if event::poll(attente)?
            && let Terminal::Key(k) = event::read()?
            && k.kind == KeyEventKind::Press
        {
            touche(terminal, salon, &mut etat, k.code, k.modifiers)?;
        }
        if derniere.elapsed() >= RELEVE {
            relever(terminal, salon, &mut etat, false)?;
            derniere = Instant::now();
        }
    }
    Ok(())
}

/// Réagit à une touche. Seule une erreur du terminal remonte.
fn touche(terminal: &mut DefaultTerminal, salon: &Salon, etat: &mut Etat, code: KeyCode, mods: KeyModifiers) -> Result<()> {
    match code {
        KeyCode::Esc => etat.quitter = true,
        KeyCode::Char('c') if mods.contains(KeyModifiers::CONTROL) => etat.quitter = true,
        KeyCode::Char(c) if !mods.contains(KeyModifiers::CONTROL) => etat.taper(c),
        KeyCode::Backspace => etat.effacer(),
        KeyCode::PageUp => etat.defiler_haut(PAGE),
        KeyCode::PageDown => etat.defiler_bas(PAGE),
        KeyCode::Enter => {
            let ligne = etat.valider();
            match commande::analyser(&ligne) {
                Ok(c) => executer(terminal, salon, etat, c)?,
                Err(e) => etat.alerte(&heure(), sanitize_terminal(&e)),
            }
        }
        _ => {}
    }
    Ok(())
}

/// Exécute une commande. Une erreur d'envoi ou de relève devient une alerte
/// dans le fil : seule une erreur du terminal fait quitter le salon.
fn executer(terminal: &mut DefaultTerminal, salon: &Salon, etat: &mut Etat, c: Commande) -> Result<()> {
    let h = heure();
    match c {
        Commande::Rien => {}
        Commande::Texte(t) => envoyer(salon, etat, Content::Text(t)),
        Commande::Rejoindre(q) => match salon.client.group(&q) {
            Ok(g) if !g.is_member(&salon.client.public().core) => {
                etat.alerte(&h, format!("tu ne fais plus partie de #{}", sanitize_terminal(&g.roster.name)))
            }
            Ok(g) => {
                etat.cible = Cible::Groupe { id: hex::encode(g.roster.id), nom: sanitize_terminal(&g.roster.name) };
                etat.systeme(&h, format!("tu écris maintenant dans {}", etat.cible.etiquette()));
            }
            Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
        },
        Commande::Prive { contact, texte } => {
            let contact = sanitize_terminal(&contact);
            match client::contacts(salon.data) {
                Ok((c, _)) if c.iter().any(|(n, _)| *n == contact) => {
                    etat.cible = Cible::Contact(contact);
                    etat.systeme(&h, format!("tu écris maintenant à {}", etat.cible.etiquette()));
                    if let Some(t) = texte {
                        envoyer(salon, etat, Content::Text(t));
                    }
                }
                Ok(_) => etat.alerte(&h, format!("contact « {contact} » inconnu (taverne contact liste)")),
                Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
            }
        }
        Commande::Qui => qui(salon, etat),
        Commande::Fichier(p) => envoyer(salon, etat, Content::File(p)),
        Commande::Relever => relever(terminal, salon, etat, true)?,
        Commande::Aide => {
            for l in AIDE {
                etat.systeme(&h, *l);
            }
        }
        Commande::Quitter => etat.quitter = true,
    }
    Ok(())
}

/// Envoie à la cible courante ; le message envoyé s'affiche dans le fil.
fn envoyer(salon: &Salon, etat: &mut Etat, contenu: Content) {
    let h = heure();
    let to = match &etat.cible {
        Cible::Aucune => return etat.alerte(&h, "aucune cible : /j <groupe> ou /m <contact> d'abord"),
        Cible::Groupe { id, .. } => Target::Group(id),
        Cible::Contact(nom) => Target::Contact(nom),
    };
    // Ce qu'on affichera si l'envoi réussit.
    let affiche = match &contenu {
        Content::Text(t) => sanitize_terminal(t),
        Content::File(p) => {
            let nom = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            format!("fichier envoyé : {}", sanitize_terminal(&nom))
        }
    };
    match salon.client.send(to, contenu, salon.boite) {
        Ok(_) => {
            let provenance = etat.cible.etiquette();
            etat.ajouter(&h, Genre::Message { provenance, auteur: "moi".to_string(), texte: affiche });
        }
        Err(e) => etat.alerte(&h, sanitize_terminal(&format!("envoi impossible : {e:#}"))),
    }
}

/// `/qui` : membres du groupe courant, ou empreinte du contact courant.
fn qui(salon: &Salon, etat: &mut Etat) {
    let h = heure();
    match etat.cible.clone() {
        Cible::Aucune => etat.alerte(&h, "aucune cible : /j <groupe> ou /m <contact> d'abord"),
        Cible::Groupe { id, nom } => match salon.client.group(&id) {
            Ok(g) => {
                let r = &g.roster;
                etat.systeme(&h, format!("#{nom} : {} membre(s), époque {}", r.members.len(), r.epoch));
                let moi = &salon.client.public().core;
                for m in &r.members {
                    let mut role = String::new();
                    if r.is_owner(&m.bundle.core) {
                        role.push_str(" (propriétaire)");
                    }
                    if m.bundle.core == *moi {
                        role.push_str(" (toi)");
                    }
                    etat.systeme(&h, format!("  {:<20} {}{role}", sanitize_terminal(&m.nick), m.bundle.fingerprint()));
                }
            }
            Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
        },
        Cible::Contact(nom) => match client::contacts(salon.data) {
            Ok((c, _)) => match c.iter().find(|(n, _)| *n == nom) {
                Some((_, p)) => etat.systeme(&h, format!("@{nom} : empreinte {}", p.fingerprint())),
                None => etat.alerte(&h, format!("contact « {nom} » introuvable")),
            },
            Err(e) => etat.alerte(&h, sanitize_terminal(&format!("{e:#}"))),
        },
    }
}

/// Relève la boîte. Chaque événement est ajouté au fil puis l'écran est
/// redessiné **avant** que le client ne consomme le message : si le dessin
/// échoue, le rappel renvoie l'erreur et le message sera relu plus tard.
/// Une erreur de relève (boîte inaccessible...) devient une alerte.
fn relever(terminal: &mut DefaultTerminal, salon: &Salon, etat: &mut Etat, manuelle: bool) -> Result<()> {
    let opts = ReceiveOptions { out_dir: salon.sortie.clone(), delete: false };
    let r = salon.client.receive(salon.boite, &opts, |e| {
        etat.appliquer(&heure(), e);
        terminal.draw(|f| rendu::dessiner(f, etat))?;
        Ok(())
    });
    let h = heure();
    match r {
        Ok(bilan) => {
            etat.resultat_releve(&h, None, manuelle);
            if manuelle {
                etat.systeme(&h, format!("relève : {} nouveau(x), {} pour d'autres destinataires", bilan.new, bilan.others));
                if bilan.pending > 0 {
                    etat.systeme(&h, format!("{} message(s) en attente (liste ou pièce jointe pas encore arrivée)", bilan.pending));
                }
            }
        }
        Err(e) => etat.resultat_releve(&h, Some(sanitize_terminal(&format!("relève impossible : {e:#}"))), manuelle),
    }
    Ok(())
}

/// Heure courante « HH:MM », en UTC : l'heure locale demanderait une
/// dépendance de fuseaux horaires (ou du code C), ce qu'on évite.
fn heure() -> String {
    let s = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("{:02}:{:02}", s / 3600 % 24, s / 60 % 60)
}
