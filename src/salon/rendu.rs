//! Dessin du salon avec ratatui : une ligne d'en-tête, le fil, la ligne de saisie.
//!
//! Esthétique de vieux terminal : vert phosphore sur fond noir, messages
//! système en gris, alertes en jaune. Les noms des contacts et des groupes
//! prennent la couleur choisie (`/color`, vert par défaut).

use super::etat::{Etat, Genre, Ligne};
use tavern::couleur::{self, Couleur, Couleurs};
use tavern::client::Fil;
use tavern::statut::Niveau;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Position};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// Vert phosphore, la couleur du texte des messages.
pub const VERT: Color = Color::Rgb(0x33, 0xff, 0x33);
const NOIR: Color = Color::Black;
/// Messages système.
const GRIS: Color = Color::Rgb(0x80, 0x80, 0x80);
/// Alertes.
const JAUNE: Color = Color::Rgb(0xff, 0xd7, 0x00);
/// Provenance d'un message (« #cave », « @alice ») sans couleur choisie,
/// plus discrète que le texte.
const VERT_SOMBRE: Color = Color::Rgb(0x1f, 0x99, 0x1f);
/// « <me> » : ses propres messages (comme dans la fenêtre).
const MOI: Color = Color::Rgb(0xff, 0x87, 0x87);

/// Largeur de « HH:MM » suivi d'une espace : le retrait des lignes coupées.
const RETRAIT: usize = 6;
/// Hauteur maximale de la zone de saisie : une saisie de plusieurs lignes
/// (collage, Ctrl+J) l'agrandit jusque-là, et montre ses dernières lignes.
const SAISIE_LIGNES: usize = 5;

fn rvb(c: Couleur) -> Color {
    Color::Rgb(c.rvb.0, c.rvb.1, c.rvb.2)
}

/// Couleur de la provenance d'une ligne : celle de sa conversation, ou le
/// vert sombre sans choix (ni conversation gardée).
fn couleur_provenance(origine: Option<&Fil>, k: &Couleurs) -> Color {
    match origine.map(|f| k.fil(f)) {
        Some(c) if c != couleur::DEFAUT => rvb(c),
        _ => VERT_SOMBRE,
    }
}

/// Couleur de l'auteur : la sienne pour « me », celle du contact (par sa
/// clé dans un groupe), le vert sinon.
fn couleur_auteur(auteur: &str, origine: Option<&Fil>, k: &Couleurs) -> Color {
    match origine {
        _ if auteur == "me" => MOI,
        Some(Fil::Groupe(id)) => rvb(k.auteur(Some(id), auteur)),
        Some(f @ Fil::Contact(_)) => rvb(k.fil(f)),
        None => rvb(couleur::DEFAUT),
    }
}

/// Dessine tout l'écran. Prend l'état en `&mut` pour borner le défilement,
/// qui dépend de la largeur (lignes coupées) et de la hauteur de l'écran.
pub fn dessiner(f: &mut Frame, etat: &mut Etat) {
    let hauteur_saisie = (etat.saisie.matches('\n').count() + 1).min(SAISIE_LIGNES);
    let [haut, milieu, bas] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(u16::try_from(hauteur_saisie).unwrap_or(1)),
    ])
    .areas(f.area());
    let fond = Style::new().fg(VERT).bg(NOIR);

    // Fil : on ne coupe que les lignes nécessaires, en partant de la fin.
    let largeur = usize::from(milieu.width).max(RETRAIT + 1);
    let hauteur = usize::from(milieu.height);
    let mut lignes: Vec<Line> = Vec::new(); // de la plus récente à la plus ancienne
    let mut lues = 0;
    for l in etat.fil.iter().rev() {
        lues += 1;
        lignes.extend(couper(l, largeur, &etat.couleurs).into_iter().rev());
        if lignes.len() >= etat.defilement.saturating_add(hauteur) {
            break;
        }
    }
    let sommet = lignes.len().saturating_sub(hauteur);
    etat.borner_defilement(sommet);
    // Toutes les lignes du fil ont été coupées, et la première est à l'écran.
    etat.au_sommet = lues == etat.fil.len() && etat.defilement >= sommet;
    let mut visibles: Vec<Line> = lignes.into_iter().skip(etat.defilement).take(hauteur).collect();
    visibles.reverse();
    f.render_widget(Paragraph::new(visibles).style(fond), milieu);

    // En-tête (après le fil, qui borne le défilement) : cible, nouveaux messages, défilement.
    let mut entete = format!(" tavern · {}", etat.cible.etiquette());
    if etat.nouveaux > 0 {
        entete.push_str(&format!(" · {} new", etat.nouveaux));
    }
    if etat.au_sommet && etat.plus_ancien {
        entete.push_str(" · PageUp: older");
    } else if etat.defilement > 0 {
        entete.push_str(" · ↑ scrolled (PageDown)");
    }
    // Pastille réseau à droite de l'en-tête : sur fond jaune en cas de problème.
    // L'en-tête passe d'abord : faute de place, la pastille se réduit à « ● ».
    let place = usize::from(haut.width).saturating_sub(largeur_texte(&entete) + 1);
    let mut pastille = format!(" ● {} ", etat.statut.resume());
    if largeur_texte(&pastille) > place {
        pastille = if place >= 3 { " ● ".to_string() } else { String::new() };
    }
    let style_pastille = match etat.statut.niveau() {
        Niveau::Probleme => Style::new().fg(NOIR).bg(JAUNE),
        Niveau::Ok | Niveau::Attente => Style::new().fg(NOIR).bg(VERT),
    };
    let [gauche, droite] =
        Layout::horizontal([Constraint::Min(1), Constraint::Length(u16::try_from(largeur_texte(&pastille)).unwrap_or(u16::MAX))]).areas(haut);
    let style_entete = Style::new().fg(NOIR).bg(VERT).add_modifier(Modifier::BOLD);
    f.render_widget(Paragraph::new(entete).style(style_entete), gauche);
    f.render_widget(Paragraph::new(pastille).style(style_pastille), droite);

    // Saisie : « [#cave] > texte », les lignes suivantes alignées sous la
    // première. Une ligne trop longue montre sa fin ; les premières lignes
    // d'une saisie trop haute sont cachées (« ↑3 » à leur place).
    let invite = format!("[{}] > ", etat.cible.etiquette());
    let retrait = largeur_texte(&invite);
    let place = usize::from(bas.width).saturating_sub(retrait + 1);
    let lignes_saisie: Vec<&str> = etat.saisie.split('\n').collect();
    let cachees = lignes_saisie.len() - hauteur_saisie;
    // L'invite prend la couleur de la conversation courante.
    let couleur_cible = match &etat.cible {
        super::etat::Cible::Groupe { id, .. } => hex::decode(id).ok().and_then(|v| v.try_into().ok()).map(|id| etat.couleurs.groupe(&id)),
        super::etat::Cible::Contact(n) => Some(etat.couleurs.contact(n)),
        super::etat::Cible::Aucune => None,
    };
    let style_invite = Style::new().fg(couleur_cible.map_or(VERT, rvb)).add_modifier(Modifier::BOLD);
    let mut rendu = Vec::new();
    let mut w = 0;
    for (i, l) in lignes_saisie[cachees..].iter().enumerate() {
        let marge = match (i, cachees) {
            (0, 0) => invite.clone(),
            (0, n) => format!("{:>retrait$}", format!("↑{n} ")),
            _ => " ".repeat(retrait),
        };
        let montre;
        (montre, w) = fin_visible(l, place);
        rendu.push(Line::from(vec![Span::styled(marge, style_invite), Span::raw(montre)]));
    }
    f.render_widget(Paragraph::new(rendu).style(fond), bas);
    let x = bas.x.saturating_add(u16::try_from(retrait + w).unwrap_or(u16::MAX)).min(bas.right().saturating_sub(1));
    f.set_cursor_position(Position::new(x, bas.bottom().saturating_sub(1)));
}

/// La fin de `texte` qui tient dans `place` colonnes, et sa largeur.
fn fin_visible(texte: &str, place: usize) -> (String, usize) {
    let mut montre: Vec<char> = Vec::new();
    let mut w = 0;
    for c in texte.chars().rev() {
        let cw = largeur_char(c);
        if w + cw > place {
            break;
        }
        w += cw;
        montre.push(c);
    }
    (montre.into_iter().rev().collect(), w)
}

/// Les morceaux colorés d'une ligne du fil, avant découpage.
fn morceaux(l: &Ligne, k: &Couleurs) -> Vec<Span<'static>> {
    let heure = Span::styled(format!("{} ", l.heure), Style::new().fg(GRIS));
    match &l.genre {
        Genre::Message { provenance, auteur, texte } => {
            let mut v = vec![heure];
            // Expéditeur pas encore confirmé (voir /aide).
            if l.a_confirmer.is_some() {
                v.push(Span::styled("? ", Style::new().fg(JAUNE).add_modifier(Modifier::BOLD)));
            }
            v.extend([
                Span::styled(format!("{provenance} "), Style::new().fg(couleur_provenance(l.origine.as_ref(), k))),
                Span::styled(
                    format!("<{auteur}> "),
                    Style::new().fg(couleur_auteur(auteur, l.origine.as_ref(), k)).add_modifier(Modifier::BOLD),
                ),
                Span::styled(texte.clone(), Style::new().fg(VERT)),
            ]);
            // Marque de livraison d'un message envoyé (« … », « ✓ », « ✓ 2/3 »).
            if let Some(liv) = &l.livraison {
                let couleur = if liv.complete() { VERT_SOMBRE } else { GRIS };
                v.push(Span::styled(format!(" {}", liv.marque()), Style::new().fg(couleur)));
            }
            v
        }
        Genre::Systeme(t) => vec![heure, Span::styled(format!("-- {t}"), Style::new().fg(GRIS))],
        Genre::Alerte(t) => vec![heure, Span::styled(format!("!! {t}"), Style::new().fg(JAUNE).add_modifier(Modifier::BOLD))],
        // Le logo : une couleur par colonne (dégradé), sans heure.
        Genre::Banniere(t) => {
            let largeur = tavern::LOGO.lines().map(|l| l.chars().count()).max().unwrap_or(1);
            t.chars()
                .enumerate()
                .map(|(x, c)| {
                    let (r, g, b) = tavern::couleur_logo(x, largeur);
                    Span::styled(c.to_string(), Style::new().fg(Color::Rgb(r, g, b)))
                })
                .collect()
        }
    }
}

/// Coupe une ligne du fil à la largeur de l'écran (caractère par caractère),
/// en respectant les retours à la ligne du texte. Les lignes de suite sont
/// décalées sous le texte, après l'heure.
fn couper(l: &Ligne, largeur: usize, k: &Couleurs) -> Vec<Line<'static>> {
    let mut lignes = Vec::new();
    let mut courante: Vec<Span<'static>> = Vec::new();
    let mut w = 0;
    let retrait = || Span::raw(" ".repeat(RETRAIT));
    for span in morceaux(l, k) {
        let style = span.style;
        let mut morceau = String::new();
        // Une tabulation s'affiche mal dans une cellule : quatre espaces.
        for c in span.content.replace('\t', "    ").chars() {
            let cw = largeur_char(c);
            if c == '\n' || w + cw > largeur {
                courante.push(Span::styled(std::mem::take(&mut morceau), style));
                lignes.push(Line::from(std::mem::take(&mut courante)));
                courante.push(retrait());
                w = RETRAIT;
                if c == '\n' {
                    continue;
                }
            }
            morceau.push(c);
            w += cw;
        }
        courante.push(Span::styled(morceau, style));
    }
    lignes.push(Line::from(courante));
    lignes
}

fn largeur_char(c: char) -> usize {
    let mut tampon = [0u8; 4];
    Span::raw(&*c.encode_utf8(&mut tampon)).width()
}

fn largeur_texte(s: &str) -> usize {
    Span::raw(s).width()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::salon::etat::Cible;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    /// Dessine l'état sur un faux terminal et renvoie ses lignes en texte.
    fn ecran(etat: &mut Etat, largeur: u16, hauteur: u16) -> Vec<String> {
        let mut t = Terminal::new(TestBackend::new(largeur, hauteur)).unwrap();
        t.draw(|f| dessiner(f, etat)).unwrap();
        let buf = t.backend().buffer();
        (0..hauteur).map(|y| (0..largeur).map(|x| buf[(x, y)].symbol()).collect::<String>().trim_end().to_string()).collect()
    }

    fn message(etat: &mut Etat, auteur: &str, texte: &str) {
        etat.ajouter(
            "09:41",
            Genre::Message { provenance: "#cave".into(), auteur: auteur.into(), texte: texte.into() },
        );
    }

    #[test]
    fn entete_message_et_saisie_visibles() {
        let mut e = Etat { cible: Cible::Groupe { id: "ab".into(), nom: "cave".into() }, nouveaux: 2, ..Default::default() };
        message(&mut e, "bob", "salut");
        e.saisie = "bonjour".into();
        let l = ecran(&mut e, 50, 6);
        assert!(l[0].contains("#cave") && l[0].contains("2 new"), "{l:?}");
        assert_eq!(l[1], "09:41 #cave <bob> salut");
        assert_eq!(l[5], "[#cave] > bonjour");
    }

    #[test]
    fn banniere_sans_heure_et_en_degrade() {
        let mut e = Etat::default();
        e.ajouter("09:41", Genre::Banniere("___".into()));
        let l = morceaux(e.fil.back().unwrap(), &Couleurs::default());
        assert_eq!(l.iter().map(|s| s.content.as_ref()).collect::<String>(), "___", "pas d'heure devant le logo");
        assert_eq!(l[0].style.fg, Some(Color::Rgb(34, 197, 94)));
    }

    #[test]
    fn marque_de_livraison_apres_le_message_envoye() {
        let mut e = Etat::default();
        let genre = Genre::Message { provenance: "@bob".into(), auteur: "me".into(), texte: "salut".into() };
        e.ajouter_envoi("09:41", genre, Some(tavern::statut::Livraison::new(vec!["0a.tvn".into()])), None);
        assert_eq!(ecran(&mut e, 50, 3)[1], "09:41 @bob <me> salut …");
        e.actualiser_livraisons(&Default::default());
        assert!(!e.livraisons_en_cours());
        assert_eq!(ecran(&mut e, 50, 3)[1], "09:41 @bob <me> salut ✓");
    }

    /// Le « ? » d'un expéditeur pas encore confirmé suit l'heure, et
    /// disparaît à la confirmation de sa session.
    #[test]
    fn marque_a_confirmer_apres_l_heure() {
        let mut e = Etat::default();
        let de_alice = |a_confirmer| tavern::client::Sender { name: "alice".into(), group: None, a_confirmer };
        e.appliquer("09:41", tavern::client::Event::Text { from: de_alice(Some(7)), text: "c'est moi".into() });
        e.appliquer("09:42", tavern::client::Event::Text { from: de_alice(Some(8)), text: "une autre".into() });
        assert_eq!(ecran(&mut e, 50, 4)[1..3], ["09:41 ? @alice <alice> c'est moi", "09:42 ? @alice <alice> une autre"]);
        e.appliquer("09:43", tavern::client::Event::Confirmee(7));
        assert_eq!(ecran(&mut e, 50, 4)[1..3], ["09:41 @alice <alice> c'est moi", "09:42 ? @alice <alice> une autre"]);
    }

    #[test]
    fn pastille_reseau_dans_l_entete() {
        let mut e = Etat::default();
        e.statut.liaison("07:42", tavern::statut::Liaison::EnLigne, 1);
        let l = ecran(&mut e, 70, 3);
        assert!(l[0].starts_with(" tavern · none") && l[0].ends_with("● online · 1 pending"), "{l:?}");
        e.resultat_releve("07:43", Some("disque plein".into()), false);
        assert!(ecran(&mut e, 70, 3)[0].ends_with("● cannot fetch since 07:43"));
        // Terminal étroit : l'en-tête reste entier, la pastille se réduit.
        let l = ecran(&mut e, 25, 3);
        assert!(l[0].starts_with(" tavern · none") && l[0].ends_with("●"), "{l:?}");
    }

    #[test]
    fn ligne_longue_coupee_avec_retrait() {
        let mut e = Etat::default();
        message(&mut e, "bob", "abcdefghij");
        // « 09:41 #cave <bob> » fait 18 colonnes : il en reste 2 pour le texte.
        let l = ecran(&mut e, 20, 8);
        assert_eq!(l[1], "09:41 #cave <bob> ab");
        assert_eq!(l[2], "      cdefghij");
    }

    #[test]
    fn retours_a_la_ligne_du_texte_respectes() {
        let mut e = Etat::default();
        message(&mut e, "bob", "un\ndeux");
        let l = ecran(&mut e, 40, 5);
        assert_eq!(l[1], "09:41 #cave <bob> un");
        assert_eq!(l[2], "      deux");
    }

    #[test]
    fn defilement_montre_les_anciennes_lignes() {
        let mut e = Etat::default();
        for i in 0..10 {
            e.systeme("10:00", format!("ligne {i}"));
        }
        // 3 lignes de fil visibles : en bas, les lignes 7 à 9.
        let l = ecran(&mut e, 30, 5);
        assert!(l[1].ends_with("ligne 7") && l[3].ends_with("ligne 9"), "{l:?}");
        // On remonte trop haut : borné au début du fil.
        e.defiler_haut(100);
        let l = ecran(&mut e, 50, 5);
        assert_eq!(e.defilement, 7);
        assert!(l[1].ends_with("ligne 0"), "{l:?}");
        assert!(l[0].contains("scrolled"));
    }

    #[test]
    fn saisie_trop_longue_montre_la_fin() {
        let mut e = Etat { saisie: "a".repeat(100) + "FIN", ..Default::default() };
        let l = ecran(&mut e, 30, 3);
        assert!(l[2].starts_with("[none] > ") && l[2].ends_with("FIN"), "{l:?}");
    }

    #[test]
    fn saisie_de_plusieurs_lignes() {
        let mut e = Etat { saisie: "un\ndeux".into(), ..Default::default() };
        let l = ecran(&mut e, 30, 5);
        assert_eq!(l[3], "[none] > un");
        assert_eq!(l[4], "         deux");
        // Trop haute : les premières lignes sont cachées.
        e.saisie = (1..=7).map(|i| format!("l{i}")).collect::<Vec<_>>().join("\n");
        let l = ecran(&mut e, 30, 8);
        assert_eq!(l[3], "      ↑2 l3", "{l:?}");
        assert_eq!(l[7], "         l7");
    }

    /// Vert par défaut ; la couleur choisie pour le groupe et pour l'auteur
    /// (retrouvé par sa clé dans le groupe), la sienne pour « me ».
    #[test]
    fn couleurs_des_noms() {
        let k = Couleurs::default();
        let cave = Fil::Groupe([7; 16]);
        assert_eq!(couleur_provenance(Some(&cave), &k), VERT_SOMBRE);
        assert_eq!(couleur_auteur("bob", Some(&cave), &k), VERT);
        assert_eq!(couleur_auteur("me", Some(&cave), &k), MOI);
        assert_eq!(couleur_auteur("x", None, &k), VERT);
        let mut choix = std::collections::HashMap::new();
        choix.insert(couleur::Cible::Contact("bob".into()), couleur::par_nom("red").unwrap());
        choix.insert(couleur::Cible::Groupe([7; 16]), couleur::par_nom("cyan").unwrap());
        let mut k = Couleurs::avec_choix(choix);
        k.connaitre_membre([7; 16], "bobby", "bob");
        assert_eq!(couleur_provenance(Some(&cave), &k), Color::Rgb(0x5f, 0xd7, 0xff));
        assert_eq!(couleur_auteur("bobby", Some(&cave), &k), Color::Rgb(0xff, 0x5f, 0x5f));
        assert_eq!(couleur_auteur("bob", Some(&cave), &k), VERT, "un surnom ne vole pas une couleur");
        // À l'écran : le nom de l'auteur, la provenance et l'invite en couleur, le texte en vert.
        let mut e = Etat { cible: Cible::Groupe { id: hex::encode([7; 16]), nom: "cave".into() }, couleurs: k, ..Default::default() };
        let genre = Genre::Message { provenance: "#cave".into(), auteur: "bobby".into(), texte: "salut".into() };
        e.ajouter_envoi("09:41", genre, None, Some(cave));
        let mut t = Terminal::new(TestBackend::new(50, 6)).unwrap();
        t.draw(|f| dessiner(f, &mut e)).unwrap();
        let buf = t.backend().buffer();
        let lignes: Vec<String> = (0..6).map(|y| (0..50).map(|x| buf[(x, y)].symbol()).collect()).collect();
        let y = lignes.iter().position(|l| l.contains("<bobby>")).expect("message affiché");
        let x = |motif: &str, y: usize| lignes[y].find(motif).unwrap() as u16;
        assert_eq!(buf[(x("<bobby>", y), y as u16)].fg, Color::Rgb(0xff, 0x5f, 0x5f));
        assert_eq!(buf[(x("#cave", y), y as u16)].fg, Color::Rgb(0x5f, 0xd7, 0xff));
        assert_eq!(buf[(x("salut", y), y as u16)].fg, VERT);
        let y = lignes.iter().position(|l| l.contains("[#cave] >")).expect("invite affichée");
        assert_eq!(buf[(x("[#cave] >", y), y as u16)].fg, Color::Rgb(0x5f, 0xd7, 0xff));
    }
}
