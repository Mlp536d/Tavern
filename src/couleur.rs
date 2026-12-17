//! Couleurs des contacts et des groupes, communes à la fenêtre et au salon.
//!
//! Une palette de 12 couleurs façon terminal, toutes lisibles sur le fond
//! noir ; le vert par défaut. Seul le nom prend la couleur (`@alice`,
//! `#cave`, `<alice>` devant ses messages), jamais le texte.
//!
//! Le choix est enregistré chiffré avec les autres réglages, sous la forme
//! `c:<contact>=<couleur>` ou `g:<identifiant du groupe>=<couleur>`, séparés
//! par une tabulation. Le vert n'est pas enregistré : c'est l'absence de choix.
//! Un nom de contact ne contient ni `=` ni tabulation
//! ([`crate::client::valider_nom_contact`]) : le format reste sans ambiguïté.

use crate::group::GroupId;
use crate::historique::Fil;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Couleur {
    pub nom: &'static str,
    pub rvb: (u8, u8, u8),
}

const fn c(nom: &'static str, r: u8, g: u8, b: u8) -> Couleur {
    Couleur { nom, rvb: (r, g, b) }
}

/// La palette, le vert (par défaut) en premier. Le gris est réservé à ce qui
/// est inactif, le jaune vif aux alertes.
pub const PALETTE: [Couleur; 12] = [
    c("green", 0x33, 0xff, 0x33),
    c("red", 0xff, 0x5f, 0x5f),
    c("orange", 0xff, 0xaf, 0x5f),
    c("yellow", 0xff, 0xff, 0x87),
    c("lime", 0xaf, 0xff, 0x5f),
    c("teal", 0x5f, 0xd7, 0xaf),
    c("cyan", 0x5f, 0xd7, 0xff),
    c("blue", 0x87, 0xaf, 0xff),
    c("purple", 0xaf, 0x87, 0xff),
    c("magenta", 0xff, 0x87, 0xff),
    c("pink", 0xff, 0x87, 0xaf),
    c("white", 0xe4, 0xe4, 0xe4),
];

/// Le vert : la couleur de qui n'en a pas reçu.
pub const DEFAUT: Couleur = PALETTE[0];

/// Une couleur de la palette, par son nom (casse ignorée).
pub fn par_nom(nom: &str) -> Option<Couleur> {
    PALETTE.iter().copied().find(|c| c.nom.eq_ignore_ascii_case(nom.trim()))
}

/// « green, red, … » : pour l'aide et les erreurs.
pub fn noms() -> String {
    PALETTE.iter().map(|c| c.nom).collect::<Vec<_>>().join(", ")
}

/// Ce qui porte une couleur.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Cible {
    Contact(String),
    Groupe(GroupId),
}

/// Lit les choix enregistrés. Une entrée illisible (ou d'une couleur
/// inconnue) est ignorée : sa conversation reste verte.
pub fn decoder(valeur: &str) -> HashMap<Cible, Couleur> {
    let mut choix = HashMap::new();
    for entree in valeur.split('\t') {
        let Some((cible, couleur)) = entree.split_once('=') else { continue };
        let Some(couleur) = par_nom(couleur) else { continue };
        let cible = match cible.split_once(':') {
            Some(("c", nom)) if !nom.is_empty() => Cible::Contact(nom.to_string()),
            Some(("g", hex)) => match hex::decode(hex).ok().and_then(|v| GroupId::try_from(v).ok()) {
                Some(id) => Cible::Groupe(id),
                None => continue,
            },
            _ => continue,
        };
        choix.insert(cible, couleur);
    }
    choix
}

/// Forme enregistrée des choix (ordre stable), sans le vert.
pub fn encoder(choix: &HashMap<Cible, Couleur>) -> String {
    let mut v: Vec<String> = choix
        .iter()
        .filter(|(_, c)| **c != DEFAUT)
        .map(|(cible, c)| match cible {
            Cible::Contact(n) => format!("c:{n}={}", c.nom),
            Cible::Groupe(id) => format!("g:{}={}", hex::encode(id), c.nom),
        })
        .collect();
    v.sort();
    v.join("\t")
}

/// Les couleurs telles que les interfaces les affichent : celles choisies,
/// et de quoi retrouver le contact derrière une conversation ou derrière
/// l'auteur d'un message de groupe. Construit par
/// [`crate::client::Client::couleurs`].
#[derive(Clone, Debug, Default)]
pub struct Couleurs {
    choix: HashMap<Cible, Couleur>,
    /// Nom du contact, par ses clés à long terme.
    contacts: HashMap<Vec<u8>, String>,
    /// Nom du contact derrière un membre de groupe (identifiant, surnom).
    /// Le surnom seul ne suffit pas : un membre surnommé « alice » n'est pas
    /// forcément le contact alice, et ne doit pas prendre sa couleur.
    membres: HashMap<(GroupId, String), String>,
}

impl Couleurs {
    /// Part des choix enregistrés, sans rien savoir des contacts.
    pub fn avec_choix(choix: HashMap<Cible, Couleur>) -> Self {
        Couleurs { choix, ..Default::default() }
    }

    /// Le contact `nom` a ces clés à long terme (`core`).
    pub fn connaitre_contact(&mut self, core: &[u8], nom: &str) {
        self.contacts.insert(core.to_vec(), nom.to_string());
    }

    /// Dans le groupe `id`, le membre affiché `surnom` est le contact `nom`.
    pub fn connaitre_membre(&mut self, id: GroupId, surnom: &str, nom: &str) {
        self.membres.insert((id, surnom.to_string()), nom.to_string());
    }

    /// Couleur d'un contact, par son nom.
    pub fn contact(&self, nom: &str) -> Couleur {
        self.choix.get(&Cible::Contact(nom.to_string())).copied().unwrap_or(DEFAUT)
    }

    pub fn groupe(&self, id: &GroupId) -> Couleur {
        self.choix.get(&Cible::Groupe(*id)).copied().unwrap_or(DEFAUT)
    }

    /// Couleur d'une conversation.
    pub fn fil(&self, f: &Fil) -> Couleur {
        match f {
            Fil::Groupe(id) => self.groupe(id),
            Fil::Contact(core) => self.contacts.get(core).map(|n| self.contact(n)).unwrap_or(DEFAUT),
        }
    }

    /// Couleur de l'auteur d'un message : dans un groupe, celle du contact
    /// qui a ce surnom dans sa liste des membres (le vert pour un membre qui
    /// n'est pas un contact) ; sinon, celle du contact de ce nom.
    pub fn auteur(&self, groupe: Option<&GroupId>, nom: &str) -> Couleur {
        match groupe {
            Some(id) => self.membres.get(&(*id, nom.to_string())).map(|n| self.contact(n)).unwrap_or(DEFAUT),
            None => self.contact(nom),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_de_douze_noms_distincts_vert_d_abord() {
        assert_eq!(PALETTE.len(), 12);
        assert_eq!(DEFAUT.nom, "green");
        let mut noms: Vec<&str> = PALETTE.iter().map(|c| c.nom).collect();
        noms.sort();
        noms.dedup();
        assert_eq!(noms.len(), 12);
        assert_eq!(par_nom(" Red "), Some(PALETTE[1]));
        assert_eq!(par_nom("rouge"), None);
    }

    /// Lisible sur le noir : chaque couleur garde une luminance suffisante.
    #[test]
    fn palette_lisible_sur_noir() {
        for c in PALETTE {
            let (r, g, b) = c.rvb;
            let lum = 0.2126 * f32::from(r) + 0.7152 * f32::from(g) + 0.0722 * f32::from(b);
            assert!(lum > 110.0, "{} trop sombre : {lum}", c.nom);
        }
    }

    #[test]
    fn aller_retour_sans_le_vert() {
        let mut choix = HashMap::new();
        choix.insert(Cible::Contact("alice".into()), par_nom("red").unwrap());
        choix.insert(Cible::Groupe([0xab; 16]), par_nom("cyan").unwrap());
        choix.insert(Cible::Contact("bob".into()), DEFAUT);
        let t = encoder(&choix);
        assert_eq!(t, format!("c:alice=red\tg:{}=cyan", "ab".repeat(16)));
        choix.remove(&Cible::Contact("bob".into()));
        assert_eq!(decoder(&t), choix);
        assert_eq!(decoder(""), HashMap::new());
    }

    #[test]
    fn entrees_illisibles_ignorees() {
        let d = decoder("c:alice=red\tc:=blue\tg:zz=cyan\tg:abcd=cyan\tx:y=red\tc:bob=mauve\tsans-egal\t=\tc:carol=pink");
        assert_eq!(d.len(), 2);
        assert_eq!(d[&Cible::Contact("carol".into())].nom, "pink");
    }

    #[test]
    fn auteur_de_groupe_par_sa_cle_pas_par_son_surnom() {
        let mut k = Couleurs::default();
        k.choix.insert(Cible::Contact("alice".into()), par_nom("red").unwrap());
        k.choix.insert(Cible::Groupe([1; 16]), par_nom("blue").unwrap());
        k.contacts.insert(vec![7; 3], "alice".into());
        // Dans le groupe 1, alice s'appelle « ali » ; un autre membre se fait appeler « alice ».
        k.membres.insert(([1; 16], "ali".into()), "alice".into());
        assert_eq!(k.auteur(Some(&[1; 16]), "ali").nom, "red");
        assert_eq!(k.auteur(Some(&[1; 16]), "alice"), DEFAUT, "un surnom ne vole pas une couleur");
        assert_eq!(k.auteur(None, "alice").nom, "red");
        assert_eq!(k.fil(&Fil::Contact(vec![7; 3])).nom, "red");
        assert_eq!(k.fil(&Fil::Contact(vec![8; 3])), DEFAUT);
        assert_eq!(k.fil(&Fil::Groupe([1; 16])).nom, "blue");
        assert_eq!(k.groupe(&[2; 16]), DEFAUT);
    }
}
