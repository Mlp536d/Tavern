//! tavern : bibliothèque (crypto, identité, format d'enveloppe).
//!
//! Le binaire (`main.rs`) n'est qu'une interface en ligne de commande par-dessus.
//! Séparer la bibliothèque permet aux cibles de fuzzing (`fuzz/`) d'appeler
//! directement les parseurs.

/// Logo ASCII (`assets/logo.txt`, police figlet « merlin1 »), affiché par la CLI, le salon et la fenêtre.
pub const LOGO: &str = include_str!("../assets/logo.txt");

/// Couleur du logo à la colonne `x` d'une ligne de `largeur` caractères :
/// du vert (gauche) au presque blanc (droite).
pub fn couleur_logo(x: usize, largeur: usize) -> (u8, u8, u8) {
    const ARRETS: [(f32, [f32; 3]); 3] = [(0.0, [34.0, 197.0, 94.0]), (0.55, [134.0, 239.0, 172.0]), (1.0, [240.0, 253.0, 244.0])];
    let t = if largeur > 1 { (x as f32 / (largeur - 1) as f32).clamp(0.0, 1.0) } else { 0.0 };
    let (a, b) = if t <= ARRETS[1].0 { (ARRETS[0], ARRETS[1]) } else { (ARRETS[1], ARRETS[2]) };
    let u = (t - a.0) / (b.0 - a.0);
    let c = |i: usize| (a.1[i] + (b.1[i] - a.1[i]) * u).round() as u8;
    (c(0), c(1), c(2))
}

pub mod canal;
pub mod client;
pub mod commande;
pub mod couleur;
pub mod crypto;
pub mod dossier;
pub mod effacement;
pub mod envelope;
pub mod group;
pub mod historique;
pub mod handshake;
pub mod identity;
pub mod invitation;
pub mod morceaux;
pub mod protocole;
pub mod ratchet;
#[cfg(feature = "tor")]
pub mod reseau;
pub mod recus;
pub mod releve;
pub mod session;
pub mod statut;
pub mod storage;
#[cfg(feature = "tor")]
pub mod tor;
pub mod webtunnel;
pub mod transport;
pub mod version;

#[cfg(test)]
mod tests {
    #[test]
    fn degrade_du_logo_du_vert_au_blanc() {
        assert_eq!(super::couleur_logo(0, 43), (34, 197, 94));
        assert_eq!(super::couleur_logo(42, 43), (240, 253, 244));
        assert_eq!(super::couleur_logo(500, 43), (240, 253, 244), "au-delà : borné");
        assert!(super::LOGO.lines().count() >= 4);
    }

    /// Le logo est un bloc : la fenêtre le centre ligne par ligne, une
    /// ligne plus courte (espaces de fin retirés) se décalait.
    #[test]
    fn logo_en_bloc_de_lignes_de_meme_largeur() {
        let largeurs: Vec<usize> = super::LOGO.lines().map(|l| l.chars().count()).collect();
        assert!(largeurs.iter().all(|l| *l == largeurs[0]), "largeurs : {largeurs:?}");
    }
}
