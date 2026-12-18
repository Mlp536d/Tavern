//! Versions annoncées entre pairs.
//!
//! Chaque connexion du canal TVT2 commence par une **annonce** dans chaque
//! sens (voir [`crate::protocole`]), et les deux messages d'une invitation
//! par code en portent une (voir [`crate::invitation`]) :
//!
//! ```text
//! annonce = majeure (u8) | capacités (u64 BE)      9 octets
//! ```
//!
//! La majeure est celle de tavern : toutes les 1.x se parlent. Avec une
//! autre majeure, rien ne passe, et chaque côté le dit clairement. Les
//! capacités sont des bits, un par fonction ajoutée au fil des 1.x : on ne
//! se sert d'une fonction que si l'autre l'a annoncée, et un bit inconnu
//! est ignoré. La 1.0 n'en annonce aucune.
//!
//! Les enveloppes, elles, ne peuvent rien porter (elles doivent paraître
//! aléatoires) : une 1.x qui en change le format retiendra, par contact, ce
//! qu'il a annoncé, et gardera l'ancien format pour les autres.

use anyhow::{Result, bail};

/// Version majeure de tavern.
pub const MAJEURE: u8 = 1;
/// Fonctions optionnelles de cette version (aucune en 1.0).
pub const CAPACITES: u64 = 0;
/// Longueur d'une annonce encodée.
pub const ANNONCE_LEN: usize = 1 + 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Annonce {
    pub majeure: u8,
    pub capacites: u64,
}

impl Annonce {
    /// Celle de cette version.
    pub const NOTRE: Annonce = Annonce { majeure: MAJEURE, capacites: CAPACITES };

    pub fn encoder(&self) -> [u8; ANNONCE_LEN] {
        let mut b = [0u8; ANNONCE_LEN];
        b[0] = self.majeure;
        b[1..].copy_from_slice(&self.capacites.to_be_bytes());
        b
    }

    /// Décode exactement [`ANNONCE_LEN`] octets.
    pub fn decoder(b: &[u8]) -> Result<Annonce> {
        let Ok(b) = <&[u8; ANNONCE_LEN]>::try_from(b) else { bail!("invalid version announcement") };
        let mut c = [0u8; 8];
        c.copy_from_slice(&b[1..]);
        Ok(Annonce { majeure: b[0], capacites: u64::from_be_bytes(c) })
    }

    /// Vrai si l'autre côté parle la même version majeure que nous.
    pub fn compatible(&self) -> bool {
        self.majeure == MAJEURE
    }

    /// Fonctions que les deux côtés connaissent : les seules dont on se sert.
    pub fn communes(&self) -> u64 {
        self.capacites & CAPACITES
    }
}

/// Erreur : l'autre côté a annoncé cette version majeure, pas la nôtre.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MajeureIncompatible(pub u8);

impl std::fmt::Display for MajeureIncompatible {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "your contact uses {}", conseil(self.0))
    }
}

impl std::error::Error for MajeureIncompatible {}

/// Ce qu'on dit d'un correspondant qui a annoncé la majeure `majeure`,
/// après « X uses ».
pub fn conseil(majeure: u8) -> String {
    let quoi = if majeure > MAJEURE { "update tavern to reach them" } else { "they need to update tavern" };
    format!("tavern {majeure}.x, which cannot talk with this version ({MAJEURE}.x): {quoi}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// La majeure annoncée suit celle de Cargo.toml : passer à 2.0 sans la
    /// changer ferait croire aux 1.x qu'on leur parle encore.
    #[test]
    fn majeure_du_paquet() {
        assert_eq!(MAJEURE.to_string(), env!("CARGO_PKG_VERSION_MAJOR"));
    }

    #[test]
    fn annonce_aller_retour() {
        let a = Annonce { majeure: 7, capacites: 0x0102_0304_0506_0708 };
        let b = a.encoder();
        assert_eq!(b, [7, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(Annonce::decoder(&b).unwrap(), a);
        assert!(Annonce::decoder(&b[..8]).is_err(), "tronquée");
        assert!(Annonce::decoder(&[&b[..], &[0]].concat()).is_err(), "trop longue");
    }

    /// Une capacité inconnue est ignorée ; seule la majeure décide.
    #[test]
    fn majeure_seule_decide() {
        let futur = Annonce { majeure: MAJEURE, capacites: u64::MAX };
        assert!(futur.compatible());
        assert_eq!(futur.communes(), CAPACITES);
        assert!(!Annonce { majeure: MAJEURE + 1, capacites: 0 }.compatible());
        assert!(conseil(MAJEURE + 1).contains("update tavern to reach them"));
        assert!(conseil(0).contains("they need to update"));
    }
}
