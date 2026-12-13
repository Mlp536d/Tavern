//! taverne : bibliothèque (crypto, identité, format d'enveloppe).
//!
//! Le binaire (`main.rs`) n'est qu'une interface en ligne de commande par-dessus.
//! Séparer la bibliothèque permet aux cibles de fuzzing (`fuzz/`) d'appeler
//! directement les parseurs.

pub mod client;
pub mod commande;
pub mod crypto;
pub mod dossier;
pub mod effacement;
pub mod envelope;
pub mod group;
pub mod handshake;
pub mod identity;
pub mod morceaux;
pub mod protocole;
pub mod ratchet;
#[cfg(feature = "tor")]
pub mod reseau;
pub mod recus;
pub mod session;
pub mod statut;
pub mod storage;
#[cfg(feature = "tor")]
pub mod tor;
pub mod transport;
