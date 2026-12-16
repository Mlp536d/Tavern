//! Tranche d'historique chiffrée (`historique/*/*.tvh`) et fichier des
//! sessions confirmées (`historique/confirmees.tvc`) relus depuis le disque,
//! peut-être altérés par quelqu'un qui y a accès ; et leur clair, lu
//! derrière l'AEAD.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tavern::historique::fuzzing::{
    decoder_clair, decoder_clair_confirmees, encoder_clair_confirmees, encoder_entrees, ouvrir_fichier_confirmees, ouvrir_tranche,
};

fuzz_target!(|data: &[u8]| {
    // Clair (après déchiffrement) : refusé ou accepté, jamais de panique ;
    // et ce qui est accepté se ré-encode à l'identique.
    if let Ok(entrees) = decoder_clair(data) {
        assert_eq!(decoder_clair(&encoder_entrees(&entrees)).ok(), Some(entrees), "aller-retour");
    }
    if let Ok(confirmees) = decoder_clair_confirmees(data) {
        assert_eq!(decoder_clair_confirmees(&encoder_clair_confirmees(&confirmees)).ok(), Some(confirmees), "aller-retour");
    }
    // Fichier entier : sans la clé, aucun fichier forgé ne doit s'ouvrir.
    if ouvrir_tranche(&[7; 32], &[3; 16], 0, data).is_ok() {
        panic!("tranche d'historique forgée acceptée");
    }
    if ouvrir_fichier_confirmees(&[7; 32], data).is_ok() {
        panic!("sessions confirmées forgées acceptées");
    }
});
