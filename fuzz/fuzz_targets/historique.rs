//! Tranche d'historique chiffrée (`historique/*/*.tvh`) relue depuis le
//! disque, peut-être altérée par quelqu'un qui y a accès ; et son clair,
//! lu derrière l'AEAD.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tavern::historique::fuzzing::{decoder_clair, encoder_entrees, ouvrir_tranche};

fuzz_target!(|data: &[u8]| {
    // Clair (après déchiffrement) : refusé ou accepté, jamais de panique ;
    // et ce qui est accepté se ré-encode à l'identique.
    if let Ok(entrees) = decoder_clair(data) {
        assert_eq!(decoder_clair(&encoder_entrees(&entrees)).ok(), Some(entrees), "aller-retour");
    }
    // Tranche entière : sans la clé, aucune tranche forgée ne doit s'ouvrir.
    if ouvrir_tranche(&[7; 32], &[3; 16], 0, data).is_ok() {
        panic!("tranche d'historique forgée acceptée");
    }
});
