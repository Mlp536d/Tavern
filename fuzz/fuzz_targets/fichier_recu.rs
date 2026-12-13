//! Fichier reçu chiffré (`recus/*.tvr`) relu depuis le disque, peut-être
//! altéré par quelqu'un qui y a accès ; et sa méta, lue derrière l'AEAD.
#![no_main]

use libfuzzer_sys::fuzz_target;
use taverne::recus::fuzzing::{dechiffrer_tout, meta_from_bytes};

fuzz_target!(|data: &[u8]| {
    // Méta en clair (après déchiffrement) : refusée ou acceptée, jamais de panique.
    let _ = meta_from_bytes(data);
    // Fichier entier : sans la clé, aucun fichier forgé ne doit s'ouvrir.
    if dechiffrer_tout(&[7; 32], data).is_ok() {
        panic!("fichier reçu forgé accepté");
    }
});
