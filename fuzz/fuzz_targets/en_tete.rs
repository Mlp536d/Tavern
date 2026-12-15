//! En-tête du Double Ratchet en clair, tel qu'un contact peut le forger
//! derrière l'AEAD : clés publiques X25519 et ML-KEM, chiffré ML-KEM,
//! compteurs. Il est présenté au cliquet d'une vraie session.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tavern::ratchet::{Ratchet, fuzzing::recevoir_en_tete};

fuzz_target!(|data: &[u8]| {
    // Premier octet : chaîne courante ou suivante ; le reste altère un
    // en-tête valide (OU exclusif). Refusé ou accepté, jamais de panique ;
    // un état accepté se relit à l'identique.
    let Some((&choix, masque)) = data.split_first() else { return };
    if let Ok(Some(etat)) = recevoir_en_tete(masque, choix & 1 == 1) {
        let r = Ratchet::from_bytes(&etat).expect("état accepté illisible");
        assert_eq!(r.to_bytes(), etat, "aller-retour de l'état");
    }
});
