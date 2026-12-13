//! Manifeste d'un gros fichier envoyé en morceaux : il arrive d'un contact
//! (ou d'un membre de groupe) dans un message déchiffré, donc hostile.
#![no_main]

use libfuzzer_sys::fuzz_target;
use taverne::morceaux::Manifeste;

fuzz_target!(|data: &[u8]| {
    // Refusé ou accepté : jamais de panique. Un manifeste accepté se
    // réécrit à l'identique (une seule écriture possible).
    if let Ok(m) = Manifeste::from_bytes(data) {
        assert_eq!(m.to_bytes(), data);
        let _ = m.noms();
    }
});
