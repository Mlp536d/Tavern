//! Couche 3 : le flux en clair (type, nom, contenu), comme s'il venait
//! d'être déchiffré. C'est là que vivent les champs de longueur contrôlés
//! par l'expéditeur.
#![no_main]

use libfuzzer_sys::fuzz_target;
use taverne::envelope::fuzzing;

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = fuzzing::parse_stream(data) {
        // Rien ne peut sortir de plus gros que ce qui est entré.
        assert!(p.content.len() + p.name.len() <= data.len());
    }
});
