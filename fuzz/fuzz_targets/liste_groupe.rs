//! Liste des membres d'un groupe, reçue d'un membre (peut-être hostile) :
//! surnoms, bundles embarqués, compteurs, signature du propriétaire.
#![no_main]

use libfuzzer_sys::fuzz_target;
use taverne::group::Roster;

fuzz_target!(|data: &[u8]| {
    // Sans la clé du propriétaire, aucune liste ne doit être acceptée.
    if Roster::from_bytes(data).is_ok() {
        panic!("liste de groupe forgée acceptée");
    }
});
