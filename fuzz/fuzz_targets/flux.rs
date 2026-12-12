//! Couche 3 : le flux en clair (type, nom, expéditeur, signature, contenu),
//! comme s'il venait d'être déchiffré. C'est là que vivent les champs de
//! longueur contrôlés par l'expéditeur.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use taverne::{envelope::fuzzing, identity::Identity};

static MOI: OnceLock<Identity> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let moi = MOI.get_or_init(Identity::generate);
    // Une signature Ed25519 valide ne s'obtient pas au hasard :
    // tout flux arbitraire doit être refusé.
    if fuzzing::parse_stream(&moi.public, &[0u8; 16], data).is_ok() {
        panic!("flux non signé accepté");
    }
});
