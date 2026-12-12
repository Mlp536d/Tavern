//! Couche 1 : une enveloppe entière, telle que trouvée dans la boîte aux lettres.
//! Vérifie qu'aucun fichier, même hostile, ne fait paniquer `relever`.
//! (Sans la clé, le fuzzer s'arrête à l'AEAD : les couches internes ont leurs propres cibles.)
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use taverne::{envelope, identity::Identity};

static MOI: OnceLock<Identity> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let moi = MOI.get_or_init(Identity::generate);
    if let Ok(Some(_)) = envelope::open(moi, data) {
        panic!("une enveloppe forgée au hasard a été acceptée");
    }
});
