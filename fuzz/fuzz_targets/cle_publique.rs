//! Import d'une clé publique de contact ("taverne1:..."), donnée par un tiers.
#![no_main]

use libfuzzer_sys::fuzz_target;
use taverne::identity::PublicBundle;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = PublicBundle::import(s);
        // Avec le préfixe, pour atteindre le décodage base64 et les clés.
        let _ = PublicBundle::import(&format!("taverne1:{s}"));
    }
});
