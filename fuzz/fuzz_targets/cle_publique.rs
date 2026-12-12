//! Import d'une clé publique de contact ("taverne2:..."), donnée par un tiers.
#![no_main]

use libfuzzer_sys::fuzz_target;
use taverne::identity::{BUNDLE_PREFIX, PublicBundle};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = PublicBundle::import(s);
        // Avec le préfixe, pour atteindre le décodage base64 et les clés.
        let _ = PublicBundle::import(&format!("{BUNDLE_PREFIX}{s}"));
    }
});
