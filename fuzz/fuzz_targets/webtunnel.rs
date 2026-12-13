//! Ponts WebTunnel : la ligne de pont (collée par l'utilisateur, souvent
//! copiée d'une source inconnue) et la réponse HTTP du site (réseau) sont
//! hostiles.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tavern::webtunnel::{Pont, verifier_reponse};

fuzz_target!(|data: &[u8]| {
    // Refusée ou acceptée : jamais de panique.
    let _ = verifier_reponse(data);
    // Une ligne acceptée se relit à l'identique depuis sa forme canonique,
    // et sa requête HTTP n'a pas de saut de ligne en trop (pas d'injection).
    if let Ok(p) = Pont::lire(&String::from_utf8_lossy(data)) {
        assert_eq!(Pont::lire(&p.to_string()).unwrap(), p);
        assert_eq!(p.requete().matches("\r\n").count(), 6);
    }
});
