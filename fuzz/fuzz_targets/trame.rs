//! Trame reçue d'un pair sur le réseau (protocole entre services onion) :
//! n'importe qui connaissant une adresse onion peut en envoyer.
#![no_main]

use libfuzzer_sys::fuzz_target;
use taverne::protocole::{decoder, encoder};

fuzz_target!(|data: &[u8]| {
    // Refusée, incomplète ou acceptée : jamais de panique. Une trame
    // acceptée tient dans ce qui a été lu et se réencode à l'identique.
    if let Ok(Some((t, n))) = decoder(data) {
        assert!(n <= data.len());
        assert_eq!(encoder(&t).expect("trame acceptée non encodable"), &data[..n]);
    }
});
