//! Couche 2 : découpage en blocs et champ « longueur utile » de chaque bloc.
//! Le contenu en clair des blocs est choisi par le fuzzer, puis chiffré avec
//! une clé connue pour passer l'AEAD.
#![no_main]

use libfuzzer_sys::fuzz_target;
use taverne::envelope::{CHUNK_DATA, CHUNK_PT, fuzzing};

fuzz_target!(|data: &[u8]| {
    if let Ok(Some(stream)) = fuzzing::open_chunks_plain(&[7u8; 32], &[1u8; 16], data) {
        let n = data.len().div_ceil(CHUNK_PT).max(1);
        assert!(stream.len() <= n * CHUNK_DATA);
    }
});
