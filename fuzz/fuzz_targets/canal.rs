//! Canal entre pairs (protocole TVT2) : ouverture lue par le service, réponse
//! lue par le client, enregistrements lus de part et d'autre. Tout pair
//! (ou un imposteur du service onion) peut en envoyer.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tavern::canal::fuzzing;

fuzz_target!(|data: &[u8]| {
    // Premier octet : ce qu'on altère ; le reste altère une poignée de main
    // valide (OU exclusif). Refusé ou accepté, jamais de panique ; ce qui est
    // accepté est l'original (identité du client, réponse, enregistrements).
    let Some((&choix, masque)) = data.split_first() else { return };
    match choix % 3 {
        0 => fuzzing::ouverture(masque),
        1 => fuzzing::reponse(masque),
        _ => fuzzing::enregistrements(masque),
    }
});
