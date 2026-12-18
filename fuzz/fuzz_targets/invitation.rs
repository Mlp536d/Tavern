//! Invitation par code : code saisi (recopié d'un message du contact),
//! message de l'invité lu par l'hôte, réponse de l'hôte lue par l'invité,
//! et leur clair (annonce de version, puis bundle). Qui a le code peut
//! envoyer n'importe quoi dans l'échange.
#![no_main]

use libfuzzer_sys::fuzz_target;
use tavern::invitation::fuzzing;

fuzz_target!(|data: &[u8]| {
    // Premier octet : ce qu'on essaie ; le reste est le code saisi, ou
    // altère un message valide (OU exclusif). Refusé ou accepté, jamais de
    // panique ; un message accepté est l'original.
    let Some((&choix, reste)) = data.split_first() else { return };
    match choix % 4 {
        0 => fuzzing::code(reste),
        1 => fuzzing::message_invite(reste),
        2 => fuzzing::message_hote(reste),
        _ => fuzzing::clair(reste),
    }
});
