//! Couche 1 : une enveloppe entière, telle que trouvée dans la boîte aux lettres.
//! Vérifie qu'aucun fichier, même hostile, ne fait paniquer `relever` :
//! lecture de l'en-tête, essai des sessions, puis poignée de main (ML-KEM,
//! X25519 de petit ordre...). Sans les clés, le fuzzer s'arrête aux AEAD :
//! les couches internes ont leurs propres cibles.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use taverne::envelope::{self, Kind};
use taverne::identity::{Identity, PublicBundle};
use taverne::session::{self, Lookup, Sessions};

struct Monde {
    moi: Identity,
    contacts: Vec<PublicBundle>,
    sessions: Vec<Sessions>,
}

static MONDE: OnceLock<Monde> = OnceLock::new();

fn monde() -> Monde {
    // Un contact avec qui une conversation est en cours, pour que l'essai
    // des sessions existantes soit lui aussi exercé.
    let (moi, alice) = (Identity::generate(), Identity::generate());
    let mut chez_alice = Sessions::default();
    let out = chez_alice.prepare_send(&alice, &moi.public).unwrap();
    let env = envelope::seal(&out, Kind::Text, "", b"bonjour").unwrap();
    let contacts = vec![alice.public.clone()];
    let mut sessions = vec![Sessions::default()];
    let (init, header) = envelope::split_header(&env).unwrap();
    if let Ok(Lookup::Found(f)) = session::lookup(&moi, &contacts, &sessions, Some(&init), &header) {
        sessions[0].commit(*f);
    }
    Monde { moi, contacts, sessions }
}

fuzz_target!(|data: &[u8]| {
    let m = MONDE.get_or_init(monde);
    let _ = envelope::id(data);
    let Ok((init, header)) = envelope::split_header(data) else { return };
    if let Ok(Lookup::Found(_)) = session::lookup(&m.moi, &m.contacts, &m.sessions, Some(&init), &header) {
        panic!("un en-tête forgé au hasard a été reconnu");
    }
});
