//! Dossier reçu : archive tar déchiffrée, écrite par un contact peut-être
//! hostile. `verifier` doit la refuser ou n'accepter que des chemins sûrs ;
//! `extraire` n'écrit que ce que `verifier` a accepté, donc vérifier les
//! chemins ici suffit (sans toucher au disque, pour garder le fuzzing rapide).
#![no_main]

use libfuzzer_sys::fuzz_target;
use taverne::dossier::{nombre_de_fichiers, verifier, Entree, MAX_ENTREES, MAX_PROFONDEUR};

fuzz_target!(|data: &[u8]| {
    let Ok(entrees) = verifier(data) else { return };
    assert!(entrees.len() <= MAX_ENTREES);
    for e in &entrees {
        let chemin = match e {
            Entree::Dossier(c) => c,
            Entree::Fichier(c, _) => c,
        };
        assert!(!chemin.is_empty() && chemin.len() <= MAX_PROFONDEUR, "profondeur : {chemin:?}");
        for c in chemin {
            // Aucun composant ne doit sortir du dossier ni désigner une racine.
            assert!(!c.is_empty() && c != "." && c != "..", "composant piégé : {chemin:?}");
            assert!(!c.contains(['/', '\\', ':', '\0']), "séparateur dans un nom : {chemin:?}");
        }
    }
    let fichiers = entrees.iter().filter(|e| matches!(e, Entree::Fichier(..))).count();
    assert_eq!(nombre_de_fichiers(&entrees) as usize, fichiers);
});
