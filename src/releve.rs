//! Relève en arrière-plan, pour les interfaces (salon et fenêtre).
//!
//! Un fil dédié lit les messages arrivés ([`Client::receive`]) et passe
//! chaque événement à l'interface par un canal : l'interface reste réactive
//! pendant une longue relève (gros fichier à assembler et à ranger, verrou
//! du dossier de données tenu par un autre programme tavern). Les envois
//! restent dans l'interface : pendant une relève, un envoi attend son tour
//! (verrou du dossier).
//!
//! La garantie de la relève est conservée : un événement est confié au
//! canal **avant** que le client ne consomme son message. Si l'interface a
//! disparu, ou si le fil s'arrête, le message reste dans la file d'arrivée
//! et sera relu.

use crate::client::{Client, Event, ReceiveOptions, Summary};
use crate::transport::Transport;
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

/// Ce que le fil de relève renvoie à l'interface.
#[derive(Debug)]
pub enum Retour {
    /// Un message arrivé (ou un avertissement), à afficher.
    Evenement(Event),
    /// Fin d'une relève : son bilan, ou son erreur.
    Fin(anyhow::Result<Summary>),
}

/// Le fil de relève. Lâché, il s'arrête au plus tard à l'événement suivant,
/// et on l'attend : plus rien n'est écrit ensuite (effacement d'urgence).
pub struct Releveur {
    demandes: Option<mpsc::Sender<()>>,
    retours: mpsc::Receiver<Retour>,
    arret: Arc<AtomicBool>,
    /// Une relève est demandée et pas encore finie.
    en_cours: Cell<bool>,
    fil: Option<thread::JoinHandle<()>>,
}

impl Releveur {
    /// Lance le fil. Chaque relève retire de la file d'arrivée ce qu'elle a lu.
    pub fn lancer(client: Arc<Client>, transport: Arc<dyn Transport + Send + Sync>) -> std::io::Result<Releveur> {
        let (demandes, demandees) = mpsc::channel::<()>();
        let (envoi, retours) = mpsc::channel();
        let arret = Arc::new(AtomicBool::new(false));
        let stop = arret.clone();
        let fil = thread::Builder::new().name("releve".into()).spawn(move || {
            let opts = ReceiveOptions { delete: true };
            while demandees.recv().is_ok() {
                let r = client.receive(transport.as_ref(), &opts, |e| {
                    // Refuser l'événement laisse son message dans la file.
                    if stop.load(Ordering::Relaxed) {
                        anyhow::bail!("relève arrêtée");
                    }
                    envoi.send(Retour::Evenement(e)).map_err(|_| anyhow::anyhow!("interface fermée"))
                });
                if envoi.send(Retour::Fin(r)).is_err() {
                    break;
                }
            }
        })?;
        Ok(Releveur { demandes: Some(demandes), retours, arret, en_cours: Cell::new(false), fil: Some(fil) })
    }

    /// Demande une relève ; sans effet si une relève est déjà en cours.
    pub fn demander(&self) {
        if !self.en_cours.get()
            && let Some(d) = &self.demandes
        {
            self.en_cours.set(d.send(()).is_ok());
        }
    }

    /// Vrai d'une demande jusqu'à ce que [`Releveur::recevoir`] rende sa fin.
    pub fn en_cours(&self) -> bool {
        self.en_cours.get()
    }

    /// Ce que le fil a renvoyé depuis le dernier appel, sans attendre.
    pub fn recevoir(&self) -> Vec<Retour> {
        let v: Vec<Retour> = self.retours.try_iter().collect();
        if v.iter().any(|r| matches!(r, Retour::Fin(_))) {
            self.en_cours.set(false);
        }
        v
    }
}

impl Drop for Releveur {
    fn drop(&mut self) {
        self.arret.store(true, Ordering::Relaxed);
        // Plus de demandes : le fil sort de sa boucle après la relève en cours.
        self.demandes = None;
        if let Some(f) = self.fil.take() {
            let _ = f.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{Content, Target};
    use crate::transport::BoiteDossier;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    const PASS: &[u8] = b"phrase de test assez longue";

    struct Dossier(PathBuf);

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Attend la fin de la relève en cours, en gardant ce qui arrive.
    fn attendre(r: &Releveur) -> Vec<Retour> {
        let debut = Instant::now();
        let mut v = Vec::new();
        while r.en_cours() {
            assert!(debut.elapsed() < Duration::from_secs(30), "relève trop longue");
            v.extend(r.recevoir());
            thread::sleep(Duration::from_millis(5));
        }
        v
    }

    #[test]
    fn releve_dans_un_fil() {
        let d = Dossier(std::env::temp_dir().join(format!("tavern-releve-{}", rand::random::<u64>())));
        std::fs::create_dir_all(d.0.join("boite")).unwrap();
        let boite = Arc::new(BoiteDossier::new(d.0.join("boite")));
        let alice = Client::init(&d.0.join("alice"), PASS).unwrap();
        let bob = Arc::new(Client::init(&d.0.join("bob"), PASS).unwrap());
        alice.add_contact("bob", &bob.public().export()).unwrap();
        bob.add_contact("alice", &alice.public().export()).unwrap();
        let r = Releveur::lancer(bob.clone(), boite.clone()).unwrap();

        // Rien d'arrivé : une fin sans événement.
        r.demander();
        assert!(r.en_cours());
        let v = attendre(&r);
        assert!(matches!(&v[..], [Retour::Fin(Ok(b))] if b.new == 0), "{v:?}");

        alice.send(Target::Contact("bob"), Content::Text("un".into()), boite.as_ref()).unwrap();
        alice.send(Target::Contact("bob"), Content::Text("deux".into()), boite.as_ref()).unwrap();
        r.demander();
        r.demander(); // déjà en cours : sans effet
        let v = attendre(&r);
        let mut textes: Vec<&str> = v
            .iter()
            .filter_map(|x| match x {
                Retour::Evenement(Event::Text { text, .. }) => Some(text.as_str()),
                _ => None,
            })
            .collect();
        textes.sort();
        assert_eq!(textes, ["deux", "un"]);
        assert!(matches!(v.last(), Some(Retour::Fin(Ok(b))) if b.new == 2));
        // Lus : retirés de la file.
        r.demander();
        let v = attendre(&r);
        assert!(matches!(&v[..], [Retour::Fin(Ok(b))] if b.new == 0), "{v:?}");
    }

    /// Lâché pendant une relève, le fil s'arrête avant le message suivant,
    /// qui reste dans la file ; lâcher attend le fil.
    #[test]
    fn arret_laisse_les_messages_non_lus() {
        let d = Dossier(std::env::temp_dir().join(format!("tavern-releve-{}", rand::random::<u64>())));
        let boite = Arc::new(BoiteDossier::new(d.0.join("boite")));
        let alice = Client::init(&d.0.join("alice"), PASS).unwrap();
        let bob = Arc::new(Client::init(&d.0.join("bob"), PASS).unwrap());
        alice.add_contact("bob", &bob.public().export()).unwrap();
        bob.add_contact("alice", &alice.public().export()).unwrap();
        for t in ["un", "deux", "trois"] {
            alice.send(Target::Contact("bob"), Content::Text(t.into()), boite.as_ref()).unwrap();
        }
        let r = Releveur::lancer(bob.clone(), boite.clone()).unwrap();
        r.arret.store(true, Ordering::Relaxed);
        r.demander();
        drop(r);
        // Rien n'a été consommé : une nouvelle relève lit les trois.
        let mut lus = 0;
        bob.receive(boite.as_ref(), &ReceiveOptions::default(), |e| {
            lus += usize::from(matches!(e, Event::Text { .. }));
            Ok(())
        })
        .unwrap();
        assert_eq!(lus, 3);
    }
}
