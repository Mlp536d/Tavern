//! Réseau : Tor en Rust pur (arti), embarqué dans taverne.
//!
//! Aucun Tor à installer : arti tourne dans le processus. Son état (gardes,
//! annuaire en cache) vit dans le dossier de données (`tor/`), donc reste
//! portable et part avec l'effacement d'urgence. Les clés des services onion
//! ne sont jamais écrites sur le disque : le keystore d'arti est en mémoire
//! (`ephemeral`), et la clé onion sera dérivée de l'identité (étape 6.3).
//!
//! Le reste de taverne est synchrone : ce module garde son propre runtime
//! tokio et n'expose que des fonctions bloquantes.

use anyhow::{Context, Result};
use arti_client::config::TorClientConfigBuilder;
use arti_client::{TorClient, TorClientConfig};
use std::path::Path;
use std::time::{Duration, Instant};
use tor_config::ExplicitOrAuto;
use tor_keymgr::config::ArtiKeystoreKind;

/// Dossier de Tor dans le dossier de données.
pub const DOSSIER: &str = "tor";

/// Configuration d'arti pour le dossier de données `data` : état et cache
/// dans `data/tor/`, keystore en mémoire seulement.
pub fn configuration(data: &Path) -> Result<TorClientConfig> {
    let tor = data.join(DOSSIER);
    let mut b = TorClientConfigBuilder::from_directories(tor.join("etat"), tor.join("cache"));
    b.storage().keystore().primary().kind(ExplicitOrAuto::Explicit(ArtiKeystoreKind::Ephemeral));
    b.build().context("configuration de Tor invalide")
}

/// Runtime tokio pour Tor. Installe d'abord le fournisseur crypto de rustls
/// (RustCrypto, Rust pur), une fois pour tout le processus.
pub(crate) fn runtime() -> Result<tokio::runtime::Runtime> {
    // Erreur ignorée : un fournisseur est déjà installé (appel précédent).
    let _ = rustls_rustcrypto::provider().install_default();
    tokio::runtime::Builder::new_multi_thread().enable_all().build().context("démarrage du runtime réseau")
}

/// Se connecte au réseau Tor (amorçage) et renvoie le temps qu'il a fallu.
/// `progres` reçoit l'état de l'amorçage à chaque changement.
pub fn tester(data: &Path, mut progres: impl FnMut(&str) + Send + 'static) -> Result<Duration> {
    let rt = runtime()?;
    rt.block_on(async {
        let debut = Instant::now();
        let client = TorClient::builder().config(configuration(data)?).create_unbootstrapped().context("création du client Tor")?;
        // Suivi de l'amorçage, une fois par seconde, sans répéter le même état.
        let suivi = client.clone();
        let tache = tokio::spawn(async move {
            let mut dernier = String::new();
            loop {
                let s = suivi.bootstrap_status().to_string();
                if s != dernier {
                    progres(&s);
                    dernier = s;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let r = client.bootstrap().await.context("connexion au réseau Tor impossible");
        tache.abort();
        r?;
        Ok(debut.elapsed())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_dans_le_dossier_de_donnees() {
        let d = std::env::temp_dir().join(format!("taverne-tor-{}", std::process::id()));
        let c = configuration(&d).unwrap();
        // Le keystore est en mémoire : rien de secret dans data/tor.
        let ks = c.keystore();
        assert!(format!("{:?}", ks.primary()).contains("Ephemeral"), "{ks:?}");
    }
}
