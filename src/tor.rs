//! Réseau : Tor en Rust pur (arti), embarqué dans tavern.
//!
//! Aucun Tor à installer : arti tourne dans le processus. Son état (gardes,
//! annuaire en cache) vit dans le dossier de données (`tor/`), donc reste
//! portable et part avec l'effacement d'urgence. Les clés des services onion
//! ne sont jamais écrites sur le disque : le keystore d'arti est en mémoire
//! (`ephemeral`).
//!
//! **Adresse onion.** Chaque identité a un service onion, dont la clé est
//! dérivée de la clé d'identité Ed25519 par « blinding », la technique que
//! Tor utilise lui-même pour ses clés de période (rend-spec-v3, A.2) :
//!
//! ```text
//! h       = SHA-256("taverne-v2/onion" || clé publique Ed25519)
//! adresse = clé publique · h      (calculable par quiconque a le bundle)
//! secret  = secret · h            (calculable par le seul propriétaire)
//! ```
//!
//! Le bundle public ne change donc pas : un contact calcule l'adresse de
//! l'autre à partir de sa clé. La clé onion est distincte de la clé de
//! signature (contexte de domaine propre) et n'existe qu'en mémoire.
//! Contrepartie : connaissant `h`, la clé onion privée donne la clé
//! d'identité privée ; les deux vivent dans le même processus.
//!
//! Le reste de tavern est synchrone : ce module garde son propre runtime
//! tokio et n'expose que des fonctions bloquantes.

use anyhow::{Context, Result, anyhow, bail};
use crate::webtunnel::{self, Pont};
use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BoolOrAuto, BridgeConfigBuilder, TorClientConfigBuilder};
use arti_client::config::onion_service::OnionServiceConfigBuilder;
use arti_client::{TorClient, TorClientConfig};
use futures::io::{AsyncReadExt, AsyncWriteExt};
use futures::StreamExt;
use safelog::DisplayRedacted;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use tor_config::ExplicitOrAuto;
use tor_hscrypto::pk::{HsClientDescEncKey, HsClientDescEncSecretKey, HsId, HsIdKey, HsIdKeypair};
use tor_keymgr::KeystoreSelector;
use tor_hsservice::HsNickname;
use tor_hsservice::config::restricted_discovery::HsClientNickname;
use tor_hsservice::status::State;
use tor_keymgr::config::ArtiKeystoreKind;
use tor_llcrypto::pk::{curve25519, ed25519, keymanip};
use zeroize::Zeroizing;

/// Dossier de Tor dans le dossier de données.
pub const DOSSIER: &str = "tor";
/// Contexte de domaine du facteur de blinding de l'adresse onion.
const ONION_CTX: &[u8] = b"taverne-v2/onion";
/// Port virtuel du service onion (un service onion n'a pas de vrai port).
pub const PORT: u16 = 1;
/// Délai maximal pour publier le service ou joindre un pair.
pub(crate) const DELAI: Duration = Duration::from_secs(180);

/// Facteur de blinding `h` pour la clé publique Ed25519 `ed`.
fn facteur(ed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ONION_CTX);
    h.update(ed);
    h.finalize().into()
}

/// Identifiant onion (HsId) d'une identité, depuis sa clé publique Ed25519.
fn hsid(ed: &ed25519_dalek::VerifyingKey) -> Result<HsId> {
    let pk = ed25519::PublicKey::from_bytes(ed.as_bytes()).map_err(|_| anyhow!("clé Ed25519 invalide"))?;
    let b = keymanip::blind_pubkey(&pk, facteur(ed.as_bytes())).map_err(|e| anyhow!("adresse onion : {e}"))?;
    Ok(HsId::from(HsIdKey::from(b)))
}

/// Adresse onion (« xxxx.onion ») d'une identité, depuis sa clé publique.
pub fn adresse_onion(ed: &ed25519_dalek::VerifyingKey) -> Result<String> {
    Ok(hsid(ed)?.display_unredacted().to_string())
}

/// Clé du service onion, dérivée de la clé d'identité privée. Ne sort
/// jamais de la mémoire (keystore éphémère d'arti).
pub(crate) fn cle_onion(ed: &ed25519_dalek::SigningKey) -> Result<HsIdKeypair> {
    // La clé d'arti enveloppe sa propre SigningKey : on passe par la graine.
    let graine = Zeroizing::new(ed.to_bytes());
    let kp = ed25519::Keypair::from_bytes(&graine);
    let etendue = ed25519::ExpandedKeypair::from(&kp);
    let b = keymanip::blind_keypair(&etendue, facteur(ed.verifying_key().as_bytes())).map_err(|e| anyhow!("clé onion : {e}"))?;
    Ok(HsIdKeypair::from(b))
}

/// Configuration d'arti pour le dossier de données `data` : état et cache
/// dans `data/tor/`, keystore en mémoire seulement. Avec des `ponts`, Tor
/// n'entre dans le réseau que par eux, à travers le serveur WebTunnel local
/// `relais` (voir [`crate::webtunnel`]).
pub fn configuration(data: &Path, ponts: &[Pont], relais: Option<SocketAddr>) -> Result<TorClientConfig> {
    let tor = data.join(DOSSIER);
    let mut b = TorClientConfigBuilder::from_directories(tor.join("etat"), tor.join("cache"));
    if let (false, Some(relais)) = (ponts.is_empty(), relais) {
        for p in ponts {
            let pont: BridgeConfigBuilder = p.to_string().parse().map_err(|e| anyhow!("pont refusé par Tor : {e}"))?;
            b.bridges().bridges().push(pont);
        }
        let mut t = TransportConfigBuilder::default();
        t.protocols(vec![webtunnel::TRANSPORT.parse().map_err(|e| anyhow!("transport : {e}"))?]).proxy_addr(relais);
        b.bridges().transports().push(t);
        // Jamais d'entrée directe : sans pont joignable, Tor ne démarre pas.
        b.bridges().enabled(BoolOrAuto::Explicit(true));
    }
    b.storage().keystore().primary().kind(ExplicitOrAuto::Explicit(ArtiKeystoreKind::Ephemeral));
    // arti refuse un dossier que d'autres pourraient lire ou modifier. Sur un
    // système de fichiers sans droits (FAT ou exFAT d'une clé USB, en mode
    // portable), tout fichier paraît ouvert à tous et Tor ne démarrerait
    // jamais : on lève alors la vérification. Rien de secret n'est dans
    // `tor/` (les clés sont en mémoire), et qui a la clé USB en main peut de
    // toute façon tout y modifier.
    if !droits_respectes(&tor) {
        b.storage().permissions().dangerously_trust_everyone();
    }
    b.build().context("configuration de Tor invalide")
}

/// Vrai si le système de fichiers de `dossier` applique les droits Unix :
/// un fichier témoin restreint au propriétaire (0600) doit le rester.
/// Sous Windows, arti ne vérifie pas ces droits : toujours vrai.
#[cfg(unix)]
fn droits_respectes(dossier: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let temoin = dossier.join(".droits-tavern");
    let essai = || -> std::io::Result<bool> {
        std::fs::create_dir_all(dossier)?;
        std::fs::write(&temoin, b"")?;
        std::fs::set_permissions(&temoin, std::fs::Permissions::from_mode(0o600))?;
        Ok(std::fs::metadata(&temoin)?.permissions().mode() & 0o077 == 0)
    };
    let r = essai().unwrap_or(true);
    let _ = std::fs::remove_file(&temoin);
    r
}

#[cfg(not(unix))]
fn droits_respectes(_dossier: &Path) -> bool {
    true
}

/// Runtime tokio pour Tor. Installe d'abord le fournisseur crypto de rustls
/// (RustCrypto, Rust pur), une fois pour tout le processus.
pub(crate) fn runtime() -> Result<tokio::runtime::Runtime> {
    // Erreur ignorée : un fournisseur est déjà installé (appel précédent).
    let _ = rustls_rustcrypto::provider().install_default();
    tokio::runtime::Builder::new_multi_thread().enable_all().build().context("démarrage du runtime réseau")
}

/// Client Tor de tavern.
pub(crate) type Client = std::sync::Arc<TorClient<tor_rtcompat::PreferredRuntime>>;

/// Client Tor amorcé, par les `ponts` s'il y en a, avec l'état de
/// l'amorçage transmis à `progres` (une fois par seconde, sans répéter le
/// même état). Le relais WebTunnel rendu doit vivre aussi longtemps que le client.
pub(crate) async fn amorcer(
    data: &Path,
    ponts: &[Pont],
    progres: &(impl Fn(&str) + Send + Sync + Clone + 'static),
) -> Result<(Client, Option<webtunnel::Relais>)> {
    let relais = if ponts.is_empty() { None } else { Some(webtunnel::lancer(ponts.to_vec()).await?) };
    let config = configuration(data, ponts, relais.as_ref().map(|r| r.adresse))?;
    let client = TorClient::builder().config(config).create_unbootstrapped().context("création du client Tor")?;
    let suivi = client.clone();
    let p = progres.clone();
    let tache = tokio::spawn(async move {
        let mut dernier = String::new();
        loop {
            let s = suivi.bootstrap_status().to_string();
            if s != dernier {
                p(&s);
                dernier = s;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    let r = client.bootstrap().await.context("connexion au réseau Tor impossible");
    tache.abort();
    r?;
    Ok((client, relais))
}

/// Ouvre un flux vers le service onion de l'identité `ed`. Avec `acces`
/// (secret de découverte du couple, voir
/// [`crate::identity::Identity::secret_decouverte`]), la clé est d'abord
/// remise au keystore d'arti, en mémoire, pour cette seule adresse : elle
/// ouvre le descripteur d'un service en découverte restreinte, et un service
/// ouvert se lit comme avant (aucune entrée pour nous, arti déchiffre sans).
pub(crate) async fn joindre(client: &Client, ed: &[u8; 32], acces: Option<&[u8; 32]>) -> Result<arti_client::DataStream> {
    let ed = ed25519_dalek::VerifyingKey::from_bytes(ed).context("destinataire invalide")?;
    if let Some(secret) = acces {
        let id = hsid(&ed)?;
        // Déterministe : déjà remise lors d'un envoi précédent, c'est la même.
        if client.get_service_discovery_key(id).context("keystore de Tor")?.is_none() {
            let cle = HsClientDescEncSecretKey::from(curve25519::StaticSecret::from(*secret));
            client
                .insert_service_discovery_key(KeystoreSelector::Primary, id, cle)
                .context("clé de découverte refusée par Tor")?;
        }
    }
    let adresse = adresse_onion(&ed)?;
    Ok(client.connect((adresse.as_str(), PORT)).await?)
}

/// Service onion lancé. Le lâcher l'arrête : ses points d'introduction
/// ferment leurs circuits.
pub(crate) struct Service {
    pub(crate) en_cours: std::sync::Arc<tor_hsservice::RunningOnionService>,
    /// Surnom local de ce lancement (voir [`surnom_neuf`]), gardé pour
    /// reconfigurer le service sans changer de surnom.
    surnom: HsNickname,
}

/// Surnom local du service onion, neuf à chaque lancement. arti range sous ce
/// surnom l'état de ses points d'introduction, et garde leurs clés dans son
/// keystore en mémoire : relancé sous le même surnom dans le même processus,
/// le service reprendrait les mêmes points d'introduction, avec les mêmes
/// clés, et un client retiré de la liste pourrait encore les joindre grâce au
/// descripteur qu'il a déjà lu. Un surnom neuf force des points
/// d'introduction neufs. Jamais publié (le descripteur ne le contient pas).
fn surnom_neuf() -> Result<HsNickname> {
    HsNickname::new(format!("tavern-{}", hex::encode(rand::random::<[u8; 8]>()))).map_err(|e| anyhow!("{e}"))
}

/// Oublie l'état des services onion lancés auparavant sous d'autres surnoms
/// (points d'introduction choisis, journaux anti-rejeu) : il ne resservira
/// jamais. Un service encore en route garde son verrou et n'est pas touché.
/// Rien de secret là-dedans : c'est du ménage, pour que `tor/etat/hss/` ne
/// grossisse pas d'un dossier à chaque lancement.
fn purger_anciens_services(data: &Path) -> Result<()> {
    use tor_persist::slug::SlugRef;
    use tor_persist::state_dir::{self, InstancePurgeHandler, InstancePurgeInfo, InstanceStateHandle, Liveness, StateDirectory};
    struct ToutOublier;
    impl InstancePurgeHandler for ToutOublier {
        fn kind(&self) -> &'static str {
            "hss"
        }
        fn name_filter(&mut self, _: &SlugRef) -> state_dir::Result<Liveness> {
            Ok(Liveness::PossiblyUnused)
        }
        fn age_filter(&mut self, _: &SlugRef, _: Duration) -> state_dir::Result<Liveness> {
            Ok(Liveness::PossiblyUnused)
        }
        fn dispose(&mut self, _: &InstancePurgeInfo, h: InstanceStateHandle) -> state_dir::Result<()> {
            h.purge()
        }
    }
    // Mêmes exigences de droits qu'arti (levées sur une clé FAT ou exFAT).
    let config = configuration(data, &[], None)?;
    let etat = StateDirectory::new(data.join(DOSSIER).join("etat"), config.fs_mistrust()).context("état de Tor")?;
    etat.purge_instances(std::time::SystemTime::now(), &mut ToutOublier).context("ménage de l'état de Tor")
}

/// Lance le service onion avec la clé `cle` ; renvoie le service et le flux
/// des connexions entrantes (déjà acceptées au niveau rendez-vous).
///
/// Le service est en **découverte restreinte** : ses points d'introduction
/// ne sont publiés que chiffrés pour les clés publiques `autorises` (voir
/// [`crate::identity::publique_decouverte`]). Les autres, même avec son
/// adresse, ne trouvent pas comment le joindre. Liste vide : une clé jetable,
/// jamais gardée, la remplace (arti refuse de publier pour personne), et
/// le service publie sans que quiconque puisse le joindre.
///
/// Chaque lancement a ses propres points d'introduction (voir
/// [`surnom_neuf`]) : relancer le service coupe l'accès de qui n'est plus
/// dans `autorises`, même s'il a gardé l'ancien descripteur.
pub(crate) fn lancer_service(
    data: &Path,
    client: &Client,
    cle: HsIdKeypair,
    autorises: &[[u8; 32]],
) -> Result<(Service, impl futures::Stream<Item = tor_hsservice::StreamRequest> + use<>)> {
    // Ménage seulement : un échec n'empêche pas de publier.
    let _ = purger_anciens_services(data);
    let surnom = surnom_neuf()?;
    let config = config_service(&surnom, autorises)?;
    let (en_cours, demandes) = client
        .launch_onion_service_with_hsid(config, cle)
        .context("lancement du service onion")?
        .ok_or_else(|| anyhow!("service onion désactivé"))?;
    Ok((Service { en_cours, surnom }, tor_hsservice::handle_rend_requests(demandes)))
}

/// Configuration du service onion `surnom`, restreint aux clés `autorises`.
fn config_service(surnom: &HsNickname, autorises: &[[u8; 32]]) -> Result<tor_hsservice::OnionServiceConfig> {
    let mut b = OnionServiceConfigBuilder::default();
    b.nickname(surnom.clone());
    let rd = b.restricted_discovery();
    rd.enabled(true);
    let jetable;
    let cles: &[[u8; 32]] = if autorises.is_empty() {
        jetable = [crate::identity::publique_decouverte(&rand::random())];
        &jetable
    } else {
        autorises
    };
    for (i, k) in cles.iter().enumerate() {
        // Surnoms locaux, jamais publiés (le descripteur ne les contient pas).
        let surnom: HsClientNickname = format!("c{i}").parse().map_err(|e| anyhow!("{e}"))?;
        rd.static_keys().access().push((surnom, HsClientDescEncKey::from(curve25519::PublicKey::from(*k))));
    }
    b.build().context("configuration du service onion")
}

/// Change à chaud la liste des clients autorisés : arti publie un nouveau
/// descripteur (au plus un par minute ou à peu près). Un client retiré peut
/// encore joindre les points d'introduction en place jusqu'à leur
/// renouvellement : pour un retrait, relancer le service (voir [`lancer_service`]).
pub(crate) fn restreindre(service: &Service, autorises: &[[u8; 32]]) -> Result<()> {
    service
        .en_cours
        .reconfigure(config_service(&service.surnom, autorises)?, tor_config::Reconfigure::WarnOnFailures)
        .map_err(|e| anyhow!("liste des contacts autorisés refusée par Tor : {e}"))
}

/// Attend que le service soit publié (joignable), au plus [`DELAI`].
pub(crate) async fn attendre_publication(service: &Service) -> Result<()> {
    let service = &service.en_cours;
    let mut etats = service.status_events();
    let publie = tokio::time::timeout(DELAI, async {
        loop {
            match service.status().state() {
                State::Running | State::DegradedReachable => return Ok(()),
                State::Broken => bail!("service onion en panne : {:?}", service.status().current_problem()),
                _ => {}
            }
            if etats.next().await.is_none() {
                bail!("service onion arrêté");
            }
        }
    })
    .await;
    publie.map_err(|_| anyhow!("service onion non publié après {} s", DELAI.as_secs()))?
}

/// Résultat de [`tester`].
pub struct Rapport {
    pub adresse: String,
    /// Temps pour rejoindre le réseau Tor.
    pub amorcage: Duration,
    /// Temps pour publier le service onion.
    pub publication: Duration,
    /// Temps pour se joindre soi-même à travers Tor.
    pub aller_retour: Duration,
}

/// Teste le réseau de bout en bout : rejoint Tor, publie le service onion
/// de l'identité `moi`, en découverte restreinte à une clé jetable, puis
/// s'y connecte à travers Tor avec cette clé, comme le ferait un contact.
/// `progres` reçoit les étapes.
pub fn tester(data: &Path, moi: &ed25519_dalek::SigningKey, ponts: &[Pont], progres: impl Fn(&str) + Send + Sync + Clone + 'static) -> Result<Rapport> {
    let rt = runtime()?;
    let cle = cle_onion(moi)?;
    let adresse = adresse_onion(&moi.verifying_key())?;
    // Service restreint à une seule clé de découverte, celle de cet essai.
    let acces = Zeroizing::new(rand::random::<[u8; 32]>());
    let autorise = crate::identity::publique_decouverte(&acces);
    rt.block_on(async {
        let t0 = Instant::now();
        let (client, _relais) = amorcer(data, ponts, &progres).await?;
        let amorcage = t0.elapsed();

        progres("publication du service onion…");
        let t1 = Instant::now();
        let (service, demandes) = lancer_service(data, &client, cle, &[autorise])?;
        if service.en_cours.onion_address().map(|a| a.display_unredacted().to_string()).as_deref() != Some(adresse.as_str()) {
            bail!("adresse onion inattendue");
        }
        // Répond « pong » à « ping » (le vrai protocole arrive à l'étape 6.4).
        let echo = tokio::spawn(async move {
            let mut flux = std::pin::pin!(demandes);
            while let Some(req) = flux.next().await {
                tokio::spawn(async move {
                    let Ok(mut s) = req.accept(tor_cell::relaycell::msg::Connected::new_empty()).await else { return };
                    let mut buf = [0u8; 4];
                    if s.read_exact(&mut buf).await.is_ok() && &buf == b"ping" {
                        let _ = s.write_all(b"pong").await;
                        let _ = s.flush().await;
                    }
                });
            }
        });
        attendre_publication(&service).await?;
        let publication = t1.elapsed();

        progres("connexion à soi-même à travers Tor…");
        let t2 = Instant::now();
        let essai = tokio::time::timeout(DELAI, async {
            let mut s = joindre(&client, moi.verifying_key().as_bytes(), Some(&acces)).await.context("connexion au service onion")?;
            s.write_all(b"ping").await?;
            s.flush().await?;
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await?;
            if &buf != b"pong" {
                bail!("réponse inattendue");
            }
            Ok(())
        })
        .await;
        echo.abort();
        essai.map_err(|_| anyhow!("service injoignable après {} s", DELAI.as_secs()))??;
        Ok(Rapport { adresse: adresse.clone(), amorcage, publication, aller_retour: t2.elapsed() })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_dans_le_dossier_de_donnees() {
        let d = std::env::temp_dir().join(format!("tavern-tor-{}", std::process::id()));
        let c = configuration(&d, &[], None).unwrap();
        // Le keystore est en mémoire : rien de secret dans data/tor.
        let ks = c.keystore();
        assert!(format!("{:?}", ks.primary()).contains("Ephemeral"), "{ks:?}");
        // Dossier ordinaire : les droits sont appliqués, la vérification d'arti reste.
        assert!(droits_respectes(&d.join(DOSSIER)));
        assert!(!format!("{:?}", c.fs_mistrust()).contains("DisableChecks"), "{:?}", c.fs_mistrust());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn adresse_onion_calculable_depuis_la_cle_publique() {
        let moi = crate::identity::nouvelle_cle_ed();
        let a = adresse_onion(&moi.verifying_key()).unwrap();
        assert!(a.ends_with(".onion") && a.len() == 56 + 6, "{a}");
        // Le propriétaire et ses contacts calculent la même adresse.
        let k = cle_onion(&moi).unwrap();
        assert_eq!(HsId::from(HsIdKey::from(&k)).display_unredacted().to_string(), a);
        // Stable, et propre à chaque identité.
        assert_eq!(adresse_onion(&moi.verifying_key()).unwrap(), a);
        let autre = crate::identity::nouvelle_cle_ed();
        assert_ne!(adresse_onion(&autre.verifying_key()).unwrap(), a);
    }

    #[test]
    fn cle_onion_distincte_de_la_cle_d_identite() {
        let moi = crate::identity::nouvelle_cle_ed();
        let k = cle_onion(&moi).unwrap();
        let onion = HsIdKey::from(&k);
        assert_ne!(onion.as_ref().to_bytes(), moi.verifying_key().to_bytes());
    }

    #[test]
    fn service_restreint_et_liste_vide_se_configurent() {
        let k = crate::identity::publique_decouverte(&[7u8; 32]);
        let s = surnom_neuf().unwrap();
        assert!(config_service(&s, &[k]).is_ok());
        // Liste vide : une clé jetable, sinon arti ne publierait rien.
        assert!(config_service(&s, &[]).is_ok());
    }

    #[test]
    fn surnom_neuf_a_chaque_lancement() {
        let (a, b) = (surnom_neuf().unwrap(), surnom_neuf().unwrap());
        assert_ne!(a, b);
        assert!(a.to_string().starts_with("tavern-") && a.to_string().len() == 7 + 16, "{a}");
    }

    /// L'état des anciens services est oublié, pas celui d'un service en
    /// route (verrou pris).
    #[test]
    fn menage_des_anciens_services_epargne_celui_en_route() {
        use tor_persist::state_dir::{InstanceIdentity, StateDirectory};
        struct Nom(HsNickname);
        impl InstanceIdentity for Nom {
            fn kind() -> &'static str {
                "hss"
            }
            fn write_identity(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, "{}", self.0)
            }
        }
        let data = std::env::temp_dir().join(format!("tavern-menage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let config = configuration(&data, &[], None).unwrap();
        let etat = StateDirectory::new(data.join(DOSSIER).join("etat"), config.fs_mistrust()).unwrap();
        let (ancien, en_route) = (surnom_neuf().unwrap(), surnom_neuf().unwrap());
        let a = etat.acquire_instance(&Nom(ancien.clone())).unwrap();
        a.raw_subdir("iptreplay").unwrap();
        drop(a);
        let garde = etat.acquire_instance(&Nom(en_route.clone())).unwrap();
        garde.raw_subdir("iptreplay").unwrap();

        purger_anciens_services(&data).unwrap();
        let hss = data.join(DOSSIER).join("etat").join("hss");
        assert!(!hss.join(ancien.to_string()).exists(), "ancien service non oublié");
        assert!(hss.join(en_route.to_string()).join("iptreplay").exists(), "service en route touché");
        drop(garde);
        let _ = std::fs::remove_dir_all(&data);
    }

    /// Sur le vrai réseau Tor (une minute environ) : un service restreint ne
    /// se laisse joindre ni sans clé ni avec une autre clé, et se laisse
    /// joindre avec la bonne. `cargo test --release -- --ignored restreint`
    #[test]
    #[ignore = "réseau Tor réel"]
    fn reseau_reel_service_restreint_ferme_aux_inconnus() {
        let data = std::env::temp_dir().join(format!("tavern-restreint-{}", std::process::id()));
        let moi = crate::identity::nouvelle_cle_ed();
        let bonne = Zeroizing::new(rand::random::<[u8; 32]>());
        let rt = runtime().unwrap();
        let r: Result<()> = rt.block_on(async {
            let (client, _relais) = amorcer(&data, &[], &|_: &str| {}).await?;
            let (service, demandes) = lancer_service(&data, &client, cle_onion(&moi)?, &[crate::identity::publique_decouverte(&bonne)])?;
            let _accueil = accepter(demandes);
            attendre_publication(&service).await?;
            let ed = moi.verifying_key().to_bytes();
            let id = hsid(&moi.verifying_key())?;
            let essai = async |acces: Option<&[u8; 32]>| {
                let _ = client.remove_service_discovery_key(KeystoreSelector::Primary, id);
                tokio::time::timeout(DELAI, joindre(&client, &ed, acces)).await.map_err(|_| anyhow!("délai dépassé")).and_then(|r| r)
            };
            // Refusés par Tor faute de la bonne clé, pas pour une autre raison.
            let refus = |r: Result<arti_client::DataStream>| r.err().map(|e| format!("{e:#}")).unwrap_or_default();
            let sans = refus(essai(None).await);
            assert!(sans.contains("required authentication, but none was provided"), "sans clé : {sans}");
            let autre = refus(essai(Some(&rand::random())).await);
            assert!(autre.contains("provided authentication was incorrect"), "autre clé : {autre}");
            essai(Some(&bonne)).await.context("injoignable avec la bonne clé")?;
            Ok(())
        });
        rt.shutdown_background();
        let _ = std::fs::remove_dir_all(&data);
        r.unwrap();
    }

    /// Accepte les connexions entrantes d'un service, dans une tâche à part.
    fn accepter(demandes: impl futures::Stream<Item = tor_hsservice::StreamRequest> + Send + 'static) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut flux = std::pin::pin!(demandes);
            while let Some(req) = flux.next().await {
                let _ = req.accept(tor_cell::relaycell::msg::Connected::new_empty()).await;
            }
        })
    }

    /// Sur le vrai réseau Tor (quelques minutes) : relancé sans lui, le
    /// service ferme sa porte à un client retiré, même si ce client a déjà lu
    /// le descripteur et connaît les points d'introduction ; le client gardé
    /// passe toujours. `cargo test --release -- --ignored revocation`
    #[test]
    #[ignore = "réseau Tor réel"]
    fn reseau_reel_revocation_par_relance() {
        let data = std::env::temp_dir().join(format!("tavern-revocation-{}", std::process::id()));
        let moi = crate::identity::nouvelle_cle_ed();
        let (gardee, retiree) = (Zeroizing::new(rand::random::<[u8; 32]>()), Zeroizing::new(rand::random::<[u8; 32]>()));
        let (pub_gardee, pub_retiree) = (crate::identity::publique_decouverte(&gardee), crate::identity::publique_decouverte(&retiree));
        let rt = runtime().unwrap();
        let r: Result<()> = rt.block_on(async {
            let (client, _relais) = amorcer(&data, &[], &|_: &str| {}).await?;
            let ed = moi.verifying_key().to_bytes();
            let id = hsid(&moi.verifying_key())?;
            let essai = async |acces: &[u8; 32]| {
                let _ = client.remove_service_discovery_key(KeystoreSelector::Primary, id);
                tokio::time::timeout(DELAI, joindre(&client, &ed, Some(acces))).await.map_err(|_| anyhow!("délai dépassé")).and_then(|r| r)
            };

            let (service, demandes) = lancer_service(&data, &client, cle_onion(&moi)?, &[pub_gardee, pub_retiree])?;
            let accueil = accepter(demandes);
            attendre_publication(&service).await?;
            // Le futur retiré joint le service : son client garde le descripteur.
            essai(&retiree).await.context("injoignable avant le retrait")?;

            // Relance sans lui : nouveaux points d'introduction.
            drop(service);
            accueil.abort();
            let (service, demandes) = lancer_service(&data, &client, cle_onion(&moi)?, &[pub_gardee])?;
            let _accueil = accepter(demandes);
            attendre_publication(&service).await?;

            if essai(&retiree).await.is_ok() {
                bail!("le client retiré joint encore le service après la relance");
            }
            essai(&gardee).await.context("client gardé injoignable après la relance")?;
            Ok(())
        });
        rt.shutdown_background();
        let _ = std::fs::remove_dir_all(&data);
        r.unwrap();
    }
}
