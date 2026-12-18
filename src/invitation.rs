//! Invitation par code : ajouter un contact sans s'échanger les clés publiques.
//!
//! L'hôte tire un code court, valable 10 minutes, et le donne à son contact
//! (de vive voix, par message...). Le code fait 16 caractères : quatre
//! chiffres et deux mots de cinq lettres, `4127-amber-nylon` (927 mots, soit
//! environ 33 bits). Du code, chacun dérive les mêmes clés :
//!
//! ```text
//! créneau  = heure unix / 600                                   (10 minutes)
//! graine   = Argon2id(code, sel = "taverne-v2/invitation" || créneau)
//! onion    = HKDF(graine, "taverne-v2/invitation/onion")       clé du service temporaire
//! accès    = HKDF(graine, "taverne-v2/invitation/decouverte")  sa clé de découverte
//! k_invité = HKDF(graine, "taverne-v2/invitation/cle-invite")  sens invité -> hôte
//! k_hôte   = HKDF(graine, "taverne-v2/invitation/cle-hote")    sens hôte -> invité
//! ```
//!
//! L'hôte publie un service onion **temporaire**, à l'adresse tirée de
//! `onion` et en découverte restreinte à `accès`. L'invité, qui a le code,
//! calcule la même adresse et s'y connecte. Puis :
//!
//! ```text
//! invité -> hôte   : nonce (24) || AEAD(k_invité, annonce || bundle de l'invité,
//!                                       aad = "taverne-v2/invitation/message-invite")
//! hôte   -> invité : nonce (24) || AEAD(k_hôte, annonce || bundle de l'hôte,
//!                                       aad = "taverne-v2/invitation/message-hote"
//!                                             || SHA-256(message de l'invité))
//! ```
//!
//! Les deux messages ont la même taille fixe ([`MESSAGE_LEN`]), dans toutes
//! les 1.x : une fonction qui demanderait plus d'échanges les fera après,
//! si les deux annonces la portent (voir [`crate::version`]). Une autre
//! version majeure : l'hôte répond quand même (son annonce dira à l'invité
//! pourquoi), puis chacun s'arrête sur un message clair. Chacun enregistre
//! l'autre sous le nom qu'il a choisi. Le service ne sert qu'une connexion,
//! réussie ou non, puis s'arrête : le code est brûlé.
//!
//! **Pourquoi Argon2 et le créneau.** Les annuaires de Tor (HSDir) voient la
//! clé « aveuglée » du service temporaire. Pour retrouver le code, l'un d'eux
//! devrait essayer les 2^33 codes, chacun à travers Argon2 (256 Mio de
//! mémoire), dans les 10 minutes. Le créneau entre dans le sel : rien ne peut
//! être calculé d'avance. L'invité ne sait pas dans quel créneau le code est
//! né : il essaie le sien, le précédent et le suivant (horloges un peu
//! décalées), voir [`creneaux_possibles`].
//!
//! **Ce que le code ne protège pas.** Qui lit le code dans les 10 minutes
//! peut se faire passer pour l'un ou l'autre. Comme pour une clé publique,
//! l'empreinte reste à comparer de vive voix.

use crate::crypto;
use crate::identity::{BUNDLE_LEN, PublicBundle};
use crate::version::{ANNONCE_LEN, Annonce, MajeureIncompatible};
use anyhow::{Result, anyhow, bail};
use hkdf::Hkdf;
use rand::RngExt;
use sha2::Sha256;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Durée de validité d'un code.
pub const VALIDITE: Duration = Duration::from_secs(600);
/// Longueur d'un code, séparateurs compris : `4127-amber-nylon`.
pub const CODE_LEN: usize = 16;
/// Taille d'un message de l'échange : nonce, annonce de version, bundle, étiquette.
pub const MESSAGE_LEN: usize = 24 + ANNONCE_LEN + BUNDLE_LEN + 16;

/// Les mots des codes (voir l'en-tête du fichier pour leur origine et leur licence).
const MOTS: &str = include_str!("../assets/mots-invitation.txt");
/// Sel d'Argon2, suivi du créneau.
const SEL: &[u8] = b"taverne-v2/invitation";
const CTX_ONION: &[u8] = b"taverne-v2/invitation/onion";
const CTX_DECOUVERTE: &[u8] = b"taverne-v2/invitation/decouverte";
const CTX_CLE_INVITE: &[u8] = b"taverne-v2/invitation/cle-invite";
const CTX_CLE_HOTE: &[u8] = b"taverne-v2/invitation/cle-hote";
const AAD_INVITE: &[u8] = b"taverne-v2/invitation/message-invite";
const AAD_HOTE: &[u8] = b"taverne-v2/invitation/message-hote";
/// Argon2id : 256 Mio, 2 passes. Un code se dérive une fois chez l'hôte,
/// trois fois chez l'invité (une par créneau possible).
const ARGON2_MEMOIRE_KIO: u32 = 256 * 1024;
const ARGON2_PASSES: u32 = 2;

/// Mots de cinq lettres, dans l'ordre du fichier (lignes `#` ignorées).
fn mots() -> &'static [&'static str] {
    static MOTS_LUS: OnceLock<Vec<&'static str>> = OnceLock::new();
    MOTS_LUS.get_or_init(|| MOTS.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect())
}

/// Code d'invitation, sous sa forme normalisée (`4127-amber-nylon`).
#[derive(Clone)]
pub struct Code(Zeroizing<String>);

impl Code {
    /// Nouveau code, tiré de l'aléa du système.
    pub fn tirer() -> Code {
        let m = mots();
        let mut rng = crypto::rng();
        let chiffres: u16 = rng.random_range(0..10_000);
        let (a, b) = (m[rng.random_range(0..m.len())], m[rng.random_range(0..m.len())]);
        Code(Zeroizing::new(format!("{chiffres:04}-{a}-{b}")))
    }

    /// Lit un code saisi : majuscules, espaces et tirets sont tolérés
    /// (`4127 Amber nylon`, `4127AMBERNYLON`). Un mot inconnu est signalé
    /// tout de suite, plutôt qu'au bout de 5 minutes de recherche vaine.
    pub fn lire(saisie: &str) -> Result<Code> {
        let trop_long = || anyhow!("an invitation code looks like 4127-amber-nylon");
        if saisie.len() > 64 {
            return Err(trop_long());
        }
        let mut utiles = Zeroizing::new(String::with_capacity(14));
        for c in saisie.chars() {
            if c.is_ascii_alphanumeric() {
                utiles.push(c.to_ascii_lowercase());
            } else if !(c.is_whitespace() || c == '-') {
                bail!("unexpected character in the code: an invitation code looks like 4127-amber-nylon");
            }
        }
        // `utiles` est en ASCII : les découpages par octet tombent sur des caractères.
        let (chiffres, lettres) = (utiles.get(..4).unwrap_or(""), utiles.get(4..).unwrap_or(""));
        if chiffres.len() != 4 || !chiffres.bytes().all(|b| b.is_ascii_digit()) || lettres.len() != 10 || !lettres.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(trop_long());
        }
        let (a, b) = lettres.split_at(5);
        for mot in [a, b] {
            if !mots().contains(&mot) {
                bail!("unknown word \"{mot}\" in the code: check it with your contact");
            }
        }
        Ok(Code(Zeroizing::new(format!("{chiffres}-{a}-{b}"))))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Créneau de 10 minutes de l'instant `t`.
pub fn creneau(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs() / VALIDITE.as_secs()).unwrap_or(0)
}

/// Créneaux où un code saisi à l'instant `t` a pu naître, du plus probable
/// au moins probable : le créneau courant, le précédent (code tiré moins de
/// 10 minutes avant), le suivant (horloge de l'hôte en avance).
pub fn creneaux_possibles(t: SystemTime) -> [u64; 3] {
    let s = creneau(t);
    [s, s.saturating_sub(1), s.saturating_add(1)]
}

/// Clés tirées d'un code pour un créneau.
pub struct Cles {
    /// Graine Ed25519 du service temporaire.
    onion: Zeroizing<[u8; 32]>,
    /// Secret de découverte de ce service.
    decouverte: Zeroizing<[u8; 32]>,
    invite: Zeroizing<[u8; 32]>,
    hote: Zeroizing<[u8; 32]>,
}

impl Cles {
    /// Dérive les clés du `code` pour le créneau `creneau` (Argon2id, lent
    /// par conception : environ une demi-seconde).
    pub fn deriver(code: &Code, creneau: u64) -> Result<Cles> {
        use argon2::{Algorithm, Argon2, Params, Version};
        let params = Params::new(ARGON2_MEMOIRE_KIO, ARGON2_PASSES, 1, Some(32)).map_err(|e| anyhow!("{e}"))?;
        let mut sel = SEL.to_vec();
        sel.extend_from_slice(&creneau.to_be_bytes());
        let mut graine = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(code.as_str().as_bytes(), &sel, graine.as_mut())
            .map_err(|e| anyhow!("Argon2: {e}"))?;
        Ok(Cles::depuis_graine(&graine))
    }

    /// Clés tirées de la graine (sortie d'Argon2).
    fn depuis_graine(graine: &[u8; 32]) -> Cles {
        let hk = Hkdf::<Sha256>::new(None, graine);
        let cle = |ctx: &[u8]| {
            let mut k = Zeroizing::new([0u8; 32]);
            hk.expand(ctx, k.as_mut()).expect("32 octets : longueur HKDF valide");
            k
        };
        Cles { onion: cle(CTX_ONION), decouverte: cle(CTX_DECOUVERTE), invite: cle(CTX_CLE_INVITE), hote: cle(CTX_CLE_HOTE) }
    }

    /// Clé Ed25519 du service temporaire (son adresse onion s'en déduit
    /// comme pour une identité, voir [`crate::tor`]).
    pub fn cle_onion(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&self.onion)
    }

    /// Secret de découverte du service temporaire.
    pub fn decouverte(&self) -> &[u8; 32] {
        &self.decouverte
    }
}

/// Scelle l'`annonce` et le bundle `b` : nonce aléatoire, puis le chiffré.
fn sceller(cle: &[u8; 32], aad: &[u8], b: &PublicBundle, annonce: Annonce) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 24];
    crypto::alea(&mut nonce);
    let mut m = nonce.to_vec();
    let clair = [&annonce.encoder()[..], &b.to_raw()].concat();
    m.extend_from_slice(&crypto::seal(cle, &nonce, aad, &clair)?);
    debug_assert_eq!(m.len(), MESSAGE_LEN);
    Ok(m)
}

/// Ouvre un message de l'échange. Donnée hostile : taille vérifiée, puis
/// l'AEAD, puis le clair (voir [`lire_clair`]).
fn ouvrir(cle: &[u8; 32], aad: &[u8], m: &[u8]) -> Result<PublicBundle> {
    if m.len() != MESSAGE_LEN {
        bail!("invalid invitation message");
    }
    let (nonce, chiffre) = m.split_first_chunk::<24>().ok_or_else(|| anyhow!("invalid invitation message"))?;
    let clair = crypto::open(cle, nonce, aad, chiffre).map_err(|_| anyhow!("invitation message refused (wrong code?)"))?;
    lire_clair(&clair)
}

/// Le clair d'un message : annonce de version, puis bundle (signature de la
/// prekey comprise). Qui a le code peut y mettre n'importe quoi. Une autre
/// version majeure : [`MajeureIncompatible`], sans lire la suite, dont le
/// format peut avoir changé.
fn lire_clair(clair: &[u8]) -> Result<PublicBundle> {
    let (a, bundle) = clair.split_at_checked(ANNONCE_LEN).ok_or_else(|| anyhow!("invalid invitation message"))?;
    let a = Annonce::decoder(a)?;
    if !a.compatible() {
        return Err(MajeureIncompatible(a.majeure).into());
    }
    PublicBundle::from_raw(bundle)
}

/// AAD de la réponse de l'hôte : liée au message de l'invité.
fn aad_hote(message_invite: &[u8]) -> Vec<u8> {
    let mut aad = AAD_HOTE.to_vec();
    aad.extend_from_slice(&crypto::sha256(message_invite));
    aad
}

/// Message de l'invité : son bundle.
pub fn sceller_invite(cles: &Cles, moi: &PublicBundle) -> Result<Vec<u8>> {
    sceller(&cles.invite, AAD_INVITE, moi, Annonce::NOTRE)
}

/// Lu par l'hôte : le bundle de l'invité.
pub fn ouvrir_invite(cles: &Cles, m: &[u8]) -> Result<PublicBundle> {
    ouvrir(&cles.invite, AAD_INVITE, m)
}

/// Réponse de l'hôte : son bundle, liée au message de l'invité.
pub fn sceller_hote(cles: &Cles, moi: &PublicBundle, message_invite: &[u8]) -> Result<Vec<u8>> {
    sceller(&cles.hote, &aad_hote(message_invite), moi, Annonce::NOTRE)
}

/// Lu par l'invité : le bundle de l'hôte.
pub fn ouvrir_hote(cles: &Cles, m: &[u8], message_invite: &[u8]) -> Result<PublicBundle> {
    ouvrir(&cles.hote, &aad_hote(message_invite), m)
}

/// Étapes d'une invitation, pour l'interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Etape {
    /// Où en est l'invitation (connexion à Tor, publication, recherche...).
    Avancement(String),
    /// Hôte : le code à donner, et quand il expire.
    Code { code: String, expire: SystemTime },
    /// Hôte : l'invitation est publiée, le contact peut saisir le code.
    Prete,
}

/// Délai de l'invité pour trouver l'invitation, publication comprise.
#[cfg(feature = "tor")]
const RECHERCHE: Duration = Duration::from_secs(300);
/// Pause entre deux recherches.
#[cfg(feature = "tor")]
const PAUSE: Duration = Duration::from_secs(10);
/// Délai pour chaque lecture ou écriture de l'échange.
#[cfg(feature = "tor")]
const ECHANGE: Duration = Duration::from_secs(60);

/// Côté hôte : tire un code, le transmet à `progres`, publie le service
/// temporaire et attend l'invité, jusqu'à l'expiration du code. Rend le
/// bundle de l'invité, à enregistrer sous le nom choisi par l'hôte.
#[cfg(feature = "tor")]
pub(crate) async fn heberger(
    data: &std::path::Path,
    client: &crate::tor::Client,
    moi: &PublicBundle,
    progres: &(dyn Fn(Etape) + Send + Sync),
) -> Result<PublicBundle> {
    use futures::StreamExt;
    let code = Code::tirer();
    let cree = SystemTime::now();
    progres(Etape::Avancement("preparing the invitation…".into()));
    let c = code.clone();
    let cles = tokio::task::spawn_blocking(move || Cles::deriver(&c, creneau(cree))).await??;
    let expire = cree + VALIDITE;
    let reste = expire.duration_since(SystemTime::now()).unwrap_or_default();
    progres(Etape::Code { code: code.as_str().to_string(), expire });
    progres(Etape::Avancement("publishing the invitation over Tor (30 s to 2 min)…".into()));
    let echange = async {
        let acces = crate::identity::publique_decouverte(cles.decouverte());
        let (service, demandes) = crate::tor::lancer_service(data, client, crate::tor::cle_onion(&cles.cle_onion())?, &[acces])?;
        let mut demandes = std::pin::pin!(demandes);
        let publication = async {
            crate::tor::attendre_publication(&service).await?;
            progres(Etape::Prete);
            std::future::pending::<Result<PublicBundle>>().await
        };
        let accueil = async {
            // Une seule connexion : réussie ou non, elle brûle le code.
            let req = demandes.next().await.ok_or_else(|| anyhow!("invitation service stopped"))?;
            progres(Etape::Avancement("your contact is connecting…".into()));
            let flux = req.accept(tor_cell::relaycell::msg::Connected::new_empty()).await?;
            echanger_hote(flux, &cles, moi).await
        };
        tokio::select! {
            r = publication => r,
            r = accueil => r,
        }
        // Le service s'arrête ici (lâché) : le code ne sert plus.
    };
    tokio::time::timeout(reste, echange)
        .await
        .map_err(|_| anyhow!("invitation expired: nobody used the code within {} minutes", VALIDITE.as_secs() / 60))?
}

/// L'échange, côté hôte, sur le flux de l'invité.
#[cfg(feature = "tor")]
async fn echanger_hote<S: futures::AsyncRead + futures::AsyncWrite + Unpin>(mut flux: S, cles: &Cles, moi: &PublicBundle) -> Result<PublicBundle> {
    use futures::io::{AsyncReadExt, AsyncWriteExt};
    let mut m = vec![0u8; MESSAGE_LEN];
    tokio::time::timeout(ECHANGE, flux.read_exact(&mut m)).await.map_err(|_| anyhow!("your contact did not answer"))??;
    // Une autre version majeure : on répond quand même (notre annonce dira
    // à l'invité pourquoi), et l'erreur sort à la fin. Toute autre : rien.
    let eux = ouvrir_invite(cles, &m);
    if let Err(e) = &eux
        && !e.is::<MajeureIncompatible>()
    {
        return eux;
    }
    if let Ok(b) = &eux
        && b.same_person(moi)
    {
        bail!("this invitation was accepted with your own identity");
    }
    let r = sceller_hote(cles, moi, &m)?;
    tokio::time::timeout(ECHANGE, async {
        flux.write_all(&r).await?;
        flux.flush().await
    })
    .await
    .map_err(|_| anyhow!("your contact did not answer"))??;
    // L'invité ferme après avoir lu la réponse : l'attendre (sans exiger
    // qu'il le fasse) évite de couper le flux avant qu'elle n'arrive.
    let _ = tokio::time::timeout(ECHANGE, flux.read(&mut [0u8; 1])).await;
    eux
}

/// Côté invité : retrouve le service de l'hôte grâce au `code` et échange
/// les bundles. Cherche jusqu'à [`RECHERCHE`] (l'hôte publie peut-être
/// encore). Rend le bundle de l'hôte, à enregistrer sous le nom choisi par l'invité.
#[cfg(feature = "tor")]
pub(crate) async fn rejoindre(client: &crate::tor::Client, code: &Code, moi: &PublicBundle, progres: &(dyn Fn(Etape) + Send + Sync)) -> Result<PublicBundle> {
    progres(Etape::Avancement("reading the code…".into()));
    let c = code.clone();
    let candidats = tokio::task::spawn_blocking(move || {
        creneaux_possibles(SystemTime::now()).iter().map(|s| Cles::deriver(&c, *s)).collect::<Result<Vec<Cles>>>()
    })
    .await??;
    let debut = std::time::Instant::now();
    let mut essai = 1u32;
    loop {
        progres(Etape::Avancement(format!("looking for the invitation over Tor (attempt {essai})…")));
        // Les trois adresses possibles à la fois : une seule existe.
        let tentatives = candidats.iter().map(|cles| {
            Box::pin(async move {
                let ed = cles.cle_onion().verifying_key().to_bytes();
                let flux = tokio::time::timeout(crate::tor::DELAI, crate::tor::joindre(client, &ed, Some(cles.decouverte())))
                    .await
                    .map_err(|_| anyhow!("timed out"))??;
                Ok::<_, anyhow::Error>((flux, cles))
            })
        });
        match futures::future::select_ok(tentatives).await {
            // Connecté : un seul échange, le code est brûlé quoi qu'il arrive.
            Ok(((flux, cles), autres)) => {
                drop(autres);
                progres(Etape::Avancement("exchanging keys…".into()));
                return echanger_invite(flux, cles, moi).await;
            }
            Err(e) if debut.elapsed() + PAUSE >= RECHERCHE => {
                bail!("invitation not found after {} minutes: check the code, and that it is still shown on your contact's side ({e:#})", RECHERCHE.as_secs() / 60)
            }
            Err(_) => {}
        }
        tokio::time::sleep(PAUSE).await;
        essai += 1;
    }
}

/// L'échange, côté invité, sur le flux vers l'hôte.
#[cfg(feature = "tor")]
async fn echanger_invite<S: futures::AsyncRead + futures::AsyncWrite + Unpin>(mut flux: S, cles: &Cles, moi: &PublicBundle) -> Result<PublicBundle> {
    use futures::io::{AsyncReadExt, AsyncWriteExt};
    let m = sceller_invite(cles, moi)?;
    tokio::time::timeout(ECHANGE, async {
        flux.write_all(&m).await?;
        flux.flush().await
    })
    .await
    .map_err(|_| anyhow!("your contact did not answer"))??;
    let mut r = vec![0u8; MESSAGE_LEN];
    tokio::time::timeout(ECHANGE, flux.read_exact(&mut r)).await.map_err(|_| anyhow!("your contact did not answer"))??;
    let eux = ouvrir_hote(cles, &r, &m)?;
    if eux.same_person(moi) {
        bail!("this is your own invitation code");
    }
    let _ = flux.close().await;
    Ok(eux)
}

/// Pour la CLI, sans moteur réseau : amorce son propre client Tor, puis
/// héberge l'invitation (voir [`heberger`]). Le code n'est tiré qu'une fois
/// Tor rejoint : ses 10 minutes ne servent pas à l'amorçage.
#[cfg(feature = "tor")]
pub fn heberger_seul(
    data: &std::path::Path,
    ponts: &[crate::webtunnel::Pont],
    moi: &PublicBundle,
    progres: impl Fn(Etape) + Send + Sync + Clone + 'static,
) -> Result<PublicBundle> {
    let rt = crate::tor::runtime()?;
    rt.block_on(async {
        let p = progres.clone();
        let (client, _relais) = crate::tor::amorcer(data, ponts, &move |s: &str| p(Etape::Avancement(format!("Tor: {s}")))).await?;
        heberger(data, &client, moi, &progres).await
    })
}

/// Pour la CLI : comme [`heberger_seul`], côté invité (voir [`rejoindre`]).
#[cfg(feature = "tor")]
pub fn rejoindre_seul(
    data: &std::path::Path,
    ponts: &[crate::webtunnel::Pont],
    code: &Code,
    moi: &PublicBundle,
    progres: impl Fn(Etape) + Send + Sync + Clone + 'static,
) -> Result<PublicBundle> {
    let rt = crate::tor::runtime()?;
    rt.block_on(async {
        let p = progres.clone();
        let (client, _relais) = crate::tor::amorcer(data, ponts, &move |s: &str| p(Etape::Avancement(format!("Tor: {s}")))).await?;
        rejoindre(&client, code, moi, &progres).await
    })
}

/// Accès aux parseurs pour le fuzzing (cible `invitation`) et les tests de mutation.
#[cfg(any(fuzzing, test))]
pub mod fuzzing {
    use super::*;
    use crate::identity::Identity;

    struct Banc {
        cles: Cles,
        invite: PublicBundle,
        hote: PublicBundle,
        message_invite: Vec<u8>,
        message_hote: Vec<u8>,
    }

    fn banc() -> &'static Banc {
        static BANC: OnceLock<Banc> = OnceLock::new();
        BANC.get_or_init(|| {
            // Sans Argon2 : la graine suffit pour atteindre les parseurs.
            let cles = Cles::depuis_graine(&[7; 32]);
            let (i, h) = (Identity::generate().public.clone(), Identity::generate().public.clone());
            let message_invite = sceller_invite(&cles, &i).expect("scellé");
            let message_hote = sceller_hote(&cles, &h, &message_invite).expect("scellé");
            Banc { cles, invite: i, hote: h, message_invite, message_hote }
        })
    }

    /// Masque appliqué (OU exclusif) à `v`, au-delà de sa taille : octets ajoutés.
    fn alterer(v: &[u8], masque: &[u8]) -> Vec<u8> {
        let mut r = v.to_vec();
        for (i, m) in masque.iter().enumerate() {
            match r.get_mut(i) {
                Some(o) => *o ^= m,
                None => r.push(*m),
            }
        }
        r
    }

    /// Code saisi : refusé ou accepté, jamais de panique ; accepté, il est
    /// normalisé et se relit à l'identique.
    pub fn code(saisie: &[u8]) {
        let s = String::from_utf8_lossy(saisie);
        if let Ok(c) = Code::lire(&s) {
            assert_eq!(c.as_str().len(), CODE_LEN);
            assert_eq!(Code::lire(c.as_str()).map(|d| d.as_str().to_string()).ok().as_deref(), Some(c.as_str()));
        }
    }

    /// Message de l'invité altéré : refusé, ou c'est l'original.
    pub fn message_invite(masque: &[u8]) {
        let b = banc();
        if let Ok(p) = ouvrir_invite(&b.cles, &alterer(&b.message_invite, masque)) {
            assert!(p.same_person(&b.invite) && p.to_raw() == b.invite.to_raw());
        }
    }

    /// Réponse de l'hôte altérée : refusée, ou c'est l'original.
    pub fn message_hote(masque: &[u8]) {
        let b = banc();
        if let Ok(p) = ouvrir_hote(&b.cles, &alterer(&b.message_hote, masque), &b.message_invite) {
            assert!(p.same_person(&b.hote) && p.to_raw() == b.hote.to_raw());
        }
    }

    /// Clair d'un message (qui a le code le choisit) altéré : refusé, ou
    /// c'est l'original.
    pub fn clair(masque: &[u8]) {
        let b = banc();
        let original = [&Annonce::NOTRE.encoder()[..], &b.invite.to_raw()].concat();
        if let Ok(p) = lire_clair(&alterer(&original, masque)) {
            assert!(p.same_person(&b.invite) && p.to_raw() == b.invite.to_raw());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn liste_de_927_mots_de_cinq_lettres_sans_doublon() {
        let m = mots();
        assert_eq!(m.len(), 927);
        assert!(m.iter().all(|w| w.len() == 5 && w.bytes().all(|b| b.is_ascii_lowercase())));
        let mut tries = m.to_vec();
        tries.sort_unstable();
        tries.dedup();
        assert_eq!(tries.len(), m.len());
    }

    #[test]
    fn code_tire_de_16_caracteres_et_relu() {
        for _ in 0..50 {
            let c = Code::tirer();
            assert_eq!(c.as_str().len(), CODE_LEN, "{}", c.as_str());
            let b = c.as_str().as_bytes();
            assert!(b[..4].iter().all(u8::is_ascii_digit) && b[4] == b'-' && b[10] == b'-');
            assert_eq!(Code::lire(c.as_str()).unwrap().as_str(), c.as_str());
        }
        assert_ne!(Code::tirer().as_str(), Code::tirer().as_str());
    }

    #[test]
    fn saisie_toleree_et_normalisee() {
        let m = mots();
        let attendu = format!("0042-{}-{}", m[0], m[1]);
        for saisie in [
            attendu.clone(),
            format!("  0042 {} {} ", m[0].to_uppercase(), m[1]),
            format!("0042{}{}", m[0], m[1]),
            format!("0042 - {}\t-{}", m[0], m[1]),
        ] {
            assert_eq!(Code::lire(&saisie).unwrap().as_str(), attendu, "{saisie:?}");
        }
    }

    #[test]
    fn saisie_invalide_refusee() {
        let m = mots();
        for saisie in [
            String::new(),
            "42-abide-acorn".into(),
            format!("00420-{}-{}", m[0], m[1]),
            format!("0042-{}", m[0]),
            format!("0042-{}-{}-{}", m[0], m[1], m[2]),
            format!("{}-0042-{}", m[0], m[1]),
            format!("0042-{}-{}!", m[0], m[1]),
            format!("0042-{}-{}", m[0], "zzzzz"),
            format!("0042-{}-{}", "abidé", m[1]),
            "x".repeat(65),
        ] {
            assert!(Code::lire(&saisie).is_err(), "{saisie:?}");
        }
        // Le mot inconnu est nommé, pour corriger la faute de frappe.
        let e = Code::lire(&format!("0042-{}-zzzzz", m[0])).err().unwrap();
        assert!(format!("{e}").contains("\"zzzzz\""), "{e}");
    }

    #[test]
    fn creneaux_de_dix_minutes() {
        let t = UNIX_EPOCH + Duration::from_secs(600 * 1000 + 599);
        assert_eq!(creneau(t), 1000);
        assert_eq!(creneau(t + Duration::from_secs(1)), 1001);
        assert_eq!(creneaux_possibles(t), [1000, 999, 1001]);
        // Horloge avant 1970 : pas de panique.
        assert_eq!(creneaux_possibles(UNIX_EPOCH), [0, 0, 1]);
    }

    /// Argon2 réel : mêmes clés pour le même code et le même créneau,
    /// d'autres sinon. Aucune clé n'est égale à une autre (contextes distincts).
    #[test]
    fn derivation_deterministe_et_propre_au_creneau() {
        let code = Code::lire("4127-abide-acorn").unwrap();
        let (a, b) = (Cles::deriver(&code, 7).unwrap(), Cles::deriver(&code, 7).unwrap());
        assert_eq!(*a.onion, *b.onion);
        assert_eq!(*a.invite, *b.invite);
        let autre_creneau = Cles::deriver(&code, 8).unwrap();
        assert_ne!(*a.onion, *autre_creneau.onion);
        let autre_code = Cles::deriver(&Code::lire("4128-abide-acorn").unwrap(), 7).unwrap();
        assert_ne!(*a.onion, *autre_code.onion);
        let toutes = [*a.onion, *a.decouverte, *a.invite, *a.hote];
        for i in 0..toutes.len() {
            for j in i + 1..toutes.len() {
                assert_ne!(toutes[i], toutes[j]);
            }
        }
    }

    #[test]
    fn echange_complet_hors_reseau() {
        let cles = Cles::depuis_graine(&[1; 32]);
        let (invite, hote) = (Identity::generate(), Identity::generate());
        let m1 = sceller_invite(&cles, &invite.public).unwrap();
        assert_eq!(m1.len(), MESSAGE_LEN);
        let lu = ouvrir_invite(&cles, &m1).unwrap();
        assert_eq!(lu.to_raw(), invite.public.to_raw());
        let m2 = sceller_hote(&cles, &hote.public, &m1).unwrap();
        assert_eq!(m2.len(), MESSAGE_LEN);
        assert_eq!(ouvrir_hote(&cles, &m2, &m1).unwrap().to_raw(), hote.public.to_raw());
        // Rien des clés en clair : aucun fragment de la clé Ed25519 n'apparaît.
        let ed = invite.public.ed.to_bytes();
        assert!(!m1.windows(8).any(|w| ed.windows(8).any(|e| e == w)));
    }

    #[test]
    fn mauvais_code_sens_ou_message_refuses() {
        let cles = Cles::depuis_graine(&[1; 32]);
        let autres = Cles::depuis_graine(&[2; 32]);
        let (invite, hote) = (Identity::generate(), Identity::generate());
        let m1 = sceller_invite(&cles, &invite.public).unwrap();
        let m2 = sceller_hote(&cles, &hote.public, &m1).unwrap();
        // Autre code.
        assert!(ouvrir_invite(&autres, &m1).is_err());
        assert!(ouvrir_hote(&autres, &m2, &m1).is_err());
        // Sens inversé : une réponse ne passe pas pour un message de l'invité.
        assert!(ouvrir_invite(&cles, &m2).is_err());
        assert!(ouvrir_hote(&cles, &m1, &m1).is_err());
        // Réponse liée à un autre message de l'invité.
        let m1b = sceller_invite(&cles, &invite.public).unwrap();
        assert!(ouvrir_hote(&cles, &m2, &m1b).is_err());
        // Tailles.
        assert!(ouvrir_invite(&cles, &m1[..MESSAGE_LEN - 1]).is_err());
        let mut long = m1.clone();
        long.push(0);
        assert!(ouvrir_invite(&cles, &long).is_err());
        assert!(ouvrir_invite(&cles, &[]).is_err());
    }

    /// Une autre version majeure se lit avant le bundle, des deux côtés ;
    /// des capacités inconnues sont ignorées.
    #[test]
    fn annonce_de_version() {
        let cles = Cles::depuis_graine(&[4; 32]);
        let (invite, hote) = (Identity::generate(), Identity::generate());
        let deux = Annonce { majeure: crate::version::MAJEURE + 1, capacites: 0 };
        let m1 = sceller(&cles.invite, AAD_INVITE, &invite.public, deux).unwrap();
        assert_eq!(m1.len(), MESSAGE_LEN);
        let e = ouvrir_invite(&cles, &m1).err().unwrap();
        assert_eq!(e.downcast_ref::<MajeureIncompatible>(), Some(&MajeureIncompatible(deux.majeure)));
        assert!(e.to_string().contains("update tavern"), "{e}");
        let m2 = sceller(&cles.hote, &aad_hote(&m1), &hote.public, deux).unwrap();
        assert!(ouvrir_hote(&cles, &m2, &m1).err().unwrap().is::<MajeureIncompatible>());
        let futur = Annonce { majeure: crate::version::MAJEURE, capacites: u64::MAX };
        let m1 = sceller(&cles.invite, AAD_INVITE, &invite.public, futur).unwrap();
        assert_eq!(ouvrir_invite(&cles, &m1).unwrap().to_raw(), invite.public.to_raw());
    }

    /// Un invité d'une autre version majeure : l'hôte répond quand même
    /// (l'invité saura pourquoi), puis s'arrête sur un message clair.
    #[cfg(feature = "tor")]
    #[test]
    fn hote_repond_a_une_autre_majeure() {
        use futures::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_util::compat::TokioAsyncReadCompatExt;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let cles = Cles::depuis_graine(&[5; 32]);
        let (invite, hote) = (Identity::generate(), Identity::generate());
        let deux = Annonce { majeure: crate::version::MAJEURE + 1, capacites: 0 };
        let (a, b) = tokio::io::duplex(1 << 16);
        let (de_hote, reponse) = rt.block_on(async {
            let invite = async {
                let mut b = b.compat();
                let m1 = sceller(&cles.invite, AAD_INVITE, &invite.public, deux).unwrap();
                b.write_all(&m1).await.unwrap();
                let mut r = vec![0u8; MESSAGE_LEN];
                b.read_exact(&mut r).await.unwrap();
                b.close().await.unwrap();
                ouvrir_hote(&cles, &r, &m1)
            };
            tokio::join!(echanger_hote(a.compat(), &cles, &hote.public), invite)
        });
        assert!(de_hote.err().unwrap().is::<MajeureIncompatible>());
        assert_eq!(reponse.unwrap().to_raw(), hote.public.to_raw(), "la réponse porte l'annonce de l'hôte");
    }

    /// Échange de bout en bout sur un flux en mémoire (sans Tor) : chacun
    /// obtient le bundle de l'autre, et le flux est fermé proprement.
    #[cfg(feature = "tor")]
    #[test]
    fn echange_sur_un_flux() {
        use tokio_util::compat::TokioAsyncReadCompatExt;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let cles = Cles::depuis_graine(&[3; 32]);
        let (invite, hote) = (Identity::generate(), Identity::generate());
        let (a, b) = tokio::io::duplex(1 << 16);
        let (de_hote, de_invite) = rt.block_on(async {
            tokio::join!(echanger_hote(a.compat(), &cles, &hote.public), echanger_invite(b.compat(), &cles, &invite.public))
        });
        assert_eq!(de_hote.unwrap().to_raw(), invite.public.to_raw());
        assert_eq!(de_invite.unwrap().to_raw(), hote.public.to_raw());
        // Sa propre invitation : refusée des deux côtés.
        let (a, b) = tokio::io::duplex(1 << 16);
        let (h, i) = rt.block_on(async {
            tokio::join!(echanger_hote(a.compat(), &cles, &hote.public), echanger_invite(b.compat(), &cles, &hote.public))
        });
        assert!(h.is_err() && i.is_err());
    }

    /// Test de mutation à graine fixe (le fuzzing tourne sous Linux, cible
    /// `invitation`) : codes saisis et messages altérés, sans panique.
    #[test]
    fn mutations_sans_panique() {
        let mut rng = StdRng::seed_from_u64(0x1471);
        let m = mots();
        for _ in 0..500 {
            let mut masque = vec![0u8; rng.random_range(0..MESSAGE_LEN + 40)];
            for _ in 0..rng.random_range(1..4) {
                if !masque.is_empty() {
                    let i = rng.random_range(0..masque.len());
                    masque[i] = rng.random();
                }
            }
            fuzzing::message_invite(&masque);
            fuzzing::message_hote(&masque);
            fuzzing::clair(&masque);
            let mut saisie = format!("{:04}-{}-{}", rng.random_range(0..10_000), m[rng.random_range(0..m.len())], m[rng.random_range(0..m.len())]).into_bytes();
            let i = rng.random_range(0..saisie.len());
            saisie[i] ^= rng.random::<u8>();
            fuzzing::code(&saisie);
            fuzzing::code(&masque);
        }
        // Masques nuls : les originaux passent.
        fuzzing::message_invite(&[]);
        fuzzing::message_hote(&[]);
        fuzzing::clair(&[]);
    }
}
