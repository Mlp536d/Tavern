//! WebTunnel : se connecter à Tor en ressemblant à la visite d'un site web.
//!
//! Là où Tor est bloqué, on passe par un **pont** (un relais d'entrée non
//! publié) caché derrière un vrai site HTTPS. Vu du réseau, la connexion
//! est une visite de ce site qui ouvre un WebSocket :
//!
//! ```text
//! tavern ──TCP──► site.exemple:443     (résolution DNS du site, comme un navigateur)
//!        ──TLS──► certificat du site vérifié (autorités de Mozilla, webpki-roots)
//!        ──HTTP─► GET /chemin-secret HTTP/1.1
//!                 Host: site.exemple
//!                 Connection: upgrade
//!                 Upgrade: websocket
//!        ◄─HTTP── HTTP/1.1 101 Switching Protocols
//!        ◄──────► flux Tor brut, dans le TLS (pas de trames WebSocket)
//! ```
//!
//! C'est le protocole du client WebTunnel du projet Tor (en Go), réécrit
//! ici en Rust pur. Une **ligne de pont** le décrit :
//!
//! ```text
//! webtunnel [2001:db8::1]:443 EMPREINTE url=https://site.exemple/chemin ver=0.0.1
//! ```
//!
//! L'adresse IP est fictive (jamais contactée) : seule l'URL compte.
//! `servername=` remplace le nom présenté en TLS ; `cert=` épingle la chaîne
//! de certificats (SHA-256 chaîné, en base64), à la place des autorités.
//!
//! **Branchement sur arti.** arti sait passer par un transport « non géré » :
//! il ouvre une connexion SOCKS5 vers une adresse locale en demandant
//! l'adresse du pont. tavern écoute sur `127.0.0.1` (port au hasard), dans
//! son propre processus : rien à installer, aucun programme externe. Le
//! serveur SOCKS ne sert **que** les ponts configurés (retrouvés par leur
//! adresse fictive) : un autre programme de la machine ne peut pas s'en
//! servir pour joindre un site de son choix.

use anyhow::{Result, anyhow, bail, ensure};
use base64::Engine;
use std::fmt;
use std::net::SocketAddr;

/// Nom du transport dans les lignes de pont et la configuration d'arti.
pub const TRANSPORT: &str = "webtunnel";
/// Taille maximale de la réponse HTTP du site (en-têtes).
pub const MAX_ENTETE: usize = 8192;
/// Longueur maximale d'un nom de domaine.
const MAX_DOMAINE: usize = 253;
/// Longueur maximale du chemin secret de l'URL.
const MAX_CHEMIN: usize = 1024;

/// Un pont WebTunnel, lu depuis sa ligne.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pont {
    /// Adresse fictive de la ligne : sert à reconnaître le pont demandé par arti.
    pub adresse: SocketAddr,
    /// Empreinte RSA du relais (40 chiffres hexadécimaux, en majuscules).
    pub empreinte: String,
    /// Site qui cache le pont, et son port (443 par défaut).
    pub hote: String,
    pub port: u16,
    /// Chemin secret, sans le « / » du début (peut être vide).
    pub chemin: String,
    /// Nom présenté en TLS et dans `Host:` s'il diffère de l'hôte (`servername=`).
    pub nom_tls: Option<String>,
    /// Empreinte épinglée de la chaîne de certificats (`cert=`).
    pub epingle: Option<[u8; 32]>,
    /// Version annoncée du serveur (`ver=`), gardée telle quelle.
    pub version: Option<String>,
}

/// Nom de domaine acceptable : lettres, chiffres, points et tirets ASCII.
fn domaine_valide(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_DOMAINE
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !s.starts_with(['.', '-'])
}

/// Chemin d'URL acceptable dans une ligne de requête HTTP : caractères ASCII
/// visibles, sans requête ni fragment.
fn chemin_valide(s: &str) -> bool {
    s.len() <= MAX_CHEMIN && s.bytes().all(|b| b.is_ascii_graphic() && b != b'?' && b != b'#')
}

/// Lit `https://hote[:port]/chemin`.
fn lire_url(url: &str) -> Result<(String, u16, String)> {
    let reste = url.strip_prefix("https://").ok_or_else(|| anyhow!("l'URL du pont doit commencer par https://"))?;
    let (autorite, chemin) = reste.split_once('/').unwrap_or((reste, ""));
    let (hote, port) = match autorite.split_once(':') {
        Some((h, p)) => {
            ensure!(!p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()), "port invalide dans l'URL du pont");
            let p: u16 = p.parse().map_err(|_| anyhow!("port invalide dans l'URL du pont"))?;
            ensure!(p != 0, "port invalide dans l'URL du pont");
            (h, p)
        }
        None => (autorite, 443),
    };
    ensure!(domaine_valide(hote), "nom de site invalide dans l'URL du pont");
    ensure!(chemin_valide(chemin), "chemin invalide dans l'URL du pont");
    Ok((hote.to_string(), port, chemin.to_string()))
}

impl Pont {
    /// Lit une ligne de pont (le mot « Bridge » du début est accepté). Les
    /// options inconnues sont ignorées ; une option répétée est refusée.
    pub fn lire(ligne: &str) -> Result<Pont> {
        let mut mots = ligne.split_whitespace().peekable();
        if mots.peek().is_some_and(|m| m.eq_ignore_ascii_case("bridge")) {
            mots.next();
        }
        ensure!(mots.next() == Some(TRANSPORT), "seuls les ponts « {TRANSPORT} » sont pris en charge");
        let adresse: SocketAddr = mots.next().ok_or_else(|| anyhow!("adresse du pont manquante"))?.parse().map_err(|_| anyhow!("adresse du pont invalide"))?;
        let empreinte = mots.next().ok_or_else(|| anyhow!("empreinte du pont manquante"))?;
        ensure!(empreinte.len() == 40 && empreinte.bytes().all(|b| b.is_ascii_hexdigit()), "empreinte du pont invalide (40 chiffres hexadécimaux)");

        let (mut url, mut nom_tls, mut epingle, mut version) = (None, None, None, None);
        for mot in mots {
            let (cle, valeur) = mot.split_once('=').ok_or_else(|| anyhow!("option de pont sans « = » : {mot}"))?;
            let deja = match cle {
                "url" => url.replace(lire_url(valeur)?).is_some(),
                "servername" => {
                    ensure!(domaine_valide(valeur), "servername invalide");
                    nom_tls.replace(valeur.to_string()).is_some()
                }
                "cert" => {
                    let b = base64::engine::general_purpose::STANDARD.decode(valeur).map_err(|_| anyhow!("cert invalide (base64)"))?;
                    let b: [u8; 32] = b.try_into().map_err(|_| anyhow!("cert invalide (32 octets attendus)"))?;
                    epingle.replace(b).is_some()
                }
                "ver" => {
                    ensure!(!valeur.is_empty() && valeur.len() <= 16 && valeur.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.'), "ver invalide");
                    version.replace(valeur.to_string()).is_some()
                }
                _ => false,
            };
            ensure!(!deja, "option de pont répétée : {cle}");
        }
        let (hote, port, chemin) = url.ok_or_else(|| anyhow!("option url= manquante"))?;
        Ok(Pont { adresse, empreinte: empreinte.to_ascii_uppercase(), hote, port, chemin, nom_tls, epingle, version })
    }

    /// Nom présenté au site (TLS et `Host:`).
    pub fn nom(&self) -> &str {
        self.nom_tls.as_deref().unwrap_or(&self.hote)
    }

    /// Requête d'ouverture du tunnel, identique à celle du client Go.
    pub fn requete(&self) -> String {
        format!(
            "GET /{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Go-http-client/1.1\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
            self.chemin,
            self.nom()
        )
    }
}

/// Ligne canonique : relue par [`Pont::lire`], elle redonne le même pont.
impl fmt::Display for Pont {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{TRANSPORT} {} {} url=https://{}", self.adresse, self.empreinte, self.hote)?;
        if self.port != 443 {
            write!(f, ":{}", self.port)?;
        }
        write!(f, "/{}", self.chemin)?;
        if let Some(n) = &self.nom_tls {
            write!(f, " servername={n}")?;
        }
        if let Some(c) = &self.epingle {
            write!(f, " cert={}", base64::engine::general_purpose::STANDARD.encode(c))?;
        }
        if let Some(v) = &self.version {
            write!(f, " ver={v}")?;
        }
        Ok(())
    }
}

/// Vérifie la réponse du site (en-têtes, jusqu'à la ligne vide comprise) :
/// `101 Switching Protocols`, `Upgrade: websocket`, `Connection: upgrade`,
/// comme le client Go. La réponse vient du réseau : hostile.
pub fn verifier_reponse(entete: &[u8]) -> Result<()> {
    ensure!(entete.len() <= MAX_ENTETE, "réponse du pont trop longue");
    let texte = std::str::from_utf8(entete).map_err(|_| anyhow!("réponse du pont illisible"))?;
    let texte = texte.strip_suffix("\r\n\r\n").ok_or_else(|| anyhow!("réponse du pont incomplète"))?;
    let mut lignes = texte.split("\r\n");
    let statut = lignes.next().unwrap_or_default();
    let Some(statut) = statut.strip_prefix("HTTP/1.1 ") else { bail!("réponse du pont : protocole inattendu") };
    ensure!(statut == "101 Switching Protocols", "le pont refuse le tunnel");
    let (mut upgrade, mut connection) = (None, None);
    for l in lignes {
        let (nom, valeur) = l.split_once(':').ok_or_else(|| anyhow!("réponse du pont : en-tête invalide"))?;
        // Comme Go : la première valeur d'un en-tête compte.
        let v = valeur.trim_matches([' ', '\t']);
        if nom.eq_ignore_ascii_case("upgrade") && upgrade.is_none() {
            upgrade = Some(v);
        } else if nom.eq_ignore_ascii_case("connection") && connection.is_none() {
            connection = Some(v);
        }
    }
    ensure!(
        upgrade.is_some_and(|v| v.eq_ignore_ascii_case("websocket")) && connection.is_some_and(|v| v.eq_ignore_ascii_case("upgrade")),
        "réponse du pont inattendue"
    );
    Ok(())
}

/// Empreinte d'une chaîne de certificats pour `cert=` : SHA-256 du premier,
/// puis SHA-256(empreinte || SHA-256 du suivant)... (client Go, `pin.go`).
pub fn empreinte_chaine<'a>(certificats: impl IntoIterator<Item = &'a [u8]>) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    certificats.into_iter().fold(None, |acc, c| {
        let h: [u8; 32] = Sha256::digest(c).into();
        Some(match acc {
            None => h,
            Some(a) => Sha256::new().chain_update(a).chain_update(h).finalize().into(),
        })
    })
}

#[cfg(feature = "tor")]
pub(crate) use reseau::{Relais, lancer};

/// La partie réseau : serveur SOCKS local pour arti, TLS, ouverture du tunnel.
#[cfg(feature = "tor")]
mod reseau {
    use super::*;
    use anyhow::Context;
    use futures::io::{AsyncReadExt, AsyncWriteExt};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
    use tor_socksproto::{Handshake, NextStep, SocksAddr, SocksProxyHandshake, SocksStatus};

    /// Délai pour la poignée de main SOCKS et l'ouverture du tunnel.
    const DELAI: Duration = Duration::from_secs(60);

    /// Serveur SOCKS local des ponts. Il s'arrête quand on le lâche.
    pub(crate) struct Relais {
        /// Adresse à donner à arti (`proxy_addr`).
        pub(crate) adresse: SocketAddr,
        tache: tokio::task::JoinHandle<()>,
    }

    impl Drop for Relais {
        fn drop(&mut self) {
            self.tache.abort();
        }
    }

    /// Démarre le serveur SOCKS local des ponts, sur `127.0.0.1` (port au hasard).
    pub(crate) async fn lancer(ponts: Vec<Pont>) -> Result<Relais> {
        let ecoute = TcpListener::bind(("127.0.0.1", 0)).await.context("serveur local des ponts")?;
        let adresse = ecoute.local_addr()?;
        let ponts = Arc::new(ponts);
        let tls = Arc::new(config_tls(None)?);
        let tache = tokio::spawn(async move {
            while let Ok((flux, _)) = ecoute.accept().await {
                let (ponts, tls) = (ponts.clone(), tls.clone());
                tokio::spawn(async move {
                    let _ = servir(flux, &ponts, tls).await;
                });
            }
        });
        Ok(Relais { adresse, tache })
    }

    /// Une connexion d'arti : poignée de main SOCKS5, tunnel vers le pont
    /// demandé, puis relais des octets dans les deux sens.
    async fn servir(flux: TcpStream, ponts: &[Pont], tls: Arc<rustls::ClientConfig>) -> Result<()> {
        let _ = flux.set_nodelay(true);
        let mut flux = flux.compat();
        let (demande, en_avance) = tokio::time::timeout(DELAI, async {
            let mut hs = SocksProxyHandshake::new();
            let mut buf = tor_socksproto::Buffer::new();
            loop {
                match hs.step(&mut buf)? {
                    NextStep::Send(d) => flux.write_all(&d).await?,
                    NextStep::Recv(mut r) => {
                        let n = flux.read(r.buf()).await?;
                        ensure!(n > 0, "connexion SOCKS fermée");
                        r.note_received(n)?;
                    }
                    NextStep::Finished(f) => break Ok::<_, anyhow::Error>(f.into_output_and_vec()),
                }
            }
        })
        .await??;
        // arti n'envoie rien avant la réponse : des octets en avance sont anormaux.
        ensure!(en_avance.is_empty(), "données SOCKS inattendues");
        let cible = match demande.addr() {
            SocksAddr::Ip(ip) => Some(SocketAddr::new(*ip, demande.port())),
            _ => None,
        };
        let Some(pont) = ponts.iter().find(|p| Some(p.adresse) == cible) else {
            flux.write_all(&demande.reply(SocksStatus::NOT_ALLOWED, None)?).await?;
            bail!("pont inconnu");
        };
        let tunnel = match tokio::time::timeout(DELAI, ouvrir(pont, tls)).await.map_err(anyhow::Error::from).and_then(|r| r) {
            Ok(t) => t,
            Err(e) => {
                flux.write_all(&demande.reply(SocksStatus::GENERAL_FAILURE, None)?).await?;
                return Err(e);
            }
        };
        flux.write_all(&demande.reply(SocksStatus::SUCCEEDED, None)?).await?;
        flux.flush().await?;
        let mut flux = flux.into_inner();
        let mut tunnel = tunnel.compat();
        tokio::io::copy_bidirectional(&mut flux, &mut tunnel).await?;
        Ok(())
    }

    /// Ouvre le tunnel : TCP vers le site, TLS, requête d'upgrade HTTP.
    async fn ouvrir(pont: &Pont, tls: Arc<rustls::ClientConfig>) -> Result<futures_rustls::client::TlsStream<tokio_util::compat::Compat<TcpStream>>> {
        let tcp = TcpStream::connect((pont.hote.as_str(), pont.port)).await.context("site du pont injoignable")?;
        let _ = tcp.set_nodelay(true);
        let tls = match pont.epingle {
            Some(e) => Arc::new(config_tls(Some(e))?),
            None => tls,
        };
        let nom = ServerName::try_from(pont.nom().to_string()).map_err(|_| anyhow!("nom de site invalide"))?;
        let mut flux = futures_rustls::TlsConnector::from(tls).connect(nom, tcp.compat()).await.context("TLS avec le site du pont")?;
        flux.write_all(pont.requete().as_bytes()).await?;
        flux.flush().await?;
        // Lecture octet par octet jusqu'à la ligne vide : rien de ce qui
        // suit (le flux Tor) ne doit être avalé.
        let mut entete = Vec::new();
        let mut octet = [0u8; 1];
        while !entete.ends_with(b"\r\n\r\n") {
            ensure!(entete.len() < MAX_ENTETE, "réponse du pont trop longue");
            flux.read_exact(&mut octet).await?;
            entete.push(octet[0]);
        }
        verifier_reponse(&entete)?;
        Ok(flux)
    }

    /// Configuration TLS (RustCrypto) : autorités de Mozilla, ou empreinte
    /// épinglée de la chaîne de certificats.
    fn config_tls(epingle: Option<[u8; 32]>) -> Result<rustls::ClientConfig> {
        let fournisseur = Arc::new(rustls_rustcrypto::provider());
        let b = rustls::ClientConfig::builder_with_provider(fournisseur.clone()).with_safe_default_protocol_versions().context("TLS")?;
        let c = match epingle {
            None => {
                let racines = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
                b.with_root_certificates(racines).with_no_client_auth()
            }
            Some(e) => b.dangerous().with_custom_certificate_verifier(Arc::new(Epingle { empreinte: e, fournisseur })).with_no_client_auth(),
        };
        Ok(c)
    }

    /// Vérification par empreinte de chaîne (`cert=`) : le site présente un
    /// certificat quelconque (auto-signé), mais exactement celui attendu. La
    /// signature de la poignée de main reste vérifiée.
    #[derive(Debug)]
    struct Epingle {
        empreinte: [u8; 32],
        fournisseur: Arc<rustls::crypto::CryptoProvider>,
    }

    impl ServerCertVerifier for Epingle {
        fn verify_server_cert(
            &self,
            premier: &CertificateDer<'_>,
            suivants: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            let chaine = std::iter::once(premier).chain(suivants).map(|c| c.as_ref());
            match empreinte_chaine(chaine) {
                // Rien de secret ici (le certificat circule en clair, l'empreinte
                // est dans la ligne du pont) : simple comparaison.
                Some(e) if e == self.empreinte => Ok(ServerCertVerified::assertion()),
                _ => Err(rustls::Error::General("certificat du pont différent de cert=".into())),
            }
        }

        fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(m, c, d, &self.fournisseur.signature_verification_algorithms)
        }

        fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(m, c, d, &self.fournisseur.signature_verification_algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.fournisseur.signature_verification_algorithms.supported_schemes()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    const LIGNE: &str = "webtunnel [2001:db8:3b7:a4c2:fa3:5e7d:9c1:2f8]:443 4A1B2C3D4E5F60718293A4B5C6D7E8F901234567 url=https://site.exemple/a1b2c3d4e5 ver=0.0.1";

    #[test]
    fn ligne_de_pont_lue() {
        let p = Pont::lire(&format!("Bridge {LIGNE}")).unwrap();
        assert_eq!(p.adresse, "[2001:db8:3b7:a4c2:fa3:5e7d:9c1:2f8]:443".parse().unwrap());
        assert_eq!((p.hote.as_str(), p.port, p.chemin.as_str()), ("site.exemple", 443, "a1b2c3d4e5"));
        assert_eq!(p.version.as_deref(), Some("0.0.1"));
        assert_eq!(p.to_string(), LIGNE, "ligne canonique");
        assert_eq!(
            p.requete(),
            "GET /a1b2c3d4e5 HTTP/1.1\r\nHost: site.exemple\r\nUser-Agent: Go-http-client/1.1\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"
        );
    }

    #[test]
    fn options_du_pont() {
        let cert = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let p = Pont::lire(&format!("webtunnel 192.0.2.1:443 {} url=https://Site.exemple:8443 servername=autre.exemple cert={cert} utls=inconnue", "ab".repeat(20))).unwrap();
        assert_eq!((p.port, p.chemin.as_str(), p.nom()), (8443, "", "autre.exemple"));
        assert_eq!(p.epingle, Some([7; 32]));
        assert_eq!(p.empreinte, "AB".repeat(20));
        assert!(p.requete().starts_with("GET / HTTP/1.1\r\nHost: autre.exemple\r\n"));
        assert_eq!(Pont::lire(&p.to_string()).unwrap(), p);
    }

    #[test]
    fn lignes_de_pont_refusees() {
        let fp = "ab".repeat(20);
        for l in [
            "".to_string(),
            format!("obfs4 192.0.2.1:443 {fp} cert=x iat-mode=0"),
            format!("webtunnel 192.0.2.1 {fp} url=https://a.exemple/"),
            "webtunnel 192.0.2.1:443 abc url=https://a.exemple/".to_string(),
            format!("webtunnel 192.0.2.1:443 {fp}"),
            format!("webtunnel 192.0.2.1:443 {fp} url=http://a.exemple/"),
            format!("webtunnel 192.0.2.1:443 {fp} url=https://a.exemple:0/"),
            format!("webtunnel 192.0.2.1:443 {fp} url=https://a.exemple:99999/"),
            format!("webtunnel 192.0.2.1:443 {fp} url=https://user@a.exemple/"),
            format!("webtunnel 192.0.2.1:443 {fp} url=https://a.exemple/x?y=1"),
            format!("webtunnel 192.0.2.1:443 {fp} url=https://a.exemple/ url=https://b.exemple/"),
            format!("webtunnel 192.0.2.1:443 {fp} url=https://a.exemple/ cert=AAAA"),
            format!("webtunnel 192.0.2.1:443 {fp} url=https://a.exemple/ sansegal"),
        ] {
            assert!(Pont::lire(&l).is_err(), "acceptée : {l}");
        }
    }

    #[test]
    fn reponse_du_site() {
        assert!(verifier_reponse(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\n\r\n").is_ok());
        assert!(verifier_reponse(b"HTTP/1.1 101 Switching Protocols\r\nconnection:upgrade\r\nupgrade:\twebsocket \r\nServer: nginx\r\n\r\n").is_ok());
        for r in [
            &b"HTTP/1.1 404 Not Found\r\n\r\n"[..],
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: upgrade\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n",
            b"HTTP/1.0 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\nnimportequoi\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n",
        ] {
            assert!(verifier_reponse(r).is_err(), "acceptée : {}", String::from_utf8_lossy(r));
        }
    }

    #[test]
    fn empreinte_de_chaine_comme_le_client_go() {
        use sha2::{Digest, Sha256};
        let (a, b): ([u8; 3], [u8; 2]) = ([1, 2, 3], [4, 5]);
        let ha: [u8; 32] = Sha256::digest(a).into();
        let attendu: [u8; 32] = Sha256::new().chain_update(ha).chain_update(Sha256::digest(b)).finalize().into();
        assert_eq!(empreinte_chaine([&a[..], &b[..]]), Some(attendu));
        assert_eq!(empreinte_chaine([&a[..]]), Some(ha));
        assert_eq!(empreinte_chaine(std::iter::empty()), None);
    }

    /// Test de mutation à graine fixe (cible de fuzzing `webtunnel` sous
    /// Linux) : aucune panique ; une ligne acceptée se relit à l'identique
    /// depuis sa forme canonique, et sa requête ne contient pas de saut de
    /// ligne en trop (pas d'injection d'en-tête).
    #[test]
    fn mutations_des_lignes_et_reponses_sans_panique() {
        let mut rng = StdRng::seed_from_u64(0x77e6);
        let reponse = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n".to_vec();
        let cert = format!(" servername=b.exemple cert={}", base64::engine::general_purpose::STANDARD.encode([9u8; 32]));
        let ligne = format!("{LIGNE}{cert}").into_bytes();
        for _ in 0..20_000 {
            for base in [&ligne, &reponse] {
                let mut v = base.clone();
                for _ in 0..rng.gen_range(1..4) {
                    match rng.gen_range(0..3) {
                        0 if !v.is_empty() => {
                            let i = rng.gen_range(0..v.len());
                            v[i] = rng.r#gen();
                        }
                        1 => v.truncate(rng.gen_range(0..=v.len())),
                        _ => v.insert(rng.gen_range(0..=v.len()), rng.r#gen()),
                    }
                }
                verifier_reponse_et_ligne(&v);
            }
        }
    }

    /// Ce que vérifie aussi la cible de fuzzing.
    fn verifier_reponse_et_ligne(v: &[u8]) {
        let _ = verifier_reponse(v);
        if let Ok(p) = Pont::lire(&String::from_utf8_lossy(v)) {
            assert_eq!(Pont::lire(&p.to_string()).unwrap(), p, "forme canonique");
            assert_eq!(p.requete().matches("\r\n").count(), 6, "injection dans la requête");
        }
    }
}
