//! Canal entre deux pairs (protocole TVT2) : poignée de main authentifiée
//! par les clés à long terme des deux côtés, puis flux chiffré.
//!
//! Tor chiffre déjà la connexion et authentifie le service onion, mais avec
//! des clés classiques (X25519, Ed25519) : un attaquant quantique pourrait se
//! faire passer pour le service d'un contact, ou franchir la découverte
//! restreinte. Ce canal ajoute, à l'intérieur de la connexion Tor, une
//! authentification mutuelle **post-quantique et hybride**, avec les clés de
//! l'empreinte (ML-KEM-768 et X25519 à long terme), sans aucune signature.
//!
//! ```text
//! C (client, qui livre) connaît S (le service qu'il joint) : son bundle.
//!
//! C → S  ouverture (2352 o) : e_C | ct1 | ek_e | AEAD(k1, ed_C)
//!        ss1 = ML-KEM.Encaps(kem_S)    authentifie S (post-quantique)
//!        es  = DH(e_C, x_S)            authentifie S (classique)
//!        k1  = HKDF(ss1 || es, "taverne-v2/canal/ouverture" || ...)
//! S      retrouve C parmi ses correspondants grâce à ed_C
//! S → C  réponse (2208 o) : e_S | ct2 | ct3
//!        ss2 = ML-KEM.Encaps(kem_C)    authentifie C (post-quantique)
//!        ss3 = ML-KEM.Encaps(ek_e)     forward secrecy (post-quantique)
//!        ee  = DH(e_C, e_S)            forward secrecy (classique)
//!        xx  = DH(x_C, x_S)            authentifie C (classique)
//! K_cs, K_sc = HKDF(ss1 || es || ss2 || ss3 || ee || xx,
//!                   H(core_C) || H(core_S) || H(ouverture || réponse))
//! puis, dans chaque sens : longueur (u32 BE) | XChaCha20-Poly1305(K, compteur, trame)
//! ```
//!
//! - **S est authentifié** : sans sa clé ML-KEM (et sa clé X25519), on ne
//!   calcule ni `ss1` ni `K`. Un imposteur ne lit aucune trame et ne peut
//!   fabriquer aucun accusé.
//! - **C est authentifié** : il faut sa clé ML-KEM pour `ss2` (et sa clé
//!   X25519 pour `xx`). Le service ne range rien avant d'avoir ouvert un
//!   premier enregistrement de C, qui prouve qu'il connaît `K`.
//! - **L'identité de C est cachée** : seul le vrai S lit `ed_C`.
//! - **Forward secrecy** : `e_C`, `e_S` et la clé `ek_e` sont jetées à la fin
//!   de la poignée de main ; voler plus tard les clés à long terme ne
//!   déchiffre pas un canal enregistré.
//! - **Hybride** : il faut casser X25519 **et** ML-KEM pour lire le canal ou
//!   se faire passer pour l'un des deux.
//! - **Niable** : aucune signature. S aurait pu fabriquer seul toute la
//!   poignée de main (il connaît chacun des secrets) : elle ne prouve rien à
//!   un tiers.
//! - **Les contacts de S ne fuient pas** : n'importe qui peut forger une
//!   ouverture au nom de quelqu'un. À un inconnu, S répond donc exactement
//!   comme à un correspondant (encapsulations vers sa propre clé, de même
//!   coût, et clés de canal jetables) : l'échec arrive au premier
//!   enregistrement, comme pour un faux client.
//!
//! Le module ne fait aucune entrée-sortie : le moteur réseau (`reseau`)
//! échange les octets. Tout ce qui arrive est hostile (cible de fuzzing
//! `canal`) : tailles fixes ou bornées avant toute allocation.

use crate::crypto::{self, Dk, EK_LEN, KEM_CT_LEN};
use crate::identity::{Identity, PublicBundle};
use anyhow::{Result, anyhow, bail};
use hkdf::Hkdf;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

/// Sel des dérivations du canal.
const SEL: &[u8] = b"taverne-v2/canal";
/// Contextes : clé de l'ouverture, clé de chaque sens, données associées.
const CTX_OUVERTURE: &[u8] = b"taverne-v2/canal/ouverture";
const CTX_CLIENT: &[u8] = b"taverne-v2/canal/client";
const CTX_SERVEUR: &[u8] = b"taverne-v2/canal/serveur";
const AAD_IDENTITE: &[u8] = b"taverne-v2/canal/identite";
const AAD_ENREGISTREMENT: &[u8] = b"taverne-v2/canal/enregistrement";

/// Étiquette d'authentification de XChaCha20-Poly1305.
const TAG: usize = 16;
const CT1_AT: usize = 32;
const EK_AT: usize = CT1_AT + KEM_CT_LEN;
const ID_AT: usize = EK_AT + EK_LEN;
/// Ouverture : e_C | ct1 | ek_e | ed_C chiffrée.
pub const OUVERTURE_LEN: usize = ID_AT + 32 + TAG;
/// Réponse : e_S | ct2 | ct3.
pub const REPONSE_LEN: usize = 32 + 2 * KEM_CT_LEN;
/// Surcoût d'un enregistrement : longueur et étiquette.
pub const SURCOUT: usize = 4 + TAG;
/// Plus grand contenu d'un enregistrement : une trame du protocole.
pub const MAX_CLAIR: usize = crate::protocole::MAX_TRAME;

/// Nos clés pour le canal : copie des seules clés à long terme utiles
/// (X25519 et ML-KEM, qui s'effacent d'elles-mêmes). Le moteur réseau la
/// garde dans son fil, au lieu de toute l'identité.
#[derive(Clone)]
pub struct Moi {
    x: StaticSecret,
    kem: Dk,
    ed: [u8; 32],
    core: Vec<u8>,
}

impl Moi {
    pub fn new(id: &Identity) -> Self {
        Moi { x: id.x.clone(), kem: id.kem.clone(), ed: id.public.ed.to_bytes(), core: id.public.core.clone() }
    }
}

/// Clé de l'ouverture : protège l'identité du client, que seul S lit.
fn cle_ouverture(ss1: &[u8; 32], es: &[u8; 32], core_s: &[u8], debut: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss1);
    ikm[32..].copy_from_slice(es);
    let info = [CTX_OUVERTURE, &crypto::sha256(core_s), &crypto::sha256(debut)].concat();
    let mut k = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(SEL), ikm.as_ref()).expand(&info, k.as_mut()).expect("32 octets : longueur HKDF valide");
    k
}

/// Secrets de la poignée de main, dans l'ordre de la dérivation.
struct Secrets {
    ss1: Zeroizing<[u8; 32]>,
    es: Zeroizing<[u8; 32]>,
    ss2: Zeroizing<[u8; 32]>,
    ss3: Zeroizing<[u8; 32]>,
    ee: Zeroizing<[u8; 32]>,
    xx: Zeroizing<[u8; 32]>,
}

/// Clés des deux sens (client vers service, service vers client), liées aux
/// deux identités et à tout ce qui a circulé.
fn cles(s: &Secrets, core_c: &[u8], core_s: &[u8], ouverture: &[u8], reponse: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut ikm = Zeroizing::new([0u8; 6 * 32]);
    for (i, k) in [&s.ss1, &s.es, &s.ss2, &s.ss3, &s.ee, &s.xx].into_iter().enumerate() {
        ikm[i * 32..(i + 1) * 32].copy_from_slice(k.as_ref());
    }
    let echange = crypto::sha256(&[ouverture, reponse].concat());
    let th = [crypto::sha256(core_c), crypto::sha256(core_s), echange].concat();
    let hk = Hkdf::<Sha256>::new(Some(SEL), ikm.as_ref());
    let (mut cs, mut sc) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
    hk.expand(&[CTX_CLIENT, &th].concat(), cs.as_mut()).expect("32 octets : longueur HKDF valide");
    hk.expand(&[CTX_SERVEUR, &th].concat(), sc.as_mut()).expect("32 octets : longueur HKDF valide");
    (cs, sc)
}

/// Appel en cours, côté client : l'ouverture est partie, on attend la réponse.
#[derive(Clone)]
pub struct Appel {
    e: StaticSecret,
    dk_e: Dk,
    ss1: Zeroizing<[u8; 32]>,
    es: Zeroizing<[u8; 32]>,
    xx: Zeroizing<[u8; 32]>,
    ouverture: Vec<u8>,
    core_s: Vec<u8>,
}

/// Côté client : ouvre un canal vers le service de `eux`. Rend l'ouverture
/// à envoyer et l'appel à conclure avec la réponse.
pub fn appeler(moi: &Moi, eux: &PublicBundle) -> Result<(Vec<u8>, Appel)> {
    let e = StaticSecret::random();
    let (ct1, ss1) = crypto::kem_encapsulate(&eux.kem)?;
    let es = crypto::x25519(&e, &eux.x)?;
    let xx = crypto::x25519(&moi.x, &eux.x)?;
    let (dk_e, ek_e) = MlKem768::generate(&mut OsRng);
    let mut ouverture = Vec::with_capacity(OUVERTURE_LEN);
    ouverture.extend_from_slice(XPublic::from(&e).as_bytes());
    ouverture.extend_from_slice(&ct1);
    ouverture.extend_from_slice(ek_e.as_bytes().as_slice());
    let k1 = cle_ouverture(&ss1, &es, &eux.core, &ouverture);
    // k1 ne sert qu'une fois (elle dépend de ss1 et de e_C, neufs) : nonce nul.
    ouverture.extend_from_slice(&crypto::seal(&k1, &[0; 24], AAD_IDENTITE, &moi.ed)?);
    debug_assert_eq!(ouverture.len(), OUVERTURE_LEN);
    let appel = Appel { e, dk_e, ss1, es, xx, ouverture: ouverture.clone(), core_s: eux.core.clone() };
    Ok((ouverture, appel))
}

impl Appel {
    /// Lit la réponse du service et rend le canal. Ne dit pas encore si le
    /// service est le bon : seul le vrai calcule les mêmes clés, et le
    /// premier enregistrement qu'il renvoie le prouve.
    pub fn conclure(self, moi: &Moi, reponse: &[u8]) -> Result<Canal> {
        if reponse.len() != REPONSE_LEN {
            bail!("réponse du pair de taille invalide");
        }
        let e_s: [u8; 32] = reponse[..32].try_into()?;
        let ct2: &[u8; KEM_CT_LEN] = reponse[32..32 + KEM_CT_LEN].try_into()?;
        let ct3: &[u8; KEM_CT_LEN] = reponse[32 + KEM_CT_LEN..].try_into()?;
        let s = Secrets {
            ee: crypto::x25519(&self.e, &e_s)?,
            ss2: crypto::kem_decapsulate(&moi.kem, ct2)?,
            ss3: crypto::kem_decapsulate(&self.dk_e, ct3)?,
            ss1: self.ss1,
            es: self.es,
            xx: self.xx,
        };
        let (cs, sc) = cles(&s, &moi.core, &self.core_s, &self.ouverture, reponse);
        Ok(Canal::new(cs, sc))
    }
}

/// Ouverture lue par le service.
pub struct Accueil {
    /// À renvoyer au client.
    pub reponse: Vec<u8>,
    pub canal: Canal,
    /// Clé Ed25519 annoncée par le client. Elle n'est **authentifiée** qu'une
    /// fois un premier enregistrement ouvert : rien ne doit être rangé avant.
    pub client: [u8; 32],
}

/// Côté service : lit l'ouverture d'un client. `connu` retrouve un
/// correspondant d'après sa clé Ed25519. Une erreur ferme la connexion ;
/// un client inconnu reçoit une réponse ordinaire, mais aucun de ses
/// enregistrements ne s'ouvrira (voir l'en-tête du module).
pub fn accueillir(moi: &Moi, ouverture: &[u8], connu: impl FnOnce(&[u8; 32]) -> Option<PublicBundle>) -> Result<Accueil> {
    if ouverture.len() != OUVERTURE_LEN {
        bail!("ouverture du pair de taille invalide");
    }
    let e_c: [u8; 32] = ouverture[..CT1_AT].try_into()?;
    let ct1: &[u8; KEM_CT_LEN] = ouverture[CT1_AT..EK_AT].try_into()?;
    // Clé éphémère vérifiée (contrôle de module) avant tout calcul.
    let ek_e = crypto::ek_from_bytes(&ouverture[EK_AT..ID_AT])?;
    let ss1 = crypto::kem_decapsulate(&moi.kem, ct1)?;
    let es = crypto::x25519(&moi.x, &e_c)?;
    let k1 = cle_ouverture(&ss1, &es, &moi.core, &ouverture[..ID_AT]);
    let ed = crypto::open(&k1, &[0; 24], AAD_IDENTITE, &ouverture[ID_AT..]).map_err(|_| anyhow!("ouverture du pair illisible"))?;
    let client: [u8; 32] = ed.as_slice().try_into()?;

    // Inconnu : mêmes calculs vers notre propre clé, puis clés jetables.
    let eux = connu(&client);
    let (kem_c, x_c, core_c) = match &eux {
        Some(b) => (&b.kem, b.x, b.core.as_slice()),
        None => (&moi_public_kem(moi), XPublic::from(&moi.x).to_bytes(), moi.core.as_slice()),
    };
    let e = StaticSecret::random();
    let (ct2, ss2) = crypto::kem_encapsulate(kem_c)?;
    let (ct3, ss3) = crypto::kem_encapsulate(&ek_e)?;
    let s = Secrets { ss1, es, ss2, ss3, ee: crypto::x25519(&e, &e_c)?, xx: crypto::x25519(&moi.x, &x_c)? };
    let mut reponse = Vec::with_capacity(REPONSE_LEN);
    reponse.extend_from_slice(XPublic::from(&e).as_bytes());
    reponse.extend_from_slice(&ct2);
    reponse.extend_from_slice(&ct3);
    let (cs, sc) = cles(&s, core_c, &moi.core, ouverture, &reponse);
    let canal = match eux {
        Some(_) => Canal::new(sc, cs),
        None => Canal::new(aleatoire(), aleatoire()),
    };
    Ok(Accueil { reponse, canal, client })
}

/// Notre clé ML-KEM publique (leurre pour un client inconnu).
fn moi_public_kem(moi: &Moi) -> crypto::Ek {
    moi.kem.encapsulation_key().clone()
}

fn aleatoire() -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(k.as_mut());
    k
}

/// Canal établi : une clé et un compteur par sens. Un enregistrement rejoué,
/// déplacé, venu de l'autre sens ou d'un autre canal ne s'ouvre pas.
#[derive(Clone)]
pub struct Canal {
    envoi: Zeroizing<[u8; 32]>,
    reception: Zeroizing<[u8; 32]>,
    n_envoi: u64,
    n_reception: u64,
}

/// Nonce d'un enregistrement : son rang dans le sens (jamais deux fois le même).
fn nonce(n: u64) -> [u8; 24] {
    let mut v = [0u8; 24];
    v[16..].copy_from_slice(&n.to_be_bytes());
    v
}

impl Canal {
    fn new(envoi: Zeroizing<[u8; 32]>, reception: Zeroizing<[u8; 32]>) -> Self {
        Canal { envoi, reception, n_envoi: 0, n_reception: 0 }
    }

    /// Chiffre `clair` (une trame, [`MAX_CLAIR`] octets au plus) en un
    /// enregistrement prêt à écrire.
    pub fn sceller(&mut self, clair: &[u8]) -> Result<Vec<u8>> {
        if clair.len() > MAX_CLAIR {
            bail!("enregistrement trop gros");
        }
        let n = self.n_envoi;
        self.n_envoi = n.checked_add(1).ok_or_else(|| anyhow!("canal épuisé"))?;
        let ct = crypto::seal(&self.envoi, &nonce(n), AAD_ENREGISTREMENT, clair)?;
        let taille = u32::try_from(ct.len())?;
        Ok([&taille.to_be_bytes()[..], &ct].concat())
    }

    /// Lit le premier enregistrement de `buf`. `Ok(None)` : il manque des
    /// octets (lire la suite et recommencer). `Ok(Some((clair, n)))` : il
    /// occupait les `n` premiers octets. Une erreur (taille hors bornes,
    /// enregistrement altéré ou d'un autre) ferme la connexion.
    ///
    /// La taille annoncée est vérifiée avant d'attendre le contenu.
    pub fn ouvrir(&mut self, buf: &[u8]) -> Result<Option<(Zeroizing<Vec<u8>>, usize)>> {
        let Some(t) = buf.get(..4) else { return Ok(None) };
        let taille = u32::from_be_bytes([t[0], t[1], t[2], t[3]]) as usize;
        if !(TAG..=MAX_CLAIR + TAG).contains(&taille) {
            bail!("enregistrement de taille invalide");
        }
        let fin = taille.checked_add(4).ok_or_else(|| anyhow!("taille invalide"))?;
        let Some(ct) = buf.get(4..fin) else { return Ok(None) };
        let clair = crypto::open(&self.reception, &nonce(self.n_reception), AAD_ENREGISTREMENT, ct)
            .map_err(|_| anyhow!("enregistrement refusé (altéré, rejoué, ou d'un autre que le pair)"))?;
        self.n_reception = self.n_reception.checked_add(1).ok_or_else(|| anyhow!("canal épuisé"))?;
        Ok(Some((clair, fin)))
    }
}

/// Points d'entrée des cibles de fuzzing : une poignée de main valide, faite
/// une fois, dont on présente des versions altérées.
#[cfg(any(fuzzing, test))]
pub mod fuzzing {
    use super::*;
    use std::sync::OnceLock;

    struct Banc {
        client: Moi,
        service: Moi,
        bundle_client: PublicBundle,
        ed_client: [u8; 32],
        ouverture: Vec<u8>,
        appel: Appel,
        reponse: Vec<u8>,
        /// Canal du service, et trois enregistrements du client pour lui.
        canal_service: Canal,
        enregistrements: Vec<(Vec<u8>, Vec<u8>)>,
        /// Un enregistrement du service pour le client.
        accuse: Vec<u8>,
    }

    fn banc() -> &'static Banc {
        static BANC: OnceLock<Banc> = OnceLock::new();
        BANC.get_or_init(|| {
            let (c, s) = (Identity::generate(), Identity::generate());
            let (client, service) = (Moi::new(&c), Moi::new(&s));
            let (ouverture, appel) = appeler(&client, &s.public).expect("appel");
            let a = accueillir(&service, &ouverture, |_| Some(c.public.clone())).expect("accueil");
            let mut canal_client = appel.clone().conclure(&client, &a.reponse).expect("conclusion");
            let canal_service = a.canal;
            let enregistrements = [&b"premier"[..], &[7; 300], b""]
                .iter()
                .map(|clair| (clair.to_vec(), canal_client.sceller(clair).expect("scellé")))
                .collect();
            let accuse = canal_service.clone().sceller(&[0]).expect("accusé");
            Banc {
                client,
                service,
                bundle_client: c.public.clone(),
                ed_client: c.public.ed.to_bytes(),
                ouverture,
                appel,
                reponse: a.reponse,
                canal_service,
                enregistrements,
                accuse,
            }
        })
    }

    /// `base` modifiée par `masque` (OU exclusif) ; au-delà de `base`, les
    /// octets du masque sont ajoutés tels quels.
    fn alterer(base: &[u8], masque: &[u8]) -> Vec<u8> {
        let mut v = base.to_vec();
        for (i, m) in masque.iter().enumerate() {
            match v.get_mut(i) {
                Some(b) => *b ^= m,
                None => v.push(*m),
            }
        }
        v
    }

    /// Ouverture altérée, présentée au service. Une ouverture acceptée
    /// annonce toujours le vrai client (l'identité est authentifiée par k1).
    pub fn ouverture(masque: &[u8]) {
        let b = banc();
        let v = alterer(&b.ouverture, masque);
        if let Ok(a) = accueillir(&b.service, &v, |ed| (*ed == b.ed_client).then(|| b.bundle_client.clone())) {
            assert_eq!(a.client, b.ed_client, "identité du client modifiée sans être vue");
            assert_eq!(a.reponse.len(), REPONSE_LEN);
        }
    }

    /// Réponse altérée, présentée au client. Si son canal ouvre l'accusé du
    /// vrai service, la réponse n'a pas été modifiée.
    pub fn reponse(masque: &[u8]) {
        let b = banc();
        let v = alterer(&b.reponse, masque);
        if let Ok(mut canal) = b.appel.clone().conclure(&b.client, &v)
            && let Ok(Some((clair, _))) = canal.ouvrir(&b.accuse)
        {
            assert_eq!(v, b.reponse, "réponse modifiée acceptée");
            assert_eq!(clair.as_slice(), [0]);
        }
    }

    /// Flux d'enregistrements altéré, lu par le service jusqu'au bout. Tout
    /// enregistrement ouvert est l'original de même rang.
    pub fn enregistrements(masque: &[u8]) {
        let b = banc();
        let base: Vec<u8> = b.enregistrements.iter().flat_map(|(_, e)| e.clone()).collect();
        let v = alterer(&base, masque);
        let mut canal = b.canal_service.clone();
        let mut lu = 0;
        let mut rang = 0;
        while let Ok(Some((clair, n))) = canal.ouvrir(&v[lu..]) {
            assert!(n <= v.len() - lu);
            let (original, _) = b.enregistrements.get(rang).expect("plus d'enregistrements ouverts qu'envoyés");
            assert_eq!(clair.as_slice(), original.as_slice(), "enregistrement modifié accepté");
            lu += n;
            rang += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};

    struct Paire {
        c: Identity,
        s: Identity,
    }

    fn paire() -> Paire {
        Paire { c: Identity::generate(), s: Identity::generate() }
    }

    /// Poignée de main complète : (canal du client, canal du service).
    fn canaux(p: &Paire) -> (Canal, Canal) {
        let (mc, ms) = (Moi::new(&p.c), Moi::new(&p.s));
        let (ouverture, appel) = appeler(&mc, &p.s.public).unwrap();
        assert_eq!(ouverture.len(), OUVERTURE_LEN);
        let a = accueillir(&ms, &ouverture, |ed| (*ed == p.c.public.ed.to_bytes()).then(|| p.c.public.clone())).unwrap();
        assert_eq!(a.client, p.c.public.ed.to_bytes(), "le service sait qui livre");
        assert_eq!(a.reponse.len(), REPONSE_LEN);
        (appel.conclure(&mc, &a.reponse).unwrap(), a.canal)
    }

    fn ouvrir_tout(canal: &mut Canal, e: &[u8]) -> Result<Vec<u8>> {
        let (clair, n) = canal.ouvrir(e)?.ok_or_else(|| anyhow!("incomplet"))?;
        assert_eq!(n, e.len());
        Ok(clair.to_vec())
    }

    #[test]
    fn aller_retour_dans_les_deux_sens() {
        let p = paire();
        let (mut c, mut s) = canaux(&p);
        for i in 0..5u8 {
            let trame = vec![i; 100 * usize::from(i)];
            let e = c.sceller(&trame).unwrap();
            assert_eq!(e.len(), trame.len() + SURCOUT);
            assert_eq!(ouvrir_tout(&mut s, &e).unwrap(), trame);
            let accuse = s.sceller(&[i]).unwrap();
            assert_eq!(ouvrir_tout(&mut c, &accuse).unwrap(), [i]);
        }
    }

    #[test]
    fn faux_service_ne_lit_rien_ni_n_accuse() {
        let p = paire();
        let imposteur = Identity::generate();
        let (mc, mi) = (Moi::new(&p.c), Moi::new(&imposteur));
        // Le client croit joindre S ; l'imposteur répond à sa place.
        let (ouverture, appel) = appeler(&mc, &p.s.public).unwrap();
        assert!(accueillir(&mi, &ouverture, |_| Some(p.c.public.clone())).is_err(), "identité du client lue par l'imposteur");
        // Sa meilleure réponse : une poignée de main faite avec ses propres
        // clés, comme s'il était le service appelé.
        let (o2, _) = appeler(&mc, &imposteur.public).unwrap();
        let mut a = accueillir(&mi, &o2, |_| Some(p.c.public.clone())).unwrap();
        let mut c = appel.conclure(&mc, &a.reponse).unwrap();
        let accuse = a.canal.sceller(&[0]).unwrap();
        assert!(c.ouvrir(&accuse).is_err(), "accusé fabriqué accepté");
        let trame = c.sceller(b"objet").unwrap();
        assert!(a.canal.ouvrir(&trame).is_err(), "trame lue par l'imposteur");
    }

    #[test]
    fn faux_client_refuse() {
        let p = paire();
        let eve = Identity::generate();
        let ms = Moi::new(&p.s);
        // Eve se présente sous l'identité du client, avec ses propres secrets.
        let usurpe = Moi { x: eve.x.clone(), kem: eve.kem.clone(), ed: p.c.public.ed.to_bytes(), core: p.c.public.core.clone() };
        let (ouverture, appel) = appeler(&usurpe, &p.s.public).unwrap();
        let mut a = accueillir(&ms, &ouverture, |_| Some(p.c.public.clone())).unwrap();
        assert_eq!(a.client, p.c.public.ed.to_bytes(), "annoncée, pas encore authentifiée");
        let mut c = appel.conclure(&usurpe, &a.reponse).unwrap();
        assert!(a.canal.ouvrir(&c.sceller(b"objet").unwrap()).is_err(), "faux client accepté");
    }

    #[test]
    fn client_inconnu_traite_comme_un_faux_client() {
        let p = paire();
        let (mc, ms) = (Moi::new(&p.c), Moi::new(&p.s));
        let (ouverture, appel) = appeler(&mc, &p.s.public).unwrap();
        // Même réponse, de même taille : rien ne dit au client s'il est connu.
        let mut a = accueillir(&ms, &ouverture, |_| None).unwrap();
        assert_eq!(a.reponse.len(), REPONSE_LEN);
        let mut c = appel.conclure(&mc, &a.reponse).unwrap();
        assert!(a.canal.ouvrir(&c.sceller(b"objet").unwrap()).is_err());
    }

    #[test]
    fn rejeu_reordonnancement_et_reflexion_refuses() {
        let p = paire();
        let (mut c, s) = canaux(&p);
        let (e0, e1) = (c.sceller(b"un").unwrap(), c.sceller(b"deux").unwrap());
        // Dans le désordre.
        assert!(s.clone().ouvrir(&e1).is_err());
        // Rejoué.
        let mut s2 = s.clone();
        ouvrir_tout(&mut s2, &e0).unwrap();
        assert!(s2.ouvrir(&e0).is_err());
        // Renvoyé à son auteur (autre sens, autre clé).
        assert!(c.clone().ouvrir(&e0).is_err());
        // Venu d'un autre canal entre les mêmes pairs.
        let (mut c3, _) = canaux(&p);
        assert!(s.clone().ouvrir(&c3.sceller(b"un").unwrap()).is_err());
    }

    #[test]
    fn alterations_refusees() {
        let p = paire();
        let (mc, ms) = (Moi::new(&p.c), Moi::new(&p.s));
        let connu = |ed: &[u8; 32]| (*ed == p.c.public.ed.to_bytes()).then(|| p.c.public.clone());
        // Un octet changé dans chaque partie de l'ouverture et de la réponse.
        for i in [0, 31, CT1_AT, EK_AT - 1, EK_AT, ID_AT - 1, ID_AT, OUVERTURE_LEN - 1] {
            let (mut o, appel) = appeler(&mc, &p.s.public).unwrap();
            o[i] ^= 0x40;
            if let Ok(mut a) = accueillir(&ms, &o, connu) {
                let mut c = appel.conclure(&mc, &a.reponse).unwrap();
                assert!(a.canal.ouvrir(&c.sceller(b"x").unwrap()).is_err(), "ouverture altérée à {i}");
            }
        }
        for i in [0, 31, 32, 32 + KEM_CT_LEN, REPONSE_LEN - 1] {
            let (o, appel) = appeler(&mc, &p.s.public).unwrap();
            let mut a = accueillir(&ms, &o, connu).unwrap();
            let mut r = a.reponse.clone();
            r[i] ^= 0x40;
            if let Ok(mut c) = appel.conclure(&mc, &r) {
                assert!(a.canal.ouvrir(&c.sceller(b"x").unwrap()).is_err(), "réponse altérée à {i}");
            }
        }
        let (mut c, s) = canaux(&p);
        let e = c.sceller(b"objet").unwrap();
        for i in 0..e.len() {
            let mut v = e.clone();
            v[i] ^= 1;
            assert!(!matches!(s.clone().ouvrir(&v), Ok(Some(_))), "enregistrement altéré à {i}");
        }
        assert!(accueillir(&ms, &[0; OUVERTURE_LEN - 1], connu).is_err());
    }

    #[test]
    fn lecture_progressive_et_tailles_bornees() {
        let p = paire();
        let (mut c, s) = canaux(&p);
        let e = c.sceller(&[3; 50]).unwrap();
        for i in 0..e.len() {
            assert!(matches!(s.clone().ouvrir(&e[..i]), Ok(None)), "à {i} octets");
        }
        // Taille annoncée hors bornes : refusée avant d'attendre le contenu.
        let trop = u32::try_from(MAX_CLAIR + TAG + 1).unwrap();
        assert!(s.clone().ouvrir(&trop.to_be_bytes()).is_err());
        assert!(s.clone().ouvrir(&u32::MAX.to_be_bytes()).is_err());
        assert!(s.clone().ouvrir(&(TAG as u32 - 1).to_be_bytes()).is_err());
        assert!(c.sceller(&vec![0; MAX_CLAIR + 1]).is_err());
        // La plus grosse trame passe.
        let max = c.sceller(&vec![0; MAX_CLAIR]).unwrap();
        let mut s = s;
        ouvrir_tout(&mut s, &e).unwrap();
        assert_eq!(ouvrir_tout(&mut s, &max).unwrap().len(), MAX_CLAIR);
    }

    #[test]
    fn identite_du_client_cachee() {
        // Rien de la clé du client n'apparaît en clair dans l'ouverture.
        let p = paire();
        let (o, _) = appeler(&Moi::new(&p.c), &p.s.public).unwrap();
        let ed = p.c.public.ed.to_bytes();
        assert!(!o.windows(8).any(|w| ed.windows(8).any(|e| e == w)));
    }

    /// Test de mutation à graine fixe (le fuzzing tourne sous Linux, cible
    /// `canal`) : ouvertures, réponses et enregistrements altérés, sans panique.
    #[test]
    fn mutations_sans_panique() {
        let mut rng = StdRng::seed_from_u64(0xca9a1);
        for _ in 0..300 {
            let mut masque = vec![0u8; rng.gen_range(0..2500)];
            for _ in 0..rng.gen_range(1..4) {
                if !masque.is_empty() {
                    let i = rng.gen_range(0..masque.len());
                    masque[i] = rng.r#gen();
                }
            }
            fuzzing::ouverture(&masque);
            fuzzing::reponse(&masque);
            fuzzing::enregistrements(&masque);
        }
        // Masques nuls : tout passe.
        fuzzing::ouverture(&[]);
        fuzzing::reponse(&[]);
        fuzzing::enregistrements(&[]);
    }
}
