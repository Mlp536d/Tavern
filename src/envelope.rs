//! Format d'un message sur disque (une "enveloppe").
//!
//! ```text
//! en-tête (1136 octets, en clair mais sans identifiant) :
//!   id du message (16) | clé X25519 éphémère (32) | chiffré ML-KEM (1088)
//! puis N blocs chiffrés de taille FIXE (4096 + 16 octets de tag) :
//!   [longueur utile u16][données][remplissage]
//! ```
//!
//! Tout le contenu (type, nom de fichier, expéditeur, signature, texte) est
//! DANS les blocs chiffrés. Un message texte fait toujours 1 bloc : tous les
//! messages texte ont exactement la même taille, quel que soit leur contenu.
//!
//! Aucun champ ne désigne le destinataire : il essaie d'ouvrir chaque
//! enveloppe, et celles qui ne s'ouvrent pas ne sont pas pour lui
//! ("déchiffrement à l'essai", comme une vraie boîte aux lettres anonyme).

use crate::crypto::{self, KEM_CT_LEN};
use crate::identity::{Identity, PublicBundle};
use anyhow::{Result, anyhow, bail};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use rand::{RngCore, rngs::OsRng};

pub const CHUNK_PT: usize = 4096;
pub const CHUNK_DATA: usize = CHUNK_PT - 2;
pub const CHUNK_CT: usize = CHUNK_PT + 16;
pub const HEADER_LEN: usize = 16 + 32 + KEM_CT_LEN;
/// Limite volontaire du labo (tout est en mémoire) : 256 Mio.
pub const MAX_CHUNKS: usize = 65_536;
/// Taille maximale d'une enveloppe sur disque.
pub const MAX_ENVELOPE_LEN: usize = HEADER_LEN + MAX_CHUNKS * CHUNK_CT;

const SIG_CTX: &[u8] = b"taverne-v1/message";
const AAD_CTX: &[u8] = b"taverne-v1/chunk";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Text = 1,
    File = 2,
}

pub struct Opened {
    pub msg_id: [u8; 16],
    pub kind: Kind,
    pub name: String,
    pub sender: VerifyingKey,
    pub content: Vec<u8>,
}

/// Ce que l'expéditeur signe. On y inclut le destinataire : un message signé
/// pour Bob ne peut pas être ré-emballé et présenté à Carole comme lui étant
/// destiné.
fn sig_input(msg_id: &[u8; 16], recipient_core: &[u8], kind: u8, name: &[u8], content: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(SIG_CTX);
    v.extend_from_slice(msg_id);
    v.extend_from_slice(&crypto::sha256(recipient_core));
    v.push(kind);
    v.extend_from_slice(&(name.len() as u16).to_be_bytes());
    v.extend_from_slice(name);
    v.extend_from_slice(&crypto::sha256(content));
    v
}

fn nonce(msg_id: &[u8; 16], index: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(msg_id);
    n[16..].copy_from_slice(&index.to_be_bytes());
    n
}

/// Le dernier bloc est marqué dans les données authentifiées : impossible de
/// tronquer un message sans que le destinataire s'en aperçoive.
fn aad(msg_id: &[u8; 16], index: u32, last: bool) -> Vec<u8> {
    [AAD_CTX, msg_id, &index.to_be_bytes(), &[last as u8]].concat()
}

/// Flux en clair : en-tête interne signé + contenu.
fn build_stream(sender: &Identity, to: &PublicBundle, msg_id: &[u8; 16], kind: Kind, name_b: &[u8], content: &[u8]) -> Vec<u8> {
    let sig = sender.ed.sign(&sig_input(msg_id, &to.core, kind as u8, name_b, content));
    let mut stream = Vec::with_capacity(1 + 2 + name_b.len() + 32 + 64 + 8 + content.len());
    stream.push(kind as u8);
    stream.extend_from_slice(&(name_b.len() as u16).to_be_bytes());
    stream.extend_from_slice(name_b);
    stream.extend_from_slice(sender.ed.verifying_key().as_bytes());
    stream.extend_from_slice(&sig.to_bytes());
    stream.extend_from_slice(&(content.len() as u64).to_be_bytes());
    stream.extend_from_slice(content);
    stream
}

pub fn seal(sender: &Identity, to: &PublicBundle, kind: Kind, name: &str, content: &[u8]) -> Result<Vec<u8>> {
    let name_b = name.as_bytes();
    if name_b.len() > 255 {
        bail!("nom de fichier trop long");
    }
    let mut msg_id = [0u8; 16];
    OsRng.fill_bytes(&mut msg_id);

    let stream = build_stream(sender, to, &msg_id, kind, name_b, content);

    let n_chunks = stream.len().div_ceil(CHUNK_DATA).max(1);
    if n_chunks > MAX_CHUNKS {
        bail!("contenu trop gros pour ce labo (max {} Mio)", MAX_CHUNKS * CHUNK_DATA / (1024 * 1024));
    }

    // Transition (étape 3.2) : encapsulation vers la prekey du destinataire.
    // L'enveloppe v2 (étape 3.4) passera par la poignée de main et le ratchet.
    let enc = crypto::hybrid_encapsulate(&to.prekey_x, &to.prekey_ek)?;
    let mut out = Vec::with_capacity(HEADER_LEN + n_chunks * CHUNK_CT);
    out.extend_from_slice(&msg_id);
    out.extend_from_slice(&enc.eph_pub);
    out.extend_from_slice(&enc.kem_ct);

    // Le flux n'est jamais vide (il contient au moins l'en-tête interne).
    for (i, part) in stream.chunks(CHUNK_DATA).enumerate() {
        let mut pt = vec![0u8; CHUNK_PT];
        pt[..2].copy_from_slice(&(part.len() as u16).to_be_bytes());
        pt[2..2 + part.len()].copy_from_slice(part);
        let last = i + 1 == n_chunks;
        let ct = crypto::seal(&enc.key, &nonce(&msg_id, i as u64), &aad(&msg_id, i as u32, last), &pt)?;
        out.extend_from_slice(&ct);
    }
    Ok(out)
}

/// `Ok(None)` : enveloppe qui n'est pas pour nous. `Err` : enveloppe pour nous
/// mais altérée ou invalide.
pub fn open(me: &Identity, data: &[u8]) -> Result<Option<Opened>> {
    if data.len() < HEADER_LEN + CHUNK_CT || (data.len() - HEADER_LEN) % CHUNK_CT != 0 {
        return Ok(None);
    }
    if data.len() > MAX_ENVELOPE_LEN {
        return Ok(None);
    }
    let msg_id: [u8; 16] = data[..16].try_into()?;
    let eph: [u8; 32] = data[16..48].try_into()?;
    let kem_ct = &data[48..HEADER_LEN];
    for pk in &me.prekeys {
        let Ok(key) = crypto::hybrid_decapsulate(&pk.x, &pk.dk, &eph, kem_ct) else { continue };
        if let Some(stream) = open_chunks(&key, &msg_id, &data[HEADER_LEN..])? {
            return parse_stream(&msg_id, &me.public, stream).map(Some);
        }
    }
    Ok(None)
}

/// Déchiffre la suite de blocs et reconstitue le flux en clair.
/// `Ok(None)` si le premier bloc ne s'ouvre pas (message pas pour nous).
fn open_chunks(key: &[u8; 32], msg_id: &[u8; 16], body: &[u8]) -> Result<Option<Vec<u8>>> {
    if body.is_empty() || body.len() % CHUNK_CT != 0 {
        bail!("taille de message incohérente");
    }
    let n_chunks = body.len() / CHUNK_CT;
    let mut stream = Vec::with_capacity(n_chunks * CHUNK_DATA);
    for (i, ct) in body.chunks_exact(CHUNK_CT).enumerate() {
        let last = i + 1 == n_chunks;
        let pt = match crypto::open(key, &nonce(msg_id, i as u64), &aad(msg_id, i as u32, last), ct) {
            Ok(p) => p,
            // Le premier bloc ne s'ouvre pas : ce message n'est pas pour nous.
            Err(_) if i == 0 => return Ok(None),
            Err(_) => bail!("bloc {i} altéré, réordonné ou tronqué"),
        };
        let len = u16::from_be_bytes([pt[0], pt[1]]) as usize;
        if len > CHUNK_DATA || (!last && len != CHUNK_DATA) {
            bail!("longueur de bloc incohérente");
        }
        stream.extend_from_slice(&pt[2..2 + len]);
    }
    Ok(Some(stream))
}

fn parse_stream(msg_id: &[u8; 16], me: &PublicBundle, s: Vec<u8>) -> Result<Opened> {
    let err = || anyhow!("contenu du message mal formé");
    let mut p = 0usize;
    let mut take = |n: usize| -> Result<&[u8]> {
        // Les longueurs viennent de l'expéditeur : `p + n` peut déborder
        // (longueur u64 énorme) : `checked_add`, cf. test regression_longueur_u64_max.
        let end = p.checked_add(n).ok_or_else(err)?;
        let r = s.get(p..end).ok_or_else(err)?;
        p = end;
        Ok(r)
    };
    let kind_b = take(1)?[0];
    let kind = match kind_b {
        1 => Kind::Text,
        2 => Kind::File,
        _ => return Err(err()),
    };
    let name_len = u16::from_be_bytes(take(2)?.try_into()?) as usize;
    let name_b = take(name_len)?.to_vec();
    let sender = VerifyingKey::from_bytes(take(32)?.try_into()?).map_err(|_| err())?;
    let sig = Signature::from_bytes(take(64)?.try_into()?);
    let content_len = usize::try_from(u64::from_be_bytes(take(8)?.try_into()?)).map_err(|_| err())?;
    let content = take(content_len)?.to_vec();
    if p != s.len() {
        return Err(err());
    }
    sender
        .verify_strict(&sig_input(msg_id, &me.core, kind_b, &name_b, &content), &sig)
        .map_err(|_| anyhow!("signature invalide : expéditeur usurpé ou message modifié"))?;
    let name = String::from_utf8(name_b).map_err(|_| err())?;
    Ok(Opened { msg_id: *msg_id, kind, name, sender, content })
}

/// Points d'entrée pour le fuzzing (`fuzz/`) et les tests de mutation.
///
/// Une enveloppe aléatoire est rejetée dès le premier bloc par l'AEAD : un
/// fuzzer n'atteindrait jamais le parseur du flux en clair. Ces fonctions
/// permettent de viser chaque couche directement, avec une clé connue.
#[cfg(any(fuzzing, test))]
pub mod fuzzing {
    use super::*;

    /// Couche 3 : flux en clair déjà déchiffré (type, nom, expéditeur, signature...).
    pub fn parse_stream(me: &PublicBundle, msg_id: &[u8; 16], stream: &[u8]) -> Result<Opened> {
        super::parse_stream(msg_id, me, stream.to_vec())
    }

    /// Couche 2 : blocs dont le contenu en clair (champ longueur compris) est
    /// choisi par l'appelant ; ils sont chiffrés avec `key` puis rouverts.
    /// Les blocs sont fournis bruts : `CHUNK_PT` octets chacun (complétés par des zéros).
    pub fn open_chunks_plain(key: &[u8; 32], msg_id: &[u8; 16], plain: &[u8]) -> Result<Option<Vec<u8>>> {
        let parts: Vec<&[u8]> = if plain.is_empty() { vec![&[]] } else { plain.chunks(CHUNK_PT).collect() };
        let n = parts.len();
        let mut body = Vec::with_capacity(n * CHUNK_CT);
        for (i, part) in parts.into_iter().enumerate() {
            let mut pt = [0u8; CHUNK_PT];
            pt[..part.len()].copy_from_slice(part);
            body.extend_from_slice(&crypto::seal(key, &nonce(msg_id, i as u64), &aad(msg_id, i as u32, i + 1 == n), &pt)?);
        }
        super::open_chunks(key, msg_id, &body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aller_retour_texte_et_taille_fixe() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let m1 = seal(&a, &b.public, Kind::Text, "", b"salut").unwrap();
        let m2 = seal(&a, &b.public, Kind::Text, "", &vec![b'x'; 3000]).unwrap();
        assert_eq!(m1.len(), m2.len(), "deux textes courts doivent avoir la même taille");
        let o = open(&b, &m1).unwrap().unwrap();
        assert_eq!(o.content, b"salut");
        assert_eq!(o.sender, a.ed.verifying_key());
    }

    #[test]
    fn gros_fichier_plusieurs_blocs() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let data: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        let m = seal(&a, &b.public, Kind::File, "photo.jpg", &data).unwrap();
        let o = open(&b, &m).unwrap().unwrap();
        assert_eq!(o.kind, Kind::File);
        assert_eq!(o.name, "photo.jpg");
        assert_eq!(o.content, data);
    }

    #[test]
    fn pas_pour_moi() {
        let (a, b, c) = (Identity::generate(), Identity::generate(), Identity::generate());
        let m = seal(&a, &b.public, Kind::Text, "", b"secret").unwrap();
        assert!(open(&c, &m).unwrap().is_none());
    }

    #[test]
    fn alteration_detectee() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let data = vec![7u8; 20_000];
        let mut m = seal(&a, &b.public, Kind::File, "f", &data).unwrap();
        let last = m.len() - 5;
        m[last] ^= 1;
        assert!(open(&b, &m).is_err());
    }

    #[test]
    fn troncature_detectee() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let m = seal(&a, &b.public, Kind::File, "f", &vec![1u8; 20_000]).unwrap();
        let tronque = &m[..m.len() - CHUNK_CT];
        assert!(open(&b, tronque).is_err());
    }

    #[test]
    fn identite_chiffree() {
        let a = Identity::generate();
        let f = a.encrypt(b"phrase de test").unwrap();
        assert!(Identity::decrypt(&f, b"mauvaise").is_err());
        let a2 = Identity::decrypt(&f, b"phrase de test").unwrap();
        assert_eq!(a2.public.fingerprint(), a.public.fingerprint());
    }

    #[test]
    fn bundle_export_import() {
        let a = Identity::generate();
        let s = a.public.export();
        let p = PublicBundle::import(&s).unwrap();
        assert_eq!(p.fingerprint(), a.public.fingerprint());
        let mut abime = s.into_bytes();
        let n = abime.len() - 10;
        abime[n] = if abime[n] == b'A' { b'B' } else { b'A' };
        assert!(PublicBundle::import(std::str::from_utf8(&abime).unwrap()).is_err());
    }

    // ---- Tests de mutation (« fuzzing du pauvre », sur toolchain stable) ----
    // Le vrai fuzzing guidé par couverture est dans fuzz/ (cargo-fuzz, nightly).
    // Ici : des milliers d'entrées altérées au hasard, graine fixe pour pouvoir
    // rejouer. Propriétés vérifiées : aucune panique, et aucune altération
    // n'est jamais acceptée comme un message valide.

    use rand::{Rng, SeedableRng, rngs::StdRng};

    fn mutate(rng: &mut StdRng, v: &mut Vec<u8>) {
        match rng.gen_range(0..5) {
            0 if !v.is_empty() => {
                let i = rng.gen_range(0..v.len());
                v[i] ^= 1 << rng.gen_range(0..8);
            }
            1 if !v.is_empty() => {
                let i = rng.gen_range(0..v.len());
                v[i] = rng.r#gen();
            }
            2 => v.truncate(rng.gen_range(0..=v.len())),
            3 => {
                let n = rng.gen_range(1..64);
                v.extend((0..n).map(|_| rng.r#gen::<u8>()));
            }
            _ if v.len() >= 8 => {
                // Champ de longueur réécrit avec une valeur extrême.
                let i = rng.gen_range(0..=v.len() - 8);
                let x: u64 = *[0, 1, u16::MAX as u64, u32::MAX as u64, u64::MAX].get(rng.gen_range(0..5)).unwrap();
                v[i..i + 8].copy_from_slice(&x.to_be_bytes());
            }
            _ => v.push(rng.r#gen()),
        }
    }

    #[test]
    fn regression_longueur_u64_max() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let id = [9u8; 16];
        let mut s = build_stream(&a, &b.public, &id, Kind::Text, b"", b"x");
        let off = 1 + 2 + 32 + 64;
        s[off..off + 8].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(fuzzing::parse_stream(&b.public, &id, &s).is_err());
    }

    #[test]
    fn mutation_flux_en_clair() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let mut rng = StdRng::seed_from_u64(0x7a7e_726e);
        let id = [3u8; 16];
        let valide = build_stream(&a, &b.public, &id, Kind::File, b"notes.txt", b"contenu du fichier");
        assert!(fuzzing::parse_stream(&b.public, &id, &valide).is_ok());
        for _ in 0..20_000 {
            let mut s = valide.clone();
            for _ in 0..rng.gen_range(1..4) {
                mutate(&mut rng, &mut s);
            }
            let r = fuzzing::parse_stream(&b.public, &id, &s);
            assert!(r.is_err() || s == valide, "flux altéré accepté : {s:?}");
        }
        for _ in 0..5_000 {
            let n = rng.gen_range(0..300);
            let s: Vec<u8> = (0..n).map(|_| rng.r#gen()).collect();
            assert!(fuzzing::parse_stream(&b.public, &id, &s).is_err());
        }
    }

    #[test]
    fn mutation_blocs() {
        let mut rng = StdRng::seed_from_u64(42);
        let key = [5u8; 32];
        let id = [1u8; 16];
        for _ in 0..3_000 {
            let n = rng.gen_range(0..3 * CHUNK_PT);
            let mut plain: Vec<u8> = (0..n).map(|_| rng.r#gen()).collect();
            // Longueur du premier bloc parfois plausible, pour aller plus loin.
            if plain.len() >= 2 && rng.gen_bool(0.5) {
                let l: u16 = rng.gen_range(0..=CHUNK_PT as u16 + 2);
                plain[..2].copy_from_slice(&l.to_be_bytes());
            }
            if let Ok(Some(stream)) = fuzzing::open_chunks_plain(&key, &id, &plain) {
                assert!(stream.len() <= plain.len().div_ceil(CHUNK_PT).max(1) * CHUNK_DATA);
            }
        }
    }

    #[test]
    fn mutation_enveloppe_complete() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let mut rng = StdRng::seed_from_u64(7);
        let valide = seal(&a, &b.public, Kind::File, "f.bin", &vec![0xAB; 5_000]).unwrap();
        for _ in 0..400 {
            let mut m = valide.clone();
            mutate(&mut rng, &mut m);
            if m == valide {
                continue;
            }
            // Ok(None) (rejet silencieux) ou Err, jamais un message accepté.
            assert!(!matches!(open(&b, &m), Ok(Some(_))), "enveloppe altérée acceptée");
        }
    }
}
