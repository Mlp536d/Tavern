//! Format d'un message sur disque (une « enveloppe »), v2.
//!
//! ```text
//! en-tête (3472 octets, de taille constante, sans identifiant) :
//!   clé X25519 éphémère (32) | chiffré ML-KEM (1088) | en-tête de ratchet chiffré (2352)
//! puis N blocs chiffrés de taille FIXE (4096 + 16 octets de tag) :
//!   [longueur utile u16][données][remplissage]
//! ```
//!
//! Les 1120 premiers octets portent l'initiation de session (voir
//! `handshake`) tant que le destinataire n'a pas répondu ; ensuite, ils sont
//! remplis d'aléa. Un observateur ne distingue donc pas un premier message
//! d'un message de conversation.
//!
//! Les blocs sont chiffrés avec la clé de message du ratchet (unique, jamais
//! réutilisée) et liés à l'en-tête par les données authentifiées.
//! Tout le reste (type, nom de fichier, contenu) est dans les blocs.
//! L'expéditeur n'y figure pas : c'est la session qui l'identifie, et rien
//! n'est signé (messages niables).
//!
//! Aucun champ ne désigne le destinataire : il essaie ses sessions, puis ses
//! prekeys, et les enveloppes qui ne s'ouvrent pas sont pour quelqu'un d'autre.

use crate::crypto::{self, KEM_CT_LEN};
use crate::group::GroupId;
use crate::handshake::Initiation;
use crate::ratchet::{ENC_HEADER_LEN, EncHeader};
use crate::session::Outgoing;
use anyhow::{Result, anyhow, bail};

pub const CHUNK_PT: usize = 4096;
pub const CHUNK_DATA: usize = CHUNK_PT - 2;
pub const CHUNK_CT: usize = CHUNK_PT + 16;
pub const INIT_LEN: usize = 32 + KEM_CT_LEN;
pub const HEADER_LEN: usize = INIT_LEN + ENC_HEADER_LEN;
/// Limite volontaire du labo (tout est en mémoire) : 256 Mio.
pub const MAX_CHUNKS: usize = 65_536;
/// Taille maximale d'une enveloppe sur disque.
pub const MAX_ENVELOPE_LEN: usize = HEADER_LEN + MAX_CHUNKS * CHUNK_CT;

const AAD_CTX: &[u8] = b"taverne-v2/bloc";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Text = 1,
    File = 2,
    /// Liste des membres d'un groupe (contenu : `Roster::to_bytes`).
    Roster = 3,
    /// Fichier déposé à part, chiffré une seule fois (contenu : `AttachmentRef`).
    Attachment = 4,
    /// Gros fichier envoyé en morceaux (contenu : `morceaux::Manifeste`).
    Pieces = 5,
    /// Message de contrôle, vide et jamais affiché : il permet au contact de
    /// confirmer une nouvelle session (voir `Ratchet::relance`).
    Relance = 6,
}

/// Référence à une pièce jointe : un fichier de la boîte chiffré avec une
/// clé aléatoire, utilisée une seule fois. Pour un groupe, le fichier est
/// déposé une fois et seule cette référence passe par chaque session.
///
/// L'empreinte du fichier entier est indispensable : tous les membres
/// connaissent la clé, l'un d'eux pourrait sinon remplacer le fichier par
/// un autre chiffré avec la même clé.
pub struct AttachmentRef {
    /// Nom du fichier dans les files : début de l'empreinte (voir
    /// [`crate::morceaux::nom_conforme`]).
    pub file: [u8; 16],
    pub key: [u8; 32],
    pub hash: [u8; 32],
}

pub const ATTACHMENT_REF_LEN: usize = 16 + 32 + 32;

impl AttachmentRef {
    pub fn to_bytes(&self) -> Vec<u8> {
        [self.file.as_slice(), &self.key, &self.hash].concat()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() != ATTACHMENT_REF_LEN {
            bail!("malformed attachment reference");
        }
        let r = AttachmentRef { file: b[..16].try_into()?, key: b[16..48].try_into()?, hash: b[48..].try_into()? };
        if r.file != crate::morceaux::nom_de_piece(&r.hash) {
            bail!("attachment reference: name unrelated to the digest");
        }
        Ok(r)
    }

    /// Nom du fichier dans les files (extension des pièces : la relève
    /// ne cherche pas à l'ouvrir comme un message).
    pub fn file_name(&self) -> String {
        format!("{}.{}", hex::encode(self.file), crate::morceaux::EXT)
    }
}

impl Drop for AttachmentRef {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

/// Groupe auquel un message appartient, et époque de la liste que
/// l'expéditeur connaissait en l'écrivant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupRef {
    pub id: GroupId,
    pub epoch: u64,
}

/// Contenu d'un message (à sceller, ou ouvert).
pub struct Plain {
    pub kind: Kind,
    pub group: Option<GroupRef>,
    pub name: String,
    pub content: Vec<u8>,
}

impl Plain {
    pub fn text(t: &str) -> Self {
        Plain { kind: Kind::Text, group: None, name: String::new(), content: t.as_bytes().to_vec() }
    }

    /// Le message de contrôle (vide).
    pub fn relance() -> Self {
        Plain { kind: Kind::Relance, group: None, name: String::new(), content: Vec::new() }
    }
}

/// Nonce de bloc : empreinte de l'en-tête (16 octets), puis numéro du bloc.
///
/// La clé de message ne sert normalement qu'à une enveloppe, et le numéro
/// suffirait. Mais qui restaure une vieille copie du dossier de données
/// retrouve un ancien état du ratchet, donc des clés de message déjà
/// utilisées. L'en-tête, lui, change à chaque fois (son nonce est tiré au
/// hasard) : le nonce des blocs aussi, et jamais deux textes ne sont
/// chiffrés avec la même clé et le même nonce (relecture, constat 1).
fn nonce(header_hash: &[u8; 32], index: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(&header_hash[..16]);
    n[16..].copy_from_slice(&index.to_be_bytes());
    n
}

/// Le dernier bloc est marqué dans les données authentifiées : impossible de
/// tronquer un message sans que le destinataire s'en aperçoive. L'empreinte
/// de l'en-tête lie les blocs à leur en-tête (pas de greffe d'en-tête).
fn aad(header_hash: &[u8; 32], index: u32, last: bool) -> Vec<u8> {
    [AAD_CTX, header_hash, &index.to_be_bytes(), &[last as u8]].concat()
}

/// Identifiant local d'une enveloppe (pour ne pas la relire) : empreinte de
/// son en-tête. `None` si ce n'est pas une enveloppe bien formée.
pub fn id(data: &[u8]) -> Option<[u8; 32]> {
    check_size(data).ok()?;
    Some(crypto::sha256(&data[..HEADER_LEN]))
}

fn check_size(data: &[u8]) -> Result<()> {
    if data.len() < HEADER_LEN + CHUNK_CT
        || data.len() > MAX_ENVELOPE_LEN
        || !(data.len() - HEADER_LEN).is_multiple_of(CHUNK_CT)
    {
        bail!("taille d'enveloppe invalide");
    }
    Ok(())
}

/// Flux en clair :
/// type | groupe ? (u8) | [id du groupe (16) | époque (u64)] | longueur du nom (u16) | nom
///      | longueur (u64) | contenu
fn build_stream(p: &Plain) -> Vec<u8> {
    let name_b = p.name.as_bytes();
    let mut s = Vec::with_capacity(1 + 1 + 24 + 2 + name_b.len() + 8 + p.content.len());
    s.push(p.kind as u8);
    match &p.group {
        Some(g) => {
            s.push(1);
            s.extend_from_slice(&g.id);
            s.extend_from_slice(&g.epoch.to_be_bytes());
        }
        None => s.push(0),
    }
    s.extend_from_slice(&(name_b.len() as u16).to_be_bytes());
    s.extend_from_slice(name_b);
    s.extend_from_slice(&(p.content.len() as u64).to_be_bytes());
    s.extend_from_slice(&p.content);
    s
}

/// Remplissage d'une enveloppe sans initiation : une vraie clé publique
/// X25519 a toujours son bit de poids fort à 0, l'aléa aussi.
fn random_init() -> [u8; INIT_LEN] {
    let mut r = [0u8; INIT_LEN];
    crate::crypto::alea(&mut r);
    r[31] &= 0x7f;
    r
}

/// Padmé (Nikitin et al., « Reducing Metadata Leakage from Encrypted Files
/// and Communication with PURBs », 2019) : arrondit `n` en ne gardant que
/// ses bits de poids fort. Surcoût de 12 % au plus ; la taille ne laisse
/// plus voir que son ordre de grandeur (O(log log n) bits au lieu de O(log n)).
pub const fn padme(n: usize) -> usize {
    if n <= 2 {
        return n;
    }
    let e = n.ilog2(); // ⌊log2 n⌋ ≥ 1
    let s = e.ilog2() + 1; // bits gardés
    let masque = (1usize << (e - s)) - 1;
    (n + masque) & !masque
}

/// Nombre de blocs d'un message de `n` blocs utiles, une fois rempli : le
/// palier de Padmé, sans dépasser un objet de taille maximale (un morceau
/// de 1 Mio n'est pas rempli, et aucun objet ne grossit au-delà de la limite
/// du réseau, [`crate::morceaux::MAX_OBJET_LEN`]).
pub fn blocs_remplis(n: usize) -> usize {
    use crate::morceaux::MAX_BLOCS_OBJET;
    if n >= MAX_BLOCS_OBJET { n } else { padme(n).min(MAX_BLOCS_OBJET) }
}

/// Chiffre `msg` en une enveloppe, remplie par paliers (Padmé, voir
/// [`blocs_remplis`]) : sa taille ne laisse voir que l'ordre de grandeur
/// de celle du message.
pub fn seal(out: &Outgoing, msg: &Plain) -> Result<Vec<u8>> {
    if msg.name.len() > 255 {
        bail!("file name too long");
    }
    if msg.kind == Kind::Roster && msg.group.is_none() {
        bail!("a group list must name its group");
    }
    if msg.kind == Kind::Relance && (msg.group.is_some() || !msg.name.is_empty() || !msg.content.is_empty()) {
        bail!("a control message is empty");
    }
    let stream = build_stream(msg);
    let utiles = stream.len().div_ceil(CHUNK_DATA).max(1);
    let n_chunks = blocs_remplis(utiles);
    if n_chunks > MAX_CHUNKS {
        bail!("content too large (max {} MiB)", MAX_CHUNKS * CHUNK_DATA / (1024 * 1024));
    }

    let mut data = Vec::with_capacity(HEADER_LEN + n_chunks * CHUNK_CT);
    match &out.init {
        Some(i) => {
            data.extend_from_slice(&i.eph);
            data.extend_from_slice(&i.kem_ct);
        }
        None => data.extend_from_slice(&random_init()),
    }
    data.extend_from_slice(&out.sent.header);
    let hh = crypto::sha256(&data);

    // Le flux n'est jamais vide (il contient au moins l'en-tête interne).
    // Les blocs de remplissage, à la fin, ont une longueur utile nulle.
    let parts = stream.chunks(CHUNK_DATA).chain(std::iter::repeat(&[][..]));
    for (i, part) in parts.take(n_chunks).enumerate() {
        let mut pt = vec![0u8; CHUNK_PT];
        pt[..2].copy_from_slice(&(part.len() as u16).to_be_bytes());
        pt[2..2 + part.len()].copy_from_slice(part);
        let last = i + 1 == n_chunks;
        data.extend_from_slice(&crypto::seal(&out.sent.mk, &nonce(&hh, i as u64), &aad(&hh, i as u32, last), &pt)?);
    }
    Ok(data)
}

/// Chiffre une pièce jointe avec une clé aléatoire. Le fichier obtenu a la
/// même structure qu'une enveloppe (en-tête d'aléa, blocs de taille fixe) :
/// il ne se distingue pas d'un message destiné à quelqu'un d'autre.
pub fn seal_attachment(content: &[u8]) -> Result<(Vec<u8>, AttachmentRef)> {
    let mut key = [0u8; 32];
    crate::crypto::alea(&mut key);
    let data = crate::morceaux::sceller_piece(&key, content.to_vec())?;
    let hash = crypto::sha256(&data);
    Ok((data, AttachmentRef { file: crate::morceaux::nom_de_piece(&hash), key, hash }))
}

/// Ouvre une pièce jointe après avoir vérifié son empreinte.
pub fn open_attachment(r: &AttachmentRef, data: &[u8]) -> Result<Vec<u8>> {
    if crypto::sha256(data) != r.hash {
        bail!("attachment replaced or damaged (different digest)");
    }
    let p = open_body(&r.key, data)?;
    if p.kind != Kind::File || p.group.is_some() {
        bail!("malformed attachment");
    }
    Ok(p.content)
}

/// Lit l'en-tête : initiation (peut-être de l'aléa) et en-tête de ratchet.
pub fn split_header(data: &[u8]) -> Result<(Initiation, EncHeader)> {
    check_size(data)?;
    let init = Initiation { eph: data[..32].try_into()?, kem_ct: data[32..INIT_LEN].try_into()? };
    let header: EncHeader = data[INIT_LEN..HEADER_LEN].try_into()?;
    Ok((init, header))
}

/// Ouvre le corps avec la clé de message trouvée par `session::lookup`.
/// L'en-tête a déjà été reconnu : tout échec ici est une altération.
pub fn open_body(mk: &[u8; 32], data: &[u8]) -> Result<Plain> {
    check_size(data)?;
    let hh = crypto::sha256(&data[..HEADER_LEN]);
    let stream = open_chunks(mk, &hh, &data[HEADER_LEN..])?;
    parse_stream(&stream)
}

/// Déchiffre la suite de blocs et reconstitue le flux en clair.
fn open_chunks(key: &[u8; 32], hh: &[u8; 32], body: &[u8]) -> Result<Vec<u8>> {
    if body.is_empty() || !body.len().is_multiple_of(CHUNK_CT) {
        bail!("inconsistent message size");
    }
    let n_chunks = body.len() / CHUNK_CT;
    let mut stream = Vec::with_capacity(n_chunks * CHUNK_DATA);
    // Longueurs utiles des blocs : pleins, puis au plus un bloc partiel, puis
    // des blocs de remplissage vides (envoi rempli par paliers).
    let mut fini = false;
    for (i, ct) in body.as_chunks::<CHUNK_CT>().0.iter().enumerate() {
        let last = i + 1 == n_chunks;
        let pt = crypto::open(key, &nonce(hh, i as u64), &aad(hh, i as u32, last), ct)
            .map_err(|_| anyhow!("block {i} tampered with, reordered or truncated"))?;
        let len = u16::from_be_bytes([pt[0], pt[1]]) as usize;
        if len > CHUNK_DATA || (fini && len != 0) {
            bail!("inconsistent block length");
        }
        fini = len < CHUNK_DATA;
        stream.extend_from_slice(&pt[2..2 + len]);
    }
    Ok(stream)
}

fn parse_stream(s: &[u8]) -> Result<Plain> {
    let err = || anyhow!("malformed message content");
    let mut p = 0usize;
    let mut take = |n: usize| -> Result<&[u8]> {
        // Les longueurs viennent de l'expéditeur : `p + n` peut déborder
        // (longueur u64 énorme) : `checked_add`, cf. test regression_longueur_u64_max.
        let end = p.checked_add(n).ok_or_else(err)?;
        let r = s.get(p..end).ok_or_else(err)?;
        p = end;
        Ok(r)
    };
    let kind = match take(1)?[0] {
        1 => Kind::Text,
        2 => Kind::File,
        3 => Kind::Roster,
        4 => Kind::Attachment,
        5 => Kind::Pieces,
        6 => Kind::Relance,
        _ => return Err(err()),
    };
    let group = match take(1)?[0] {
        0 => None,
        1 => Some(GroupRef { id: take(16)?.try_into()?, epoch: u64::from_be_bytes(take(8)?.try_into()?) }),
        _ => return Err(err()),
    };
    if kind == Kind::Roster && group.is_none() {
        return Err(err());
    }
    let name_len = u16::from_be_bytes(take(2)?.try_into()?) as usize;
    let name_b = take(name_len)?.to_vec();
    let content_len = usize::try_from(u64::from_be_bytes(take(8)?.try_into()?)).map_err(|_| err())?;
    let content = take(content_len)?.to_vec();
    if p != s.len() {
        return Err(err());
    }
    if kind == Kind::Relance && (group.is_some() || !name_b.is_empty() || !content.is_empty()) {
        return Err(err());
    }
    let name = String::from_utf8(name_b).map_err(|_| err())?;
    Ok(Plain { kind, group, name, content })
}

/// Points d'entrée pour le fuzzing (`fuzz/`) et les tests de mutation.
///
/// Une enveloppe aléatoire est rejetée dès l'en-tête par l'AEAD : un fuzzer
/// n'atteindrait jamais le parseur du flux en clair. Ces fonctions
/// permettent de viser chaque couche directement, avec une clé connue.
#[cfg(any(fuzzing, test))]
pub mod fuzzing {
    use super::*;

    /// Couche 3 : flux en clair déjà déchiffré (type, groupe, nom, contenu).
    pub fn parse_stream(stream: &[u8]) -> Result<Plain> {
        super::parse_stream(stream)
    }

    /// Couche 2 : blocs dont le contenu en clair (champ longueur compris) est
    /// choisi par l'appelant ; ils sont chiffrés avec `key` puis rouverts.
    /// Les blocs sont fournis bruts : `CHUNK_PT` octets chacun (complétés par des zéros).
    pub fn open_chunks_plain(key: &[u8; 32], hh: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>> {
        let parts: Vec<&[u8]> = if plain.is_empty() { vec![&[]] } else { plain.chunks(CHUNK_PT).collect() };
        let n = parts.len();
        let mut body = Vec::with_capacity(n * CHUNK_CT);
        for (i, part) in parts.into_iter().enumerate() {
            let mut pt = [0u8; CHUNK_PT];
            pt[..part.len()].copy_from_slice(part);
            body.extend_from_slice(&crypto::seal(key, &nonce(hh, i as u64), &aad(hh, i as u32, i + 1 == n), &pt)?);
        }
        super::open_chunks(key, hh, &body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{Identity, PublicBundle};
    use crate::session::{Lookup, Sessions, lookup};

    /// Une personne avec un seul contact.
    struct Pers {
        id: Identity,
        contact: Vec<PublicBundle>,
        sessions: Vec<Sessions>,
    }

    fn duo() -> (Pers, Pers) {
        let (a, b) = (Identity::generate(), Identity::generate());
        let pa = Pers { contact: vec![b.public.clone()], sessions: vec![Sessions::default()], id: a };
        let pb = Pers { contact: vec![pa.id.public.clone()], sessions: vec![Sessions::default()], id: b };
        (pa, pb)
    }

    fn ecrire(p: &mut Pers, kind: Kind, name: &str, content: &[u8]) -> Vec<u8> {
        let o = p.sessions[0].prepare_send(&p.id, &p.contact[0]).unwrap();
        seal(&o, &Plain { kind, group: None, name: name.into(), content: content.to_vec() }).unwrap()
    }

    /// `Ok(None)` : pas pour nous ; `Err` : pour nous mais refusée.
    fn lire(p: &mut Pers, data: &[u8]) -> Result<Option<Plain>> {
        let (init, header) = split_header(data)?;
        match lookup(&p.id, &p.contact, &p.sessions, Some(&init), &header)? {
            Lookup::Found(f) => {
                let plain = open_body(&f.mk, data)?;
                p.sessions[f.contact].commit(*f);
                Ok(Some(plain))
            }
            Lookup::Replay { .. } => bail!("rejeu"),
            Lookup::NotForUs => Ok(None),
        }
    }

    #[test]
    fn aller_retour_et_taille_constante() {
        let (mut a, mut b) = duo();
        let m1 = ecrire(&mut a, Kind::Text, "", b"salut");
        let m2 = ecrire(&mut a, Kind::Text, "", &vec![b'x'; 3000]);
        assert_eq!(m1.len(), HEADER_LEN + CHUNK_CT);
        assert_eq!(m1.len(), m2.len(), "deux textes courts doivent avoir la même taille");
        assert_eq!(lire(&mut b, &m1).unwrap().unwrap().content, b"salut");
        assert_eq!(lire(&mut b, &m2).unwrap().unwrap().content.len(), 3000);
        // Réponse : sans initiation, toujours la même taille.
        let r = ecrire(&mut b, Kind::Text, "", b"ok");
        assert_eq!(r.len(), m1.len());
        assert_eq!(lire(&mut a, &r).unwrap().unwrap().content, b"ok");
        // Le message suivant d'Alice n'a plus d'initiation : son en-tête est de l'aléa.
        let m3 = ecrire(&mut a, Kind::Text, "", b"3");
        assert_eq!(m3[31] & 0x80, 0);
        assert_ne!(m3[..INIT_LEN], m1[..INIT_LEN]);
        assert_eq!(lire(&mut b, &m3).unwrap().unwrap().content, b"3");
    }

    #[test]
    fn gros_fichier_plusieurs_blocs() {
        let (mut a, mut b) = duo();
        let data: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        let m = ecrire(&mut a, Kind::File, "photo.jpg", &data);
        let o = lire(&mut b, &m).unwrap().unwrap();
        assert_eq!(o.kind, Kind::File);
        assert_eq!(o.name, "photo.jpg");
        assert_eq!(o.content, data);
    }

    #[test]
    fn paliers_de_padme() {
        // Valeurs de l'article, et petits nombres inchangés.
        for (n, p) in [(0, 0), (1, 1), (2, 2), (3, 3), (5, 5), (9, 10), (37, 40), (100, 104), (200, 208), (1000, 1024)] {
            assert_eq!(padme(n), p, "padme({n})");
        }
        let mut paliers = std::collections::BTreeSet::new();
        for n in 1..=crate::morceaux::MAX_BLOCS_OBJET {
            let p = padme(n);
            assert!(p >= n && p * 100 <= n * 112, "surcoût de plus de 12 % pour {n}");
            assert_eq!(padme(p), p, "un palier est son propre palier");
            assert!(padme(n + 1) >= p, "croissant");
            paliers.insert(blocs_remplis(n));
        }
        // 257 tailles possibles ramenées à quelques dizaines.
        assert!(paliers.len() < 60, "{} paliers", paliers.len());
        // Plafond : un morceau de 1 Mio n'est pas rempli, rien ne dépasse la limite du réseau.
        let max = crate::morceaux::MAX_BLOCS_OBJET;
        assert_eq!(blocs_remplis(max), max);
        assert!((1..=max).all(|n| blocs_remplis(n) <= max));
        assert_eq!(blocs_remplis(max + 5), max + 5, "au-delà (hors réseau) : pas de remplissage");
    }

    #[test]
    fn enveloppe_remplie_lisible() {
        let cle = zeroize::Zeroizing::new([3u8; 32]);
        let out = Outgoing { init: None, sent: crate::ratchet::Sent { header: [9; crate::ratchet::ENC_HEADER_LEN], mk: cle.clone() } };
        for taille in [0usize, 10, 5000, 37 * CHUNK_DATA - 100, 100 * CHUNK_DATA, 300_000] {
            let p = Plain { kind: Kind::File, group: None, name: "f".into(), content: vec![7; taille] };
            let rempli = seal(&out, &p).unwrap();
            let utiles = build_stream(&p).len().div_ceil(CHUNK_DATA).max(1);
            assert_eq!((rempli.len() - HEADER_LEN) / CHUNK_CT, blocs_remplis(utiles));
            assert_eq!(open_body(&cle, &rempli).unwrap().content, p.content, "taille {taille}");
        }
        // Un texte court tient toujours en un seul bloc.
        assert_eq!(seal(&out, &Plain::text("salut")).unwrap().len(), HEADER_LEN + CHUNK_CT);
    }

    #[test]
    fn envoi_rempli_au_palier() {
        let cle = zeroize::Zeroizing::new([4u8; 32]);
        let out = Outgoing { init: None, sent: crate::ratchet::Sent { header: [9; crate::ratchet::ENC_HEADER_LEN], mk: cle.clone() } };
        // 37 blocs utiles : Padmé les arrondit à 40 (un palier tous les 4 blocs à cette taille).
        let p = Plain { kind: Kind::File, group: None, name: "f".into(), content: vec![1; 37 * CHUNK_DATA - 100] };
        let env = seal(&out, &p).unwrap();
        let utiles = build_stream(&p).len().div_ceil(CHUNK_DATA).max(1);
        assert!(blocs_remplis(utiles) > utiles, "cas choisi pour être rempli");
        assert_eq!((env.len() - HEADER_LEN) / CHUNK_CT, blocs_remplis(utiles));
        assert!(env.len() <= crate::morceaux::MAX_OBJET_LEN);
    }

    #[test]
    fn blocs_de_remplissage_seulement_a_la_fin() {
        let (cle, hh) = ([5u8; 32], [1u8; 32]);
        let bloc = |len: usize| {
            let mut b = vec![0u8; CHUNK_PT];
            b[..2].copy_from_slice(&(len as u16).to_be_bytes());
            b
        };
        let suite = |lens: &[usize]| fuzzing::open_chunks_plain(&cle, &hh, &lens.iter().flat_map(|l| bloc(*l)).collect::<Vec<_>>());
        assert_eq!(suite(&[CHUNK_DATA, 10, 0, 0]).unwrap().len(), CHUNK_DATA + 10, "remplissage accepté");
        assert_eq!(suite(&[CHUNK_DATA, CHUNK_DATA, 0]).unwrap().len(), 2 * CHUNK_DATA);
        assert_eq!(suite(&[CHUNK_DATA, 10]).unwrap().len(), CHUNK_DATA + 10, "format 0.9 toujours lu");
        assert!(suite(&[10, CHUNK_DATA]).is_err(), "bloc plein après un bloc partiel");
        assert!(suite(&[CHUNK_DATA, 10, 0, 1]).is_err(), "données après le remplissage");
        assert!(suite(&[0, 10]).is_err());
    }

    #[test]
    fn pas_pour_moi() {
        let (mut a, _) = duo();
        let (_, mut c) = duo();
        let m = ecrire(&mut a, Kind::Text, "", b"secret");
        assert!(lire(&mut c, &m).unwrap().is_none());
    }

    #[test]
    fn alteration_et_troncature_detectees() {
        let (mut a, mut b) = duo();
        let m = ecrire(&mut a, Kind::File, "f", &[7u8; 20_000]);
        let mut altere = m.clone();
        let last = altere.len() - 5;
        altere[last] ^= 1;
        let tronque = m[..m.len() - CHUNK_CT].to_vec();
        // Initiation greffée sur un autre corps : l'AAD lie les blocs à l'en-tête.
        let mut greffe = m.clone();
        greffe[100] ^= 1;
        assert!(lire(&mut b, &altere).is_err());
        assert!(lire(&mut b, &tronque).is_err());
        // Initiation altérée : ML-KEM renvoie un autre secret, l'enveloppe
        // n'est simplement plus reconnue.
        assert!(lire(&mut b, &greffe).unwrap().is_none());
        // Rien n'a été conservé : le bon message s'ouvre encore.
        assert!(lire(&mut b, &m).unwrap().is_some());
    }

    #[test]
    fn deja_lu_refuse() {
        let (mut a, mut b) = duo();
        let m0 = ecrire(&mut a, Kind::Text, "", b"0");
        let m1 = ecrire(&mut a, Kind::Text, "", b"1");
        lire(&mut b, &m0).unwrap().unwrap();
        lire(&mut b, &m1).unwrap().unwrap();
        assert!(!matches!(lire(&mut b, &m0), Ok(Some(_))));
        assert!(!matches!(lire(&mut b, &m1), Ok(Some(_))));
    }

    // ---- Tests de mutation (« fuzzing du pauvre », sur toolchain stable) ----
    // Le vrai fuzzing guidé par couverture est dans fuzz/ (cargo-fuzz, nightly).
    // Ici : des milliers d'entrées altérées au hasard, graine fixe pour pouvoir
    // rejouer. Propriétés vérifiées : aucune panique, et aucune altération
    // n'est jamais acceptée comme un message valide.

    use rand::{RngExt, SeedableRng, rngs::StdRng};

    fn mutate(rng: &mut StdRng, v: &mut Vec<u8>) {
        match rng.random_range(0..5) {
            0 if !v.is_empty() => {
                let i = rng.random_range(0..v.len());
                v[i] ^= 1 << rng.random_range(0..8);
            }
            1 if !v.is_empty() => {
                let i = rng.random_range(0..v.len());
                v[i] = rng.random();
            }
            2 => v.truncate(rng.random_range(0..=v.len())),
            3 => {
                let n = rng.random_range(1..64);
                v.extend((0..n).map(|_| rng.random::<u8>()));
            }
            _ if v.len() >= 8 => {
                // Champ de longueur réécrit avec une valeur extrême.
                let i = rng.random_range(0..=v.len() - 8);
                let x: u64 = *[0, 1, u16::MAX as u64, u32::MAX as u64, u64::MAX].get(rng.random_range(0..5)).unwrap();
                v[i..i + 8].copy_from_slice(&x.to_be_bytes());
            }
            _ => v.push(rng.random()),
        }
    }

    #[test]
    fn message_de_groupe() {
        let (mut a, mut b) = duo();
        let g = GroupRef { id: [4u8; 16], epoch: 7 };
        let o = a.sessions[0].prepare_send(&a.id, &a.contact[0]).unwrap();
        let m = seal(&o, &Plain { kind: Kind::Text, group: Some(g), name: String::new(), content: b"tous".to_vec() }).unwrap();
        assert_eq!(m.len(), HEADER_LEN + CHUNK_CT, "un texte de groupe tient dans un bloc");
        let p = lire(&mut b, &m).unwrap().unwrap();
        assert_eq!((p.group, p.content.as_slice()), (Some(g), b"tous".as_slice()));
        // Une liste de groupe sans groupe est refusée des deux côtés.
        let o = a.sessions[0].prepare_send(&a.id, &a.contact[0]).unwrap();
        assert!(seal(&o, &Plain { kind: Kind::Roster, group: None, name: String::new(), content: vec![] }).is_err());
        let mut s = build_stream(&Plain { kind: Kind::Roster, group: Some(g), name: String::new(), content: vec![] });
        s[1] = 0;
        s.drain(2..26);
        assert!(fuzzing::parse_stream(&s).is_err());
    }

    /// Le message de contrôle a la taille d'un texte court, et il est vide :
    /// ni groupe, ni nom, ni contenu, à l'envoi comme à la lecture.
    #[test]
    fn relance_vide_et_de_taille_ordinaire() {
        let (mut a, mut b) = duo();
        let m = ecrire(&mut a, Kind::Relance, "", b"");
        assert_eq!(m.len(), HEADER_LEN + CHUNK_CT);
        assert_eq!(lire(&mut b, &m).unwrap().unwrap().kind, Kind::Relance);
        let g = GroupRef { id: [4u8; 16], epoch: 7 };
        let pleins = [
            Plain { kind: Kind::Relance, group: Some(g), name: String::new(), content: vec![] },
            Plain { kind: Kind::Relance, group: None, name: "x".into(), content: vec![] },
            Plain { kind: Kind::Relance, group: None, name: String::new(), content: b"x".to_vec() },
        ];
        for p in &pleins {
            let o = a.sessions[0].prepare_send(&a.id, &a.contact[0]).unwrap();
            assert!(seal(&o, p).is_err());
            assert!(fuzzing::parse_stream(&build_stream(p)).is_err());
        }
    }

    #[test]
    fn regression_longueur_u64_max() {
        let mut s = build_stream(&Plain::text("x"));
        s[4..12].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(fuzzing::parse_stream(&s).is_err());
    }

    #[test]
    fn mutation_flux_en_clair() {
        let mut rng = StdRng::seed_from_u64(0x7a7e_726e);
        let valide = build_stream(&Plain {
            kind: Kind::File,
            group: Some(GroupRef { id: [9u8; 16], epoch: 3 }),
            name: "notes.txt".into(),
            content: b"contenu du fichier".to_vec(),
        });
        assert!(fuzzing::parse_stream(&valide).is_ok());
        for _ in 0..20_000 {
            let mut s = valide.clone();
            for _ in 0..rng.random_range(1..4) {
                mutate(&mut rng, &mut s);
            }
            // Sans signature, une altération peut donner un flux bien formé :
            // seule l'absence de panique est vérifiée ici (l'intégrité vient de l'AEAD).
            if let Ok(p) = fuzzing::parse_stream(&s) {
                assert!(p.content.len() <= s.len() && p.name.len() <= s.len());
            }
        }
    }

    #[test]
    fn mutation_blocs() {
        let mut rng = StdRng::seed_from_u64(42);
        let key = [5u8; 32];
        let hh = [1u8; 32];
        for _ in 0..3_000 {
            let n = rng.random_range(0..3 * CHUNK_PT);
            let mut plain: Vec<u8> = (0..n).map(|_| rng.random()).collect();
            // Longueur du premier bloc parfois plausible, pour aller plus loin.
            if plain.len() >= 2 && rng.random_bool(0.5) {
                let l: u16 = rng.random_range(0..=CHUNK_PT as u16 + 2);
                plain[..2].copy_from_slice(&l.to_be_bytes());
            }
            if let Ok(stream) = fuzzing::open_chunks_plain(&key, &hh, &plain) {
                assert!(stream.len() <= plain.len().div_ceil(CHUNK_PT).max(1) * CHUNK_DATA);
            }
        }
    }

    #[test]
    fn mutation_enveloppe_complete() {
        let mut rng = StdRng::seed_from_u64(7);
        // Une enveloppe d'initiation et une de conversation.
        let (mut a, mut b) = duo();
        let init = ecrire(&mut a, Kind::File, "f.bin", &[0xAB; 5_000]);
        lire(&mut b, &init).unwrap().unwrap();
        let rep = ecrire(&mut b, Kind::Text, "", b"r");
        let (a_avant, b_avant) = (a.sessions[0].to_bytes(), b.sessions[0].to_bytes());
        for (valide, cible) in [(&init, &mut b), (&rep, &mut a)] {
            for _ in 0..200 {
                let mut m = valide.clone();
                mutate(&mut rng, &mut m);
                if m == *valide {
                    continue;
                }
                // Ok(None) (rejet silencieux) ou Err, jamais un message accepté.
                assert!(!matches!(lire(cible, &m), Ok(Some(_))), "enveloppe altérée acceptée");
            }
        }
        assert_eq!(a.sessions[0].to_bytes(), a_avant, "l'état a bougé sur des enveloppes refusées");
        assert_eq!(b.sessions[0].to_bytes(), b_avant, "l'état a bougé sur des enveloppes refusées");
        assert!(lire(&mut a, &rep).unwrap().is_some());
    }

    /// Restaurer une vieille copie du dossier redonne un ancien état du
    /// ratchet : la même clé de message sert une seconde fois. Les nonces
    /// des blocs, tirés de l'en-tête, changent quand même : deux textes
    /// identiques donnent deux chiffrés sans rien de commun (avec des
    /// nonces nuls, ils étaient identiques, étiquette exceptée).
    #[test]
    fn regression_nonce_apres_restauration() {
        let (mut a, _b) = duo();
        ecrire(&mut a, Kind::Text, "", b"ouvre la session");
        let copie = a.sessions[0].to_bytes();
        let premier = ecrire(&mut a, Kind::Text, "", b"meme texte");
        a.sessions[0] = Sessions::from_bytes(&copie).unwrap();
        let second = ecrire(&mut a, Kind::Text, "", b"meme texte");
        assert_eq!(premier.len(), second.len());
        let (c1, c2) = (&premier[HEADER_LEN..HEADER_LEN + CHUNK_PT], &second[HEADER_LEN..HEADER_LEN + CHUNK_PT]);
        assert!(c1.iter().zip(c2).filter(|(x, y)| x == y).count() < CHUNK_PT / 16, "flux de chiffrement réutilisé");
    }

    #[test]
    fn piece_jointe() {
        let data: Vec<u8> = (0..20_000u32).map(|i| (i % 253) as u8).collect();
        let (blob, r) = seal_attachment(&data).unwrap();
        assert!(id(&blob).is_some(), "même structure qu'une enveloppe");
        let r2 = AttachmentRef::from_bytes(&r.to_bytes()).unwrap();
        assert_eq!(open_attachment(&r2, &blob).unwrap(), data);
        // Le nom est le début de l'empreinte : une référence qui dit autre chose est refusée.
        assert!(crate::morceaux::nom_conforme(&r.file_name(), &blob));
        let mut b = r.to_bytes();
        b[0] ^= 1;
        assert!(AttachmentRef::from_bytes(&b).is_err());
        // Un membre qui connaît la clé fabrique un autre fichier avec elle :
        // il s'ouvre avec la clé, mais l'empreinte le trahit.
        let out = Outgoing {
            init: None,
            sent: crate::ratchet::Sent { header: [7u8; ENC_HEADER_LEN], mk: zeroize::Zeroizing::new(r.key) },
        };
        let forge = seal(&out, &Plain { kind: Kind::File, group: None, name: String::new(), content: b"piege".to_vec() }).unwrap();
        assert!(open_body(&r.key, &forge).is_ok());
        assert!(open_attachment(&r, &forge).is_err());
        let mut abime = blob.clone();
        abime[2000] ^= 1;
        assert!(open_attachment(&r, &abime).is_err());
        // Pas pour nous à la relève : aucune session ne reconnaît son en-tête.
        let (mut a, mut b) = duo();
        let _ = ecrire(&mut a, Kind::Text, "", b"session ouverte");
        assert!(lire(&mut b, &blob).unwrap().is_none());
    }
}
