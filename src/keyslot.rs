//! Vagas de destinatário e diretório de destinatários, gravados no espaço livre do
//! slot de cabeçalho do volume EXTERNO (fase 1 da proposta).
//!
//! ```text
//! slot de cabeçalho (64 KiB)
//!   0      .. 512      cabeçalho por senha (inalterado)
//!   4096   .. 20480    8 vagas × 2048 bytes
//!   20480  .. 21032    diretório de destinatários (cifrado)
//!   resto              ruído
//! ```
//!
//! Vaga (2048 bytes): `ct X-Wing (1120) | nonce (24) | corpo do cabeçalho cifrado (400) | tag (16) | ruído`.
//! A chave de cada vaga vem do segredo compartilhado do X-Wing via HKDF-SHA-256,
//! vinculada ao tipo de cabeçalho e à posição da vaga.
//!
//! O diretório guarda, para cada vaga, se está ocupada, a impressão digital e o rótulo do
//! destinatário. Ele é cifrado com uma chave derivada das chaves mestras do volume: quem
//! abre o volume (por senha ou por qualquer vaga) consegue listar os destinatários; quem
//! não abre não descobre nem quantos nem quem são.

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use x_wing::{Ciphertext, Decapsulate, Encapsulate};
use zeroize::Zeroizing;

use crate::error::{Error, Result, random_bytes};
use crate::header::{BODY_LEN, Header};
use crate::identity::{Fingerprint, Identity, MAX_LABEL, RecipientKey, clamp_label};

pub const NUM_SLOTS: usize = 8;
pub const SLOTS_OFF: u64 = 4096;
pub const SLOT_LEN: usize = 2048;
pub const DIR_OFF: u64 = SLOTS_OFF + (NUM_SLOTS * SLOT_LEN) as u64; // 20480

const CT_LEN: usize = x_wing::CIPHERTEXT_SIZE; // 1120
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const SLOT_NONCE_OFF: usize = CT_LEN;
const SLOT_BODY_OFF: usize = SLOT_NONCE_OFF + NONCE_LEN;
const SLOT_TAG_OFF: usize = SLOT_BODY_OFF + BODY_LEN;

const SLOT_INFO: &[u8] = b"cryptvault-keyslot-v1";
/// Tipo de cabeçalho no qual a vaga está (0 = externo). O oculto não tem vagas na fase 1.
const KIND_OUTER: u8 = 0;

const ENTRY_LEN: usize = 64; // ocupada(1) | impressão digital(16) | tamanho do rótulo(1) | rótulo(46)
const DIR_PLAIN: usize = NUM_SLOTS * ENTRY_LEN; // 512
pub const DIR_LEN: usize = NONCE_LEN + DIR_PLAIN + TAG_LEN; // 552
const DIR_INFO: &[u8] = b"cryptvault-recipient-dir-v1";

/// Fim da área usada (vagas + diretório), relativo ao início do slot de cabeçalho.
pub const AREA_END: u64 = DIR_OFF + DIR_LEN as u64;

fn slot_info(index: usize) -> Vec<u8> {
    let mut v = SLOT_INFO.to_vec();
    v.push(KIND_OUTER);
    v.push(index as u8);
    v
}

fn slot_key(shared: &[u8], ct: &[u8], index: usize) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(ct), shared);
    let mut k = Zeroizing::new([0u8; 32]);
    hk.expand(&slot_info(index), &mut k[..])
        .expect("32 bytes é um tamanho válido para HKDF");
    k
}

/// Cria uma vaga que dá ao destinatário acesso ao cabeçalho (chaves mestras) do volume.
pub fn seal_slot(header: &Header, rk: &RecipientKey, index: usize) -> Result<[u8; SLOT_LEN]> {
    let mut out = [0u8; SLOT_LEN];
    random_bytes(&mut out)?; // nonce e enchimento final aleatórios
    let ek = rk.encapsulation_key()?;
    let (ct, shared) = ek.encapsulate();
    out[..CT_LEN].copy_from_slice(&ct);
    let key = slot_key(&shared, &ct, index);
    let aead = XChaCha20Poly1305::new_from_slice(&key[..]).expect("chave de 32 bytes");
    let nonce = XNonce::try_from(&out[SLOT_NONCE_OFF..SLOT_BODY_OFF]).expect("24 bytes");
    let body = header.encode_body();
    out[SLOT_BODY_OFF..SLOT_TAG_OFF].copy_from_slice(&body[..]);
    let tag = aead
        .encrypt_inout_detached(
            &nonce,
            &slot_info(index),
            (&mut out[SLOT_BODY_OFF..SLOT_TAG_OFF]).into(),
        )
        .map_err(|_| Error::InvalidArgument("falha ao cifrar a vaga".into()))?;
    out[SLOT_TAG_OFF..SLOT_TAG_OFF + TAG_LEN].copy_from_slice(&tag);
    Ok(out)
}

/// Tenta abrir uma vaga com a identidade. `None` se a vaga não for desta identidade
/// (ou estiver vazia: uma vaga vazia é só ruído).
pub fn open_slot(
    raw: &[u8; SLOT_LEN],
    identity: &Identity,
    index: usize,
) -> Result<Option<Header>> {
    let ct = Ciphertext::try_from(&raw[..CT_LEN]).expect("1120 bytes");
    // A decapsulação do ML-KEM nunca falha (rejeição implícita): com uma vaga alheia ou
    // vazia, o segredo sai errado e quem detecta é o AEAD logo abaixo.
    let shared = Zeroizing::new(identity.decapsulation_key().decapsulate(&ct));
    let key = slot_key(&shared, &raw[..CT_LEN], index);
    let aead = XChaCha20Poly1305::new_from_slice(&key[..]).expect("chave de 32 bytes");
    let nonce = XNonce::try_from(&raw[SLOT_NONCE_OFF..SLOT_BODY_OFF]).expect("24 bytes");
    let tag = Tag::try_from(&raw[SLOT_TAG_OFF..SLOT_TAG_OFF + TAG_LEN]).expect("16 bytes");
    let mut body = Zeroizing::new([0u8; BODY_LEN]);
    body.copy_from_slice(&raw[SLOT_BODY_OFF..SLOT_TAG_OFF]);
    if aead
        .decrypt_inout_detached(&nonce, &slot_info(index), (&mut body[..]).into(), &tag)
        .is_err()
    {
        return Ok(None);
    }
    Header::decode_body(&body).map(Some)
}

/// Uma entrada do diretório de destinatários.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecipientEntry {
    pub index: usize,
    pub label: String,
    pub fingerprint: Fingerprint,
}

/// Diretório de destinatários (quais vagas estão ocupadas, por quem).
#[derive(Clone, Debug, Default)]
pub struct Directory {
    entries: [Option<RecipientEntry>; NUM_SLOTS],
}

impl Directory {
    pub fn entries(&self) -> Vec<RecipientEntry> {
        self.entries.iter().flatten().cloned().collect()
    }

    pub fn free_index(&self) -> Option<usize> {
        self.entries.iter().position(Option::is_none)
    }

    pub fn find(&self, fp: &Fingerprint) -> Option<&RecipientEntry> {
        self.entries.iter().flatten().find(|e| &e.fingerprint == fp)
    }

    pub fn get(&self, index: usize) -> Option<&RecipientEntry> {
        self.entries.get(index).and_then(Option::as_ref)
    }

    pub fn set(&mut self, index: usize, label: &str, fingerprint: Fingerprint) {
        self.entries[index] = Some(RecipientEntry {
            index,
            label: clamp_label(label, MAX_LABEL),
            fingerprint,
        });
    }

    pub fn clear(&mut self, index: usize) {
        self.entries[index] = None;
    }

    fn dir_key(master_keys: &[u8]) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(None, master_keys);
        let mut k = Zeroizing::new([0u8; 32]);
        hk.expand(DIR_INFO, &mut k[..]).expect("tamanho válido");
        k
    }

    pub fn seal(&self, master_keys: &[u8]) -> Result<[u8; DIR_LEN]> {
        let mut out = [0u8; DIR_LEN];
        random_bytes(&mut out[..NONCE_LEN])?;
        let plain = &mut out[NONCE_LEN..NONCE_LEN + DIR_PLAIN];
        for (i, e) in self.entries.iter().enumerate() {
            let b = &mut plain[i * ENTRY_LEN..(i + 1) * ENTRY_LEN];
            if let Some(e) = e {
                b[0] = 1;
                b[1..17].copy_from_slice(&e.fingerprint.0);
                let l = e.label.as_bytes();
                b[17] = l.len() as u8;
                b[18..18 + l.len()].copy_from_slice(l);
            }
        }
        let key = Self::dir_key(master_keys);
        let aead = XChaCha20Poly1305::new_from_slice(&key[..]).expect("chave de 32 bytes");
        let nonce = XNonce::try_from(&out[..NONCE_LEN]).expect("24 bytes");
        let tag = aead
            .encrypt_inout_detached(
                &nonce,
                DIR_INFO,
                (&mut out[NONCE_LEN..NONCE_LEN + DIR_PLAIN]).into(),
            )
            .map_err(|_| Error::InvalidArgument("falha ao cifrar o diretório".into()))?;
        out[NONCE_LEN + DIR_PLAIN..].copy_from_slice(&tag);
        Ok(out)
    }

    /// `None` se não houver diretório (volume sem destinatários: a área é só ruído)
    /// ou se ele estiver danificado.
    pub fn open(raw: &[u8; DIR_LEN], master_keys: &[u8]) -> Option<Self> {
        let key = Self::dir_key(master_keys);
        let aead = XChaCha20Poly1305::new_from_slice(&key[..]).expect("chave de 32 bytes");
        let nonce = XNonce::try_from(&raw[..NONCE_LEN]).expect("24 bytes");
        let tag = Tag::try_from(&raw[NONCE_LEN + DIR_PLAIN..]).expect("16 bytes");
        let mut plain = [0u8; DIR_PLAIN];
        plain.copy_from_slice(&raw[NONCE_LEN..NONCE_LEN + DIR_PLAIN]);
        aead.decrypt_inout_detached(&nonce, DIR_INFO, (&mut plain[..]).into(), &tag)
            .ok()?;
        let mut d = Self::default();
        for i in 0..NUM_SLOTS {
            let b = &plain[i * ENTRY_LEN..(i + 1) * ENTRY_LEN];
            if b[0] == 1 {
                let mut fp = [0u8; 16];
                fp.copy_from_slice(&b[1..17]);
                let n = (b[17] as usize).min(MAX_LABEL);
                let label = String::from_utf8_lossy(&b[18..18 + n]).into_owned();
                d.entries[i] = Some(RecipientEntry {
                    index: i,
                    label,
                    fingerprint: Fingerprint(fp),
                });
            }
        }
        Some(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CipherSpec;
    use crate::header::MASTER_KEY_LEN;

    fn header() -> Header {
        let mut mk = [0u8; MASTER_KEY_LEN];
        random_bytes(&mut mk).unwrap();
        Header {
            cipher: CipherSpec::default(),
            sector_size: 4096,
            data_offset: 131072,
            data_size: 1 << 20,
            flags: 0,
            master_keys: mk,
        }
    }

    #[test]
    fn slot_roundtrip_wrong_identity_and_position() {
        let h = header();
        let ana = Identity::generate("ana").unwrap();
        let bia = Identity::generate("bia").unwrap();
        let slot = seal_slot(&h, &ana.public_key(), 3).unwrap();
        let o = open_slot(&slot, &ana, 3)
            .unwrap()
            .expect("abre com a identidade certa");
        assert_eq!(o.master_keys, h.master_keys);
        assert!(
            open_slot(&slot, &bia, 3).unwrap().is_none(),
            "identidade errada"
        );
        assert!(
            open_slot(&slot, &ana, 2).unwrap().is_none(),
            "vaga movida de posição"
        );
        let mut bad = slot;
        bad[SLOT_BODY_OFF + 5] ^= 1;
        assert!(
            open_slot(&bad, &ana, 3).unwrap().is_none(),
            "vaga adulterada"
        );
        let mut noise = [0u8; SLOT_LEN];
        random_bytes(&mut noise).unwrap();
        assert!(
            open_slot(&noise, &ana, 0).unwrap().is_none(),
            "vaga vazia (ruído)"
        );
    }

    #[test]
    fn directory_roundtrip() {
        let h = header();
        let fp = Identity::generate("x").unwrap().public_key().fingerprint();
        let mut d = Directory::default();
        d.set(2, "Backup do escritório", fp);
        let raw = d.seal(&h.master_keys).unwrap();
        let back = Directory::open(&raw, &h.master_keys).unwrap();
        assert_eq!(back.entries(), d.entries());
        assert_eq!(back.free_index(), Some(0));
        assert!(back.find(&fp).is_some());
        let other = header();
        assert!(
            Directory::open(&raw, &other.master_keys).is_none(),
            "outro volume"
        );
    }
}
