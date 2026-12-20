//! Cabeçalho do volume.
//!
//! Formato em disco (512 bytes no início de um slot de 64 KiB; o resto do slot
//! é preenchido com bytes aleatórios):
//!
//! ```text
//! [0..32)    sal do Argon2id          (aleatório)
//! [32..56)   nonce XChaCha20          (aleatório)
//! [56..456)  campos criptografados    (400 bytes, XChaCha20-Poly1305)
//! [456..472) tag de autenticação      (Poly1305)
//! [472..512) bytes aleatórios
//! ```
//!
//! Nada no cabeçalho é distinguível de ruído aleatório sem a senha correta:
//! é isso que torna possível negar a existência de um volume oculto.
//! Ao contrário do TrueCrypt (que verificava a string "TRUE" + CRC32), a
//! integridade dos campos é garantida por um AEAD.

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{CipherKind, CipherSpec, MAX_CASCADE, XTS_KEY_LEN};
use crate::error::{Error, Result, random_bytes};
use crate::kdf::{Credentials, KdfParams};

pub const HEADER_LEN: usize = 512;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 24;
pub(crate) const BODY_LEN: usize = 400;
const TAG_LEN: usize = 16;
const BODY_OFF: usize = SALT_LEN + NONCE_LEN;
const TAG_OFF: usize = BODY_OFF + BODY_LEN;

const MAGIC: &[u8; 4] = b"CVLT";
const FORMAT_VERSION: u16 = 1;
const AAD: &[u8] = b"cryptvault-header-v1";

pub const FLAG_HIDDEN: u32 = 1;

pub const MASTER_KEY_LEN: usize = MAX_CASCADE * XTS_KEY_LEN; // 192 bytes

/// Conteúdo descriptografado de um cabeçalho.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Header {
    #[zeroize(skip)]
    pub cipher: CipherSpec,
    pub sector_size: u32,
    /// Posição (em bytes, no arquivo) do início da área de dados.
    pub data_offset: u64,
    /// Tamanho (em bytes) da área de dados.
    pub data_size: u64,
    pub flags: u32,
    /// Chaves mestras XTS (64 bytes por cifra). Nunca mudam com troca de senha.
    pub master_keys: [u8; MASTER_KEY_LEN],
}

impl Header {
    pub fn is_hidden(&self) -> bool {
        self.flags & FLAG_HIDDEN != 0
    }

    pub(crate) fn encode_body(&self) -> Zeroizing<[u8; BODY_LEN]> {
        let mut b = Zeroizing::new([0u8; BODY_LEN]);
        b[0..4].copy_from_slice(MAGIC);
        b[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        b[6] = self.cipher.0.len() as u8;
        for (i, k) in self.cipher.0.iter().enumerate() {
            b[7 + i] = *k as u8;
        }
        b[10..14].copy_from_slice(&self.sector_size.to_le_bytes());
        b[14..22].copy_from_slice(&self.data_offset.to_le_bytes());
        b[22..30].copy_from_slice(&self.data_size.to_le_bytes());
        b[30..34].copy_from_slice(&self.flags.to_le_bytes());
        b[34..34 + MASTER_KEY_LEN].copy_from_slice(&self.master_keys);
        b
    }

    pub(crate) fn decode_body(b: &[u8; BODY_LEN]) -> Result<Self> {
        if &b[0..4] != MAGIC {
            return Err(Error::CorruptHeader("assinatura inválida"));
        }
        let version = u16::from_le_bytes([b[4], b[5]]);
        if version != FORMAT_VERSION {
            return Err(Error::CorruptHeader("versão de formato não suportada"));
        }
        let n = b[6] as usize;
        if n == 0 || n > MAX_CASCADE {
            return Err(Error::CorruptHeader("número de cifras inválido"));
        }
        let kinds = (0..n)
            .map(|i| CipherKind::from_id(b[7 + i]))
            .collect::<Result<Vec<_>>>()?;
        let mut master_keys = [0u8; MASTER_KEY_LEN];
        master_keys.copy_from_slice(&b[34..34 + MASTER_KEY_LEN]);
        let h = Self {
            cipher: CipherSpec(kinds),
            sector_size: u32::from_le_bytes(b[10..14].try_into().unwrap()),
            data_offset: u64::from_le_bytes(b[14..22].try_into().unwrap()),
            data_size: u64::from_le_bytes(b[22..30].try_into().unwrap()),
            flags: u32::from_le_bytes(b[30..34].try_into().unwrap()),
            master_keys,
        };
        if h.sector_size < 512 || !h.sector_size.is_power_of_two() {
            return Err(Error::CorruptHeader("tamanho de setor inválido"));
        }
        Ok(h)
    }

    /// Criptografa o cabeçalho com uma chave derivada das credenciais e de um sal novo.
    pub fn seal(&self, creds: &Credentials, params: KdfParams) -> Result<[u8; HEADER_LEN]> {
        let mut out = [0u8; HEADER_LEN];
        random_bytes(&mut out)?; // sal, nonce e enchimento final aleatórios
        let key = creds.derive_header_key(&out[..SALT_LEN], params)?;
        let aead = XChaCha20Poly1305::new_from_slice(&key[..]).expect("chave de 32 bytes");
        let nonce = XNonce::try_from(&out[SALT_LEN..BODY_OFF]).expect("nonce de 24 bytes");
        let body = self.encode_body();
        out[BODY_OFF..TAG_OFF].copy_from_slice(&body[..]);
        let tag = aead
            .encrypt_inout_detached(&nonce, AAD, (&mut out[BODY_OFF..TAG_OFF]).into())
            .map_err(|_| Error::CorruptHeader("falha ao criptografar o cabeçalho"))?;
        out[TAG_OFF..TAG_OFF + TAG_LEN].copy_from_slice(&tag);
        Ok(out)
    }

    /// Tenta abrir um cabeçalho. Qualquer falha de autenticação vira `WrongCredentials`.
    pub fn open(raw: &[u8; HEADER_LEN], creds: &Credentials, params: KdfParams) -> Result<Self> {
        let key = creds.derive_header_key(&raw[..SALT_LEN], params)?;
        let aead = XChaCha20Poly1305::new_from_slice(&key[..]).expect("chave de 32 bytes");
        let nonce = XNonce::try_from(&raw[SALT_LEN..BODY_OFF]).expect("nonce de 24 bytes");
        let tag = Tag::try_from(&raw[TAG_OFF..TAG_OFF + TAG_LEN]).expect("tag de 16 bytes");
        let mut body = Zeroizing::new([0u8; BODY_LEN]);
        body.copy_from_slice(&raw[BODY_OFF..TAG_OFF]);
        aead.decrypt_inout_detached(&nonce, AAD, (&mut body[..]).into(), &tag)
            .map_err(|_| Error::WrongCredentials)?;
        Self::decode_body(&body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn sample() -> Header {
        let mut mk = [0u8; MASTER_KEY_LEN];
        random_bytes(&mut mk).unwrap();
        Header {
            cipher: CipherSpec::default(),
            sector_size: 4096,
            data_offset: 131072,
            data_size: 1 << 20,
            flags: FLAG_HIDDEN,
            master_keys: mk,
        }
    }

    #[test]
    fn seal_open_roundtrip() {
        let creds = Credentials::new(b"senha", &[] as &[&Path]).unwrap();
        let h = sample();
        let raw = h.seal(&creds, KdfParams::TEST).unwrap();
        let o = Header::open(&raw, &creds, KdfParams::TEST).unwrap();
        assert_eq!(o.master_keys, h.master_keys);
        assert_eq!(o.cipher, h.cipher);
        assert_eq!(o.data_offset, h.data_offset);
        assert!(o.is_hidden());
    }

    #[test]
    fn wrong_password_and_tampering_rejected() {
        let creds = Credentials::new(b"senha", &[] as &[&Path]).unwrap();
        let wrong = Credentials::new(b"senhA", &[] as &[&Path]).unwrap();
        let mut raw = sample().seal(&creds, KdfParams::TEST).unwrap();
        assert!(matches!(
            Header::open(&raw, &wrong, KdfParams::TEST),
            Err(Error::WrongCredentials)
        ));
        raw[100] ^= 1;
        assert!(matches!(
            Header::open(&raw, &creds, KdfParams::TEST),
            Err(Error::WrongCredentials)
        ));
    }

    #[test]
    fn same_header_seals_differently() {
        let creds = Credentials::new(b"senha", &[] as &[&Path]).unwrap();
        let h = sample();
        assert_ne!(
            h.seal(&creds, KdfParams::TEST).unwrap(),
            h.seal(&creds, KdfParams::TEST).unwrap()
        );
    }
}
