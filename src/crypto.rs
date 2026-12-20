//! Cifras de dados: AES-256, Twofish-256 e Serpent-256, cada uma em modo XTS,
//! combináveis em cascata (como no TrueCrypt).
//!
//! Na cascata, cada cifra criptografa o setor inteiro com as suas próprias chaves
//! independentes; a descriptografia aplica as cifras em ordem inversa.

use aes::Aes256;
use aes::cipher::KeyInit;
use serpent::Serpent;
use twofish::Twofish;
use xts_mode::{Xts128, get_tweak_default};

use crate::error::{Error, Result};

/// Tamanho de chave XTS de cada cifra: duas chaves de 256 bits.
pub const XTS_KEY_LEN: usize = 64;
/// Máximo de cifras numa cascata.
pub const MAX_CASCADE: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CipherKind {
    Aes = 1,
    Twofish = 2,
    Serpent = 3,
}

impl CipherKind {
    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            1 => Ok(Self::Aes),
            2 => Ok(Self::Twofish),
            3 => Ok(Self::Serpent),
            _ => Err(Error::CorruptHeader("identificador de cifra desconhecido")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes => "AES",
            Self::Twofish => "Twofish",
            Self::Serpent => "Serpent",
        }
    }
}

/// Uma combinação de cifras escolhida pelo usuário (ex.: "aes-twofish-serpent").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipherSpec(pub Vec<CipherKind>);

impl CipherSpec {
    pub fn parse(s: &str) -> Result<Self> {
        let mut kinds = Vec::new();
        for part in s.split('-') {
            let k = match part.to_ascii_lowercase().as_str() {
                "aes" => CipherKind::Aes,
                "twofish" => CipherKind::Twofish,
                "serpent" => CipherKind::Serpent,
                _ => {
                    return Err(Error::InvalidArgument(format!(
                        "cifra desconhecida: {part}"
                    )));
                }
            };
            if kinds.contains(&k) {
                return Err(Error::InvalidArgument(format!("cifra repetida: {part}")));
            }
            kinds.push(k);
        }
        if kinds.is_empty() || kinds.len() > MAX_CASCADE {
            return Err(Error::InvalidArgument(
                "a cascata deve ter de 1 a 3 cifras".into(),
            ));
        }
        Ok(Self(kinds))
    }

    pub fn name(&self) -> String {
        self.0
            .iter()
            .map(|k| k.name())
            .collect::<Vec<_>>()
            .join("-")
    }
}

impl Default for CipherSpec {
    fn default() -> Self {
        Self(vec![
            CipherKind::Aes,
            CipherKind::Twofish,
            CipherKind::Serpent,
        ])
    }
}

enum XtsCipher {
    Aes(Xts128<Aes256>),
    Twofish(Xts128<Twofish>),
    Serpent(Xts128<Serpent>),
}

fn xts<C>(key: &[u8]) -> Xts128<C>
where
    C: KeyInit + cipher_bound::Block16,
{
    // As chaves têm tamanho fixo e válido para as três cifras (32 bytes cada).
    let c1 = C::new_from_slice(&key[..32]).expect("chave de 32 bytes");
    let c2 = C::new_from_slice(&key[32..64]).expect("chave de 32 bytes");
    Xts128::new(c1, c2)
}

mod cipher_bound {
    use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, consts::U16};
    pub trait Block16:
        BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt
    {
    }
    impl<T: BlockSizeUser<BlockSize = U16> + BlockCipherEncrypt + BlockCipherDecrypt> Block16 for T {}
}

impl XtsCipher {
    fn new(kind: CipherKind, key: &[u8]) -> Self {
        match kind {
            CipherKind::Aes => Self::Aes(xts(key)),
            CipherKind::Twofish => Self::Twofish(xts(key)),
            CipherKind::Serpent => Self::Serpent(xts(key)),
        }
    }

    fn encrypt(&self, buf: &mut [u8], sector_size: usize, first_sector: u128) {
        match self {
            Self::Aes(x) => x.encrypt_area(buf, sector_size, first_sector, get_tweak_default),
            Self::Twofish(x) => x.encrypt_area(buf, sector_size, first_sector, get_tweak_default),
            Self::Serpent(x) => x.encrypt_area(buf, sector_size, first_sector, get_tweak_default),
        }
    }

    fn decrypt(&self, buf: &mut [u8], sector_size: usize, first_sector: u128) {
        match self {
            Self::Aes(x) => x.decrypt_area(buf, sector_size, first_sector, get_tweak_default),
            Self::Twofish(x) => x.decrypt_area(buf, sector_size, first_sector, get_tweak_default),
            Self::Serpent(x) => x.decrypt_area(buf, sector_size, first_sector, get_tweak_default),
        }
    }
}

/// Cascata pronta para uso: criptografa/descriptografa setores.
pub struct Cascade {
    ciphers: Vec<XtsCipher>,
    sector_size: usize,
}

impl Cascade {
    /// `keys` deve conter `XTS_KEY_LEN` bytes por cifra, na ordem da especificação.
    pub fn new(spec: &CipherSpec, keys: &[u8], sector_size: usize) -> Self {
        assert!(keys.len() >= spec.0.len() * XTS_KEY_LEN);
        assert!(sector_size >= 16 && sector_size.is_multiple_of(16));
        let ciphers = spec
            .0
            .iter()
            .enumerate()
            .map(|(i, &k)| XtsCipher::new(k, &keys[i * XTS_KEY_LEN..(i + 1) * XTS_KEY_LEN]))
            .collect();
        Self {
            ciphers,
            sector_size,
        }
    }

    pub fn sector_size(&self) -> usize {
        self.sector_size
    }

    /// Criptografa setores consecutivos. `first_sector` é o índice absoluto
    /// do primeiro setor (usado como tweak do XTS).
    pub fn encrypt(&self, buf: &mut [u8], first_sector: u64) {
        debug_assert!(buf.len().is_multiple_of(self.sector_size));
        for c in &self.ciphers {
            c.encrypt(buf, self.sector_size, first_sector as u128);
        }
    }

    pub fn decrypt(&self, buf: &mut [u8], first_sector: u64) {
        debug_assert!(buf.len().is_multiple_of(self.sector_size));
        for c in self.ciphers.iter().rev() {
            c.decrypt(buf, self.sector_size, first_sector as u128);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// IEEE 1619-2007, vetor 10 (XTS-AES-256), setor 0xff, 512 bytes.
    #[test]
    fn xts_aes256_ieee1619_vector10() {
        let key1 = hex("2718281828459045235360287471352662497757247093699959574966967627");
        let key2 = hex("3141592653589793238462643383279502884197169399375105820974944592");
        let mut key = key1.clone();
        key.extend_from_slice(&key2);
        let spec = CipherSpec(vec![CipherKind::Aes]);
        let c = Cascade::new(&spec, &key, 512);
        let mut buf: Vec<u8> = (0..512).map(|i| i as u8).collect();
        c.encrypt(&mut buf, 0xff);
        assert_eq!(
            &buf[..32],
            &hex("1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b")[..]
        );
        c.decrypt(&mut buf, 0xff);
        assert!(buf.iter().enumerate().all(|(i, &b)| b == i as u8));
    }

    #[test]
    fn cascade_roundtrip_and_differs_by_sector() {
        let key: Vec<u8> = (0..192).map(|i| (i * 7) as u8).collect();
        let c = Cascade::new(&CipherSpec::default(), &key, 4096);
        let plain = vec![0xABu8; 8192];
        let mut a = plain.clone();
        c.encrypt(&mut a, 10);
        assert_ne!(a, plain);
        assert_ne!(
            a[..4096],
            a[4096..],
            "setores iguais devem cifrar diferente"
        );
        let mut b = plain.clone();
        c.encrypt(&mut b, 11);
        assert_ne!(a[..4096], b[..4096]);
        c.decrypt(&mut a, 10);
        assert_eq!(a, plain);
    }

    #[test]
    fn spec_parsing() {
        assert_eq!(
            CipherSpec::parse("AES-Twofish-Serpent").unwrap(),
            CipherSpec::default()
        );
        assert!(CipherSpec::parse("aes-aes").is_err());
        assert!(CipherSpec::parse("des").is_err());
    }
}
