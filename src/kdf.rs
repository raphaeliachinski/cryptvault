//! Derivação da chave do cabeçalho: Argon2id(senha, sal, segredo = keyfiles).
//!
//! O TrueCrypt usava PBKDF2 com poucas iterações; aqui o Argon2id é "memory-hard",
//! o que encarece muito ataques de força bruta com GPU/ASIC.
//!
//! Os keyfiles entram como o parâmetro `secret` do Argon2: o conteúdo de cada
//! arquivo é resumido com SHA-512, os resumos são ordenados (a ordem em que o
//! usuário passa os keyfiles não importa) e combinados num único segredo.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

pub const HEADER_KEY_LEN: usize = 32;

/// Custo do Argon2id. Os parâmetros NÃO ficam gravados no volume (gravá-los
/// revelaria que o arquivo é um volume); por isso são fixos no formato.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub lanes: u32,
}

impl KdfParams {
    /// Padrão do formato v1: 512 MiB, 4 passagens, 4 lanes (~1 s por tentativa num Mac M-series).
    pub const V1: Self = Self {
        memory_kib: 512 * 1024,
        iterations: 4,
        lanes: 4,
    };

    /// Parâmetros baratos, apenas para testes automatizados.
    #[doc(hidden)]
    pub const TEST: Self = Self {
        memory_kib: 64,
        iterations: 1,
        lanes: 1,
    };
}

/// Credenciais do usuário: senha + keyfiles já processados.
pub struct Credentials {
    password: Zeroizing<Vec<u8>>,
    keyfile_secret: Option<Zeroizing<[u8; 64]>>,
}

impl Credentials {
    pub fn new(password: &[u8], keyfiles: &[impl AsRef<Path>]) -> Result<Self> {
        if password.is_empty() && keyfiles.is_empty() {
            return Err(Error::InvalidArgument(
                "informe uma senha e/ou keyfiles".into(),
            ));
        }
        let keyfile_secret = if keyfiles.is_empty() {
            None
        } else {
            Some(keyfile_secret(keyfiles)?)
        };
        Ok(Self {
            password: Zeroizing::new(password.to_vec()),
            keyfile_secret,
        })
    }

    pub fn derive_header_key(
        &self,
        salt: &[u8],
        params: KdfParams,
    ) -> Result<Zeroizing<[u8; HEADER_KEY_LEN]>> {
        let p = Params::new(
            params.memory_kib,
            params.iterations,
            params.lanes,
            Some(HEADER_KEY_LEN),
        )
        .map_err(|e| Error::Kdf(e.to_string()))?;
        let argon = match &self.keyfile_secret {
            Some(s) => Argon2::new_with_secret(&s[..], Algorithm::Argon2id, Version::V0x13, p)
                .map_err(|e| Error::Kdf(e.to_string()))?,
            None => Argon2::new(Algorithm::Argon2id, Version::V0x13, p),
        };
        let mut out = Zeroizing::new([0u8; HEADER_KEY_LEN]);
        argon
            .hash_password_into(&self.password, salt, &mut out[..])
            .map_err(|e| Error::Kdf(e.to_string()))?;
        Ok(out)
    }
}

fn keyfile_secret(keyfiles: &[impl AsRef<Path>]) -> Result<Zeroizing<[u8; 64]>> {
    let mut digests: Vec<[u8; 64]> = Vec::with_capacity(keyfiles.len());
    for path in keyfiles {
        let path = path.as_ref();
        let mut f = File::open(path).map_err(|e| {
            Error::InvalidArgument(format!(
                "não foi possível abrir o keyfile {}: {e}",
                path.display()
            ))
        })?;
        let mut h = Sha512::new();
        let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
        let mut total = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            h.update(&buf[..n]);
        }
        if total == 0 {
            return Err(Error::InvalidArgument(format!(
                "keyfile vazio: {}",
                path.display()
            )));
        }
        digests.push(h.finalize().into());
    }
    digests.sort_unstable();
    let mut h = Sha512::new();
    h.update(b"cryptvault-keyfiles-v1");
    for d in &digests {
        h.update(d);
    }
    for d in &mut digests {
        d.zeroize();
    }
    Ok(Zeroizing::new(h.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmp_keyfile(content: &[u8]) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(content).unwrap();
        f
    }

    #[test]
    fn keyfile_order_does_not_matter_and_content_does() {
        let a = tmp_keyfile(b"aaa");
        let b = tmp_keyfile(b"bbb");
        let c = tmp_keyfile(b"bbc");
        let salt = [7u8; 32];
        let k1 = Credentials::new(b"pw", &[a.path(), b.path()]).unwrap();
        let k2 = Credentials::new(b"pw", &[b.path(), a.path()]).unwrap();
        let k3 = Credentials::new(b"pw", &[a.path(), c.path()]).unwrap();
        let k4 = Credentials::new(b"pw", &[] as &[&Path]).unwrap();
        let d1 = k1.derive_header_key(&salt, KdfParams::TEST).unwrap();
        assert_eq!(*d1, *k2.derive_header_key(&salt, KdfParams::TEST).unwrap());
        assert_ne!(*d1, *k3.derive_header_key(&salt, KdfParams::TEST).unwrap());
        assert_ne!(*d1, *k4.derive_header_key(&salt, KdfParams::TEST).unwrap());
    }

    #[test]
    fn empty_credentials_rejected() {
        assert!(Credentials::new(b"", &[] as &[&Path]).is_err());
    }
}
