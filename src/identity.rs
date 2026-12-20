//! Identidades e chaves públicas de destinatário (KEM híbrido X-Wing:
//! ML-KEM-768 + X25519). Ver `docs/proposta-chave-publica-pq.md`.
//!
//! - **Identidade** (`.cvid`): a semente X-Wing de 32 bytes + um rótulo, cifrados com
//!   Argon2id + XChaCha20-Poly1305 (mesmo esquema do cabeçalho do volume).
//! - **Chave pública** (`cvpub1…`): a chave de encapsulamento X-Wing (1216 bytes) com
//!   checksum, em Base64 URL-safe. Pode ser compartilhada livremente.
//! - **Impressão digital**: resumo curto da chave pública, para conferir por outro canal.
//! - **Código de recuperação**: a semente em Base32 com checksum, para imprimir.

use std::fs;
use std::path::Path;

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
use sha2::{Digest, Sha256};
use x_wing::{Decapsulator, EncapsulationKey, KeyExport};
use zeroize::Zeroizing;

use crate::error::{Error, Result, random_bytes};
use crate::kdf::{Credentials, KdfParams};

pub const SEED_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE; // 32
pub const PUBLIC_KEY_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE; // 1216
pub const MAX_LABEL: usize = 46;

const PUB_PREFIX: &str = "cvpub1";
const FILE_MAGIC: &[u8; 4] = b"CVID";
const FILE_VERSION: u8 = 1;
const FILE_AAD: &[u8] = b"cryptvault-identity-v1";
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const BODY_LEN: usize = 96; // semente(32) | tamanho do rótulo(1) | rótulo(até 63)
const FILE_LEN: usize = 4 + 1 + SALT_LEN + NONCE_LEN + BODY_LEN + 16;

/// Corta um rótulo em até `max` bytes sem partir caracteres UTF-8.
pub fn clamp_label(label: &str, max: usize) -> String {
    let mut out = String::new();
    for c in label.trim().chars() {
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

/// Identidade: dá acesso aos volumes em que a sua chave pública foi adicionada.
pub struct Identity {
    seed: Zeroizing<[u8; SEED_LEN]>,
    pub label: String,
}

impl Identity {
    pub fn generate(label: &str) -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        random_bytes(&mut seed[..])?;
        Ok(Self {
            seed,
            label: clamp_label(label, MAX_LABEL),
        })
    }

    pub(crate) fn decapsulation_key(&self) -> x_wing::DecapsulationKey {
        x_wing::DecapsulationKey::from(*self.seed)
    }

    pub fn public_key(&self) -> RecipientKey {
        let dk = self.decapsulation_key();
        let bytes = dk.encapsulation_key().to_bytes();
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        pk.copy_from_slice(&bytes);
        RecipientKey {
            bytes: Box::new(pk),
        }
    }

    /// Grava a identidade cifrada. Falha se o arquivo já existir.
    pub fn save(&self, path: &Path, creds: &Credentials, kdf: KdfParams) -> Result<()> {
        let mut out = vec![0u8; FILE_LEN];
        out[..4].copy_from_slice(FILE_MAGIC);
        out[4] = FILE_VERSION;
        random_bytes(&mut out[5..5 + SALT_LEN + NONCE_LEN])?;
        let (salt, rest) = out[5..].split_at_mut(SALT_LEN);
        let (nonce, rest) = rest.split_at_mut(NONCE_LEN);
        let (body, tag_out) = rest.split_at_mut(BODY_LEN);

        let key = creds.derive_header_key(salt, kdf)?;
        let aead = XChaCha20Poly1305::new_from_slice(&key[..]).expect("chave de 32 bytes");
        let nonce = XNonce::try_from(&*nonce).expect("nonce de 24 bytes");

        let mut plain = Zeroizing::new([0u8; BODY_LEN]);
        plain[..SEED_LEN].copy_from_slice(&self.seed[..]);
        let label = self.label.as_bytes();
        plain[SEED_LEN] = label.len() as u8;
        plain[SEED_LEN + 1..SEED_LEN + 1 + label.len()].copy_from_slice(label);
        body.copy_from_slice(&plain[..]);
        let tag = aead
            .encrypt_inout_detached(&nonce, FILE_AAD, body.into())
            .map_err(|_| Error::InvalidArgument("falha ao cifrar a identidade".into()))?;
        tag_out.copy_from_slice(&tag);

        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        f.write_all(&out)?;
        f.sync_all()?;
        Ok(())
    }

    pub fn load(path: &Path, creds: &Credentials, kdf: KdfParams) -> Result<Self> {
        let raw = fs::read(path)?;
        if raw.len() != FILE_LEN || &raw[..4] != FILE_MAGIC {
            return Err(Error::InvalidArgument(format!(
                "{} não é um arquivo de identidade do CryptVault",
                path.display()
            )));
        }
        if raw[4] != FILE_VERSION {
            return Err(Error::InvalidArgument(
                "versão de identidade não suportada".into(),
            ));
        }
        let salt = &raw[5..5 + SALT_LEN];
        let nonce =
            XNonce::try_from(&raw[5 + SALT_LEN..5 + SALT_LEN + NONCE_LEN]).expect("24 bytes");
        let body_off = 5 + SALT_LEN + NONCE_LEN;
        let tag = Tag::try_from(&raw[body_off + BODY_LEN..]).expect("16 bytes");

        let key = creds.derive_header_key(salt, kdf)?;
        let aead = XChaCha20Poly1305::new_from_slice(&key[..]).expect("chave de 32 bytes");
        let mut plain = Zeroizing::new([0u8; BODY_LEN]);
        plain.copy_from_slice(&raw[body_off..body_off + BODY_LEN]);
        aead.decrypt_inout_detached(&nonce, FILE_AAD, (&mut plain[..]).into(), &tag)
            .map_err(|_| Error::WrongIdentityPassphrase)?;

        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(&plain[..SEED_LEN]);
        let n = (plain[SEED_LEN] as usize).min(BODY_LEN - SEED_LEN - 1);
        let label = String::from_utf8_lossy(&plain[SEED_LEN + 1..SEED_LEN + 1 + n]).into_owned();
        Ok(Self { seed, label })
    }

    /// Código de recuperação imprimível: semente + checksum em Base32, em grupos de 5.
    /// Quem tiver este código tem a identidade: guarde-o como guardaria a senha.
    pub fn recovery_code(&self) -> Zeroizing<String> {
        let mut data = Zeroizing::new(Vec::with_capacity(SEED_LEN + 2));
        data.extend_from_slice(&self.seed[..]);
        data.extend_from_slice(&checksum(&self.seed[..])[..2]);
        let enc = Zeroizing::new(BASE32_NOPAD.encode(&data));
        let groups: Vec<&str> = enc
            .as_bytes()
            .chunks(5)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        Zeroizing::new(groups.join("-"))
    }

    pub fn from_recovery_code(code: &str, label: &str) -> Result<Self> {
        let clean: Zeroizing<String> = Zeroizing::new(
            code.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );
        let data = Zeroizing::new(
            BASE32_NOPAD
                .decode(clean.as_bytes())
                .map_err(|_| Error::InvalidArgument("código de recuperação inválido".into()))?,
        );
        if data.len() != SEED_LEN + 2 || checksum(&data[..SEED_LEN])[..2] != data[SEED_LEN..] {
            return Err(Error::InvalidArgument(
                "código de recuperação inválido (confira se foi digitado corretamente)".into(),
            ));
        }
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(&data[..SEED_LEN]);
        Ok(Self {
            seed,
            label: clamp_label(label, MAX_LABEL),
        })
    }
}

fn checksum(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"cryptvault-checksum-v1");
    h.update(data);
    h.finalize().into()
}

/// Chave pública de um destinatário.
#[derive(Clone, PartialEq, Eq)]
pub struct RecipientKey {
    bytes: Box<[u8; PUBLIC_KEY_LEN]>,
}

impl RecipientKey {
    pub(crate) fn encapsulation_key(&self) -> Result<EncapsulationKey> {
        EncapsulationKey::try_from(&self.bytes[..])
            .map_err(|_| Error::InvalidArgument("chave pública inválida".into()))
    }

    /// Texto compartilhável: `cvpub1` + Base64URL(chave || checksum[..4]).
    pub fn to_text(&self) -> String {
        let mut data = Vec::with_capacity(PUBLIC_KEY_LEN + 4);
        data.extend_from_slice(&self.bytes[..]);
        data.extend_from_slice(&checksum(&self.bytes[..])[..4]);
        format!("{PUB_PREFIX}{}", BASE64URL_NOPAD.encode(&data))
    }

    pub fn from_text(text: &str) -> Result<Self> {
        let t: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let body = t.strip_prefix(PUB_PREFIX).ok_or_else(|| {
            Error::InvalidArgument(
                "não é uma chave pública do CryptVault (deve começar com cvpub1)".into(),
            )
        })?;
        let data = BASE64URL_NOPAD
            .decode(body.as_bytes())
            .map_err(|_| Error::InvalidArgument("chave pública corrompida".into()))?;
        if data.len() != PUBLIC_KEY_LEN + 4
            || checksum(&data[..PUBLIC_KEY_LEN])[..4] != data[PUBLIC_KEY_LEN..]
        {
            return Err(Error::InvalidArgument(
                "chave pública corrompida ou incompleta".into(),
            ));
        }
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        pk.copy_from_slice(&data[..PUBLIC_KEY_LEN]);
        let rk = Self {
            bytes: Box::new(pk),
        };
        rk.encapsulation_key()?; // valida a estrutura da chave
        Ok(rk)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(|e| {
            Error::InvalidArgument(format!("não foi possível ler {}: {e}", path.display()))
        })?;
        Self::from_text(&text)
    }

    pub fn fingerprint(&self) -> Fingerprint {
        let mut h = Sha256::new();
        h.update(b"cryptvault-fingerprint-v1");
        h.update(&self.bytes[..]);
        let d: [u8; 32] = h.finalize().into();
        let mut fp = [0u8; 16];
        fp.copy_from_slice(&d[..16]);
        Fingerprint(fp)
    }
}

/// Impressão digital de uma chave pública (16 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Fingerprint(pub [u8; 16]);

impl std::fmt::Display for Fingerprint {
    /// Formato `a1b2 c3d4 e5f6 …` (8 grupos de 4 dígitos hexadecimais).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let groups: Vec<String> = self
            .0
            .chunks(2)
            .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
            .collect();
        write!(f, "{}", groups.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds(pw: &str) -> Credentials {
        Credentials::new(pw.as_bytes(), &[] as &[&Path]).unwrap()
    }

    /// Confere o uso do X-Wing contra o vetor oficial do rascunho 06: a semente gera
    /// exatamente a chave pública do vetor, e a decapsulação do texto cifrado do vetor
    /// dá o segredo compartilhado esperado.
    #[test]
    fn xwing_official_vector() {
        use x_wing::{Ciphertext, Decapsulate};
        let text = include_str!("../tests/data/xwing-draft06-vetor1.txt");
        let get = |k: &str| {
            let line = text
                .lines()
                .find(|l| l.starts_with(&format!("{k}=")))
                .unwrap();
            data_encoding::HEXLOWER
                .decode(&line.as_bytes()[k.len() + 1..])
                .unwrap()
        };
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(&get("seed"));
        let id = Identity {
            seed,
            label: String::new(),
        };
        assert_eq!(&id.public_key().bytes[..], &get("pk")[..]);
        let ct = Ciphertext::try_from(&get("ct")[..]).unwrap();
        assert_eq!(&id.decapsulation_key().decapsulate(&ct)[..], &get("ss")[..]);
    }

    #[test]
    fn save_load_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ana.cvid");
        let id = Identity::generate("Ana Souza").unwrap();
        id.save(&p, &creds("frase"), KdfParams::TEST).unwrap();
        let back = Identity::load(&p, &creds("frase"), KdfParams::TEST).unwrap();
        assert_eq!(back.label, "Ana Souza");
        assert!(back.public_key() == id.public_key());
        assert!(Identity::load(&p, &creds("errada"), KdfParams::TEST).is_err());
        assert!(
            id.save(&p, &creds("frase"), KdfParams::TEST).is_err(),
            "não sobrescreve"
        );
    }

    #[test]
    fn public_key_text_roundtrip_and_corruption() {
        let pk = Identity::generate("x").unwrap().public_key();
        let t = pk.to_text();
        assert!(t.starts_with("cvpub1"));
        assert!(RecipientKey::from_text(&format!("  {t}\n")).unwrap() == pk);
        let mut bad = t.clone().into_bytes();
        let i = bad.len() / 2;
        bad[i] = if bad[i] == b'A' { b'B' } else { b'A' };
        assert!(RecipientKey::from_text(std::str::from_utf8(&bad).unwrap()).is_err());
        assert!(RecipientKey::from_text(&t[..t.len() - 10]).is_err());
        assert!(RecipientKey::from_text("ssh-ed25519 AAAA").is_err());
    }

    #[test]
    fn recovery_code_roundtrip_and_typo_detection() {
        let id = Identity::generate("x").unwrap();
        let code = id.recovery_code();
        let back = Identity::from_recovery_code(&code.to_lowercase(), "y").unwrap();
        assert!(back.public_key() == id.public_key());
        let mut typo = code.to_string().into_bytes();
        typo[3] = if typo[3] == b'A' { b'B' } else { b'A' };
        assert!(Identity::from_recovery_code(std::str::from_utf8(&typo).unwrap(), "y").is_err());
    }

    #[test]
    fn fingerprints_differ_and_format() {
        let a = Identity::generate("a").unwrap().public_key().fingerprint();
        let b = Identity::generate("b").unwrap().public_key().fingerprint();
        assert_ne!(a, b);
        assert_eq!(a.to_string().len(), 8 * 4 + 7);
    }

    #[test]
    fn label_is_clamped_on_char_boundary() {
        let l = clamp_label(&"ç".repeat(40), MAX_LABEL);
        assert!(l.len() <= MAX_LABEL && l.chars().all(|c| c == 'ç'));
    }
}
