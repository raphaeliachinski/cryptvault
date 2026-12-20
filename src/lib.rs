//! CryptVault: volumes criptografados no estilo TrueCrypt.
//!
//! - Dados: AES-256 / Twofish-256 / Serpent-256 em modo XTS, em cascata.
//! - Cabeçalho: XChaCha20-Poly1305 com chave derivada por Argon2id(senha, keyfiles).
//! - Volume oculto com negação plausível e proteção opcional ao escrever no externo.
//! - Sistema de arquivos FAT dentro do volume.

pub mod crypto;
pub mod error;
pub mod fsops;
pub mod header;
pub mod kdf;
pub mod volume;
