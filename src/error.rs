use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("erro de E/S: {0}")]
    Io(#[from] std::io::Error),

    /// Senha, keyfiles ou PIM incorretos, ou o arquivo não é um volume.
    /// A mensagem é propositalmente genérica: não dá para distinguir os casos.
    #[error("senha/keyfiles incorretos ou o arquivo não é um volume CryptVault")]
    WrongCredentials,

    /// Nenhuma vaga de destinatário do volume abre com esta identidade.
    #[error(
        "esta identidade não tem acesso a este volume (ou o arquivo não é um volume CryptVault)"
    )]
    NotARecipient,

    #[error("frase-senha da identidade incorreta")]
    WrongIdentityPassphrase,

    #[error("cabeçalho corrompido: {0}")]
    CorruptHeader(&'static str),

    #[error("argumento inválido: {0}")]
    InvalidArgument(String),

    #[error("falha na derivação de chave: {0}")]
    Kdf(String),

    #[error("falha no gerador de números aleatórios do sistema")]
    Rng,

    #[error(
        "escrita bloqueada: ela sobrescreveria o volume oculto (proteção de volume oculto ativa). \
         O volume externo ficou somente leitura nesta sessão; a última operação pode ter ficado incompleta"
    )]
    HiddenVolumeProtected,
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Rng)
}
