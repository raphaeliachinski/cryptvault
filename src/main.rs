use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use zeroize::Zeroizing;

use cryptvault::crypto::CipherSpec;
use cryptvault::fsops;
use cryptvault::kdf::{Credentials, KdfParams};
use cryptvault::volume::{self, CreateOptions, HeaderSlot, OpenOptionsV, Volume};

#[derive(Parser)]
#[command(
    name = "cryptvault",
    version,
    about = "Volumes criptografados no estilo TrueCrypt"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct Auth {
    /// Keyfile (pode repetir). A ordem não importa.
    #[arg(short = 'k', long = "keyfile")]
    keyfiles: Vec<PathBuf>,
    /// Lê a senha da primeira linha da entrada padrão (para scripts).
    #[arg(long)]
    password_stdin: bool,
    /// Usa as cópias de segurança dos cabeçalhos (no fim do arquivo).
    #[arg(long)]
    backup_header: bool,
}

#[derive(Args, Clone)]
struct Protect {
    /// Protege o volume oculto ao escrever no externo (pede a senha do oculto).
    #[arg(long)]
    protect_hidden: bool,
    /// Keyfile do volume oculto, para a proteção (pode repetir).
    #[arg(long = "hidden-keyfile")]
    hidden_keyfiles: Vec<PathBuf>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Cria um novo volume (opcionalmente com um volume oculto dentro).
    Create {
        volume: PathBuf,
        /// Tamanho total do arquivo (ex.: 500M, 2G).
        #[arg(short, long, value_parser = parse_size)]
        size: u64,
        /// Cifra ou cascata: aes, twofish, serpent ou combinações (ex.: aes-twofish-serpent).
        #[arg(short, long, default_value = "aes-twofish-serpent")]
        cipher: String,
        /// Cria também um volume oculto com este tamanho (ex.: 100M).
        #[arg(long, value_parser = parse_size)]
        hidden_size: Option<u64>,
        /// Keyfile do volume oculto (pode repetir).
        #[arg(long = "hidden-keyfile")]
        hidden_keyfiles: Vec<PathBuf>,
        /// Rótulo do sistema de arquivos (até 11 caracteres ASCII).
        #[arg(long, default_value = "CRYPTVAULT")]
        label: String,
        #[command(flatten)]
        auth: Auth,
    },
    /// Mostra informações do volume.
    Info {
        volume: PathBuf,
        #[command(flatten)]
        auth: Auth,
    },
    /// Lista arquivos de um diretório do volume.
    Ls {
        volume: PathBuf,
        #[arg(default_value = "/")]
        path: String,
        #[command(flatten)]
        auth: Auth,
    },
    /// Copia arquivos/diretórios locais para dentro do volume.
    Put {
        volume: PathBuf,
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Diretório de destino dentro do volume.
        #[arg(short, long, default_value = "/")]
        to: String,
        #[command(flatten)]
        auth: Auth,
        #[command(flatten)]
        protect: Protect,
    },
    /// Copia um arquivo/diretório do volume para o disco local.
    Get {
        volume: PathBuf,
        path: String,
        #[arg(default_value = ".")]
        dest: PathBuf,
        #[command(flatten)]
        auth: Auth,
    },
    /// Cria um diretório dentro do volume.
    Mkdir {
        volume: PathBuf,
        path: String,
        #[command(flatten)]
        auth: Auth,
        #[command(flatten)]
        protect: Protect,
    },
    /// Remove um arquivo/diretório do volume.
    Rm {
        volume: PathBuf,
        path: String,
        #[arg(short, long)]
        recursive: bool,
        #[command(flatten)]
        auth: Auth,
        #[command(flatten)]
        protect: Protect,
    },
    /// Troca a senha e/ou os keyfiles do volume (os dados não são recriptografados).
    Passwd {
        volume: PathBuf,
        /// Novos keyfiles (pode repetir). Sem esta opção, o volume fica sem keyfiles.
        #[arg(long = "new-keyfile")]
        new_keyfiles: Vec<PathBuf>,
        #[command(flatten)]
        auth: Auth,
    },
    /// Regrava o cabeçalho principal a partir da cópia de segurança.
    RestoreHeader {
        volume: PathBuf,
        #[command(flatten)]
        auth: Auth,
    },
    /// Gera um keyfile aleatório.
    KeyfileGen {
        output: PathBuf,
        /// Tamanho em bytes.
        #[arg(long, default_value_t = 64)]
        size: usize,
    },
}

fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mult) = match s.chars().last().map(|c| c.to_ascii_uppercase()) {
        Some('K') => (&s[..s.len() - 1], 1u64 << 10),
        Some('M') => (&s[..s.len() - 1], 1 << 20),
        Some('G') => (&s[..s.len() - 1], 1 << 30),
        Some('T') => (&s[..s.len() - 1], 1 << 40),
        _ => (s, 1),
    };
    num.trim()
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .ok_or_else(|| format!("tamanho inválido: {s}"))
}

/// Lê senha do terminal (sem eco) ou de stdin.
fn read_password(prompt: &str, from_stdin: bool) -> Result<Zeroizing<String>> {
    if from_stdin || !io::stdin().is_terminal() {
        let mut line = Zeroizing::new(String::new());
        io::stdin().lock().read_line(&mut line)?;
        let trimmed = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string());
        return Ok(trimmed);
    }
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

fn new_password(what: &str, from_stdin: bool) -> Result<Zeroizing<String>> {
    let p1 = read_password(&format!("Senha {what}: "), from_stdin)?;
    if !from_stdin && io::stdin().is_terminal() {
        let p2 = read_password(&format!("Confirme a senha {what}: "), false)?;
        if *p1 != *p2 {
            bail!("as senhas não conferem");
        }
    }
    if !p1.is_empty() && p1.chars().count() < 20 {
        eprintln!(
            "aviso: senha {what} com menos de 20 caracteres. Para uso real, prefira uma frase longa."
        );
    }
    Ok(p1)
}

fn creds(auth: &Auth, prompt: &str) -> Result<Credentials> {
    let pw = read_password(prompt, auth.password_stdin)?;
    Ok(Credentials::new(pw.as_bytes(), &auth.keyfiles)?)
}

fn open(path: &Path, auth: &Auth, read_only: bool, protect: Option<&Protect>) -> Result<Volume> {
    let c = creds(auth, "Senha: ")?;
    let hidden_creds = match protect {
        Some(p) if p.protect_hidden => {
            let pw = read_password(
                "Senha do volume OCULTO (para protegê-lo): ",
                auth.password_stdin,
            )?;
            Some(Credentials::new(pw.as_bytes(), &p.hidden_keyfiles)?)
        }
        _ => None,
    };
    let v = Volume::open(
        path,
        &OpenOptionsV {
            creds: &c,
            kdf: KdfParams::V1,
            read_only,
            use_backup: auth.backup_header,
            protect_hidden: hidden_creds.as_ref(),
        },
    )
    .with_context(|| format!("não foi possível abrir {}", path.display()))?;
    if v.used_backup {
        eprintln!("aviso: volume aberto pela cópia de segurança do cabeçalho");
    }
    Ok(v)
}

/// Abre o volume para escrita, executa `f` e desmonta o FAT com segurança.
fn with_fs_rw(
    path: &Path,
    auth: &Auth,
    protect: &Protect,
    f: impl FnOnce(&fsops::Fs) -> Result<()>,
) -> Result<()> {
    let v = open(path, auth, false, Some(protect))?;
    if v.slot == HeaderSlot::Outer && !v.is_hidden_protected() {
        // Não dá para saber se existe um volume oculto sem a senha dele: o aviso é sempre exibido.
        eprintln!(
            "aviso: se este volume contém um volume oculto, use --protect-hidden ao escrever no externo"
        );
    }
    let fs = fsops::mount(v.device()?)?;
    let res = f(&fs);
    let unmount = fs.unmount();
    res?;
    unmount.context("falha ao finalizar o sistema de arquivos")?;
    Ok(())
}

fn human(n: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("erro: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Create {
            volume,
            size,
            cipher,
            hidden_size,
            hidden_keyfiles,
            label,
            auth,
        } => {
            let cipher = CipherSpec::parse(&cipher)?;
            if volume.exists() {
                bail!("{} já existe", volume.display());
            }
            let pw = new_password("do volume externo", auth.password_stdin)?;
            let outer = Credentials::new(pw.as_bytes(), &auth.keyfiles)?;
            let hidden = match hidden_size {
                None => None,
                Some(hs) => {
                    let hpw = new_password("do volume OCULTO", auth.password_stdin)?;
                    if *hpw == *pw && hidden_keyfiles == auth.keyfiles {
                        bail!("o volume oculto precisa de senha/keyfiles diferentes do externo");
                    }
                    Some((hs, Credentials::new(hpw.as_bytes(), &hidden_keyfiles)?))
                }
            };
            eprintln!(
                "Criando {} ({}), cifra {}...",
                volume.display(),
                human(size),
                cipher.name()
            );
            let mut last = 0;
            volume::create(
                &volume,
                &CreateOptions {
                    size,
                    cipher,
                    outer: &outer,
                    hidden: hidden.as_ref().map(|(s, c)| (*s, c)),
                    kdf: KdfParams::V1,
                    label: &label,
                },
                |done, total| {
                    let pct = done * 100 / total;
                    if pct != last && io::stderr().is_terminal() {
                        last = pct;
                        eprint!("\r  preenchendo com dados aleatórios: {pct:3}%");
                        let _ = io::stderr().flush();
                    }
                },
            )?;
            if io::stderr().is_terminal() {
                eprintln!();
            }
            eprintln!("Volume criado.");
            if hidden.is_some() {
                eprintln!(
                    "Importante: ao gravar no volume EXTERNO, use --protect-hidden, senão os dados do oculto podem ser sobrescritos."
                );
            }
        }
        Cmd::Info { volume, auth } => {
            let v = open(&volume, &auth, true, None)?;
            let h = &v.header;
            let fs = fsops::mount(v.device()?)?;
            let stats = fs.stats()?;
            let cs = stats.cluster_size() as u64;
            println!(
                "Tipo:          {}",
                if h.is_hidden() {
                    "volume OCULTO"
                } else {
                    "volume normal/externo"
                }
            );
            println!("Cifra:         {} (XTS)", h.cipher.name());
            println!(
                "KDF:           Argon2id ({} MiB, {} passagens)",
                KdfParams::V1.memory_kib / 1024,
                KdfParams::V1.iterations
            );
            println!("Tamanho:       {}", human(h.data_size));
            println!(
                "Livre:         {}",
                human(stats.free_clusters() as u64 * cs)
            );
            println!(
                "Sistema arq.:  {:?} (rótulo: {})",
                fs.fat_type(),
                fs.volume_label().trim()
            );
        }
        Cmd::Ls { volume, path, auth } => {
            let v = open(&volume, &auth, true, None)?;
            let fs = fsops::mount(v.device()?)?;
            for e in fsops::list(&fs, &path)? {
                if e.is_dir {
                    println!("{}  {:>10}  {}/", e.modified, "<DIR>", e.name);
                } else {
                    println!("{}  {:>10}  {}", e.modified, human(e.size), e.name);
                }
            }
        }
        Cmd::Put {
            volume,
            files,
            to,
            auth,
            protect,
        } => {
            with_fs_rw(&volume, &auth, &protect, |fs| {
                for f in &files {
                    let n = fsops::put(fs, f, &to)?;
                    eprintln!("+ {} ({})", f.display(), human(n));
                }
                Ok(())
            })?;
        }
        Cmd::Get {
            volume,
            path,
            dest,
            auth,
        } => {
            let v = open(&volume, &auth, true, None)?;
            let fs = fsops::mount(v.device()?)?;
            let n = fsops::get(&fs, &path, &dest)?;
            eprintln!("{} copiado ({})", path, human(n));
        }
        Cmd::Mkdir {
            volume,
            path,
            auth,
            protect,
        } => {
            with_fs_rw(&volume, &auth, &protect, |fs| fsops::mkdir(fs, &path))?;
        }
        Cmd::Rm {
            volume,
            path,
            recursive,
            auth,
            protect,
        } => {
            with_fs_rw(&volume, &auth, &protect, |fs| {
                fsops::remove(fs, &path, recursive)
            })?;
        }
        Cmd::Passwd {
            volume,
            new_keyfiles,
            auth,
        } => {
            let mut v = open(&volume, &auth, false, None)?;
            let pw = new_password("NOVA", auth.password_stdin)?;
            let new = Credentials::new(pw.as_bytes(), &new_keyfiles)?;
            v.change_credentials(&new, KdfParams::V1)?;
            eprintln!(
                "Senha/keyfiles alterados ({}).",
                if v.slot == HeaderSlot::Hidden {
                    "volume oculto"
                } else {
                    "volume externo"
                }
            );
        }
        Cmd::RestoreHeader { volume, auth } => {
            let mut auth = auth;
            auth.backup_header = true;
            let c = creds(&auth, "Senha: ")?;
            let mut v = Volume::open(
                &volume,
                &OpenOptionsV {
                    creds: &c,
                    kdf: KdfParams::V1,
                    read_only: false,
                    use_backup: true,
                    protect_hidden: None,
                },
            )?;
            v.restore_primary_header(&c, KdfParams::V1)?;
            eprintln!("Cabeçalho principal restaurado a partir da cópia de segurança.");
        }
        Cmd::KeyfileGen { output, size } => {
            if size < 32 {
                bail!("use pelo menos 32 bytes");
            }
            if output.exists() {
                bail!("{} já existe", output.display());
            }
            let mut buf = Zeroizing::new(vec![0u8; size]);
            cryptvault::error::random_bytes(&mut buf)?;
            std::fs::write(&output, &*buf)?;
            eprintln!(
                "Keyfile gerado: {} ({size} bytes). Guarde-o com segurança: sem ele, o volume não abre.",
                output.display()
            );
        }
    }
    Ok(())
}
