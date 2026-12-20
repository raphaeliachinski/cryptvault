//! Operações de arquivos dentro do volume (sistema de arquivos FAT).

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use fatfs::{FileSystem, FsOptions};

use crate::volume::VolumeDevice;

pub type Fs = FileSystem<VolumeDevice>;

pub fn mount(dev: VolumeDevice) -> Result<Fs> {
    FileSystem::new(dev, FsOptions::new())
        .context("o sistema de arquivos do volume está danificado")
}

/// Normaliza "/a//b/" para "a/b" (o fatfs usa caminhos relativos à raiz).
pub fn norm(path: &str) -> String {
    path.split(['/', '\\'])
        .filter(|p| !p.is_empty() && *p != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn is_dir(fs: &Fs, path: &str) -> bool {
    path.is_empty() || fs.root_dir().open_dir(path).is_ok()
}

pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: String,
}

pub fn list(fs: &Fs, path: &str) -> Result<Vec<Entry>> {
    let path = norm(path);
    let dir = if path.is_empty() {
        fs.root_dir()
    } else {
        fs.root_dir().open_dir(&path)?
    };
    let mut out = Vec::new();
    for e in dir.iter() {
        let e = e?;
        let name = e.file_name();
        if name == "." || name == ".." {
            continue;
        }
        let m = e.modified();
        out.push(Entry {
            name,
            is_dir: e.is_dir(),
            size: e.len(),
            modified: format!(
                "{:04}-{:02}-{:02} {:02}:{:02}",
                m.date.year, m.date.month, m.date.day, m.time.hour, m.time.min
            ),
        });
    }
    out.sort_by_key(|a| (!a.is_dir, a.name.to_lowercase()));
    Ok(out)
}

/// Copia um arquivo ou diretório local para dentro do volume.
/// Se `dest` for um diretório existente, o item é copiado para dentro dele.
pub fn put(fs: &Fs, local: &Path, dest: &str) -> Result<u64> {
    let dest = norm(dest);
    let name = local
        .file_name()
        .and_then(|n| n.to_str())
        .with_context(|| format!("nome de arquivo inválido: {}", local.display()))?;
    let target = if is_dir(fs, &dest) {
        if dest.is_empty() {
            name.to_string()
        } else {
            format!("{dest}/{name}")
        }
    } else {
        dest
    };
    put_rec(fs, local, &target)
}

fn put_rec(fs: &Fs, local: &Path, target: &str) -> Result<u64> {
    let meta =
        fs::metadata(local).with_context(|| format!("não foi possível ler {}", local.display()))?;
    let root = fs.root_dir();
    if meta.is_dir() {
        if !is_dir(fs, target) {
            root.create_dir(target)
                .with_context(|| format!("não foi possível criar /{target}"))?;
        }
        let mut total = 0;
        for e in fs::read_dir(local)? {
            let e = e?;
            let name = e.file_name();
            let name = name.to_str().context("nome de arquivo não UTF-8")?;
            total += put_rec(fs, &e.path(), &format!("{target}/{name}"))?;
        }
        Ok(total)
    } else {
        let mut src = fs::File::open(local)?;
        let mut dst = root
            .create_file(target)
            .with_context(|| format!("não foi possível criar /{target}"))?;
        dst.truncate()?;
        let n = copy(&mut src, &mut dst).with_context(|| format!("falha ao gravar /{target}"))?;
        dst.flush()?;
        Ok(n)
    }
}

/// Copia um arquivo ou diretório do volume para o disco local.
pub fn get(fs: &Fs, src: &str, local: &Path) -> Result<u64> {
    let src = norm(src);
    if src.is_empty() {
        bail!("informe um caminho dentro do volume");
    }
    let name = src.rsplit('/').next().unwrap();
    let target = if local.is_dir() {
        local.join(name)
    } else {
        local.to_path_buf()
    };
    get_rec(fs, &src, &target)
}

fn get_rec(fs: &Fs, src: &str, target: &Path) -> Result<u64> {
    let root = fs.root_dir();
    if is_dir(fs, src) {
        fs::create_dir_all(target)?;
        let mut total = 0;
        for e in list(fs, src)? {
            total += get_rec(fs, &format!("{src}/{}", e.name), &target.join(&e.name))?;
        }
        Ok(total)
    } else {
        let mut f = root
            .open_file(src)
            .with_context(|| format!("/{src} não encontrado no volume"))?;
        if target.exists() {
            bail!("{} já existe; não vou sobrescrever", target.display());
        }
        let mut out = fs::File::create(target)?;
        let n = copy(&mut f, &mut out)?;
        out.sync_all()?;
        Ok(n)
    }
}

pub fn mkdir(fs: &Fs, path: &str) -> Result<()> {
    let path = norm(path);
    let mut cur = String::new();
    for part in path.split('/') {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(part);
        if !is_dir(fs, &cur) {
            fs.root_dir().create_dir(&cur)?;
        }
    }
    Ok(())
}

pub fn remove(fs: &Fs, path: &str, recursive: bool) -> Result<()> {
    let path = norm(path);
    if path.is_empty() {
        bail!("não é possível remover a raiz");
    }
    if is_dir(fs, &path) {
        let children = list(fs, &path)?;
        if !children.is_empty() && !recursive {
            bail!("/{path} é um diretório não vazio (use --recursive)");
        }
        for c in children {
            remove(fs, &format!("{path}/{}", c.name), true)?;
        }
    }
    fs.root_dir()
        .remove(&path)
        .with_context(|| format!("não foi possível remover /{path}"))?;
    Ok(())
}

pub fn read_to_vec(fs: &Fs, path: &str) -> Result<Vec<u8>> {
    let mut f = fs.root_dir().open_file(&norm(path))?;
    let mut v = Vec::new();
    f.read_to_end(&mut v)?;
    Ok(v)
}

pub fn write_bytes(fs: &Fs, path: &str, data: &[u8]) -> Result<()> {
    let mut f = fs.root_dir().create_file(&norm(path))?;
    f.truncate()?;
    f.write_all(data)?;
    f.flush()?;
    Ok(())
}

fn copy(r: &mut impl Read, w: &mut impl Write) -> io::Result<u64> {
    let mut buf = zeroize::Zeroizing::new(vec![0u8; 1 << 20]);
    let mut total = 0;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => return Ok(total),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        w.write_all(&buf[..n])?;
        total += n as u64;
    }
}
