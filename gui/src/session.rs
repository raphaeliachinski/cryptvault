//! Um volume aberto na GUI: chaves em memória e sistema de arquivos montado,
//! até o usuário fechar (equivalente a "montar/desmontar" no TrueCrypt).
//!
//! O `FileSystem` do fatfs não pode trocar de thread (não é `Send`), então cada
//! volume aberto tem uma thread dedicada que é dona dele e executa os comandos
//! enviados pela interface ou pelas tarefas em segundo plano.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Sender, channel};
use std::thread::JoinHandle;

use anyhow::{Context, Result, anyhow};

use cryptvault::fsops::{self, Entry, Fs};
use cryptvault::identity::{Identity, RecipientKey};
use cryptvault::kdf::{Credentials, KdfParams};
use cryptvault::keyslot::RecipientEntry;
use cryptvault::volume::{HeaderSlot, OpenOptionsV, OpenedBy, Unlock, Volume, VolumeDevice};

/// Como abrir um volume, já coletado da interface.
pub enum UnlockReq {
    Password(Credentials),
    Identity {
        path: PathBuf,
        passphrase: Credentials,
    },
}

impl UnlockReq {
    /// Executa `f` com o desbloqueio pronto. Para identidade, carrega o arquivo
    /// (Argon2): chame numa tarefa em segundo plano.
    pub fn with<R>(&self, f: impl FnOnce(Unlock) -> Result<R>) -> Result<R> {
        match self {
            Self::Password(c) => f(Unlock::Password(c)),
            Self::Identity { path, passphrase } => {
                let id = Identity::load(path, passphrase, KdfParams::V1)
                    .with_context(|| format!("identidade {}", path.display()))?;
                f(Unlock::Identity(&id))
            }
        }
    }
}

type Cmd = Box<dyn FnOnce(&mut Option<Fs>) + Send>;

/// Canal para a thread dona do sistema de arquivos de um volume.
#[derive(Clone)]
struct FsWorker {
    tx: Sender<Cmd>,
}

impl FsWorker {
    /// Inicia a thread, monta o FAT nela e devolve (worker, tipo de FAT, rótulo).
    fn start(dev: VolumeDevice) -> Result<(Self, JoinHandle<()>, String, String)> {
        let (tx, rx) = channel::<Cmd>();
        let (init_tx, init_rx) = channel();
        let thread = std::thread::Builder::new()
            .name("cryptvault-fs".into())
            .spawn(move || {
                let mut fs = match fsops::mount(dev) {
                    Ok(fs) => {
                        let _ = init_tx.send(Ok((
                            format!("{:?}", fs.fat_type()),
                            fs.volume_label().trim().to_string(),
                        )));
                        Some(fs)
                    }
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                while let Ok(cmd) = rx.recv() {
                    cmd(&mut fs);
                }
                // Canal fechado sem desmontar explicitamente: desmonta agora.
                if let Some(fs) = fs.take() {
                    let _ = fs.unmount();
                }
            })?;
        let (fat, label) = init_rx
            .recv()
            .map_err(|_| anyhow!("falha ao montar o volume"))??;
        Ok((Self { tx }, thread, fat, label))
    }

    /// Executa `f` na thread do volume e espera o resultado.
    fn call<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Option<Fs>) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let (tx, rx) = channel();
        self.tx
            .send(Box::new(move |fs| {
                let _ = tx.send(f(fs));
            }))
            .map_err(|_| anyhow!("o volume foi fechado"))?;
        rx.recv()
            .map_err(|_| anyhow!("falha interna ao acessar o volume"))?
    }

    fn with<R: Send + 'static>(
        &self,
        f: impl FnOnce(&Fs) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        self.call(move |fs| f(fs.as_ref().ok_or_else(|| anyhow!("volume fechado"))?))
    }
}

pub struct Session {
    pub id: usize,
    pub path: PathBuf,
    pub hidden: bool,
    pub read_only: bool,
    pub protected: bool,
    pub used_backup: bool,
    pub opened_by: OpenedBy,
    pub cipher: String,
    pub size: u64,
    pub free: u64,
    pub fat: String,
    pub label: String,

    pub cwd: String,
    pub entries: Vec<Entry>,
    pub selected: Vec<String>,

    worker: FsWorker,
    thread: Option<JoinHandle<()>>,
    dev: VolumeDevice,
    /// Mantido só para volumes externos, para gerenciar os destinatários.
    volume: Option<Volume>,
}

pub struct OpenRequest {
    pub path: PathBuf,
    pub unlock: UnlockReq,
    pub read_only: bool,
    pub use_backup: bool,
    pub protect_hidden: Option<Credentials>,
}

impl Session {
    pub fn open(id: usize, req: OpenRequest) -> Result<Self> {
        let v = req.unlock.with(|unlock| {
            Ok(Volume::open(
                &req.path,
                &OpenOptionsV {
                    unlock,
                    kdf: KdfParams::V1,
                    read_only: req.read_only,
                    use_backup: req.use_backup,
                    protect_hidden: req.protect_hidden.as_ref(),
                },
            )?)
        })?;
        let dev = v.device()?;
        let (worker, thread, fat, label) = FsWorker::start(dev.clone())?;
        let mut s = Self {
            id,
            path: req.path,
            hidden: v.slot == HeaderSlot::Hidden,
            read_only: req.read_only,
            protected: v.is_hidden_protected(),
            used_backup: v.used_backup,
            opened_by: v.opened_by,
            cipher: v.header.cipher.name(),
            size: v.header.data_size,
            free: 0,
            fat,
            label,
            cwd: String::new(),
            entries: Vec::new(),
            selected: Vec::new(),
            worker,
            thread: Some(thread),
            dev,
            volume: None,
        };
        // Volume oculto: `v` (cabeçalho com as chaves mestras) é descartado e zerado
        // aqui, e as chaves ficam apenas no dispositivo. Volume externo: `v` fica na
        // sessão para gerenciar os destinatários, e é zerado ao fechar.
        if v.slot == HeaderSlot::Outer {
            s.volume = Some(v);
        } else {
            drop(v);
        }
        s.refresh()?;
        Ok(s)
    }

    pub fn name(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    pub fn can_have_recipients(&self) -> bool {
        self.volume.is_some()
    }

    fn volume(&mut self) -> Result<&mut Volume> {
        self.volume
            .as_mut()
            .ok_or_else(|| anyhow!("volumes ocultos não têm destinatários"))
    }

    pub fn recipients(&mut self) -> Result<Vec<RecipientEntry>> {
        Ok(self.volume()?.recipients()?)
    }

    pub fn add_recipient(&mut self, rk: &RecipientKey, label: &str) -> Result<RecipientEntry> {
        Ok(self.volume()?.add_recipient(rk, label)?)
    }

    pub fn remove_recipient(&mut self, index: usize) -> Result<RecipientEntry> {
        Ok(self.volume()?.remove_recipient(index)?)
    }

    pub fn protection_tripped(&self) -> bool {
        self.dev.protection_tripped()
    }

    /// Recarrega a listagem do diretório atual e o espaço livre.
    pub fn refresh(&mut self) -> Result<()> {
        let cwd = self.cwd.clone();
        let (entries, free) = self.worker.with(move |fs| {
            let entries = fsops::list(fs, &cwd)?;
            let st = fs.stats()?;
            Ok((
                entries,
                st.free_clusters() as u64 * st.cluster_size() as u64,
            ))
        })?;
        self.entries = entries;
        self.free = free;
        let names: Vec<&String> = self.entries.iter().map(|e| &e.name).collect();
        self.selected.retain(|n| names.contains(&n));
        Ok(())
    }

    pub fn enter(&mut self, dir: &str) -> Result<()> {
        let target = join(&self.cwd, dir);
        self.go_to(&target)
    }

    pub fn go_to(&mut self, path: &str) -> Result<()> {
        let prev = std::mem::replace(&mut self.cwd, fsops::norm(path));
        self.selected.clear();
        if let Err(e) = self.refresh() {
            self.cwd = prev;
            return Err(e);
        }
        Ok(())
    }

    pub fn up(&mut self) -> Result<()> {
        let parent = self
            .cwd
            .rsplit_once('/')
            .map(|(p, _)| p.to_string())
            .unwrap_or_default();
        self.go_to(&parent)
    }

    /// Handle para executar operações a partir de uma tarefa em segundo plano.
    pub fn handle(&self) -> FsHandle {
        FsHandle {
            worker: self.worker.clone(),
            dev: self.dev.clone(),
            cwd: self.cwd.clone(),
        }
    }

    /// Desmonta o FAT, grava tudo no disco e encerra a thread do volume.
    /// As chaves são apagadas quando o último handle do dispositivo é descartado.
    pub fn close(mut self) -> Result<()> {
        self.shutdown()
    }

    fn shutdown(&mut self) -> Result<()> {
        let unmount = self.worker.call(|fs| match fs.take() {
            Some(fs) => fs
                .unmount()
                .context("falha ao finalizar o sistema de arquivos"),
            None => Ok(()),
        });
        let sync = self.dev.sync().context("falha ao gravar no disco");
        self.volume = None; // zera o cabeçalho (chaves mestras)
        // Fecha o canal para a thread terminar.
        self.worker = FsWorker { tx: channel().0 };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        unmount.and(sync)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Fechamento de emergência (ex.: janela fechada): grava o que estiver pendente.
        if self.thread.is_some() {
            let _ = self.shutdown();
        }
    }
}

pub fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// Acesso ao sistema de arquivos de um volume aberto a partir de outra thread.
pub struct FsHandle {
    worker: FsWorker,
    dev: VolumeDevice,
    pub cwd: String,
}

impl FsHandle {
    /// Executa `f` com o FAT e grava o cache no disco ao final, mesmo em caso de erro.
    fn with<R: Send + 'static>(
        &self,
        f: impl FnOnce(&Fs) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let r = self.worker.with(f);
        let synced = self.dev.sync();
        let r = r?;
        synced.context("falha ao gravar no disco")?;
        Ok(r)
    }

    pub fn put_all(&self, files: Vec<PathBuf>) -> Result<(usize, u64)> {
        let cwd = self.cwd.clone();
        self.with(move |fs| {
            let mut bytes = 0;
            for f in &files {
                bytes += fsops::put(fs, f, &cwd)
                    .with_context(|| format!("ao adicionar {}", f.display()))?;
            }
            Ok((files.len(), bytes))
        })
    }

    pub fn get_all(&self, names: Vec<String>, dest: &Path) -> Result<(usize, u64)> {
        let (cwd, dest) = (self.cwd.clone(), dest.to_path_buf());
        self.with(move |fs| {
            let mut bytes = 0;
            for n in &names {
                bytes += fsops::get(fs, &join(&cwd, n), &dest)
                    .with_context(|| format!("ao extrair {n}"))?;
            }
            Ok((names.len(), bytes))
        })
    }

    pub fn remove_all(&self, names: Vec<String>) -> Result<usize> {
        let cwd = self.cwd.clone();
        self.with(move |fs| {
            for n in &names {
                fsops::remove(fs, &join(&cwd, n), true)?;
            }
            Ok(names.len())
        })
    }

    pub fn mkdir(&self, name: String) -> Result<()> {
        let cwd = self.cwd.clone();
        self.with(move |fs| fsops::mkdir(fs, &join(&cwd, &name)))
    }

    pub fn rename(&self, from: String, to: String) -> Result<()> {
        let cwd = self.cwd.clone();
        self.with(move |fs| {
            let root = fs.root_dir();
            root.rename(&join(&cwd, &from), &root, &join(&cwd, &to))?;
            Ok(())
        })
    }
}
