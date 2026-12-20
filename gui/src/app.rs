use std::path::PathBuf;

use eframe::egui::{self, Align, Color32, Layout, RichText};

use cryptvault::crypto::CipherSpec;
use cryptvault::identity::{Identity, RecipientKey};
use cryptvault::kdf::KdfParams;
use cryptvault::keyslot::{NUM_SLOTS, RecipientEntry};
use cryptvault::volume::{self, CreateOptions, OpenOptionsV, OpenedBy, Volume};
use zeroize::{Zeroize, Zeroizing};

use crate::creds::{CredsInput, UnlockInput, file_row};
use crate::jobs::{Job, Outcome};
use crate::session::{OpenRequest, Session};

const CIPHERS: &[&str] = &[
    "AES-Twofish-Serpent",
    "Serpent-Twofish-AES",
    "Twofish-Serpent",
    "Serpent-AES",
    "AES-Twofish",
    "AES",
    "Serpent",
    "Twofish",
];

const UNITS: &[(&str, u64)] = &[("MiB", 1 << 20), ("GiB", 1 << 30)];

pub struct App {
    sessions: Vec<Session>,
    active: Option<usize>,
    next_id: usize,
    job: Option<Job>,
    dialog: Option<Dialog>,
    status: Option<(String, bool)>,
}

enum Dialog {
    Open(Box<OpenDialog>),
    Create(Box<CreateDialog>),
    Passwd(Box<PasswdDialog>),
    Restore(Box<RestoreDialog>),
    Recipients(Box<RecipientsDialog>),
    NewIdentity(Box<NewIdentityDialog>),
    RecoveryCode(Box<RecoveryCodeDialog>),
    RecoverIdentity(Box<RecoverIdentityDialog>),
    NewFolder(String),
    Rename {
        from: String,
        to: String,
    },
    ConfirmDelete(Vec<String>),
    ConfirmClose(usize),
    Message {
        title: String,
        text: String,
        error: bool,
    },
    About,
}

struct OpenDialog {
    path: String,
    unlock: UnlockInput,
    read_only: bool,
    use_backup: bool,
    protect: bool,
    hidden_creds: CredsInput,
}

impl OpenDialog {
    fn new(path: String) -> Self {
        Self {
            path,
            unlock: UnlockInput::new("open"),
            read_only: false,
            use_backup: false,
            protect: false,
            hidden_creds: CredsInput::new("open-hidden"),
        }
    }
}

struct CreateDialog {
    path: String,
    size: String,
    unit: usize,
    cipher: usize,
    label: String,
    outer: CredsInput,
    with_hidden: bool,
    hidden_size: String,
    hidden_unit: usize,
    hidden: CredsInput,
}

struct PasswdDialog {
    path: String,
    current: UnlockInput,
    new: CredsInput,
}

struct RestoreDialog {
    path: String,
    unlock: UnlockInput,
}

struct RecipientsDialog {
    session: usize,
    list: Vec<RecipientEntry>,
    you: Option<usize>,
    read_only: bool,
    key_path: String,
    label: String,
    /// Impressão digital (ou erro) da chave escolhida, recalculada quando o caminho muda.
    preview: Option<Result<String, String>>,
    preview_for: String,
    confirm_remove: Option<usize>,
    notice: Option<String>,
}

struct NewIdentityDialog {
    path: String,
    label: String,
    pass: CredsInput,
}

struct RecoveryCodeDialog {
    path: String,
    pass: CredsInput,
}

struct RecoverIdentityDialog {
    code: Zeroizing<String>,
    path: String,
    label: String,
    pass: CredsInput,
}

/// Ações coletadas durante o desenho e executadas depois (evita conflitos de empréstimo).
enum Action {
    Show(Dialog),
    StartOpen,
    StartCreate,
    StartPasswd,
    StartRestore,
    ShowRecipients,
    AddRecipient,
    RemoveRecipient(usize),
    StartNewIdentity,
    StartRecoveryCode,
    StartRecoverIdentity,
    GenKeyfile,
    CloseDialog,
    Select(usize),
    AskClose(usize),
    Close(usize),
    CloseAll,
    Enter(String),
    GoTo(String),
    Up,
    AddFiles(Vec<PathBuf>),
    PickAndAdd { folder: bool },
    Extract,
    NewFolder(String),
    Rename { from: String, to: String },
    Delete(Vec<String>),
    Refresh,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.global_style_mut(|s| {
            s.spacing.item_spacing = egui::vec2(8.0, 6.0);
            s.spacing.button_padding = egui::vec2(8.0, 4.0);
        });
        Self {
            sessions: Vec::new(),
            active: None,
            next_id: 1,
            job: None,
            dialog: None,
            status: None,
        }
    }

    fn active(&self) -> Option<&Session> {
        self.active
            .and_then(|id| self.sessions.iter().find(|s| s.id == id))
    }

    fn active_mut(&mut self) -> Option<&mut Session> {
        self.active
            .and_then(|id| self.sessions.iter_mut().find(|s| s.id == id))
    }

    fn error(&mut self, title: &str, text: impl Into<String>) {
        self.dialog = Some(Dialog::Message {
            title: title.into(),
            text: text.into(),
            error: true,
        });
    }

    // ------------------------------------------------------------------ tarefas

    fn poll_job(&mut self, ctx: &egui::Context) {
        let Some(job) = &self.job else { return };
        let Some(result) = job.poll() else {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
            return;
        };
        let title = job.title.clone();
        self.job = None;
        match result {
            Err(e) => {
                // Mesmo após erro, a listagem pode ter mudado (operação parcial).
                if let Some(s) = self.active_mut() {
                    let _ = s.refresh();
                }
                self.error(&title, e);
            }
            Ok(Outcome::Opened(s)) => {
                let id = s.id;
                let warn_backup = s.used_backup;
                self.sessions.push(*s);
                self.active = Some(id);
                self.status = Some(("Volume aberto.".into(), false));
                if warn_backup {
                    self.dialog = Some(Dialog::Message {
                        title: "Cabeçalho de backup".into(),
                        text: "O volume foi aberto pela cópia de segurança do cabeçalho. Se o cabeçalho \
                               principal estiver danificado, use Ferramentas → Restaurar cabeçalho."
                            .into(),
                        error: false,
                    });
                }
            }
            Ok(Outcome::Created { path, hidden }) => {
                self.status = Some(("Volume criado.".into(), false));
                let mut text = format!("Volume criado em\n{}", path.display());
                if hidden {
                    text.push_str(
                        "\n\nImportante: ao gravar no volume EXTERNO, marque \"Proteger volume oculto\" \
                         ao abri-lo. Sem isso, os dados do volume oculto podem ser sobrescritos.",
                    );
                }
                self.dialog = Some(Dialog::Message {
                    title: "Pronto".into(),
                    text,
                    error: false,
                });
            }
            Ok(Outcome::FsChanged { session, message }) => {
                if let Some(s) = self.sessions.iter_mut().find(|s| s.id == session)
                    && let Err(e) = s.refresh()
                {
                    self.error("Erro ao atualizar", format!("{e:#}"));
                }
                self.status = Some((message, false));
            }
            Ok(Outcome::Message(m)) => {
                self.dialog = Some(Dialog::Message {
                    title: title.clone(),
                    text: m,
                    error: false,
                });
            }
        }
    }

    fn run_action(&mut self, ctx: &egui::Context, action: Action) {
        match action {
            Action::CloseDialog => {
                self.dialog = None;
            }
            Action::Show(d) => self.dialog = Some(d),
            Action::Select(id) => self.active = Some(id),
            Action::AskClose(id) => self.dialog = Some(Dialog::ConfirmClose(id)),
            Action::Close(id) => {
                self.dialog = None;
                if let Some(pos) = self.sessions.iter().position(|s| s.id == id) {
                    let s = self.sessions.remove(pos);
                    let name = s.name();
                    match s.close() {
                        Ok(()) => self.status = Some((format!("{name} fechado."), false)),
                        Err(e) => self.error("Erro ao fechar", format!("{e:#}")),
                    }
                }
                if self.active == Some(id) {
                    self.active = self.sessions.last().map(|s| s.id);
                }
            }
            Action::CloseAll => {
                let ids: Vec<_> = self.sessions.iter().map(|s| s.id).collect();
                for id in ids {
                    self.run_action(ctx, Action::Close(id));
                }
            }
            Action::StartOpen => self.start_open(ctx),
            Action::StartCreate => self.start_create(ctx),
            Action::StartPasswd => self.start_passwd(ctx),
            Action::StartRestore => self.start_restore(ctx),
            Action::ShowRecipients => self.show_recipients(),
            Action::AddRecipient => self.add_recipient(),
            Action::RemoveRecipient(i) => self.remove_recipient(i),
            Action::StartNewIdentity => self.start_new_identity(ctx),
            Action::StartRecoveryCode => self.start_recovery_code(ctx),
            Action::StartRecoverIdentity => self.start_recover_identity(ctx),
            Action::GenKeyfile => self.gen_keyfile(),
            Action::Enter(d) => self.nav(|s| s.enter(&d)),
            Action::GoTo(p) => self.nav(|s| s.go_to(&p)),
            Action::Up => self.nav(|s| s.up()),
            Action::Refresh => self.nav(|s| s.refresh()),
            Action::PickAndAdd { folder } => {
                let picked = if folder {
                    rfd::FileDialog::new()
                        .set_title("Adicionar pasta ao volume")
                        .pick_folders()
                } else {
                    rfd::FileDialog::new()
                        .set_title("Adicionar arquivos ao volume")
                        .pick_files()
                };
                if let Some(p) = picked {
                    self.run_action(ctx, Action::AddFiles(p));
                }
            }
            Action::AddFiles(files) => {
                let Some(s) = self.active() else { return };
                if s.read_only {
                    self.error(
                        "Somente leitura",
                        "Este volume foi aberto somente para leitura.",
                    );
                    return;
                }
                let (h, id) = (s.handle(), s.id);
                self.job = Some(Job::spawn(ctx, "Adicionando ao volume", move |_| {
                    let (n, bytes) = h.put_all(files)?;
                    Ok(Outcome::FsChanged {
                        session: id,
                        message: format!("{n} item(ns) adicionado(s), {}.", human(bytes)),
                    })
                }));
            }
            Action::Extract => {
                let Some(s) = self.active() else { return };
                let names = s.selected.clone();
                if names.is_empty() {
                    return;
                }
                let Some(dest) = rfd::FileDialog::new()
                    .set_title("Extrair para…")
                    .pick_folder()
                else {
                    return;
                };
                let (h, id) = (s.handle(), s.id);
                self.job = Some(Job::spawn(ctx, "Extraindo do volume", move |_| {
                    let (n, bytes) = h.get_all(names, &dest)?;
                    Ok(Outcome::FsChanged {
                        session: id,
                        message: format!(
                            "{n} item(ns) extraído(s) para {} ({}).",
                            dest.display(),
                            human(bytes)
                        ),
                    })
                }));
            }
            Action::NewFolder(name) => {
                self.dialog = None;
                let Some(s) = self.active() else { return };
                let (h, id) = (s.handle(), s.id);
                self.job = Some(Job::spawn(ctx, "Criando pasta", move |_| {
                    h.mkdir(name.clone())?;
                    Ok(Outcome::FsChanged {
                        session: id,
                        message: format!("Pasta \"{name}\" criada."),
                    })
                }));
            }
            Action::Rename { from, to } => {
                self.dialog = None;
                let Some(s) = self.active() else { return };
                let (h, id) = (s.handle(), s.id);
                self.job = Some(Job::spawn(ctx, "Renomeando", move |_| {
                    h.rename(from.clone(), to.clone())?;
                    Ok(Outcome::FsChanged {
                        session: id,
                        message: format!("\"{from}\" renomeado para \"{to}\"."),
                    })
                }));
            }
            Action::Delete(names) => {
                self.dialog = None;
                let Some(s) = self.active() else { return };
                let (h, id) = (s.handle(), s.id);
                self.job = Some(Job::spawn(ctx, "Excluindo", move |_| {
                    let n = h.remove_all(names)?;
                    Ok(Outcome::FsChanged {
                        session: id,
                        message: format!("{n} item(ns) excluído(s)."),
                    })
                }));
            }
        }
    }

    fn nav(&mut self, f: impl FnOnce(&mut Session) -> anyhow::Result<()>) {
        if let Some(s) = self.active_mut()
            && let Err(e) = f(s)
        {
            self.error("Erro", format!("{e:#}"));
        }
    }

    fn start_open(&mut self, ctx: &egui::Context) {
        let Some(Dialog::Open(d)) = &mut self.dialog else {
            return;
        };
        let path = PathBuf::from(d.path.trim());
        if self.sessions.iter().any(|s| s.path == path) {
            self.error(
                "Já aberto",
                "Este volume já está aberto. Feche-o antes de abrir de novo.",
            );
            return;
        }
        let unlock = match d.unlock.build() {
            Ok(c) => c,
            Err(e) => return self.error("Senha", format!("{e:#}")),
        };
        let protect = if d.protect {
            match d.hidden_creds.build() {
                Ok(c) => Some(c),
                Err(e) => return self.error("Senha do volume oculto", format!("{e:#}")),
            }
        } else {
            None
        };
        let req = OpenRequest {
            path,
            unlock,
            read_only: d.read_only,
            use_backup: d.use_backup,
            protect_hidden: protect,
        };
        d.unlock.clear(ctx);
        d.hidden_creds.clear(ctx);
        self.dialog = None;
        let id = self.next_id;
        self.next_id += 1;
        self.job = Some(Job::spawn(ctx, "Abrindo volume", move |_| {
            Ok(Outcome::Opened(Box::new(Session::open(id, req)?)))
        }));
    }

    fn start_create(&mut self, ctx: &egui::Context) {
        let Some(Dialog::Create(d)) = &mut self.dialog else {
            return;
        };
        let parse = |v: &str, unit: usize| -> Option<u64> {
            let n: f64 = v.trim().replace(',', ".").parse().ok()?;
            (n > 0.0).then(|| (n * UNITS[unit].1 as f64) as u64)
        };
        let Some(size) = parse(&d.size, d.unit) else {
            return self.error("Tamanho", "Tamanho do volume inválido.");
        };
        let hidden_size = if d.with_hidden {
            match parse(&d.hidden_size, d.hidden_unit) {
                Some(s) => Some(s),
                None => return self.error("Tamanho", "Tamanho do volume oculto inválido."),
            }
        } else {
            None
        };
        let path = PathBuf::from(d.path.trim());
        if path.as_os_str().is_empty() {
            return self.error("Arquivo", "Escolha onde salvar o volume.");
        }
        if path.exists() {
            return self.error(
                "Arquivo",
                "Já existe um arquivo com esse nome. Escolha outro.",
            );
        }
        let cipher = CipherSpec::parse(CIPHERS[d.cipher]).expect("lista fixa");
        let outer = match d.outer.build() {
            Ok(c) => c,
            Err(e) => return self.error("Senha", format!("{e:#}")),
        };
        let hidden = match hidden_size {
            None => None,
            Some(hs) => match d.hidden.build() {
                Ok(c) => Some((hs, c)),
                Err(e) => return self.error("Senha do volume oculto", format!("{e:#}")),
            },
        };
        let label = d.label.clone();
        d.outer.clear(ctx);
        d.hidden.clear(ctx);
        self.dialog = None;
        let has_hidden = hidden.is_some();
        self.job = Some(Job::spawn(ctx, "Criando volume", move |p| {
            volume::create(
                &path,
                &CreateOptions {
                    size,
                    cipher,
                    outer: &outer,
                    hidden: hidden.as_ref().map(|(s, c)| (*s, c)),
                    kdf: KdfParams::V1,
                    label: &label,
                },
                |done, total| p.set(done, total),
            )?;
            Ok(Outcome::Created {
                path,
                hidden: has_hidden,
            })
        }));
    }

    fn start_passwd(&mut self, ctx: &egui::Context) {
        let Some(Dialog::Passwd(d)) = &mut self.dialog else {
            return;
        };
        let path = PathBuf::from(d.path.trim());
        let (cur, new) = match (d.current.build(), d.new.build()) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => return self.error("Senha", format!("{e:#}")),
        };
        d.current.clear(ctx);
        d.new.clear(ctx);
        self.dialog = None;
        self.job = Some(Job::spawn(ctx, "Trocando senha", move |_| {
            let mut v = cur.with(|unlock| {
                Ok(Volume::open(
                    &path,
                    &OpenOptionsV {
                        unlock,
                        kdf: KdfParams::V1,
                        read_only: false,
                        use_backup: false,
                        protect_hidden: None,
                    },
                )?)
            })?;
            v.change_credentials(&new, KdfParams::V1)?;
            let which = if v.header.is_hidden() {
                "do volume oculto"
            } else {
                "do volume"
            };
            Ok(Outcome::Message(format!(
                "Senha/keyfiles {which} alterados. Os dados não foram recriptografados."
            )))
        }));
    }

    fn start_restore(&mut self, ctx: &egui::Context) {
        let Some(Dialog::Restore(d)) = &mut self.dialog else {
            return;
        };
        let path = PathBuf::from(d.path.trim());
        let unlock = match d.unlock.build() {
            Ok(c) => c,
            Err(e) => return self.error("Senha", format!("{e:#}")),
        };
        d.unlock.clear(ctx);
        self.dialog = None;
        self.job = Some(Job::spawn(ctx, "Restaurando cabeçalho", move |_| {
            let mut v = unlock.with(|unlock| {
                Ok(Volume::open(
                    &path,
                    &OpenOptionsV {
                        unlock,
                        kdf: KdfParams::V1,
                        read_only: false,
                        use_backup: true,
                        protect_hidden: None,
                    },
                )?)
            })?;
            v.restore_primary_header()?;
            Ok(Outcome::Message(
                "Cabeçalho principal restaurado a partir da cópia de segurança.".into(),
            ))
        }));
    }

    // ------------------------------------------------------------- destinatários

    fn show_recipients(&mut self) {
        let Some(s) = self.active_mut() else { return };
        let (session, read_only) = (s.id, s.read_only);
        let you = match s.opened_by {
            OpenedBy::Recipient(i) => Some(i),
            OpenedBy::Password => None,
        };
        match s.recipients() {
            Ok(list) => {
                self.dialog = Some(Dialog::Recipients(Box::new(RecipientsDialog {
                    session,
                    list,
                    you,
                    read_only,
                    key_path: String::new(),
                    label: String::new(),
                    preview: None,
                    preview_for: String::new(),
                    confirm_remove: None,
                    notice: None,
                })))
            }
            Err(e) => self.error("Destinatários", format!("{e:#}")),
        }
    }

    fn add_recipient(&mut self) {
        let Some(Dialog::Recipients(d)) = &mut self.dialog else {
            return;
        };
        let session = d.session;
        let path = PathBuf::from(d.key_path.trim());
        let label = if d.label.trim().is_empty() {
            path.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            d.label.trim().to_string()
        };
        let first = d.list.is_empty();
        let Some(s) = self.sessions.iter_mut().find(|s| s.id == session) else {
            return;
        };
        let res = RecipientKey::load(&path)
            .map_err(anyhow::Error::from)
            .and_then(|rk| s.add_recipient(&rk, &label))
            .and_then(|e| Ok((e, s.recipients()?)));
        match res {
            Ok((e, list)) => {
                let Some(Dialog::Recipients(d)) = &mut self.dialog else {
                    return;
                };
                d.list = list;
                d.key_path.clear();
                d.label.clear();
                let mut n = format!(
                    "\"{}\" adicionado na vaga {}. Confira a impressão digital {} com a pessoa por outro \
                     canal (pessoalmente, por telefone): é assim que se garante que a chave não foi trocada no caminho.",
                    e.label, e.index, e.fingerprint
                );
                if first {
                    n.push_str(
                        "\n\nCom destinatários, quem inspecionar o arquivo consegue reconhecer que ele é um volume \
                         CryptVault. Um volume oculto, se existir, continua indetectável.",
                    );
                }
                d.notice = Some(n);
                self.status = Some((format!("Destinatário \"{}\" adicionado.", e.label), false));
            }
            Err(e) => {
                let Some(Dialog::Recipients(d)) = &mut self.dialog else {
                    return;
                };
                d.notice = Some(format!("Erro: {e:#}"));
            }
        }
    }

    fn remove_recipient(&mut self, index: usize) {
        let Some(Dialog::Recipients(d)) = &mut self.dialog else {
            return;
        };
        let session = d.session;
        let Some(s) = self.sessions.iter_mut().find(|s| s.id == session) else {
            return;
        };
        let res = s
            .remove_recipient(index)
            .and_then(|e| Ok((e, s.recipients()?)));
        let Some(Dialog::Recipients(d)) = &mut self.dialog else {
            return;
        };
        d.confirm_remove = None;
        match res {
            Ok((e, list)) => {
                d.list = list;
                d.notice = Some(format!("\"{}\" removido (vaga {}).", e.label, e.index));
                self.status = Some((format!("Destinatário \"{}\" removido.", e.label), false));
            }
            Err(e) => d.notice = Some(format!("Erro: {e:#}")),
        }
    }

    // --------------------------------------------------------------- identidades

    fn start_new_identity(&mut self, ctx: &egui::Context) {
        let Some(Dialog::NewIdentity(d)) = &mut self.dialog else {
            return;
        };
        let path = PathBuf::from(d.path.trim());
        let label = d.label.trim().to_string();
        let pass = match d.pass.build() {
            Ok(c) => c,
            Err(e) => return self.error("Frase-senha", format!("{e:#}")),
        };
        d.pass.clear(ctx);
        self.dialog = None;
        self.job = Some(Job::spawn(ctx, "Criando identidade", move |_| {
            let id = Identity::generate(&label)?;
            let pub_path = path.with_extension("cvpub");
            check_free(&[&path, &pub_path])?;
            id.save(&path, &pass, KdfParams::V1)?;
            let fp = write_public_key(&id, &pub_path)?;
            Ok(Outcome::Message(format!(
                "Identidade (secreta):\n{}\n\nChave pública (compartilhe à vontade):\n{}\n\nImpressão digital: {fp}\n\n\
                 Dica: em Ferramentas → Código de recuperação, gere um código para imprimir e guardar.",
                path.display(),
                pub_path.display()
            )))
        }));
    }

    fn start_recovery_code(&mut self, ctx: &egui::Context) {
        let Some(Dialog::RecoveryCode(d)) = &mut self.dialog else {
            return;
        };
        let path = PathBuf::from(d.path.trim());
        let pass = match d.pass.build() {
            Ok(c) => c,
            Err(e) => return self.error("Frase-senha", format!("{e:#}")),
        };
        d.pass.clear(ctx);
        self.dialog = None;
        self.job = Some(Job::spawn(ctx, "Abrindo identidade", move |_| {
            let id = Identity::load(&path, &pass, KdfParams::V1)?;
            Ok(Outcome::Message(format!(
                "Código de recuperação de {}:\n\n{}\n\nQuem tiver este código tem a identidade: guarde-o como \
                 guardaria a senha (impresso, num lugar seguro). Para usá-lo: Ferramentas → Recuperar identidade.",
                path.display(),
                *id.recovery_code()
            )))
        }));
    }

    fn start_recover_identity(&mut self, ctx: &egui::Context) {
        let Some(Dialog::RecoverIdentity(d)) = &mut self.dialog else {
            return;
        };
        let id = match Identity::from_recovery_code(&d.code, d.label.trim()) {
            Ok(id) => id,
            Err(e) => return self.error("Código de recuperação", format!("{e:#}")),
        };
        let path = PathBuf::from(d.path.trim());
        let pass = match d.pass.build() {
            Ok(c) => c,
            Err(e) => return self.error("Frase-senha", format!("{e:#}")),
        };
        d.code.zeroize();
        d.pass.clear(ctx);
        self.dialog = None;
        self.job = Some(Job::spawn(ctx, "Recriando identidade", move |_| {
            let pub_path = path.with_extension("cvpub");
            check_free(&[&path])?;
            id.save(&path, &pass, KdfParams::V1)?;
            let fp = if pub_path.exists() {
                id.public_key().fingerprint().to_string()
            } else {
                write_public_key(&id, &pub_path)?
            };
            Ok(Outcome::Message(format!(
                "Identidade recriada em\n{}\n\nImpressão digital: {fp}",
                path.display()
            )))
        }));
    }

    fn gen_keyfile(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Salvar keyfile")
            .set_file_name("chave.key")
            .save_file()
        else {
            return;
        };
        let mut buf = zeroize::Zeroizing::new(vec![0u8; 64]);
        let r = cryptvault::error::random_bytes(&mut buf)
            .map_err(anyhow::Error::from)
            .and_then(|_| std::fs::write(&path, &*buf).map_err(Into::into));
        match r {
            Ok(()) => {
                self.dialog = Some(Dialog::Message {
                    title: "Keyfile gerado".into(),
                    text: format!(
                        "{}\n\nGuarde-o com segurança e faça uma cópia: sem ele, o volume não abre.",
                        path.display()
                    ),
                    error: false,
                })
            }
            Err(e) => self.error("Erro", format!("{e:#}")),
        }
    }

    // ------------------------------------------------------------------ interface

    fn menu(&mut self, ui: &mut egui::Ui, acts: &mut Vec<Action>) {
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("Volumes", |ui| {
                if ui.button("Criar novo volume…").clicked() {
                    self.dialog = Some(new_create_dialog());
                }
                if ui.button("Abrir volume…").clicked() {
                    self.dialog = Some(Dialog::Open(Box::new(OpenDialog::new(String::new()))));
                }
                ui.separator();
                if ui
                    .add_enabled(!self.sessions.is_empty(), egui::Button::new("Fechar todos"))
                    .clicked()
                {
                    acts.push(Action::CloseAll);
                }
            });
            ui.menu_button("Ferramentas", |ui| {
                let cur = self
                    .active()
                    .map(|s| s.path.display().to_string())
                    .unwrap_or_default();
                if ui.button("Trocar senha/keyfiles…").clicked() {
                    self.dialog = Some(Dialog::Passwd(Box::new(PasswdDialog {
                        path: cur.clone(),
                        current: UnlockInput::new("passwd-cur"),
                        new: CredsInput::new("passwd-new"),
                    })));
                }
                if ui.button("Restaurar cabeçalho…").clicked() {
                    self.dialog = Some(Dialog::Restore(Box::new(RestoreDialog {
                        path: cur,
                        unlock: UnlockInput::new("restore"),
                    })));
                }
                let can_rcp = self.active().is_some_and(Session::can_have_recipients);
                if ui
                    .add_enabled(can_rcp, egui::Button::new("Destinatários do volume…"))
                    .on_disabled_hover_text(
                        "Abra um volume externo (não oculto) para gerenciar os destinatários.",
                    )
                    .clicked()
                {
                    acts.push(Action::ShowRecipients);
                }
                ui.separator();
                if ui.button("Criar identidade…").clicked() {
                    self.dialog = Some(Dialog::NewIdentity(Box::new(NewIdentityDialog {
                        path: String::new(),
                        label: String::new(),
                        pass: CredsInput::passphrase("newid"),
                    })));
                }
                if ui.button("Código de recuperação de identidade…").clicked() {
                    self.dialog = Some(Dialog::RecoveryCode(Box::new(RecoveryCodeDialog {
                        path: String::new(),
                        pass: CredsInput::passphrase("reccode"),
                    })));
                }
                if ui.button("Recuperar identidade…").clicked() {
                    self.dialog = Some(Dialog::RecoverIdentity(Box::new(RecoverIdentityDialog {
                        code: Zeroizing::new(String::new()),
                        path: String::new(),
                        label: String::new(),
                        pass: CredsInput::passphrase("recover"),
                    })));
                }
                ui.separator();
                if ui.button("Gerar keyfile…").clicked() {
                    acts.push(Action::GenKeyfile);
                }
            });
            ui.menu_button("Ajuda", |ui| {
                if ui.button("Sobre o CryptVault").clicked() {
                    self.dialog = Some(Dialog::About);
                }
            });
        });
    }

    fn sidebar(&mut self, ui: &mut egui::Ui, acts: &mut Vec<Action>) {
        ui.add_space(6.0);
        ui.heading("Volumes abertos");
        ui.add_space(4.0);
        if self.sessions.is_empty() {
            ui.weak("Nenhum volume aberto.");
        }
        egui::ScrollArea::vertical()
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for s in &self.sessions {
                    let selected = self.active == Some(s.id);
                    let mut text = format!("🔓 {}", s.name());
                    if s.hidden {
                        text.push_str("  [oculto]");
                    }
                    let r = ui.add(
                        egui::Button::selectable(selected, text)
                            .min_size(egui::vec2(ui.available_width(), 0.0)),
                    );
                    if r.clicked() {
                        acts.push(Action::Select(s.id));
                    }
                    r.on_hover_text(s.path.display().to_string());
                }
            });
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.add_space(6.0);
            if ui
                .add_sized(
                    [ui.available_width(), 28.0],
                    egui::Button::new("➕  Criar volume…"),
                )
                .clicked()
            {
                self.dialog = Some(new_create_dialog());
            }
            if ui
                .add_sized(
                    [ui.available_width(), 28.0],
                    egui::Button::new("📂  Abrir volume…"),
                )
                .clicked()
            {
                self.dialog = Some(Dialog::Open(Box::new(OpenDialog::new(String::new()))));
            }
        });
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() * 0.25);
            ui.heading(RichText::new("🔒 CryptVault").size(30.0));
            ui.add_space(4.0);
            ui.label("Volumes criptografados com cascata AES-Twofish-Serpent, volumes ocultos e keyfiles.");
            ui.add_space(18.0);
            if ui.add_sized([220.0, 34.0], egui::Button::new("➕  Criar volume…")).clicked() {
                self.dialog = Some(new_create_dialog());
            }
            if ui.add_sized([220.0, 34.0], egui::Button::new("📂  Abrir volume…")).clicked() {
                self.dialog = Some(Dialog::Open(Box::new(OpenDialog::new(String::new()))));
            }
            ui.add_space(12.0);
            ui.weak("Dica: arraste um arquivo de volume para esta janela para abri-lo.");
        });
    }

    fn browser(&mut self, ui: &mut egui::Ui, acts: &mut Vec<Action>) {
        let Some(s) = self.active() else { return };
        let ro = s.read_only;
        let tripped = s.protection_tripped();

        // Cabeçalho com informações do volume
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.heading(s.name());
            if s.hidden {
                let _ = badge(ui, "OCULTO", Color32::from_rgb(140, 90, 200));
            }
            if ro {
                let _ = badge(ui, "SOMENTE LEITURA", Color32::from_rgb(120, 120, 120));
            }
            if s.protected {
                let _ = badge(ui, "OCULTO PROTEGIDO", Color32::from_rgb(40, 140, 90));
            }
            if let OpenedBy::Recipient(i) = s.opened_by {
                badge(ui, "IDENTIDADE", Color32::from_rgb(40, 110, 170))
                    .on_hover_text(format!("Aberto por identidade (vaga {i})"));
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .button("⏏  Fechar volume")
                    .on_hover_text("Grava tudo, desmonta e apaga as chaves da memória")
                    .clicked()
                {
                    acts.push(Action::AskClose(s.id));
                }
                if s.can_have_recipients()
                    && ui
                        .button("👥  Destinatários")
                        .on_hover_text(
                            "Pessoas (identidades) que podem abrir este volume sem a senha",
                        )
                        .clicked()
                {
                    acts.push(Action::ShowRecipients);
                }
            });
        });
        ui.weak(format!(
            "{} (XTS)  ·  {} livres de {}  ·  {} \"{}\"  ·  {}",
            s.cipher,
            human(s.free),
            human(s.size),
            s.fat,
            s.label,
            s.path.display()
        ));
        if tripped {
            ui.colored_label(
                ui.visuals().error_fg_color,
                "⚠ A proteção do volume oculto bloqueou uma escrita. O volume externo está somente leitura até ser fechado.",
            );
        }
        ui.separator();

        // Barra de ferramentas
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!s.cwd.is_empty(), egui::Button::new("⬆"))
                .on_hover_text("Pasta acima")
                .clicked()
            {
                acts.push(Action::Up);
            }
            // Trilha de navegação
            if ui.link("/").clicked() {
                acts.push(Action::GoTo(String::new()));
            }
            let mut acc = String::new();
            for part in s.cwd.split('/').filter(|p| !p.is_empty()) {
                if !acc.is_empty() {
                    acc.push('/');
                }
                acc.push_str(part);
                ui.label("›");
                if ui.link(part).clicked() {
                    acts.push(Action::GoTo(acc.clone()));
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("⟳").on_hover_text("Atualizar").clicked() {
                    acts.push(Action::Refresh);
                }
            });
        });
        ui.horizontal(|ui| {
            let can_write = !ro && !tripped;
            if ui
                .add_enabled(can_write, egui::Button::new("➕ Arquivos…"))
                .clicked()
            {
                acts.push(Action::PickAndAdd { folder: false });
            }
            if ui
                .add_enabled(can_write, egui::Button::new("➕ Pasta…"))
                .clicked()
            {
                acts.push(Action::PickAndAdd { folder: true });
            }
            if ui
                .add_enabled(can_write, egui::Button::new("📁 Nova pasta"))
                .clicked()
            {
                acts.push(Action::Show(Dialog::NewFolder(String::new())));
            }
            let sel = s.selected.len();
            if ui
                .add_enabled(sel > 0, egui::Button::new("📤 Extrair…"))
                .clicked()
            {
                acts.push(Action::Extract);
            }
            if ui
                .add_enabled(can_write && sel == 1, egui::Button::new("✏ Renomear"))
                .clicked()
            {
                let n = s.selected[0].clone();
                acts.push(Action::Show(Dialog::Rename {
                    from: n.clone(),
                    to: n,
                }));
            }
            if ui
                .add_enabled(can_write && sel > 0, egui::Button::new("🗑 Excluir"))
                .clicked()
            {
                acts.push(Action::Show(Dialog::ConfirmDelete(s.selected.clone())));
            }
        });
        ui.separator();

        // Lista de arquivos
        let s = self.active_mut().unwrap();
        let modifiers = ui.input(|i| i.modifiers);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if s.entries.is_empty() {
                    ui.add_space(20.0);
                    ui.vertical_centered(|ui| {
                        ui.weak("Pasta vazia. Arraste arquivos para cá para adicioná-los.")
                    });
                    return;
                }
                egui::Grid::new("files")
                    .num_columns(3)
                    .striped(true)
                    .spacing([24.0, 4.0])
                    .show(ui, |ui| {
                        ui.strong("Nome");
                        ui.strong("Tamanho");
                        ui.strong("Modificado");
                        ui.end_row();
                        for e in &s.entries {
                            let selected = s.selected.contains(&e.name);
                            let icon = if e.is_dir { "📁" } else { "📄" };
                            let r = ui.selectable_label(selected, format!("{icon} {}", e.name));
                            if r.double_clicked() && e.is_dir {
                                acts.push(Action::Enter(e.name.clone()));
                            } else if r.clicked() {
                                if modifiers.command || modifiers.ctrl {
                                    if selected {
                                        s.selected.retain(|n| n != &e.name);
                                    } else {
                                        s.selected.push(e.name.clone());
                                    }
                                } else {
                                    s.selected = vec![e.name.clone()];
                                }
                            }
                            ui.label(if e.is_dir {
                                "—".to_string()
                            } else {
                                human(e.size)
                            });
                            ui.label(&e.modified);
                            ui.end_row();
                        }
                    });
            });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if let Some(job) = &self.job {
                ui.spinner();
                ui.label(&job.title);
            } else if let Some((m, err)) = &self.status {
                if *err {
                    ui.colored_label(ui.visuals().error_fg_color, m);
                } else {
                    ui.label(m);
                }
            } else {
                ui.weak("Pronto.");
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.weak(format!("Argon2id {} MiB", KdfParams::V1.memory_kib / 1024));
            });
        });
    }

    fn dialogs(&mut self, ctx: &egui::Context, acts: &mut Vec<Action>) {
        let Some(dialog) = &mut self.dialog else {
            return;
        };
        let mut close = false;
        match dialog {
            Dialog::Open(d) => {
                window(ctx, "Abrir volume", &mut close, |ui, close| {
                    path_row(ui, &mut d.path, false);
                    ui.add_space(6.0);
                    d.unlock.ui(ui);
                    ui.add_space(6.0);
                    ui.collapsing("Opções", |ui| {
                        ui.checkbox(&mut d.read_only, "Abrir somente leitura");
                        ui.checkbox(&mut d.use_backup, "Usar cópia de segurança do cabeçalho");
                        ui.checkbox(&mut d.protect, "Proteger volume oculto contra sobrescrita")
                            .on_hover_text("Ao abrir o volume EXTERNO para escrita, informe a senha do volume oculto para impedir que ele seja sobrescrito.");
                        if d.protect {
                            ui.indent("hp", |ui| {
                                ui.label("Credenciais do volume OCULTO:");
                                d.hidden_creds.ui(ui, false);
                            });
                        }
                    });
                    ui.add_space(8.0);
                    let ok = !d.path.trim().is_empty() && d.unlock.problem().is_none();
                    let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                    buttons(ui, close, |ui| {
                        if ui.add_enabled(ok, egui::Button::new("Abrir")).clicked() || (ok && enter)
                        {
                            acts.push(Action::StartOpen);
                        }
                    });
                });
            }
            Dialog::Create(d) => {
                window(ctx, "Criar volume", &mut close, |ui, close| {
                    path_row(ui, &mut d.path, true);
                    egui::Grid::new("create-grid")
                        .num_columns(2)
                        .spacing([8.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Tamanho:");
                            size_row(ui, "size", &mut d.size, &mut d.unit);
                            ui.end_row();
                            ui.label("Cifra:");
                            egui::ComboBox::from_id_salt("cipher")
                                .selected_text(CIPHERS[d.cipher])
                                .show_ui(ui, |ui| {
                                    for (i, c) in CIPHERS.iter().enumerate() {
                                        ui.selectable_value(&mut d.cipher, i, *c);
                                    }
                                });
                            ui.end_row();
                            ui.label("Rótulo:");
                            ui.add(
                                egui::TextEdit::singleline(&mut d.label)
                                    .char_limit(11)
                                    .desired_width(140.0),
                            );
                            ui.end_row();
                        });
                    ui.add_space(6.0);
                    ui.strong(if d.with_hidden {
                        "Volume externo"
                    } else {
                        "Credenciais"
                    });
                    d.outer.ui(ui, true);
                    ui.add_space(6.0);
                    ui.checkbox(&mut d.with_hidden, "Criar também um volume OCULTO dentro deste")
                        .on_hover_text("Negação plausível: a senha do externo abre um volume com dados 'isca'; a do oculto abre o volume secreto. Sem a senha, não há como provar que o oculto existe.");
                    if d.with_hidden {
                        ui.indent("hidden", |ui| {
                            ui.horizontal(|ui| {
                                ui.label("Tamanho do oculto:");
                                size_row(ui, "hsize", &mut d.hidden_size, &mut d.hidden_unit);
                            });
                            d.hidden.ui(ui, true);
                            if d.hidden.same_as(&d.outer) && d.hidden.problem(true).is_none() {
                                ui.colored_label(ui.visuals().error_fg_color, "O volume oculto precisa de senha/keyfiles diferentes do externo.");
                            }
                        });
                    }
                    ui.add_space(4.0);
                    ui.weak("O arquivo inteiro é preenchido com dados aleatórios; volumes grandes levam alguns instantes.");
                    let ok = !d.path.trim().is_empty()
                        && d.outer.problem(true).is_none()
                        && (!d.with_hidden
                            || (d.hidden.problem(true).is_none() && !d.hidden.same_as(&d.outer)));
                    buttons(ui, close, |ui| {
                        if ui.add_enabled(ok, egui::Button::new("Criar")).clicked() {
                            acts.push(Action::StartCreate);
                        }
                    });
                });
            }
            Dialog::Passwd(d) => {
                window(ctx, "Trocar senha/keyfiles", &mut close, |ui, close| {
                    path_row(ui, &mut d.path, false);
                    ui.strong("Credenciais atuais");
                    d.current.ui(ui);
                    if d.current.by_identity {
                        ui.weak(
                            "Esqueceu a senha? Uma identidade destinatária pode definir uma nova.",
                        );
                    }
                    ui.add_space(6.0);
                    ui.strong("Novas credenciais");
                    d.new.ui(ui, true);
                    ui.weak("Se o volume tiver um oculto, as credenciais atuais decidem qual dos dois é alterado.");
                    let ok = !d.path.trim().is_empty()
                        && d.current.problem().is_none()
                        && d.new.problem(true).is_none();
                    buttons(ui, close, |ui| {
                        if ui.add_enabled(ok, egui::Button::new("Trocar")).clicked() {
                            acts.push(Action::StartPasswd);
                        }
                    });
                });
            }
            Dialog::Restore(d) => {
                window(ctx, "Restaurar cabeçalho", &mut close, |ui, close| {
                    ui.label("Regrava o cabeçalho principal a partir da cópia de segurança no fim do arquivo.");
                    path_row(ui, &mut d.path, false);
                    d.unlock.ui(ui);
                    let ok = !d.path.trim().is_empty() && d.unlock.problem().is_none();
                    buttons(ui, close, |ui| {
                        if ui.add_enabled(ok, egui::Button::new("Restaurar")).clicked() {
                            acts.push(Action::StartRestore);
                        }
                    });
                });
            }
            Dialog::Recipients(d) => {
                window(ctx, "Destinatários do volume", &mut close, |ui, close| {
                    ui.set_max_width(560.0);
                    ui.label("Identidades que abrem este volume sem a senha. A chave delas é pós-quântica (X-Wing).");
                    ui.add_space(6.0);
                    if d.list.is_empty() {
                        ui.weak("Nenhum destinatário.");
                    }
                    egui::Grid::new("rcp-grid")
                        .num_columns(4)
                        .spacing([10.0, 6.0])
                        .show(ui, |ui| {
                            for e in &d.list {
                                ui.label(e.index.to_string());
                                ui.label(RichText::new(&e.label).strong());
                                ui.monospace(e.fingerprint.to_string());
                                ui.horizontal(|ui| {
                                    if d.you == Some(e.index) {
                                        ui.weak("(você)");
                                    }
                                    if !d.read_only && ui.small_button("Remover").clicked() {
                                        d.confirm_remove = Some(e.index);
                                    }
                                });
                                ui.end_row();
                            }
                        });
                    if let Some(i) = d.confirm_remove {
                        ui.add_space(6.0);
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            "Remover impede novas aberturas com essa identidade, mas não desfaz o acesso que já houve: \
                             quem abriu o volume antes pode ter guardado cópias dos arquivos ou das chaves.",
                        );
                        ui.horizontal(|ui| {
                            if ui.button(format!("Remover a vaga {i}")).clicked() {
                                acts.push(Action::RemoveRecipient(i));
                            }
                            if ui.button("Cancelar").clicked() {
                                d.confirm_remove = None;
                            }
                        });
                    }
                    ui.separator();
                    if d.read_only {
                        ui.weak("Volume aberto somente leitura: não é possível alterar os destinatários.");
                    } else if d.list.len() >= NUM_SLOTS {
                        ui.weak(format!("Todas as {NUM_SLOTS} vagas estão ocupadas."));
                    } else {
                        ui.strong("Adicionar destinatário");
                        file_row(
                            ui,
                            "Chave pública:",
                            &mut d.key_path,
                            "arquivo .cvpub",
                            None,
                            ("Chave pública CryptVault", "cvpub"),
                        );
                        ui.horizontal(|ui| {
                            ui.label("Nome:");
                            ui.add(
                                egui::TextEdit::singleline(&mut d.label)
                                    .desired_width(200.0)
                                    .hint_text("padrão: nome do arquivo"),
                            );
                        });
                        if d.preview_for != d.key_path {
                            d.preview_for = d.key_path.clone();
                            d.preview = (!d.key_path.trim().is_empty()).then(|| {
                                RecipientKey::load(std::path::Path::new(d.key_path.trim()))
                                    .map(|k| k.fingerprint().to_string())
                                    .map_err(|e| e.to_string())
                            });
                        }
                        match &d.preview {
                            Some(Ok(fp)) => {
                                ui.horizontal(|ui| {
                                    ui.label("Impressão digital:");
                                    ui.monospace(fp);
                                });
                            }
                            Some(Err(e)) => {
                                ui.colored_label(ui.visuals().error_fg_color, e);
                            }
                            None => {}
                        }
                        let ok = matches!(d.preview, Some(Ok(_)));
                        if ui.add_enabled(ok, egui::Button::new("Adicionar")).clicked() {
                            acts.push(Action::AddRecipient);
                        }
                    }
                    if let Some(n) = &d.notice {
                        ui.add_space(6.0);
                        ui.label(n);
                    }
                    ui.add_space(6.0);
                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                        if ui.button("Fechar").clicked() {
                            *close = true;
                        }
                    });
                });
            }
            Dialog::NewIdentity(d) => {
                window(ctx, "Criar identidade", &mut close, |ui, close| {
                    ui.set_max_width(480.0);
                    ui.label("Uma identidade é um par de chaves pós-quântico. Compartilhe a chave pública (.cvpub) \
                              com quem quiser lhe dar acesso a um volume; o arquivo .cvid é secreto.");
                    ui.add_space(6.0);
                    file_row(
                        ui,
                        "Salvar em:",
                        &mut d.path,
                        "arquivo .cvid",
                        Some("identidade.cvid"),
                        ("Identidade CryptVault", "cvid"),
                    );
                    ui.horizontal(|ui| {
                        ui.label("Seu nome:");
                        ui.add(egui::TextEdit::singleline(&mut d.label).desired_width(220.0));
                    });
                    d.pass.ui(ui, true);
                    let ok = !d.path.trim().is_empty() && d.pass.problem(true).is_none();
                    buttons(ui, close, |ui| {
                        if ui.add_enabled(ok, egui::Button::new("Criar")).clicked() {
                            acts.push(Action::StartNewIdentity);
                        }
                    });
                });
            }
            Dialog::RecoveryCode(d) => {
                window(ctx, "Código de recuperação", &mut close, |ui, close| {
                    ui.set_max_width(460.0);
                    ui.label("Mostra um código que recria a identidade se o arquivo .cvid se perder ou a frase-senha for esquecida.");
                    ui.add_space(6.0);
                    file_row(
                        ui,
                        "Identidade:",
                        &mut d.path,
                        "arquivo .cvid",
                        None,
                        ("Identidade CryptVault", "cvid"),
                    );
                    d.pass.ui(ui, false);
                    let ok = !d.path.trim().is_empty() && d.pass.problem(false).is_none();
                    buttons(ui, close, |ui| {
                        if ui.add_enabled(ok, egui::Button::new("Mostrar")).clicked() {
                            acts.push(Action::StartRecoveryCode);
                        }
                    });
                });
            }
            Dialog::RecoverIdentity(d) => {
                window(ctx, "Recuperar identidade", &mut close, |ui, close| {
                    ui.set_max_width(480.0);
                    ui.horizontal(|ui| {
                        ui.label("Código:");
                        ui.add(
                            egui::TextEdit::singleline(&mut *d.code)
                                .desired_width(380.0)
                                .hint_text("XXXXX-XXXXX-…"),
                        );
                    });
                    file_row(
                        ui,
                        "Salvar em:",
                        &mut d.path,
                        "arquivo .cvid",
                        Some("identidade.cvid"),
                        ("Identidade CryptVault", "cvid"),
                    );
                    ui.horizontal(|ui| {
                        ui.label("Seu nome:");
                        ui.add(egui::TextEdit::singleline(&mut d.label).desired_width(220.0));
                    });
                    ui.label("Nova frase-senha para o arquivo:");
                    d.pass.ui(ui, true);
                    let ok = !d.code.trim().is_empty()
                        && !d.path.trim().is_empty()
                        && d.pass.problem(true).is_none();
                    buttons(ui, close, |ui| {
                        if ui.add_enabled(ok, egui::Button::new("Recuperar")).clicked() {
                            acts.push(Action::StartRecoverIdentity);
                        }
                    });
                });
            }
            Dialog::NewFolder(name) => {
                window(ctx, "Nova pasta", &mut close, |ui, close| {
                    let r = ui.add(egui::TextEdit::singleline(name).hint_text("nome da pasta"));
                    r.request_focus();
                    let ok = valid_name(name);
                    let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                    buttons(ui, close, |ui| {
                        if ui.add_enabled(ok, egui::Button::new("Criar")).clicked() || (ok && enter)
                        {
                            acts.push(Action::NewFolder(name.trim().to_string()));
                        }
                    });
                });
            }
            Dialog::Rename { from, to } => {
                window(ctx, "Renomear", &mut close, |ui, close| {
                    ui.add(egui::TextEdit::singleline(to)).request_focus();
                    let ok = valid_name(to) && to.trim() != from;
                    let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                    buttons(ui, close, |ui| {
                        if ui.add_enabled(ok, egui::Button::new("Renomear")).clicked()
                            || (ok && enter)
                        {
                            acts.push(Action::Rename {
                                from: from.clone(),
                                to: to.trim().to_string(),
                            });
                        }
                    });
                });
            }
            Dialog::ConfirmDelete(names) => {
                window(ctx, "Excluir", &mut close, |ui, close| {
                    ui.label(format!(
                        "Excluir {} item(ns) do volume? Pastas são excluídas com todo o conteúdo.",
                        names.len()
                    ));
                    for n in names.iter().take(8) {
                        ui.weak(format!("• {n}"));
                    }
                    if names.len() > 8 {
                        ui.weak(format!("… e mais {}", names.len() - 8));
                    }
                    buttons(ui, close, |ui| {
                        if ui
                            .button(RichText::new("Excluir").color(ui.visuals().error_fg_color))
                            .clicked()
                        {
                            acts.push(Action::Delete(names.clone()));
                        }
                    });
                });
            }
            Dialog::ConfirmClose(id) => {
                let id = *id;
                window(ctx, "Fechar volume", &mut close, |ui, close| {
                    ui.label("Gravar tudo, desmontar e apagar as chaves da memória?");
                    buttons(ui, close, |ui| {
                        if ui.button("Fechar volume").clicked() {
                            acts.push(Action::Close(id));
                        }
                    });
                });
            }
            Dialog::Message { title, text, error } => {
                let (title, text, error) = (title.clone(), text.clone(), *error);
                window(ctx, &title, &mut close, |ui, close| {
                    ui.set_max_width(460.0);
                    if error {
                        ui.colored_label(ui.visuals().error_fg_color, &text);
                    } else {
                        ui.label(&text);
                    }
                    ui.add_space(6.0);
                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                        if ui.button("OK").clicked()
                            || ui.input(|i| i.key_pressed(egui::Key::Enter))
                        {
                            *close = true;
                        }
                    });
                });
            }
            Dialog::About => {
                window(ctx, "Sobre", &mut close, |ui, _close| {
                    ui.heading("CryptVault");
                    ui.label(format!("Versão {}", env!("CARGO_PKG_VERSION")));
                    ui.add_space(4.0);
                    ui.label("Dados: AES / Twofish / Serpent em XTS, em cascata.");
                    ui.label("Cabeçalho: XChaCha20-Poly1305; chave: Argon2id (senha + keyfiles).");
                    ui.label("Destinatários: X-Wing (ML-KEM-768 + X25519), pós-quântico híbrido.");
                    ui.add_space(4.0);
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        "Software sem auditoria independente. Mantenha cópias dos dados importantes.",
                    );
                });
            }
        }
        if close {
            acts.push(Action::CloseDialog);
        }
    }

    fn handle_drops(&mut self, ctx: &egui::Context, acts: &mut Vec<Action>) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect()
        });
        if dropped.is_empty() || self.job.is_some() || self.dialog.is_some() {
            return;
        }
        match self.active() {
            // Com um volume aberto: arquivos soltos são adicionados à pasta atual.
            Some(s) if !s.read_only => acts.push(Action::AddFiles(dropped)),
            Some(_) => self.error(
                "Somente leitura",
                "Este volume foi aberto somente para leitura.",
            ),
            // Sem volume aberto: um arquivo solto é aberto como volume.
            None => {
                self.dialog = Some(Dialog::Open(Box::new(OpenDialog::new(
                    dropped[0].display().to_string(),
                ))));
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_job(&ctx);
        let mut acts = Vec::new();
        self.handle_drops(&ctx, &mut acts);

        let busy = self.job.is_some();
        egui::Panel::top("menu").show(ui, |ui| {
            ui.add_enabled_ui(!busy, |ui| self.menu(ui, &mut acts));
        });
        egui::Panel::bottom("status").show(ui, |ui| self.status_bar(ui));
        egui::Panel::left("volumes")
            .resizable(true)
            .default_size(220.0)
            .min_size(170.0)
            .show(ui, |ui| {
                ui.add_enabled_ui(!busy, |ui| self.sidebar(ui, &mut acts));
            });
        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_enabled_ui(!busy, |ui| {
                if self.active.is_some() {
                    self.browser(ui, &mut acts);
                } else {
                    self.welcome(ui);
                }
            });
        });

        if let Some(job) = &self.job {
            egui::Modal::new(egui::Id::unique("job")).show(&ctx, |ui| {
                ui.set_min_width(320.0);
                ui.heading(&job.title);
                ui.add_space(8.0);
                match job.progress.get() {
                    Some(p) => {
                        ui.add(egui::ProgressBar::new(p).show_percentage());
                    }
                    None => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Aguarde…");
                        });
                    }
                }
            });
        } else {
            self.dialogs(&ctx, &mut acts);
        }

        for a in acts {
            self.run_action(&ctx, a);
        }
    }
}

// ---------------------------------------------------------------------- auxiliares

fn new_create_dialog() -> Dialog {
    Dialog::Create(Box::new(CreateDialog {
        path: String::new(),
        size: "500".into(),
        unit: 0,
        cipher: 0,
        label: "CRYPTVAULT".into(),
        outer: CredsInput::new("create-outer"),
        with_hidden: false,
        hidden_size: "100".into(),
        hidden_unit: 0,
        hidden: CredsInput::new("create-hidden"),
    }))
}

fn window(
    ctx: &egui::Context,
    title: &str,
    close: &mut bool,
    add: impl FnOnce(&mut egui::Ui, &mut bool),
) {
    let mut open = true;
    let mut inner_close = false;
    egui::Window::new(title)
        .id(egui::Id::unique(("dialog", title)))
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .open(&mut open)
        .show(ctx, |ui| add(ui, &mut inner_close));
    if inner_close || !open || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        *close = true;
    }
}

fn buttons(ui: &mut egui::Ui, close: &mut bool, primary: impl FnOnce(&mut egui::Ui)) {
    ui.add_space(8.0);
    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
        primary(ui);
        if ui.button("Cancelar").clicked() {
            *close = true;
        }
    });
}

fn path_row(ui: &mut egui::Ui, path: &mut String, save: bool) {
    ui.horizontal(|ui| {
        ui.label("Arquivo:");
        ui.add(
            egui::TextEdit::singleline(path)
                .desired_width(300.0)
                .hint_text("caminho do volume"),
        );
        if ui.button("Escolher…").clicked() {
            let dlg = rfd::FileDialog::new().set_title(if save {
                "Salvar novo volume"
            } else {
                "Escolher volume"
            });
            let picked = if save {
                dlg.set_file_name("cofre.cvl").save_file()
            } else {
                dlg.pick_file()
            };
            if let Some(p) = picked {
                *path = p.display().to_string();
            }
        }
    });
}

fn size_row(ui: &mut egui::Ui, id: &str, value: &mut String, unit: &mut usize) {
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(value).desired_width(80.0));
        egui::ComboBox::from_id_salt(id)
            .width(60.0)
            .selected_text(UNITS[*unit].0)
            .show_ui(ui, |ui| {
                for (i, (u, _)) in UNITS.iter().enumerate() {
                    ui.selectable_value(unit, i, *u);
                }
            });
    });
}

fn badge(ui: &mut egui::Ui, text: &str, color: Color32) -> egui::Response {
    ui.label(
        RichText::new(format!(" {text} "))
            .small()
            .strong()
            .color(Color32::WHITE)
            .background_color(color),
    )
}

/// Falha se algum dos arquivos já existir (identidades nunca são sobrescritas).
fn check_free(paths: &[&std::path::Path]) -> anyhow::Result<()> {
    for p in paths {
        if p.exists() {
            anyhow::bail!("{} já existe. Escolha outro nome.", p.display());
        }
    }
    Ok(())
}

/// Grava a chave pública (.cvpub) e devolve a impressão digital.
fn write_public_key(id: &Identity, path: &std::path::Path) -> anyhow::Result<String> {
    let pk = id.public_key();
    std::fs::write(path, format!("{}\n", pk.to_text()))?;
    Ok(pk.fingerprint().to_string())
}

fn valid_name(n: &str) -> bool {
    let n = n.trim();
    !n.is_empty()
        && n != "."
        && n != ".."
        && !n.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
}

pub fn human(n: u64) -> String {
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
