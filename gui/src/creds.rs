//! Formulários de credenciais: senha (com confirmação opcional) + lista de keyfiles,
//! e a escolha entre abrir por senha ou por identidade.

use std::path::PathBuf;

use eframe::egui::{self, Id, RichText};
use zeroize::{Zeroize, Zeroizing};

use cryptvault::kdf::Credentials;

use crate::session::UnlockReq;

pub const MIN_RECOMMENDED_LEN: usize = 20;

pub struct CredsInput {
    id: Id,
    pub password: Zeroizing<String>,
    pub confirm: Zeroizing<String>,
    pub keyfiles: Vec<PathBuf>,
    show: bool,
    /// `false` para a frase-senha de uma identidade (sem keyfiles).
    keyfiles_enabled: bool,
}

impl CredsInput {
    pub fn new(id_salt: &str) -> Self {
        Self {
            id: Id::unique(("creds", id_salt)),
            password: Zeroizing::new(String::new()),
            confirm: Zeroizing::new(String::new()),
            keyfiles: Vec::new(),
            show: false,
            keyfiles_enabled: true,
        }
    }

    /// Só frase-senha, sem keyfiles (protege o arquivo de identidade).
    pub fn passphrase(id_salt: &str) -> Self {
        Self {
            keyfiles_enabled: false,
            ..Self::new(id_salt)
        }
    }

    /// Desenha os campos. `confirm`: pede a senha duas vezes (criação/troca).
    pub fn ui(&mut self, ui: &mut egui::Ui, confirm: bool) {
        egui::Grid::new(self.id.with("grid"))
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label(if self.keyfiles_enabled {
                    "Senha:"
                } else {
                    "Frase-senha:"
                });
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut *self.password)
                            .id(self.id.with("pw"))
                            .password(!self.show)
                            .desired_width(260.0),
                    );
                    ui.checkbox(&mut self.show, "mostrar");
                });
                ui.end_row();

                if confirm {
                    ui.label("Confirmar:");
                    ui.add(
                        egui::TextEdit::singleline(&mut *self.confirm)
                            .id(self.id.with("confirm"))
                            .password(!self.show)
                            .desired_width(260.0),
                    );
                    ui.end_row();
                }

                if !self.keyfiles_enabled {
                    return;
                }
                ui.label("Keyfiles:");
                ui.vertical(|ui| {
                    let mut remove = None;
                    for (i, k) in self.keyfiles.iter().enumerate() {
                        ui.horizontal(|ui| {
                            if ui.small_button("✖").on_hover_text("Remover").clicked() {
                                remove = Some(i);
                            }
                            ui.label(
                                k.file_name()
                                    .map(|n| n.to_string_lossy())
                                    .unwrap_or_default(),
                            )
                            .on_hover_text(k.display().to_string());
                        });
                    }
                    if let Some(i) = remove {
                        self.keyfiles.remove(i);
                    }
                    if ui.button("Adicionar keyfiles…").clicked()
                        && let Some(files) = rfd::FileDialog::new()
                            .set_title("Escolher keyfiles")
                            .pick_files()
                    {
                        for f in files {
                            if !self.keyfiles.contains(&f) {
                                self.keyfiles.push(f);
                            }
                        }
                    }
                });
                ui.end_row();
            });

        if confirm {
            if let Some(w) = self.problem(true) {
                ui.label(RichText::new(w).color(ui.visuals().error_fg_color));
            } else if let Some(w) = self.warning() {
                ui.label(RichText::new(w).color(ui.visuals().warn_fg_color));
            }
        }
    }

    /// Erro que impede continuar.
    pub fn problem(&self, confirm: bool) -> Option<&'static str> {
        if self.password.is_empty() && self.keyfiles.is_empty() {
            return Some(if self.keyfiles_enabled {
                "Informe uma senha e/ou keyfiles."
            } else {
                "Informe a frase-senha."
            });
        }
        if confirm && *self.password != *self.confirm {
            return Some("As senhas não conferem.");
        }
        None
    }

    pub fn warning(&self) -> Option<String> {
        let n = self.password.chars().count();
        (n > 0 && n < MIN_RECOMMENDED_LEN).then(|| {
            format!("Senha curta ({n} caracteres). Para uso real, prefira uma frase com {MIN_RECOMMENDED_LEN}+ caracteres.")
        })
    }

    pub fn same_as(&self, other: &CredsInput) -> bool {
        *self.password == *other.password && self.keyfiles == other.keyfiles
    }

    pub fn build(&self) -> anyhow::Result<Credentials> {
        Ok(Credentials::new(self.password.as_bytes(), &self.keyfiles)?)
    }

    /// Apaga as senhas (inclusive o estado interno do campo de texto do egui).
    pub fn clear(&mut self, ctx: &egui::Context) {
        self.password.zeroize();
        self.confirm.zeroize();
        ctx.memory_mut(|m| {
            m.data
                .remove::<egui::text_edit::TextEditState>(self.id.with("pw"));
            m.data
                .remove::<egui::text_edit::TextEditState>(self.id.with("confirm"));
        });
    }
}

/// Abrir por senha/keyfiles ou por identidade (.cvid + frase-senha).
pub struct UnlockInput {
    pub by_identity: bool,
    pub creds: CredsInput,
    pub identity: String,
    pub id_pass: CredsInput,
}

impl UnlockInput {
    pub fn new(id_salt: &str) -> Self {
        Self {
            by_identity: false,
            creds: CredsInput::new(id_salt),
            identity: String::new(),
            id_pass: CredsInput::passphrase(&format!("{id_salt}-id")),
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Abrir com:");
            ui.radio_value(&mut self.by_identity, false, "Senha/keyfiles");
            ui.radio_value(&mut self.by_identity, true, "Identidade")
                .on_hover_text(
                    "Uma identidade (.cvid) que foi adicionada como destinatária deste volume.",
                );
        });
        if self.by_identity {
            file_row(
                ui,
                "Identidade:",
                &mut self.identity,
                "arquivo .cvid",
                None,
                ("Identidade CryptVault", "cvid"),
            );
            self.id_pass.ui(ui, false);
        } else {
            self.creds.ui(ui, false);
        }
    }

    pub fn problem(&self) -> Option<&'static str> {
        if self.by_identity {
            if self.identity.trim().is_empty() {
                return Some("Escolha o arquivo da identidade.");
            }
            self.id_pass.problem(false)
        } else {
            self.creds.problem(false)
        }
    }

    pub fn build(&self) -> anyhow::Result<UnlockReq> {
        Ok(if self.by_identity {
            UnlockReq::Identity {
                path: PathBuf::from(self.identity.trim()),
                passphrase: self.id_pass.build()?,
            }
        } else {
            UnlockReq::Password(self.creds.build()?)
        })
    }

    pub fn clear(&mut self, ctx: &egui::Context) {
        self.creds.clear(ctx);
        self.id_pass.clear(ctx);
    }
}

/// Linha "Rótulo: [caminho] [Escolher…]". `save_name`: diálogo de salvar com esse nome sugerido.
pub fn file_row(
    ui: &mut egui::Ui,
    caption: &str,
    path: &mut String,
    hint: &str,
    save_name: Option<&str>,
    filter: (&str, &str),
) {
    ui.horizontal(|ui| {
        ui.label(caption);
        ui.add(
            egui::TextEdit::singleline(path)
                .desired_width(280.0)
                .hint_text(hint),
        );
        if ui.button("Escolher…").clicked() {
            let dlg = rfd::FileDialog::new().add_filter(filter.0, &[filter.1]);
            let picked = match save_name {
                Some(n) => dlg.set_file_name(n).save_file(),
                None => dlg.pick_file(),
            };
            if let Some(p) = picked {
                *path = p.display().to_string();
            }
        }
    });
}
