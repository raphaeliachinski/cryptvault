//! Formulário de credenciais: senha (com confirmação opcional) + lista de keyfiles.

use std::path::PathBuf;

use eframe::egui::{self, Id, RichText};
use zeroize::{Zeroize, Zeroizing};

use cryptvault::kdf::Credentials;

pub const MIN_RECOMMENDED_LEN: usize = 20;

pub struct CredsInput {
    id: Id,
    pub password: Zeroizing<String>,
    pub confirm: Zeroizing<String>,
    pub keyfiles: Vec<PathBuf>,
    show: bool,
}

impl CredsInput {
    pub fn new(id_salt: &str) -> Self {
        Self {
            id: Id::unique(("creds", id_salt)),
            password: Zeroizing::new(String::new()),
            confirm: Zeroizing::new(String::new()),
            keyfiles: Vec::new(),
            show: false,
        }
    }

    /// Desenha os campos. `confirm`: pede a senha duas vezes (criação/troca).
    pub fn ui(&mut self, ui: &mut egui::Ui, confirm: bool) {
        egui::Grid::new(self.id.with("grid"))
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Senha:");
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
            return Some("Informe uma senha e/ou keyfiles.");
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
