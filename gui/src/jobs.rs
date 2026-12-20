//! Tarefas em segundo plano. Abrir um volume custa ~1 s de Argon2id por tentativa
//! e copiar arquivos grandes pode demorar: nada disso pode travar a janela.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};

use eframe::egui;

use crate::session::Session;

/// Resultado de uma tarefa concluída com sucesso.
pub enum Outcome {
    Opened(Box<Session>),
    Created {
        path: std::path::PathBuf,
        hidden: bool,
    },
    /// Operação no sistema de arquivos de um volume aberto (recarregar a listagem).
    FsChanged {
        session: usize,
        message: String,
    },
    Message(String),
}

/// Progresso em milésimos (0..=1000), atualizado pela tarefa.
#[derive(Clone, Default)]
pub struct Progress(Arc<AtomicU32>);

impl Progress {
    pub fn set(&self, done: u64, total: u64) {
        let v = done
            .saturating_mul(1000)
            .checked_div(total)
            .unwrap_or(0)
            .min(1000) as u32;
        self.0.store(v, Ordering::Relaxed);
    }
    pub fn get(&self) -> Option<f32> {
        match self.0.load(Ordering::Relaxed) {
            0 => None,
            v => Some(v as f32 / 1000.0),
        }
    }
}

pub struct Job {
    pub title: String,
    pub progress: Progress,
    rx: Receiver<Result<Outcome, String>>,
}

impl Job {
    pub fn spawn(
        ctx: &egui::Context,
        title: impl Into<String>,
        f: impl FnOnce(&Progress) -> anyhow::Result<Outcome> + Send + 'static,
    ) -> Self {
        let (tx, rx) = channel();
        let progress = Progress::default();
        let p = progress.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let r = f(&p).map_err(|e| format!("{e:#}"));
            let _ = tx.send(r);
            ctx.request_repaint();
        });
        Self {
            title: title.into(),
            progress,
            rx,
        }
    }

    /// `Some` quando a tarefa terminou.
    pub fn poll(&self) -> Option<Result<Outcome, String>> {
        match self.rx.try_recv() {
            Ok(r) => Some(r),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                Some(Err("a tarefa terminou inesperadamente".into()))
            }
        }
    }
}
