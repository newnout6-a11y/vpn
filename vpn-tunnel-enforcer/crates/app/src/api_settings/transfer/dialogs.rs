//! Paths are returned by the shell, not accepted from a WebView or JSON.
//! Tests exercise the same application path with a typed, private dialog fake.
use async_trait::async_trait;
use std::path::{Path, PathBuf};
use tokio_util::sync::CancellationToken;
use vpnte_base::i18n::Lang;
use vpnte_base::types::now_ms;
use vpnte_base::{AppResult, Msg};

use crate::services::Backend;
use crate::support::files::{self, OpenFile, SaveFile};

#[async_trait]
pub(super) trait Dialogs: Send + Sync {
    async fn confirm(&self, question: Msg, lang: Lang) -> AppResult<bool>;
    async fn open(&self, lang: Lang) -> AppResult<Option<PathBuf>>;
    async fn save(&self, lang: Lang) -> AppResult<Option<PathBuf>>;
    fn write(
        &self,
        path: &Path,
        data: &[u8],
        full: bool,
        cancel: &CancellationToken,
    ) -> AppResult<()>;
    /// Invoked on the caller's UI thread only after successful publication.
    fn refresh(&self, backend: &Backend);
}

pub(super) struct Native;
#[async_trait]
impl Dialogs for Native {
    async fn confirm(&self, question: Msg, lang: Lang) -> AppResult<bool> {
        files::confirm(Msg::new("app.settings.transfer.title"), question, lang).await
    }
    async fn open(&self, lang: Lang) -> AppResult<Option<PathBuf>> {
        files::open_file(
            OpenFile::new(Msg::new("app.settings.transfer.open"))
                .filter(Msg::new("app.settings.transfer.json"), "*.json"),
            lang,
        )
        .await
    }
    async fn save(&self, lang: Lang) -> AppResult<Option<PathBuf>> {
        let req = SaveFile::new(
            Msg::new("app.settings.transfer.save"),
            format!("vpn-config-{}.json", now_ms()),
            "json",
        )
        .filter(Msg::new("app.settings.transfer.json"), "*.json");
        files::save_file(req, lang).await
    }
    fn write(
        &self,
        path: &Path,
        data: &[u8],
        full: bool,
        cancel: &CancellationToken,
    ) -> AppResult<()> {
        vpnte_winnet::config_export::save(path, data, full, || cancel.is_cancelled())
    }
    fn refresh(&self, backend: &Backend) {
        let id = backend.settings.read(|s| s.active_theme_id.clone());
        let theme = backend.themes.read(|t| t.theme(&id));
        *vpnte_ui::lang::LANG.write() = backend.lang();
        *vpnte_ui::theme::THEME.write() = theme;
    }
}
