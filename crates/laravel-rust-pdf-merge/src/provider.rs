//! Service provider registering [`crate::PdfMergeConfig`] and [`crate::PdfMergerService`].

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::config::PdfMergeConfig;
use crate::service::PdfMergerService;

/// Discovers [`PdfMergeConfig`] and registers the [`PdfMergerService`] singleton in the Laravel
/// container (`Webklex\PDFMerger\Providers\PDFMergerServiceProvider` in PHP).
///
/// ```
/// use laravel::Application;
/// use laravel_rust_pdf_merge::PdfMergeServiceProvider;
///
/// let _app = Application::configure()
///     .with_providers(|providers| {
///         providers.add(PdfMergeServiceProvider::new());
///     })
///     .create();
/// ```
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct PdfMergeServiceProvider;

impl PdfMergeServiceProvider {
    /// Creates the Laravel service provider.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ServiceProvider for PdfMergeServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|app: Container| async move {
            PdfMergerService::new(app.config().section::<PdfMergeConfig>().clone())
                .map_err(|error| laravel::abort_with(500, error.to_string()))
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        app.resolve::<PdfMergerService>().await?;
        Ok(())
    }
}
