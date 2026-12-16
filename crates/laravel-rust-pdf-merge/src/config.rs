//! Laravel configuration section for `laravel-rust-pdf-merge`.

use laravel::config::{Env, Section};
use laravel_rust_pdf_merge_core::{ParserLimits, validate_filename};

/// Error returned when [`PdfMergeConfig`] contains invalid settings or environment overrides.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
#[error("{0}")]
pub struct ConfigError(String);

impl ConfigError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Typed Laravel configuration section controlling default filename and PDF parser security bounds.
///
/// ```
/// use laravel_rust_pdf_merge::PdfMergeConfig;
///
/// let config = PdfMergeConfig::default();
/// config.validate()?;
/// assert_eq!(config.default_filename, "undefined.pdf");
/// # Ok::<(), laravel_rust_pdf_merge::ConfigError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Section)]
#[non_exhaustive]
pub struct PdfMergeConfig {
    /// Default filename used by `PdfMerger` (`PDF_MERGE_DEFAULT_FILENAME`, default `"undefined.pdf"`).
    #[env("PDF_MERGE_DEFAULT_FILENAME", default = "undefined.pdf")]
    pub default_filename: String,
    /// Maximum input PDF size in bytes (`PDF_MERGE_MAX_INPUT_BYTES`, default 64 MiB).
    #[env(with = read_max_input_bytes, default = 64 * 1024 * 1024)]
    pub max_input_bytes: usize,
    /// Maximum decompressed bytes per stream (`PDF_MERGE_MAX_DECOMPRESSED_BYTES`, default 32 MiB).
    #[env(with = read_max_decompressed_bytes, default = 32 * 1024 * 1024)]
    pub max_decompressed_stream_bytes: usize,
    /// Maximum nesting depth for direct arrays and dictionaries (`PDF_MERGE_MAX_NESTED_LEVEL`, default 20).
    #[env(with = read_max_nested_level, default = 20)]
    pub max_nested_object_level: usize,
    /// Maximum `/Prev` cross-reference chain depth (`PDF_MERGE_MAX_XREF_DEPTH`, default 128).
    #[env(with = read_max_xref_depth, default = 128)]
    pub max_xref_chain_depth: usize,
    /// Maximum indirect objects parsed or copied per document (`PDF_MERGE_MAX_OBJECT_COUNT`, default 500_000).
    #[env(with = read_max_object_count, default = 500_000)]
    pub max_object_count: usize,
    /// Maximum pages allowed per source document (`PDF_MERGE_MAX_PAGES`, default 100_000).
    #[env(with = read_max_pages, default = 100_000)]
    pub max_pages: usize,
    #[env(with = read_env_error)]
    env_error: Option<ConfigError>,
}

impl PdfMergeConfig {
    /// Validates all configured settings and bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when an environment override could not be parsed, `default_filename`
    /// fails filename validation, or any numeric limit is zero.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(ref err) = self.env_error {
            return Err(err.clone());
        }
        validate_filename(&self.default_filename)
            .map_err(|e| ConfigError::new(format!("PDF_MERGE_DEFAULT_FILENAME is invalid: {e}")))?;
        for (name, val) in [
            ("PDF_MERGE_MAX_INPUT_BYTES", self.max_input_bytes),
            (
                "PDF_MERGE_MAX_DECOMPRESSED_BYTES",
                self.max_decompressed_stream_bytes,
            ),
            ("PDF_MERGE_MAX_NESTED_LEVEL", self.max_nested_object_level),
            ("PDF_MERGE_MAX_XREF_DEPTH", self.max_xref_chain_depth),
            ("PDF_MERGE_MAX_OBJECT_COUNT", self.max_object_count),
            ("PDF_MERGE_MAX_PAGES", self.max_pages),
        ] {
            if val == 0 {
                return Err(ConfigError::new(format!("{name} must be greater than 0.")));
            }
        }
        Ok(())
    }

    /// Converts these settings into core [`ParserLimits`].
    #[must_use]
    pub fn parser_limits(&self) -> ParserLimits {
        ParserLimits::new()
            .with_max_input_bytes(self.max_input_bytes)
            .with_max_decompressed_stream_bytes(self.max_decompressed_stream_bytes)
            .with_max_nested_object_level(self.max_nested_object_level)
            .with_max_xref_chain_depth(self.max_xref_chain_depth)
            .with_max_object_count(self.max_object_count)
            .with_max_pages(self.max_pages)
    }
}

fn read_max_input_bytes(env: &Env) -> Option<usize> {
    env.get::<usize>("PDF_MERGE_MAX_INPUT_BYTES")
}

fn read_max_decompressed_bytes(env: &Env) -> Option<usize> {
    env.get::<usize>("PDF_MERGE_MAX_DECOMPRESSED_BYTES")
}

fn read_max_nested_level(env: &Env) -> Option<usize> {
    env.get::<usize>("PDF_MERGE_MAX_NESTED_LEVEL")
}

fn read_max_xref_depth(env: &Env) -> Option<usize> {
    env.get::<usize>("PDF_MERGE_MAX_XREF_DEPTH")
}

fn read_max_object_count(env: &Env) -> Option<usize> {
    env.get::<usize>("PDF_MERGE_MAX_OBJECT_COUNT")
}

fn read_max_pages(env: &Env) -> Option<usize> {
    env.get::<usize>("PDF_MERGE_MAX_PAGES")
}

fn read_env_error(env: &Env) -> Option<ConfigError> {
    for key in [
        "PDF_MERGE_MAX_INPUT_BYTES",
        "PDF_MERGE_MAX_DECOMPRESSED_BYTES",
        "PDF_MERGE_MAX_NESTED_LEVEL",
        "PDF_MERGE_MAX_XREF_DEPTH",
        "PDF_MERGE_MAX_OBJECT_COUNT",
        "PDF_MERGE_MAX_PAGES",
    ] {
        if let Some(raw) = env.get::<String>(key)
            && !raw.is_empty()
            && raw.parse::<usize>().is_err()
        {
            return Some(ConfigError::new(format!("{key} must be a positive integer.")));
        }
    }
    None
}
