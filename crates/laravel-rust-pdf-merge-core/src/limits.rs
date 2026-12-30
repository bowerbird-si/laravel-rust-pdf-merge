//! Configurable security and resource limits for parsing untrusted PDF files.

/// Bounds enforced when parsing untrusted PDF inputs to prevent memory exhaustion,
/// decompression bombs, and unbounded work on cyclic or padded structures.
///
/// `max_nested_object_level`, `max_nested_objects_count` and `trailer_search_length` match
/// `setasign/fpdi` v2.6.12 (`$maxNestedObjectLevel = 20`, `$maxNestedObjectsCount = 50_000`,
/// `$trailerSearchLength = 5500`), and `max_decompressed_stream_bytes` matches its
/// `$maxDecodedDataSize = 32 MiB`. FPDI has no other limit; the remaining ones are this port's own.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParserLimits {
    /// Maximum raw input PDF size in bytes (default: 64 MiB).
    pub max_input_bytes: usize,
    /// Maximum decompressed bytes in one stream (`Flate::$maxDecodedDataSize` / `Lzw::$maxDecodedDataSize`, default: 32 MiB).
    pub max_decompressed_stream_bytes: usize,
    /// Maximum bytes produced by decoding every stream of one document, counted over all filter
    /// stages (default: 128 MiB).
    pub max_total_decompressed_bytes: usize,
    /// Compressed input read again across streams and retries (default: 16 MiB).
    pub max_repeated_compressed_bytes: usize,
    /// Maximum nesting depth of direct arrays and dictionaries (`PdfParser::$maxNestedObjectLevel`, default: 20).
    pub max_nested_object_level: usize,
    /// Maximum values and keys read inside one indirect object (`PdfParser::$maxNestedObjectsCount`, default: 50_000).
    pub max_nested_objects_count: usize,
    /// Maximum cross-reference entries read from all sections together (default: 500_000).
    pub max_xref_entries: usize,
    /// Maximum indirect objects parsed or copied per document (default: 500_000).
    pub max_object_count: usize,
    /// Maximum objects in one `/Type /ObjStm` object stream (default: 10,000).
    pub max_object_stream_objects: usize,
    /// Maximum bytes of one written document: its imported page streams, templates and output (default: 256 MiB).
    pub max_output_bytes: usize,
    /// Maximum pages found in one document's page tree (default: 100,000).
    pub max_pages: usize,
    /// Trailing window size in bytes searched for `startxref` (`CrossReference::$trailerSearchLength`, default: 5500).
    pub trailer_search_length: usize,
}

/// Steps a document may take beyond the first in a chain of references, and beyond the
/// [`FREE_CHAIN_NODES`]th node of a walk up `/Parent` or down `/Pages`. An honest document takes
/// none: its chains have one link, and its page tree is walked once.
pub const MAX_CHAIN_STEPS: u64 = 1_000_000;

/// Nodes a walk up `/Parent` or down `/Pages` takes before its steps count.
pub const FREE_CHAIN_NODES: u64 = 64;

/// Values the links of a document may hold: the values of their flattened dictionaries and the
/// numbers of their quad points.
pub const MAX_LINK_VALUES: u64 = 1_000_000;

impl Default for ParserLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024 * 1024,
            max_decompressed_stream_bytes: 32 * 1024 * 1024,
            max_repeated_compressed_bytes: 16 << 20,
            max_total_decompressed_bytes: 128 * 1024 * 1024,
            max_nested_object_level: 20,
            max_nested_objects_count: 50_000,
            max_xref_entries: 500_000,
            max_object_count: 500_000,
            max_object_stream_objects: 10_000,
            max_output_bytes: 256 * 1024 * 1024,
            max_pages: 100_000,
            trailer_search_length: 5500,
        }
    }
}

impl ParserLimits {
    /// Creates a `ParserLimits` instance with the default security bounds.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum input PDF size in bytes.
    #[must_use]
    pub const fn with_max_input_bytes(mut self, bytes: usize) -> Self {
        self.max_input_bytes = bytes;
        self
    }

    /// Sets the maximum decompressed size of one stream in bytes.
    #[must_use]
    pub const fn with_max_decompressed_stream_bytes(mut self, bytes: usize) -> Self {
        self.max_decompressed_stream_bytes = bytes;
        self
    }

    /// Sets the maximum bytes produced by decoding every stream of one document.
    #[must_use]
    pub const fn with_max_total_decompressed_bytes(mut self, bytes: usize) -> Self {
        self.max_total_decompressed_bytes = bytes;
        self
    }

    /// Set the repeated compressed input budget for a document.
    #[must_use]
    pub const fn with_max_repeated_compressed_bytes(mut self, bytes: usize) -> Self {
        self.max_repeated_compressed_bytes = bytes;
        self
    }
    /// Sets the maximum nesting depth for direct arrays and dictionaries.
    #[must_use]
    pub const fn with_max_nested_object_level(mut self, level: usize) -> Self {
        self.max_nested_object_level = level;
        self
    }

    /// Sets the maximum count of values and keys inside one indirect object.
    #[must_use]
    pub const fn with_max_nested_objects_count(mut self, count: usize) -> Self {
        self.max_nested_objects_count = count;
        self
    }

    /// Sets the maximum total cross-reference entries read.
    #[must_use]
    pub const fn with_max_xref_entries(mut self, count: usize) -> Self {
        self.max_xref_entries = count;
        self
    }

    /// Sets the maximum indirect object count per document.
    #[must_use]
    pub const fn with_max_object_count(mut self, count: usize) -> Self {
        self.max_object_count = count;
        self
    }

    /// Sets the maximum number of objects in one object stream.
    #[must_use]
    pub const fn with_max_object_stream_objects(mut self, count: usize) -> Self {
        self.max_object_stream_objects = count;
        self
    }

    /// Sets the maximum size in bytes of one written document.
    #[must_use]
    pub const fn with_max_output_bytes(mut self, bytes: usize) -> Self {
        self.max_output_bytes = bytes;
        self
    }

    /// Sets the maximum page count accepted per document.
    #[must_use]
    pub const fn with_max_pages(mut self, count: usize) -> Self {
        self.max_pages = count;
        self
    }

    /// Sets the trailing byte window searched for `startxref`.
    #[must_use]
    pub const fn with_trailer_search_length(mut self, bytes: usize) -> Self {
        self.trailer_search_length = bytes;
        self
    }
}
