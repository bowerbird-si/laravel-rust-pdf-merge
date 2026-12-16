//! Configurable security and resource limits for parsing untrusted PDF files.

/// Bounds enforced when parsing untrusted PDF inputs to prevent memory exhaustion,
/// decompression bombs, and cyclic or deeply nested recursion.
///
/// Defaults match `setasign/fpdi` v2.6.12 (`$maxDecodedDataSize = 32 MiB`,
/// `$maxNestedObjectLevel = 20`, `$maxNestedObjectsCount = 50_000`,
/// `$trailerSearchLength = 5500`) plus additional caps on input size, cross-reference
/// chain depth, object counts, and page tree traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParserLimits {
    /// Maximum raw input PDF size in bytes (default: 64 MiB).
    pub max_input_bytes: usize,
    /// Maximum decompressed bytes per stream (`Flate::$maxDecodedDataSize` / `Lzw::$maxDecodedDataSize`, default: 32 MiB).
    pub max_decompressed_stream_bytes: usize,
    /// Maximum nesting depth of direct arrays and dictionaries (`PdfParser::$maxNestedObjectLevel`, default: 20).
    pub max_nested_object_level: usize,
    /// Maximum total values parsed inside a single direct array or dictionary (`PdfParser::$maxNestedObjectsCount`, default: 50_000).
    pub max_nested_objects_count: usize,
    /// Maximum chain depth when resolving indirect object references (default: 64).
    pub max_indirect_ref_depth: usize,
    /// Maximum number of cross-reference sections followed via `/Prev` or `/XRefStm` (default: 128).
    pub max_xref_chain_depth: usize,
    /// Maximum total cross-reference entries accepted across all sections (default: 500_000).
    pub max_xref_entries: usize,
    /// Maximum indirect objects parsed or copied per document (default: 500_000).
    pub max_object_count: usize,
    /// Maximum depth when walking `/Pages` or `/Parent` trees (default: 128).
    pub max_page_tree_depth: usize,
    /// Maximum pages allowed in a single document (default: 100_000).
    pub max_pages: usize,
    /// Trailing window size in bytes searched for `startxref` (`CrossReference::$trailerSearchLength`, default: 5500).
    pub trailer_search_length: usize,
}

impl Default for ParserLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024 * 1024,
            max_decompressed_stream_bytes: 32 * 1024 * 1024,
            max_nested_object_level: 20,
            max_nested_objects_count: 50_000,
            max_indirect_ref_depth: 64,
            max_xref_chain_depth: 128,
            max_xref_entries: 500_000,
            max_object_count: 500_000,
            max_page_tree_depth: 128,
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

    /// Sets the maximum decompressed size per stream in bytes.
    #[must_use]
    pub const fn with_max_decompressed_stream_bytes(mut self, bytes: usize) -> Self {
        self.max_decompressed_stream_bytes = bytes;
        self
    }

    /// Sets the maximum nesting depth for direct arrays and dictionaries.
    #[must_use]
    pub const fn with_max_nested_object_level(mut self, level: usize) -> Self {
        self.max_nested_object_level = level;
        self
    }

    /// Sets the maximum count of values inside a direct array or dictionary.
    #[must_use]
    pub const fn with_max_nested_objects_count(mut self, count: usize) -> Self {
        self.max_nested_objects_count = count;
        self
    }

    /// Sets the maximum indirect reference chain depth.
    #[must_use]
    pub const fn with_max_indirect_ref_depth(mut self, depth: usize) -> Self {
        self.max_indirect_ref_depth = depth;
        self
    }

    /// Sets the maximum `/Prev` cross-reference chain depth.
    #[must_use]
    pub const fn with_max_xref_chain_depth(mut self, depth: usize) -> Self {
        self.max_xref_chain_depth = depth;
        self
    }

    /// Sets the maximum total cross-reference entries accepted.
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

    /// Sets the maximum `/Pages` / `/Parent` traversal depth.
    #[must_use]
    pub const fn with_max_page_tree_depth(mut self, depth: usize) -> Self {
        self.max_page_tree_depth = depth;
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
