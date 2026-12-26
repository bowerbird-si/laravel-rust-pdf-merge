//! Configurable security and resource limits for parsing untrusted PDF files.

/// Bounds enforced when parsing untrusted PDF inputs to prevent memory exhaustion,
/// decompression bombs, and cyclic or deeply nested recursion.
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
    /// Maximum nesting depth of direct arrays and dictionaries (`PdfParser::$maxNestedObjectLevel`, default: 20).
    pub max_nested_object_level: usize,
    /// Maximum values and keys read inside one indirect object (`PdfParser::$maxNestedObjectsCount`, default: 50_000).
    pub max_nested_objects_count: usize,
    /// Maximum chain depth when resolving indirect object references (default: 64).
    pub max_indirect_ref_depth: usize,
    /// Maximum number of cross-reference sections followed via `/Prev` (default: 128).
    pub max_xref_chain_depth: usize,
    /// Maximum cross-reference entries read from all sections together (default: 500_000).
    pub max_xref_entries: usize,
    /// Maximum indirect objects parsed or copied per document (default: 500_000).
    pub max_object_count: usize,
    /// Maximum objects in one `/Type /ObjStm` object stream (default: 10_000).
    pub max_object_stream_objects: usize,
    /// Maximum filters applied to one stream (default: 8).
    pub max_filter_chain_length: usize,
    /// Maximum bytes of one written document: its imported page streams, templates and output (default: 256 MiB).
    pub max_output_bytes: usize,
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
            max_total_decompressed_bytes: 128 * 1024 * 1024,
            max_nested_object_level: 20,
            max_nested_objects_count: 50_000,
            max_indirect_ref_depth: 64,
            max_xref_chain_depth: 128,
            max_xref_entries: 500_000,
            max_object_count: 500_000,
            max_object_stream_objects: 10_000,
            max_filter_chain_length: 8,
            max_output_bytes: 256 * 1024 * 1024,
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

    /// Sets the maximum number of filters applied to one stream.
    #[must_use]
    pub const fn with_max_filter_chain_length(mut self, length: usize) -> Self {
        self.max_filter_chain_length = length;
        self
    }

    /// Sets the maximum size in bytes of one written document.
    #[must_use]
    pub const fn with_max_output_bytes(mut self, bytes: usize) -> Self {
        self.max_output_bytes = bytes;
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
