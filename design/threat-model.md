# Threat model: `laravel-rust-pdf-merge`

`laravel-rust-pdf-merge` parses untrusted PDF files supplied by end users, external systems, or third-party pipelines and produces merged or overlaid PDF documents.

## Trust boundaries

1. **Untrusted input PDFs** (`PdfParser::from_bytes`, `PdfReader::from_bytes`, `Fpdi::set_source_bytes`, `Fpdi::set_source_file`, `PdfMerger::add_pdf`, `PdfMerger::add_bytes`): arbitrary attacker-controlled byte sequences.
2. **Stream decompression** (`FlateDecode`, `LZWDecode`, `ASCII85Decode`, `ASCIIHexDecode`, TIFF/PNG predictors): small compressed payloads can expand by orders of magnitude.
3. **Cross-reference & object graphs** (`/Prev`, `/XRefStm`, `/ObjStm`, `/Pages`, `/Parent`, indirect `N G R` references): untrusted PDFs can construct cycles, deep chains, or inflated `/Size` / `/Index` tables.
4. **HTTP response headers** (`stream()`, `download()`, `content_disposition()`, `validate_filename()`): caller-supplied filenames must not allow CR/LF response splitting or path traversal.
5. **Filesystem paths** (`add_pdf`, `save`): callers remain responsible for validating user-supplied filesystem paths against directory traversal.

## Threats and mitigations

| Threat | Mechanism | Mitigation in this package | Verified by |
| --- | --- | --- | --- |
| Decompression bomb (zlib / LZW / ASCII85) | Small stream decompressing to gigabytes of zeroes | Streaming bounded `Read::take(max + 1)` in `decode_flate` and per-chunk length guards in `decode_lzw`, `decode_ascii85`, `decode_ascii_hex`, `decode_predictor`, and multi-stream page concatenation (`ParserLimits::max_decompressed_stream_bytes`, default 32 MiB) | `tests/security.rs::security_zlib_bomb_is_bounded_without_oom`, `tests/security.rs::security_lzw_and_ascii85_respect_decompressed_size_cap`, `fuzz/fuzz_targets/decode_filters.rs` |
| Deeply nested arrays / dictionaries (stack overflow / CPU DoS) | Thousands of nested `[` or `<<` tokens | Explicit recursion depth (`max_nested_object_level = 20`) and total value count (`max_nested_objects_count = 50_000`) enforced in `SliceTokenizer::read_value_from_token` | `tests/security.rs::security_deeply_nested_arrays_and_dicts_are_rejected` |
| Cyclic cross-references (`/Prev`, `/XRefStm`) | Trailer `/Prev` pointing to an earlier or self offset | Visited offset set (`HashSet<usize>`) plus `max_xref_chain_depth = 128` returning `PdfError::CycleDetected` or `PdfError::LimitExceeded` | `tests/conformance.rs::conformance_parser_and_xref_match_php_fixtures` (`xref-cyclic-prev-rejected`) |
| Cyclic indirect references & `/Pages` / `/Parent` trees | `3 0 obj 4 0 R`, `4 0 obj 3 0 R`, or self-referencing `/Pages` | Active object set (`HashSet<u32>`) and depth caps (`max_indirect_ref_depth = 64`, `max_page_tree_depth = 128`); output object copier tracks `object_map` so cyclic resource graphs are copied once and bounded by `max_object_count` | `tests/conformance.rs::conformance_parser_and_xref_match_php_fixtures`, `tests/conformance.rs::conformance_reader_and_pages_match_php_fixtures` |
| Memory exhaustion via inflated `/Size`, `/Index`, or huge input PDFs | XRef subsection `0 999999999` or multi-GB input buffer | `max_input_bytes = 64 MiB`, `max_xref_entries = 500_000`, `max_object_count = 500_000`, `max_pages = 100_000` checked before allocating | `tests/security.rs::security_input_size_cap_rejects_oversized_pdf`, `tests/security.rs::security_xref_entries_cap_rejects_inflated_subsection_count` |
| Panics or memory corruption on malformed input | Truncated streams, invalid UTF-8, negative offsets, out-of-bounds indices | `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, checked arithmetic and slice bounds throughout | `tests/security.rs::security_malformed_inputs_never_panic`, `fuzz/fuzz_targets/parse_pdf.rs` |
| Encrypted PDFs | PDF with `/Encrypt` trailer or xref dictionary | Rejected with `PdfError::Encrypted` before reading content | `tests/conformance.rs::conformance_parser_and_xref_match_php_fixtures` (`xref-encrypted-rejected`) |
| HTTP header injection via `setFileName` | `\r\n` or path separators in download/stream filename | `validate_filename` rejects control characters (`< 0x20`, `0x7F`), `/`, and `\`; `content_disposition` emits RFC 6266 / RFC 8187 encoding | `tests/adapter.rs::http_responses_reject_header_injection_in_filename`, `fuzz/fuzz_targets/parse_page_selection.rs` |
| Temporary file leaks or race conditions | Writing `addString` inputs to disk like PHP `laravel-pdfmerger` | `PdfMerger::add_bytes` keeps source PDFs purely in memory; no temporary files are created | `crates/laravel-rust-pdf-merge-core/src/merger.rs` |

## Residual responsibilities for applications

- Enforce request body size limits and rate limiting at the HTTP edge before reading uploaded PDFs into memory.
- Validate and sandbox any user-supplied filesystem paths before passing them to `add_pdf` or `save`.
- Tune `PdfMergeConfig` / `ParserLimits` down when processing untrusted public uploads in memory-constrained environments.
- Treat rendered output PDFs as untrusted viewer content if source PDFs contain untrusted annotations or link URIs; `import_external_links` defaults to `false`.

Vulnerability reports follow [SECURITY.md](../SECURITY.md).
