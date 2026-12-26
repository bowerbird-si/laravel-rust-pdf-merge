# Threat model: `laravel-rust-pdf-merge`

`laravel-rust-pdf-merge` parses untrusted PDF files supplied by end users, external systems, or third-party pipelines and produces merged or overlaid PDF documents.

## Trust boundaries

1. **Untrusted input PDFs** (`PdfParser::from_bytes`, `PdfReader::from_bytes`, `Fpdi::set_source_bytes`, `Fpdi::set_source_file`, `PdfMerger::add_pdf`, `PdfMerger::add_bytes`): arbitrary attacker-controlled byte sequences.
2. **Stream decompression** (`FlateDecode`, `LZWDecode`, `ASCII85Decode`, `ASCIIHexDecode`, TIFF/PNG predictors): small compressed payloads can expand by orders of magnitude.
3. **Cross-reference & object graphs** (`/Prev`, `/XRefStm`, `/ObjStm`, `/Pages`, `/Parent`, indirect `N G R` references): untrusted PDFs can construct cycles, deep chains, or inflated `/Size` / `/Index` tables.
4. **HTTP response headers** (`stream()`, `download()`, `content_disposition()`, `validate_filename()`): caller-supplied filenames must not allow CR/LF response splitting or path traversal.
5. **Filesystem paths** (`add_pdf`, `save`): callers remain responsible for validating user-supplied filesystem paths against directory traversal.

## Threats and mitigations

The limits are in [`ParserLimits`](../docs/security.md#built-in-protections-and-limits). Test paths are relative to the repository root.

| Threat | Mechanism | Mitigation in this package | Verified by |
| --- | --- | --- | --- |
| Decompression bomb (Flate, LZW, ASCII85, ASCIIHex, TIFF and PNG predictors) | A small stream that decodes to gigabytes; filters chained so that each stage inflates again; one bomb that many pages share | Decoding stops at `max_decompressed_stream_bytes` (32 MiB) for one stream, and at `max_total_decompressed_bytes` (128 MiB) for all the streams of a document, counted at every stage of a chain | `crates/laravel-rust-pdf-merge-core/tests/security.rs::security_zlib_bomb_is_bounded_without_oom`, `::security_lzw_and_ascii85_respect_decompressed_size_cap`, `::predictors_tiff_and_png_all_filters_decode_accurately`, `fuzz/fuzz_targets/decode_filters.rs` |
| Deeply nested arrays and dictionaries | Thousands of nested `[` or `<<` tokens | Nesting deeper than `max_nested_object_level` (20) and more than `max_nested_objects_count` (50,000) values and keys in one object are refused, as FPDI refuses them | `crates/laravel-rust-pdf-merge-core/tests/security.rs::security_deeply_nested_arrays_and_dicts_are_rejected` |
| Cross-reference tables and streams that point to themselves or to each other (`/Prev`, `/XRefStm`) | A `/Prev` whose offset is a section already read | The chain is followed section by section and an offset met twice is a cycle: `PdfError::CycleDetected` | `crates/laravel-rust-pdf-merge-core/tests/conformance.rs::conformance_parser_and_xref_match_php_fixtures` (`xref-cyclic-prev-rejected`) |
| Page trees with a cycle or a great depth; indirect objects that refer to each other | `3 0 obj 4 0 R` with `4 0 obj 3 0 R`; a `/Pages` node among its own kids | The page tree is walked with a stack, not by recursion, and a node met twice is a cycle; an object read while it is being read is a cycle. Both are `PdfError::CycleDetected`. A resource is copied into the output once, whatever number of pages name it | `crates/laravel-rust-pdf-merge-core/tests/conformance.rs::conformance_parser_and_xref_match_php_fixtures` (`parser-cyclic-indirect-ref-error`), `::conformance_reader_and_pages_match_php_fixtures` (`page-cyclic-pages-tree`) |
| Huge `/Size`, `/Count`, `/W`, `/Index` and `/N`; a `/Length` beyond the document; an object stream inside an object stream | `xref` `0 999999999`, an `/ObjStm` whose `/N` is in the millions | The entries that exist are counted against `max_xref_entries` (500,000), objects read against `max_object_count` (500,000), pages against `max_pages` (100,000), the `/N` of an object stream against `max_object_stream_objects` (10,000). A declared count costs nothing until the values exist, a stream ends where the document does, and every object read goes through the same counters | `crates/laravel-rust-pdf-merge-core/tests/security.rs::security_xref_entries_cap_counts_entries_that_exist`, `::security_input_size_cap_rejects_oversized_pdf`, `::security_malformed_inputs_never_panic` |
| Work and memory that grow faster than the document | Many pages that share one large content stream or inherit one large `/Resources` dictionary: FPDI writes these once per page | Pages share what they inherit while they are read; the output stops at `max_output_bytes` (256 MiB) | `crates/laravel-rust-pdf-merge-core/tests/security.rs::importing_every_page_of_a_large_document_stays_within_a_time_limit`, `::pages_that_inherit_a_large_resources_dictionary_merge_within_a_time_limit`, `::pages_that_share_one_content_stream_get_a_copy_each_up_to_the_output_limit` |
| A panic on malformed input | Truncated streams, strings and comments that never close, offsets outside the document | `#![forbid(unsafe_code)]`; `clippy::unwrap_used` and `clippy::expect_used` are denied in library code; slices are cut at the bounds of the document | `crates/laravel-rust-pdf-merge-core/tests/security.rs::security_malformed_inputs_never_panic`, `fuzz/fuzz_targets/parse_pdf.rs` |
| Encrypted PDFs | A trailer or cross-reference stream with an `/Encrypt` entry | `PdfError::Encrypted` before any page is read, as FPDI throws `CrossReferenceException::ENCRYPTED`. Nothing is decrypted | `crates/laravel-rust-pdf-merge-core/tests/security.rs::an_encrypted_document_is_refused_and_a_signed_one_is_imported_unsigned`, `::conformance_parser_and_xref_match_php_fixtures` (`xref-encrypted-rejected`) |
| Signed PDFs | A document with a signature | Not a threat to the parser. The pages are imported and the signature is not: the merged document is unsigned, as it is with FPDI | `crates/laravel-rust-pdf-merge-core/tests/security.rs::an_encrypted_document_is_refused_and_a_signed_one_is_imported_unsigned` |
| HTTP header injection via `setFileName` | `\r\n` or path separators in download/stream filename | `validate_filename` rejects control characters (`< 0x20`, `0x7F`), `/`, and `\`; `content_disposition` emits RFC 6266 / RFC 8187 encoding | `crates/laravel-rust-pdf-merge/tests/adapter.rs::http_responses_reject_header_injection_in_filename`, `fuzz/fuzz_targets/parse_page_selection.rs` |
| Temporary file leaks or race conditions | Writing `addString` inputs to disk like PHP `laravel-pdfmerger` | `PdfMerger::add_bytes` keeps source PDFs purely in memory; no temporary files are created | `crates/laravel-rust-pdf-merge-core/src/merger.rs` |

## Residual responsibilities for applications

- Enforce request body size limits and rate limiting at the HTTP edge before reading uploaded PDFs into memory.
- Validate and sandbox any user-supplied filesystem paths before passing them to `add_pdf` or `save`.
- Tune `PdfMergeConfig` / `ParserLimits` down when processing untrusted public uploads in memory-constrained environments.
- Treat rendered output PDFs as untrusted viewer content if source PDFs contain untrusted annotations or link URIs; `import_external_links` defaults to `false`.

Vulnerability reports follow [SECURITY.md](../SECURITY.md).
