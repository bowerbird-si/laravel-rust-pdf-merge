# Troubleshooting

Common `PdfError` variants returned while parsing, importing, or merging PDFs, why they occur, and how to resolve them.

## `PdfError::Encrypted`

- **Symptom:** `set_source_bytes`, `set_source_file`, or `merge` fails with `PDF document is encrypted and cannot be processed`.
- **Cause:** The source PDF declares an `/Encrypt` dictionary in its trailer or cross-reference stream. Neither `setasign/fpdi` nor this crate decrypts password-protected or permission-encrypted PDFs.
- **Fix:** Decrypt the source PDF before passing it to `Fpdi` or `PdfMerger`, or catch `PdfError::Encrypted` and inform the user that password-protected PDFs are not accepted.

## `PdfError::LimitExceeded`

- **Symptom:** Parsing or merging a large or complex PDF fails with `security limit exceeded: ...`.
- **Cause:** The document tripped one of the default [`ParserLimits`](security.md#built-in-protections-and-limits) (for example, `max_input_bytes`, `max_decompressed_stream_bytes`, `max_nested_object_level`, `max_xref_entries`, or `max_object_count`).
- **Fix:** Verify the file is legitimate and not a decompression bomb or malformed file. The message names the limit. For trusted large documents, raise the specific limit with `ParserLimits`, or, for the five limits the Laravel adapter reads from the environment, with their `PDF_MERGE_MAX_*` variable. Three bounds are the same for every document and cannot be raised: the bytes a document may read more than once, its steps in chains of references and in page tree walks, and the values its links hold.

## `PdfError::CycleDetected`

- **Symptom:** Reading cross-references, pages, or indirect objects fails with `cyclic PDF structure detected: ...`.
- **Cause:** The input PDF contains a cycle in its trailer `/Prev` chain, `/Pages` tree, `/Parent` chain, or indirect references.
- **Fix:** Reject the malformed file. Cycle detection prevents infinite recursion and cannot be bypassed safely.

## `PdfError::UnsupportedFilter`

- **Symptom:** Reading a stream fails with `unsupported stream filter: ...`.
- **Cause:** A stream that has to be decoded uses a filter outside `FlateDecode` (`Fl`), `LZWDecode` (`LZW`), `ASCII85Decode` (`A85`) and `ASCIIHexDecode` (`AHx`), such as `DCTDecode` or `JPXDecode` in a page's content. A `Crypt` filter passes its data through unchanged, as in FPDI, except `/Name /Identity`, which FPDI reports as unsupported.
- **Fix:** Note that single-stream pages are passed through verbatim during `import_page` without decoding; image XObjects (`DCTDecode`, `JPXDecode`, etc.) referenced in `/Resources` are also copied verbatim. This error occurs only when a multi-stream page content stream or an object/xref stream uses an unsupported filter.

## `PdfError::InvalidArgument`

- **Symptom:** `import_page`, `get_template_size`, `use_template`, `download`, or `stream` fails with `invalid argument: ...`.
- **Cause:** Common triggers include calling `import_page` before `set_source_bytes`/`set_source_file`, passing a 0 or out-of-range page number, passing width or height `<= 0`, passing a rotation not divisible by 90, or setting a filename containing `\r`, `\n`, `/`, or `\`. It is also what a page box of infinite width or height gives, with the message `width or height parameter needs to be larger than zero`: FPDI imports such a page with an infinite width.
- **Fix:** Remember that PDF page numbers are 1-based (`1..=page_count`), template dimensions must be strictly positive, and filenames passed to `set_file_name` must be plain basenames without control characters.

## `PdfError::Merger("no PDFs to merge")`

- **Symptom:** `merger.merge(None)` or `merger.duplex_merge(None)` fails immediately.
- **Cause:** No documents were queued with `add_pdf` or `add_bytes` (or `init()` cleared the queue).
- **Fix:** Queue at least one document before calling `merge` or `duplex_merge`.
