# Security

Security bounds enforced when parsing untrusted PDF files, how to tighten `ParserLimits`, HTTP header protections, and what your application still needs to enforce.

## Trust boundaries

This package parses untrusted PDF byte streams (`PdfParser`, `PdfReader`, `Fpdi`, `PdfMerger`) and formats HTTP response headers (`stream`, `download`, `content_disposition`). It uses `#![forbid(unsafe_code)]`, denies `unwrap()` and `expect()` in library code, and never shells out to external commands.

## Built-in protections and limits

Every parser entry point enforces [`ParserLimits`](../design/threat-model.md):

| Bound | Default | Protects against |
| --- | --- | --- |
| `max_input_bytes` | 64 MiB | Oversized raw PDF buffers |
| `max_decompressed_stream_bytes` | 32 MiB | A compression bomb in one stream, with any filter and at every stage of a chain of filters |
| `max_total_decompressed_bytes` | 128 MiB | Many streams that each stay under the limit above, in one document |
| `max_nested_object_level` | 20 | Stack overflow from deeply nested arrays and dictionaries, and from a long run of `N G obj` heads around one value |
| `max_nested_objects_count` | 50,000 | CPU exhaustion from massive direct collections |
| `max_xref_entries` | 500,000 | Memory exhaustion from a cross-reference table with very many entries |
| `max_object_count` | 500,000 | Unbounded object parsing or resource graph copying |
| `max_object_stream_objects` | 10,000 | An object stream whose `/N` is above the limit |
| `max_output_bytes` | 256 MiB | A small document whose pages share one large content stream or one large `/Resources` dictionary, which are written once per page |
| `max_pages` | 100,000 | A page tree with more pages than the limit |
| `trailer_search_length` | 5500 bytes | The window at the end of the document in which `startxref` is looked for |

Three more bounds are the same for every document. They are not fields of `ParserLimits`:

| Bound | Value | Protects against |
| --- | --- | --- |
| `MAX_CHAIN_STEPS` | 1,000,000 steps | A chain of references, or a walk up `/Parent` or down `/Pages`, that is walked again for every use. The first step of a chain and the first `FREE_CHAIN_NODES` (64) nodes of a walk cost nothing |
| `MAX_LINK_VALUES` | 1,000,000 values | Links that each hold a flattened copy of a large annotation dictionary |
| Bytes read more than once | 4 × (input + bytes decoded) + 1 MiB | Objects that start inside each other, so that each one reads on to the end of the document, and searches that each cover the document again. An honest document reads each of its bytes once or twice |

Every byte the reader goes over counts as read more than once, each time it goes over it: the span of an object whenever it is read, also when it cannot be read; a search for `endstream` or `trailer`, from where it starts to the word it finds; the white space and comments skipped before a keyword; the bytes each filter of a chain reads; the length of a hexadecimal link address before it is decoded; four bytes for every entry of an annotation dictionary that is flattened for a link; and four bytes for every item of a `/Contents` array and every entry of `/Annots` that is looked at. Decoding is charged with what it made also when it fails, and a stream without a filter is charged each time the content of a page names it. The addresses and strings of links count toward `max_output_bytes` while the links are read. A limit that is passed ends the reading at once, also where another error would only leave the content of a page or a link out. [`PdfParser::read_cost`](https://docs.rs/laravel-rust-pdf-merge-core) returns the bytes covered, the bytes decoded, the chain steps and the link values of a document so far.

FPDI has four of the limits above: `max_decompressed_stream_bytes`, `max_nested_object_level`, `max_nested_objects_count` and `trailer_search_length` have the values of `setasign/fpdi` 2.6.12. The others are this port's own, and they are why a document can be refused here that PHP merges. `max_xref_entries` counts the entries that exist, as FPDI reads them: a `/Size` far larger than the table costs nothing.

Additional safeguards:

- **Cycle detection:** Cyclic `/Prev` offsets, cyclic `/Pages` or `/Parent` nodes, and cyclic indirect references return `PdfError::CycleDetected`. Page trees and cross-reference chains are walked without recursion, so depth alone is no risk.
- **Encrypted PDFs:** Documents with a trailer `/Encrypt` entry return `PdfError::Encrypted` before reading page contents, as FPDI throws `CrossReferenceException::ENCRYPTED`. The port does not decrypt.
- **Signed PDFs:** a signature is not encryption. The pages are imported, their URI links are kept, and the merged document is unsigned: the port writes no `/AcroForm`, no `/Sig` and no `/ByteRange`, as FPDI writes none. Sign the merged document again where it has to be signed.
- **No temporary files:** `PdfMerger::add_bytes` keeps input PDFs strictly in memory.
- **Safe HTTP filenames:** `validate_filename` and `content_disposition` reject CR/LF control characters and path separators (`/` and `\`), preventing HTTP response splitting in `stream()` and `download()`.

## Tightening limits for public uploads

When merging PDFs uploaded by unauthenticated users, configure stricter bounds via environment variables (`PDF_MERGE_MAX_*`) or `ParserLimits`:

```rust
use laravel_rust_pdf_merge::{ParserLimits, PdfMerger};

fn restricted_merger() -> PdfMerger {
    let limits = ParserLimits::new()
        .with_max_input_bytes(8 * 1024 * 1024)
        .with_max_decompressed_stream_bytes(4 * 1024 * 1024)
        .with_max_pages(100)
        .with_max_object_count(20_000);
    PdfMerger::new().with_limits(limits)
}
```

## Application responsibilities

- Enforce upload size limits, concurrency caps, and rate limiting at your reverse proxy or HTTP middleware before reading bodies into memory.
- Validate any user-supplied file paths against an allowlisted directory before calling `add_pdf`, `set_source_file`, or `save`.
- Leave `ImportOptions::import_external_links` at its default (`false`) unless you trust link URIs inside source PDFs.

See the full [threat model](../design/threat-model.md) and our [security policy](../SECURITY.md) for private vulnerability reporting.
