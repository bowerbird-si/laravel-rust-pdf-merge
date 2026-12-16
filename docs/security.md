# Security

Security bounds enforced when parsing untrusted PDF files, how to tighten `ParserLimits`, HTTP header protections, and what your application still needs to enforce.

## Trust boundaries

This package parses untrusted PDF byte streams (`PdfParser`, `PdfReader`, `Fpdi`, `PdfMerger`) and formats HTTP response headers (`stream`, `download`, `content_disposition`). It uses `#![forbid(unsafe_code)]`, denies `unwrap()` and `expect()` in library code, and never shells out to external commands.

## Built-in protections and limits

Every parser entry point enforces [`ParserLimits`](../design/threat-model.md):

| Bound | Default | Protects against |
| --- | --- | --- |
| `max_input_bytes` | 64 MiB | Oversized raw PDF buffers |
| `max_decompressed_stream_bytes` | 32 MiB | Zlib, LZW, ASCII85, and multi-stream decompression bombs |
| `max_nested_object_level` | 20 | Stack overflow from deeply nested arrays and dictionaries |
| `max_nested_objects_count` | 50,000 | CPU exhaustion from massive direct collections |
| `max_indirect_ref_depth` | 64 | Long indirect reference chains (combined with cycle detection) |
| `max_xref_chain_depth` | 128 | Long or cyclic `/Prev` and `/XRefStm` chains |
| `max_xref_entries` | 500,000 | Memory exhaustion from inflated xref `/Size` or `/Index` headers |
| `max_object_count` | 500,000 | Unbounded object parsing or resource graph copying |
| `max_page_tree_depth` | 128 | Deep or cyclic `/Pages` and `/Parent` trees |
| `max_pages` | 100,000 | Inflated `/Pages /Count` declarations |

Additional safeguards:

- **Cycle detection:** Cyclic `/Prev` offsets, cyclic `/Pages` or `/Parent` nodes, and cyclic indirect references return `PdfError::CycleDetected`.
- **Encrypted PDFs:** Documents with a trailer `/Encrypt` entry return `PdfError::Encrypted` before reading page contents.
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
