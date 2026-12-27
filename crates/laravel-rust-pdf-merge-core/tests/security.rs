//! Security, resource-limit, PDF 1.5+ compressed XRef/ObjStm, predictor, and adversarial parser tests.

use std::io::Write;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::ZlibEncoder;
use laravel_rust_pdf_merge_core::{
    DispositionKind, Fpdi, ImportOptions, MAX_CHAIN_STEPS, Orientation, PageBoundary, PageSelection,
    PageSize, ParserLimits, PdfArray, PdfDictionary, PdfError, PdfIndirectRef, PdfMerger, PdfParser,
    PdfReader, PdfValue, Unit, UseTemplateOptions, content_disposition, decode_ascii85, decode_flate,
    decode_lzw, decode_predictor, validate_filename,
};
use tempfile::tempdir;

/// A document written object by object. `finish` closes it with a cross-reference table that
/// lists the objects by number, with a free entry for each number that was not written.
struct Document {
    data: Vec<u8>,
    offsets: Vec<(usize, usize)>,
}

impl Document {
    fn new() -> Self {
        Self {
            data: b"%PDF-1.4\n".to_vec(),
            offsets: Vec::new(),
        }
    }

    /// Writes `num 0 obj` with `body`, and where that object starts.
    fn object(&mut self, num: usize, body: &str) {
        self.offsets.push((num, self.data.len()));
        self.raw(format!("{num} 0 obj\n{body}\nendobj\n").as_bytes());
    }

    /// Writes a stream object: `num 0 obj`, its `dict`, and `data` between `stream` and `endstream`.
    fn stream(&mut self, num: usize, dict: &str, data: &[u8]) {
        self.offsets.push((num, self.data.len()));
        self.raw(format!("{num} 0 obj\n{dict}\nstream\n").as_bytes());
        self.raw(data);
        self.raw(b"\nendstream\nendobj\n");
    }

    /// Where the object written under `num` starts.
    fn offset(&self, num: usize) -> usize {
        self.offsets
            .iter()
            .find(|&&(written, _)| written == num)
            .map_or(0, |&(_, offset)| offset)
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
    }

    fn finish(mut self, trailer: &str) -> Vec<u8> {
        self.offsets.sort_unstable();
        let size = 1 + self.offsets.last().map_or(0, |&(num, _)| num);
        let mut offsets = vec![None; size];
        for &(num, offset) in &self.offsets {
            offsets[num] = Some(offset);
        }
        let mut table = format!("xref\n0 {size}\n0000000000 65535 f \n").into_bytes();
        for offset in offsets.into_iter().skip(1) {
            match offset {
                Some(offset) => {
                    table.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
                }
                None => table.extend_from_slice(b"0000000000 00000 f \n"),
            }
        }
        let startxref = self.data.len();
        self.raw(&table);
        self.raw(format!("trailer\n{trailer}\nstartxref\n{startxref}\n%%EOF\n").as_bytes());
        self.data
    }
}

#[test]
fn security_zlib_bomb_is_bounded_without_oom() {
    // Compress 2 MiB of zeroes (tiny compressed payload ~2 KiB) and decode with a 64 KiB cap.
    let payload = vec![0u8; 2 * 1024 * 1024];
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&payload).expect("write zeros");
    let bomb = enc.finish().expect("finish zlib bomb");
    assert!(bomb.len() < 8192, "compressed payload should be tiny");

    let err = decode_flate(&bomb, 64 * 1024).expect_err("must reject zlib bomb");
    assert!(matches!(err, PdfError::LimitExceeded(_)), "got {err:?}");
}

#[test]
fn security_lzw_and_ascii85_respect_decompressed_size_cap() {
    // ASCII85 'z' expands 1 byte to 4 zero bytes; 100 'z's = 400 bytes > 128 cap
    let a85_bomb = vec![b'z'; 100];
    let err = decode_ascii85(&a85_bomb, 128).expect_err("must reject oversized ASCII85");
    assert!(matches!(err, PdfError::LimitExceeded(_)), "got {err:?}");

    // Truncated / malformed LZW inputs must never panic
    for bad in [
        &b"\x80"[..],
        &b"\xFF\xFF\xFF\xFF"[..],
        &b"\x00\x01\x02"[..],
        &b""[..],
    ] {
        let _ = decode_lzw(bad, true, 1024);
    }
}

#[test]
fn security_deeply_nested_arrays_and_dicts_are_rejected() {
    let mut nested = String::from("%PDF-1.4\n1 0 obj\n");
    for _ in 0..40 {
        nested.push('[');
    }
    nested.push('1');
    for _ in 0..40 {
        nested.push(']');
    }
    nested.push_str("\nendobj\n");
    let xref_off = nested.len();
    nested.push_str(&format!(
        "xref\n0 2\n0000000000 65535 f \n0000000009 00000 n \ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n"
    ));

    let parser = PdfParser::from_bytes_with_limits(
        nested.into_bytes(),
        ParserLimits::new().with_max_nested_object_level(10),
    )
    .expect("parser");
    let err = parser
        .get_indirect_object(1)
        .expect_err("must reject deep nesting");
    assert!(matches!(err, PdfError::LimitExceeded(_)), "got {err:?}");
}

#[test]
fn security_input_size_cap_rejects_oversized_pdf() {
    let huge = vec![b' '; 2048];
    let err = PdfParser::from_bytes_with_limits(huge, ParserLimits::new().with_max_input_bytes(1024))
        .expect_err("must reject oversized PDF");
    assert!(matches!(err, PdfError::LimitExceeded(_)), "got {err:?}");
}

#[test]
fn security_xref_entries_cap_counts_entries_that_exist() {
    // FPDI reads the entries of a subsection only when an object is looked up, so a count far
    // larger than the table costs nothing: the cross-reference parses, and only objects with an
    // entry are found.
    let crafted = b"%PDF-1.4\nxref\n0 999999999\n0000000000 65535 f \ntrailer\n<< /Size 999999999 /Root 1 0 R >>\nstartxref\n9\n%%EOF\n";
    let parser =
        PdfParser::from_bytes_with_limits(crafted.to_vec(), ParserLimits::new().with_max_xref_entries(1000))
            .expect("parser");
    let xref = parser
        .cross_reference()
        .expect("a declared count is only an upper bound");
    assert!(xref.get_entry(1).is_none(), "no entry exists for object 1");
    assert!(matches!(parser.catalog(), Err(PdfError::CrossReference(_))));

    // The entries that do exist are counted.
    let mut table = String::from("%PDF-1.4\nxref\n0 1002\n0000000000 65535 f \n");
    for _ in 0..1001 {
        table.push_str("0000000009 00000 n \n");
    }
    table.push_str("trailer\n<< /Size 1002 /Root 1 0 R >>\nstartxref\n9\n%%EOF\n");
    let parser = PdfParser::from_bytes_with_limits(
        table.into_bytes(),
        ParserLimits::new().with_max_xref_entries(1000),
    )
    .expect("parser");
    let err = parser
        .cross_reference()
        .expect_err("must reject more entries than the cap");
    assert!(matches!(err, PdfError::LimitExceeded(_)), "got {err:?}");
}

#[test]
fn security_malformed_inputs_never_panic() {
    let inputs: &[&[u8]] = &[
        b"",
        b"%PDF-",
        b"%PDF-1.4\nstartxref\n-1\n%%EOF",
        b"%PDF-1.4\nstartxref\n99999999999999999999\n%%EOF",
        b"%PDF-1.4\n1 0 obj\n<< /Length 999999999 >>\nstream\nabc",
        b"%PDF-1.4\nxref\n0 1\nshort\ntrailer\n<< /Size 1 >>\nstartxref\n9\n%%EOF",
        b"%PDF-1.4\n1 0 obj\n(unterminated ((string \\",
        b"%PDF-1.4\n1 0 obj\n<deadbeef",
        b"%PDF-1.4\n1 0 obj\n<< /A 1 0 R >>\nendobj\nxref\n0 2\n0000000000 65535 f \n0000000009 00000 n \ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n38\n%%EOF",
    ];
    for raw in inputs {
        if let Ok(parser) = PdfParser::from_bytes(raw.to_vec()) {
            let _ = parser.pdf_version();
            let _ = parser.cross_reference();
            let reader = PdfReader::new(parser);
            if let Ok(n) = reader.page_count()
                && n > 0
            {
                let _ = reader.page(1);
            }
        }
        let mut fpdi = Fpdi::default();
        if fpdi.set_source_bytes(raw.to_vec()).is_ok() {
            let _ = fpdi.import_page(1);
        }
    }
}

#[test]
fn security_compressed_xref_and_object_stream_import_roundtrip() {
    let pdf_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("root")
        .join("conformance/fixtures/pdfs/compressed_xref.pdf");
    let bytes = std::fs::read(pdf_path).expect("read compressed_xref.pdf");

    let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Pt, PageSize::A4);
    fpdi.set_compression(false);
    let count = fpdi
        .set_source_bytes(bytes)
        .expect("parse PDF 1.5 compressed xref");
    assert_eq!(count, 1);

    let tpl = fpdi.import_page(1).expect("import page from ObjStm");
    fpdi.add_page(None, None, 0).expect("add page");
    fpdi.use_template(&tpl, UseTemplateOptions::new().with_adjust_page_size(true))
        .expect("use template");
    let out = fpdi.output().expect("output merged pdf");

    let reader = PdfReader::from_bytes(out).expect("re-parse output");
    assert_eq!(reader.pdf_version().expect("ver"), "1.5");
    assert_eq!(reader.page_count().expect("pages"), 1);
}

#[test]
fn clones_of_a_dictionary_or_array_stay_independent_values() {
    // Pages that inherit one dictionary hold it through clones. A change made to one page's
    // copy must not show in any other page, whatever way it is made.
    let mut resources = PdfDictionary::new();
    for i in 0..32 {
        resources.insert(format!("Font{i}"), PdfValue::Integer(i));
    }
    let mut page = PdfDictionary::new();
    page.insert("Resources", PdfValue::Dictionary(resources));
    page.insert(
        "Annots",
        PdfValue::Array(vec![PdfValue::Integer(1), PdfValue::Integer(2)].into()),
    );

    let mut other = page.clone();
    assert_eq!(other, page);
    other.insert("Rotate", PdfValue::Integer(90));
    other.insert("Annots", PdfValue::Integer(0));
    for (_, value) in other.iter_mut() {
        if let PdfValue::Dictionary(dict) = value {
            dict.insert("Font0", PdfValue::Integer(-1));
            dict.remove("Font1");
            dict.insert("ProcSet", PdfValue::Name("PDF".to_owned()));
        }
    }
    assert_eq!(
        other
            .get("Resources")
            .and_then(|v| v.as_dict().ok())
            .map(PdfDictionary::len),
        Some(32)
    );
    assert_eq!(other.get("Annots").and_then(|v| v.as_i64().ok()), Some(0));

    let inherited = page
        .get("Resources")
        .and_then(|v| v.as_dict().ok())
        .expect("resources");
    assert_eq!(inherited.len(), 32);
    assert_eq!(inherited.get("Font0").and_then(|v| v.as_i64().ok()), Some(0));
    assert_eq!(inherited.get("Font1").and_then(|v| v.as_i64().ok()), Some(1));
    assert!(inherited.get("ProcSet").is_none());
    assert!(page.get("Rotate").is_none());
    assert_eq!(
        page.get("Annots").and_then(|v| v.as_array().ok()),
        Some(&[PdfValue::Integer(1), PdfValue::Integer(2)][..])
    );

    let array = PdfArray::from(vec![PdfValue::Integer(1), PdfValue::Integer(2)]);
    let mut copy = array.clone();
    assert_eq!(copy, array);
    copy[1] = PdfValue::Integer(9);
    copy.push(PdfValue::Integer(3));
    assert_eq!(array.to_vec(), vec![PdfValue::Integer(1), PdfValue::Integer(2)]);
    assert_eq!(
        copy.to_vec(),
        vec![PdfValue::Integer(1), PdfValue::Integer(9), PdfValue::Integer(3)]
    );
}

#[test]
fn pages_inheriting_one_resources_dictionary_each_get_a_copy_in_the_output() {
    // FPDI writes a page's resources into its own form XObject, so a dictionary that pages
    // share is in the output once per page; the objects it names are copied once.
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(
        2,
        "<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 /Resources << /ProcSet [/PDF] /Font << /Shared-F0 7 0 R >> >>",
    );
    for num in 3..=5 {
        pdf.object(
            num,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 6 0 R >>",
        );
    }
    pdf.object(6, "<< /Length 4 >>\nstream\nq Q\nendstream");
    pdf.object(7, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");

    let mut merger = PdfMerger::new();
    merger
        .add_bytes(pdf.finish("<< /Size 8 /Root 1 0 R >>"), PageSelection::All, None)
        .expect("add");
    merger.merge(None).expect("merge");
    let out = String::from_utf8_lossy(&merger.output().expect("output")).into_owned();
    assert_eq!(
        out.matches("/Shared-F0").count(),
        3,
        "every page offers the shared font"
    );
    assert_eq!(out.matches("/ProcSet [/PDF ]").count(), 3);
    assert_eq!(
        out.matches("/BaseFont /Helvetica").count(),
        1,
        "the font is copied once"
    );
}

#[test]
fn an_object_that_two_subsections_list_is_read_from_the_first() {
    // FPDI's reader for cross-reference tables keeps the entry of the first subsection that
    // lists an object, a free entry included.
    let overlap = |first: Option<usize>| {
        let mut pdf = Document::new();
        pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
        pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        pdf.object(
            3,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>",
        );
        pdf.object(4, "<< /Length 4 >>\nstream\nq Q\nendstream");
        // The first subsection lists object 3 as `first`: free, at another object, or where it
        // is. The second lists it where it is, and object 4 with it.
        let first = match first {
            Some(3) => format!("{:010} 00000 n ", pdf.offset(3)),
            Some(other) => format!("{:010} 00000 n ", pdf.offset(other)),
            None => "0000000000 00000 f ".to_owned(),
        };
        let startxref = pdf.data.len();
        let table = format!(
            "xref\n0 4\n0000000000 65535 f \n{:010} 00000 n \n{:010} 00000 n \n{first}\n3 2\n{:010} 00000 n \n{:010} 00000 n \ntrailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{startxref}\n%%EOF\n",
            pdf.offset(1),
            pdf.offset(2),
            pdf.offset(3),
            pdf.offset(4)
        );
        pdf.raw(table.as_bytes());
        pdf.data
    };

    let reader = PdfReader::from_bytes(overlap(Some(3))).expect("the table parses");
    assert_eq!(reader.page_count().expect("count"), 1);
    assert!(reader.page(1).is_ok(), "listed where it is, in both subsections");

    for first in [None, Some(1)] {
        let reader = PdfReader::from_bytes(overlap(first)).expect("the table parses");
        assert_eq!(
            reader.page_count().expect("count"),
            1,
            "the count comes from /Count"
        );
        assert!(
            matches!(reader.page(1), Err(PdfError::CrossReference(_))),
            "first listing: {first:?}"
        );
    }
}

#[test]
fn a_link_uri_is_written_as_the_document_holds_it() {
    // FPDI writes the URI of an imported link as the document holds it, a byte string that it
    // does not change (`FpdfTrait::_putlinks`): UTF-16BE with a byte-order mark, or a byte that
    // is not UTF-8.
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    pdf.object(
        3,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [4 0 R 5 0 R] >>",
    );
    pdf.object(
        4,
        "<< /Type /Annot /Subtype /Link /Rect [10 160 190 190] /A << /S /URI /URI <FEFF0068007400740070> >> >>",
    );
    pdf.object(
        5,
        "<< /Type /Annot /Subtype /Link /Rect [10 10 190 40] /A << /S /URI /URI (caf\\351) >> >>",
    );

    let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Pt, PageSize::A4);
    fpdi.set_source_bytes(pdf.finish("<< /Size 6 /Root 1 0 R >>"))
        .expect("source");
    let tpl = fpdi
        .import_page_with_options(1, ImportOptions::new().with_import_external_links(true))
        .expect("import with links");
    fpdi.add_page(None, None, 0).expect("add page");
    fpdi.use_template(&tpl, UseTemplateOptions::new())
        .expect("use template");
    let out = fpdi.output().expect("output");

    for uri in [
        &b"/URI (\xFE\xFF\x00h\x00t\x00t\x00p)"[..],
        &b"/URI (caf\xE9)"[..],
    ] {
        assert!(
            out.windows(uri.len()).any(|at| at == uri),
            "{} is missing from the output",
            String::from_utf8_lossy(uri)
        );
    }
}

#[test]
fn a_content_stream_that_is_passed_through_keeps_its_decode_parms() {
    // A page with one content stream keeps that stream, compressed as it is. FPDI copies its
    // /Filter and leaves /DecodeParms out, so that a stream with a predictor no longer decodes
    // in the document FPDI writes. The port copies both.
    let content = b"1 0 0 RG 10 10 m 100 100 l S";
    let mut predicted = vec![0];
    predicted.extend_from_slice(content);
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&predicted).expect("write");
    let compressed = enc.finish().expect("finish");

    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    pdf.object(
        3,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>",
    );
    pdf.stream(
        4,
        &format!(
            "<< /Length {} /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns {} /Colors 1 /BitsPerComponent 8 >> >>",
            compressed.len(),
            content.len()
        ),
        &compressed,
    );

    let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Pt, PageSize::A4);
    fpdi.set_source_bytes(pdf.finish("<< /Size 5 /Root 1 0 R >>"))
        .expect("source");
    let tpl = fpdi.import_page(1).expect("import");
    fpdi.add_page(None, None, 0).expect("add page");
    fpdi.use_template(&tpl, UseTemplateOptions::new())
        .expect("use template");
    let out = fpdi.output().expect("output");

    let form = out
        .windows(b"/Subtype /Form".len())
        .position(|at| at == b"/Subtype /Form")
        .expect("the form XObject");
    let start = form
        + out[form..]
            .windows(b"stream\n".len())
            .position(|at| at == b"stream\n")
            .expect("its stream")
        + b"stream\n".len();
    let end = start
        + out[start..]
            .windows(b"\nendstream".len())
            .position(|at| at == b"\nendstream")
            .expect("the end of its stream");
    let dict = &out[form..start];
    let filter = b"/Filter /FlateDecode /DecodeParms <</Predictor 12 ";
    assert!(
        dict.windows(filter.len()).any(|at| at == filter),
        "{}",
        String::from_utf8_lossy(dict)
    );
    let predicted_again = decode_flate(&out[start..end], 1 << 20).expect("the stream decodes");
    assert_eq!(
        decode_predictor(&predicted_again, 12, 1, 8, content.len(), 1 << 20).expect("unpredict"),
        content
    );
}

#[test]
fn importing_every_page_of_a_large_document_stays_within_a_time_limit() {
    // Reading one object must not depend on how many other objects the document has.
    const PAGES: usize = 100_000;
    // One array holds at most 50,000 values in FPDI, so the pages hang under four nodes.
    const PAGES_PER_NODE: usize = 25_000;
    const LIMIT: Duration = Duration::from_secs(120);

    let nodes = PAGES / PAGES_PER_NODE;
    let first_page = 3 + nodes;
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    let node_ids: String = (3..first_page).map(|num| format!("{num} 0 R ")).collect();
    pdf.object(
        2,
        &format!(
            "<< /Type /Pages /Kids [{node_ids}] /Count {PAGES} /MediaBox [0 0 200 200] /Resources << >> >>"
        ),
    );
    for node in 0..nodes {
        let kids: String = (first_page + node * PAGES_PER_NODE..first_page + (node + 1) * PAGES_PER_NODE)
            .map(|num| format!("{num} 0 R "))
            .collect();
        pdf.object(
            3 + node,
            &format!("<< /Type /Pages /Parent 2 0 R /Kids [{kids}] /Count {PAGES_PER_NODE} >>"),
        );
    }
    for page in 0..PAGES {
        let parent = 3 + page / PAGES_PER_NODE;
        pdf.object(
            first_page + page,
            &format!("<< /Type /Page /Parent {parent} 0 R >>"),
        );
    }
    let source = pdf.finish(&format!("<< /Size {} /Root 1 0 R >>", PAGES + 3 + nodes));

    let started = Instant::now();
    let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Pt, PageSize::A4);
    assert_eq!(
        fpdi.set_source_bytes(source).expect("source"),
        PAGES,
        "pages found"
    );
    for page in 1..=PAGES {
        fpdi.import_page(page).expect("import");
    }
    let took = started.elapsed();
    eprintln!("importing {PAGES} pages took {took:?}");
    assert!(
        took < LIMIT,
        "importing {PAGES} pages took {took:?}, the limit is {LIMIT:?}"
    );
}

#[test]
fn pages_that_share_one_content_stream_get_a_copy_each_up_to_the_output_limit() {
    // FPDI writes the content stream of a page into the page's own form XObject, so pages that
    // share one stream have it once each in the output. The limit on the size of the output
    // ends the merge where the copies would pass it.
    let content = vec![b'q'; 64 * 1024];
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 >>");
    for num in 3..=5 {
        pdf.object(
            num,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 6 0 R >>",
        );
    }
    pdf.stream(6, "<< /Length 65536 >>", &content);
    let source = pdf.finish("<< /Size 7 /Root 1 0 R >>");

    // Two copies of the stream fit in 150 KiB with the rest of the output, three do not.
    let merge = |pages: PageSelection| {
        let mut merger = PdfMerger::new().with_limits(ParserLimits::new().with_max_output_bytes(150 * 1024));
        merger.add_bytes(source.clone(), pages, None).expect("add");
        merger.merge(None).map(|_| ()).and_then(|()| merger.output())
    };
    let out = merge(PageSelection::Pages(vec![1, 2])).expect("two pages merge");
    assert_eq!(
        out.iter().filter(|&&byte| byte == b'q').count(),
        2 * content.len(),
        "once per page"
    );
    let err = merge(PageSelection::All).expect_err("three copies do not fit");
    assert!(matches!(err, PdfError::LimitExceeded(_)), "got {err:?}");
}

#[test]
fn pages_that_inherit_a_large_resources_dictionary_merge_within_a_time_limit() {
    // FPDI writes a page's resources into the page's own form XObject, so a dictionary that
    // every page inherits is in the output once per page. The pages share what they inherit
    // while they are read.
    const PAGES: usize = 20_000;
    const ENTRIES: usize = 300;
    const LIMIT: Duration = Duration::from_secs(120);

    let mut entries = String::new();
    for i in 0..ENTRIES {
        entries.push_str(&format!("/Name{i} {i} "));
    }
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    let kids: String = (3..PAGES + 3).map(|num| format!("{num} 0 R ")).collect();
    pdf.object(
        2,
        &format!(
            "<< /Type /Pages /Kids [{kids}] /Count {PAGES} /MediaBox [0 0 200 200] /Resources << {entries} >> >>"
        ),
    );
    for num in 3..PAGES + 3 {
        pdf.object(num, "<< /Type /Page /Parent 2 0 R >>");
    }
    let source = pdf.finish(&format!("<< /Size {} /Root 1 0 R >>", PAGES + 3));

    let started = Instant::now();
    let mut merger = PdfMerger::new();
    merger.add_bytes(source, PageSelection::All, None).expect("add");
    merger.merge(None).expect("merge");
    merger.output().expect("output");
    let took = started.elapsed();
    eprintln!("merging {PAGES} pages that inherit {ENTRIES} entries took {took:?}");
    assert!(
        took < LIMIT,
        "merging {PAGES} pages took {took:?}, the limit is {LIMIT:?}"
    );
}

#[test]
fn an_encrypted_document_is_refused_and_a_signed_one_is_imported_unsigned() {
    // FPDI refuses an encrypted document, whatever its dictionary holds.
    let mut encrypted = Document::new();
    encrypted.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    encrypted.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    encrypted.object(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>");
    encrypted.object(4, "<< /Filter /Standard /V 1 >>");
    let source = encrypted.finish("<< /Size 5 /Root 1 0 R /Encrypt 4 0 R >>");
    let err = PdfParser::from_bytes(source.clone())
        .expect("the bytes are read")
        .cross_reference()
        .expect_err("encrypted");
    assert!(matches!(err, PdfError::Encrypted), "got {err:?}");
    let mut fpdi = Fpdi::default();
    let err = fpdi.set_source_bytes(source).expect_err("encrypted");
    assert!(matches!(err, PdfError::Encrypted), "got {err:?}");

    // A signed document is not encrypted. FPDI imports its pages, keeps their links, and
    // writes no form field and no signature: the document it writes is unsigned.
    let mut signed = Document::new();
    signed.object(
        1,
        "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >> >>",
    );
    signed.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    signed.object(
        3,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [4 0 R 5 0 R] >>",
    );
    signed.object(
        4,
        "<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /Rect [0 0 0 0] /V << /Type /Sig /Filter /Adobe.PPKLite /ByteRange [0 100 200 50] /Contents <00FF00FF> >> >>",
    );
    signed.object(
        5,
        "<< /Type /Annot /Subtype /Link /Rect [10 10 190 40] /A << /S /URI /URI (https://example.org) >> >>",
    );
    let source = signed.finish("<< /Size 6 /Root 1 0 R >>");
    let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Pt, PageSize::A4);
    fpdi.set_source_bytes(source).expect("a signed document is read");
    let tpl = fpdi
        .import_page_with_options(1, ImportOptions::new().with_import_external_links(true))
        .expect("import");
    fpdi.add_page(None, None, 0).expect("add page");
    fpdi.use_template(&tpl, UseTemplateOptions::new())
        .expect("use template");
    let out = fpdi.output().expect("output");
    let uri = &b"/URI (https://example.org)"[..];
    assert!(out.windows(uri.len()).any(|at| at == uri), "the link is kept");
    for absent in [
        &b"/AcroForm"[..],
        &b"/Sig"[..],
        &b"/ByteRange"[..],
        &b"/Widget"[..],
    ] {
        assert!(
            !out.windows(absent.len()).any(|at| at == absent),
            "{} is in the output",
            String::from_utf8_lossy(absent)
        );
    }
}

#[test]
fn predictors_tiff_and_png_all_filters_decode_accurately() {
    // TIFF Predictor 2 (horizontal differencing, 3 columns, 1 color, 8 bpc)
    // Original row: [10, 15, 25], encoded: [10, 5, 10]
    let tiff_decoded = decode_predictor(&[10, 5, 10], 2, 1, 8, 3, 1024).expect("tiff");
    assert_eq!(tiff_decoded, vec![10, 15, 25]);

    // PNG Predictor 15 (Optimum): row 0 None(0), row 1 Sub(1), row 2 Up(2), row 3 Avg(3), row 4 Paeth(4)
    let png_data = [
        0, 10, 20, 30, // None -> [10, 20, 30]
        1, 5, 5, 5, // Sub  -> [5, 10, 15]
        2, 1, 2, 3, // Up   -> [6, 12, 18]
        3, 4, 2, 1, // Avg  -> [4+(6/2)=7, 2+((7+12)/2)=11, 1+((11+18)/2)=15]
        4, 0, 0, 0, // Paeth -> [7, 11, 15]
    ];
    let png_decoded = decode_predictor(&png_data, 15, 1, 8, 3, 1024).expect("png");
    assert_eq!(
        png_decoded,
        vec![10, 20, 30, 5, 10, 15, 6, 12, 18, 7, 11, 15, 7, 11, 15]
    );
}

#[test]
fn page_selection_parse_and_save_and_header_sanitization() {
    assert_eq!(PageSelection::parse("ALL").expect("all"), PageSelection::All);
    assert_eq!(
        PageSelection::parse("1, 3, 5-7").expect("ranges"),
        PageSelection::Pages(vec![1, 3, 5, 6, 7])
    );
    assert!(PageSelection::parse("0").is_err());
    assert!(PageSelection::parse("5-2").is_err());
    assert!(PageSelection::parse("").is_err());

    // Header injection & traversal rejection in filename helper
    assert!(validate_filename("report.pdf").is_ok());
    assert!(validate_filename("bad\r\nX-Injected: 1").is_err());
    assert!(validate_filename("../secret.pdf").is_err());
    assert_eq!(
        content_disposition(DispositionKind::Attachment, "invoice-2026.pdf").expect("cd"),
        "attachment; filename=\"invoice-2026.pdf\""
    );
    assert_eq!(
        content_disposition(DispositionKind::Inline, "résumé.pdf").expect("cd utf8"),
        "inline; filename=\"r_sum_.pdf\"; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf"
    );

    // Save to filesystem + cleanUp
    let dir = tempdir().expect("tempdir");
    let out_path = dir.path().join("saved.pdf");

    let mut base = Fpdi::default();
    base.add_page(None, None, 0).expect("add page");
    let single = base.output().expect("single");
    base.clean_up();

    let mut merger = PdfMerger::new();
    merger.set_file_name("report.pdf");
    assert_eq!(merger.file_name(), "report.pdf");
    merger.add_bytes(single, PageSelection::All, None).expect("add");
    merger.merge(None).expect("merge");
    merger.save(Some(&out_path)).expect("save");
    let saved = std::fs::read(&out_path).expect("read saved");
    assert!(saved.starts_with(b"%PDF-"));
}

/// A document of one page whose page object and resources object each stand under `heads` heads
/// `N 0 obj` with numbers of their own; the first is the one `Document::object` writes.
fn document_with_heads(heads: usize) -> Vec<u8> {
    let head_runs = |first: usize| -> String {
        (first..first + heads - 1)
            .map(|number| format!("{number} 0 obj "))
            .collect()
    };
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    pdf.object(
        3,
        &format!(
            "{}<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R /Resources 5 0 R >>",
            head_runs(30)
        ),
    );
    pdf.stream(4, "<< /Length 4 >>", b"q Q");
    pdf.object(5, &format!("{}<< /ProcSet [/PDF] >>", head_runs(50)));
    pdf.finish("<< /Size 6 /Root 1 0 R >>")
}

#[test]
fn heads_around_a_value_are_read_up_to_the_nesting_limit() {
    // FPDI reads any number of `N G obj` heads around one value. The port reads as many as it
    // lets arrays and dictionaries nest.
    let level = ParserLimits::default().max_nested_object_level;
    let read = |heads: usize| -> laravel_rust_pdf_merge_core::Result<()> {
        let reader = PdfReader::from_bytes(document_with_heads(heads))?;
        reader.page(1)?.attribute("MediaBox", false)?;
        Ok(())
    };
    read(level).unwrap_or_else(|error| panic!("{level} heads: {error}"));
    assert!(
        matches!(read(level + 1), Err(PdfError::LimitExceeded(_))),
        "{} heads",
        level + 1
    );

    // A document inside the limit is imported and written with all its heads.
    let source = document_with_heads(level);
    let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Pt, PageSize::A4);
    fpdi.set_source_bytes(source).expect("source");
    let tpl = fpdi.import_page(1).expect("import");
    fpdi.add_page(None, None, 0).expect("page");
    fpdi.use_template(&tpl, UseTemplateOptions::new())
        .expect("template");
    let output = fpdi.output().expect("output");
    let output = String::from_utf8_lossy(&output)
        .split_whitespace()
        .collect::<String>();
    assert!(output.contains("/ProcSet[/PDF]"), "{output}");
}

#[test]
fn a_value_at_the_deepest_level_is_read_and_written() {
    // The arrays of an entry of the page's resources lie two levels below the page's dictionary:
    // the limit of 20 lets 18 of them stand around a value, whose own level is 20.
    let level = ParserLimits::default().max_nested_object_level;
    let nesting = level - 2;
    // A document whose page's resources hold `arrays` arrays around a value.
    let document = |arrays: usize| {
        let mut pdf = Document::new();
        pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
        pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        pdf.object(
            3,
            &format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R /Resources << /ProcSet {}1{} >> >>",
                "[".repeat(arrays),
                "]".repeat(arrays)
            ),
        );
        pdf.stream(4, "<< /Length 4 >>", b"q Q");
        pdf.finish("<< /Size 5 /Root 1 0 R >>")
    };
    let source = document(nesting);

    let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Pt, PageSize::A4);
    fpdi.set_source_bytes(source.clone()).expect("source");
    let tpl = fpdi.import_page(1).expect("import");
    fpdi.add_page(None, None, 0).expect("page");
    fpdi.use_template(&tpl, UseTemplateOptions::new())
        .expect("template");
    let output = String::from_utf8_lossy(&fpdi.output().expect("output")).into_owned();
    let proc_set = output
        .split("/ProcSet")
        .nth(1)
        .expect("the resources are written");
    let (before, after) = proc_set.split_once('1').expect("the value");
    let opens = before.chars().filter(|c| *c == '[').count();
    let closes = after
        .chars()
        .take_while(|c| *c == ']' || c.is_whitespace())
        .filter(|c| *c == ']')
        .count();
    assert_eq!((opens, closes), (nesting, nesting), "{proc_set}");

    // One array more is refused: the page is not imported.
    let import = |source: Vec<u8>| -> laravel_rust_pdf_merge_core::Result<()> {
        let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Pt, PageSize::A4);
        fpdi.set_source_bytes(source)?;
        fpdi.import_page(1).map(|_| ())
    };
    import(source).expect("the arrays at the limit are imported");
    let refused = import(document(nesting + 1));
    assert!(matches!(refused, Err(PdfError::LimitExceeded(_))), "{refused:?}");
}

/// A document of one page whose content names objects `10` to `10 + count`, each of them a
/// literal string that never closes, so that it reads on to the end of the document.
fn document_with_open_strings(count: usize, tail: usize) -> Vec<u8> {
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    let mut names = String::new();
    for object in 10..10 + count {
        names.push_str(&format!("{object} 0 R "));
    }
    pdf.object(
        3,
        &format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents [{names}] >>"),
    );
    for i in 0..count {
        pdf.offsets.push((10 + i, pdf.data.len()));
        pdf.raw(format!("{} 0 obj (", 10 + i).as_bytes());
    }
    pdf.raw(&vec![b'x'; tail]);
    pdf.finish(&format!("<< /Size {} /Root 1 0 R >>", 10 + count))
}

#[test]
fn objects_that_read_the_whole_document_again_and_again_are_refused() {
    // Each string covers about the whole document. A document may cover four times its size
    // and what it decoded, and 1 MiB more.
    let content = |count: usize| {
        let reader = PdfReader::from_bytes(document_with_open_strings(count, 60_000)).expect("document");
        let page = reader.page(1).expect("page 1");
        page.content_stream().map(|stream| stream.len())
    };
    assert!(matches!(content(5), Ok(0)), "{:?}", content(5));
    assert!(matches!(content(40), Err(PdfError::LimitExceeded(_))));
}

/// A document of one page whose annotations name object `10` `names` times. The object is an
/// array that never closes, so that reading it fails at the end of the document.
fn document_with_unreadable_object(names: usize, tail: usize) -> Vec<u8> {
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    pdf.object(
        3,
        &format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [{}] >>",
            vec!["10 0 R"; names].join(" ")
        ),
    );
    pdf.offsets.push((10, pdf.data.len()));
    pdf.raw(b"10 0 obj [");
    pdf.raw(&vec![b'x'; tail]);
    pdf.finish("<< /Size 11 /Root 1 0 R >>")
}

#[test]
fn an_object_that_cannot_be_read_is_counted_each_time_it_is_named() {
    // A link that cannot be read is left out, and a read that failed is not kept: every name
    // reads the object again, up to the end of the document. A document may cover four times
    // its size and 1 MiB more.
    let links = |names: usize| {
        let reader = PdfReader::from_bytes(document_with_unreadable_object(names, 60_000)).expect("document");
        reader
            .page(1)
            .expect("page 1")
            .external_links(PageBoundary::CropBox)
            .map(|links| links.len())
    };
    assert!(matches!(links(5), Ok(0)), "{:?}", links(5));
    assert!(matches!(links(40), Err(PdfError::LimitExceeded(_))));
}

#[test]
fn a_decoder_that_fails_is_counted_with_what_it_made() {
    // 500 `z` make 2000 zero bytes, then `*` is no ASCII85 character. The page's content names
    // the stream twice, against a limit of 3000 bytes for all decoding.
    let mut data = vec![b'z'; 500];
    data.push(b'*');
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    pdf.object(
        3,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents [4 0 R 4 0 R] >>",
    );
    pdf.stream(4, "<< /Length 501 /Filter /ASCII85Decode >>", &data);
    let source = pdf.finish("<< /Size 5 /Root 1 0 R >>");

    let limits = ParserLimits::new().with_max_total_decompressed_bytes(3000);
    let parser = PdfParser::from_bytes_with_limits(source, limits).expect("document");
    let reader = PdfReader::new(parser);
    let page = reader.page(1).expect("page 1");
    assert!(matches!(page.content_stream(), Err(PdfError::LimitExceeded(_))));
}

#[test]
fn a_stream_without_a_filter_is_counted_each_time_the_content_names_it() {
    // 1000 bytes read six times, against a limit of 5000 bytes for all decoding.
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    pdf.object(
        3,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents [4 0 R 4 0 R 4 0 R 4 0 R 4 0 R 4 0 R] >>",
    );
    pdf.stream(4, "<< /Length 1000 >>", &[b' '; 1000]);
    let source = pdf.finish("<< /Size 5 /Root 1 0 R >>");

    let limits = ParserLimits::new().with_max_total_decompressed_bytes(5000);
    let parser = PdfParser::from_bytes_with_limits(source, limits).expect("document");
    let reader = PdfReader::new(parser);
    let page = reader.page(1).expect("page 1");
    assert!(matches!(page.content_stream(), Err(PdfError::LimitExceeded(_))));
}

#[test]
fn a_table_with_many_empty_subsections_is_read() {
    // The reader moves on from each subsection header to the next; it does not compare each
    // one with every header before it.
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    pdf.object(
        3,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>",
    );
    pdf.stream(4, "<< /Length 4 >>", b"q Q");
    let source = pdf.finish("<< /Size 5 /Root 1 0 R >>");
    let table = source
        .windows(5)
        .position(|window| window == b"xref\n")
        .expect("table");
    let mut with_empty = source[..table + 5].to_vec();
    with_empty.extend(std::iter::repeat_n("0 0\n".as_bytes(), 20_000).flatten());
    with_empty.extend_from_slice(&source[table + 5..]);

    let reader = PdfReader::from_bytes(with_empty).expect("document");
    assert_eq!(reader.page_count().expect("page count"), 1);
    let page = reader.page(1).expect("page 1");
    assert_eq!(page.content_stream().expect("content"), b"q Q\n");
}

/// A document of one page whose cross-reference is a table, then a chain of `sections` sections
/// of 60 bytes whose last `/Prev` names the table again, then the word `trailer` on its own.
/// `startxref` names the first section. In every section the word `trailer` straddles two lines
/// of 20 bytes.
fn document_with_long_tables(sections: usize) -> Vec<u8> {
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    pdf.object(
        3,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>",
    );
    pdf.stream(4, "<< /Length 4 >>", b"q Q");
    // The table of the objects comes first; `startxref` is written again at the end.
    let main = pdf.data.len();
    let written = format!("startxref\n{main}\n%%EOF\n");
    let mut out = pdf.finish("<< /Size 5 /Root 1 0 R >>");
    let end = out.len() - written.len();
    out.truncate(end);
    let first = out.len();
    let mut chain = Vec::new();
    for section in 0..sections {
        // Every section names the next one; the last names the table, which names none.
        let next = if section + 1 < sections {
            first + (section + 1) * 60
        } else {
            main
        };
        let mut text = format!("xref 0 0\n               trailer<</Root 1 0 R/Prev {next}>>").into_bytes();
        text.resize(59, b' ');
        text.push(b'\n');
        chain.extend(text);
    }
    out.extend(chain);
    out.extend_from_slice(format!("trailer\nstartxref\n{first}\n%%EOF\n").as_bytes());
    out
}

#[test]
fn tables_that_scan_on_past_their_trailer_are_refused() {
    // The reader finds the word in no line of 20 bytes and scans on to the end of the document,
    // once per section of the chain. A document may cover four times its size and 1 MiB more.
    let read = |sections: usize| {
        PdfReader::from_bytes(document_with_long_tables(sections)).and_then(|reader| reader.page_count())
    };
    assert_eq!(read(2).expect("a short chain is read"), 1);
    assert!(matches!(read(400), Err(PdfError::LimitExceeded(_))));
}

/// The limit on the bytes a document may cover: four times its size and what it decoded, and
/// 1 MiB more.
fn covered_limit(size: usize, decoded: u64) -> u64 {
    4 * (size as u64 + decoded) + (1 << 20)
}

/// A document of one page whose content is `streams` streams with `stream_dict` for their
/// dictionary and `q Q` for their bytes. With `length_object`, that is the body of object 500,
/// for a `/Length` that names another object.
fn document_with_streams(streams: usize, stream_dict: &str, length_object: Option<&str>) -> Vec<u8> {
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    let names: Vec<String> = (0..streams).map(|i| format!("{} 0 R", 10 + i)).collect();
    pdf.object(
        3,
        &format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents [{}] >>",
            names.join(" ")
        ),
    );
    for stream in 0..streams {
        pdf.stream(10 + stream, stream_dict, b"q Q");
    }
    if let Some(body) = length_object {
        pdf.object(500, body);
    }
    pdf.finish("<< /Size 501 /Root 1 0 R >>")
}

/// The content of the page of a document, and the share of the limit on the bytes covered that
/// reading the document took.
fn content_and_covered_share(source: Vec<u8>) -> laravel_rust_pdf_merge_core::Result<(Vec<u8>, f64)> {
    let size = source.len();
    let reader = PdfReader::from_bytes(source)?;
    let content = reader.page(1)?.content_stream()?;
    let cost = reader.parser().read_cost();
    let share = cost.bytes_covered as f64 / covered_limit(size, cost.bytes_decoded) as f64;
    Ok((content, share))
}

#[test]
fn streams_without_a_length_are_read() {
    // Each stream ends at its own `endstream`, a few bytes on. A search counts what it went
    // over, up to its hit, so the document takes well under a quarter of what it may cover.
    let (content, share) = content_and_covered_share(document_with_streams(300, "<<>>", None)).expect("read");
    assert_eq!(content.iter().filter(|&&b| b == b'q').count(), 300);
    assert!(share < 0.25, "{share:.3}");
}

#[test]
fn a_wrong_length_is_read() {
    // The two bytes the streams name are followed by no `endstream`; each stream is read up to
    // its own.
    let (content, share) =
        content_and_covered_share(document_with_streams(300, "<< /Length 2 >>", None)).expect("read");
    assert_eq!(content.iter().filter(|&&b| b == b'q').count(), 300);
    assert!(share < 0.25, "{share:.3}");
}

#[test]
fn a_length_that_names_a_wrong_number_is_read() {
    let source = document_with_streams(300, "<< /Length 500 0 R >>", Some("1"));
    let (content, share) = content_and_covered_share(source).expect("read");
    assert_eq!(content.iter().filter(|&&b| b == b'q').count(), 300);
    assert!(share < 0.25, "{share:.3}");
}

/// Appends an incremental update to `out`: the objects, then a table for them with entries of
/// `entry_bytes` bytes to a line, a trailer whose `/Prev` names `prev`, and `startxref`. Gives
/// where the table starts.
fn add_update(
    out: &mut Vec<u8>,
    objects: &[(usize, String)],
    entry_bytes: usize,
    prev: usize,
    size: usize,
) -> usize {
    let mut offsets = Vec::new();
    for (num, body) in objects {
        offsets.push((*num, out.len()));
        out.extend_from_slice(format!("{num} 0 obj\n{body}\nendobj\n").as_bytes());
    }
    let table = out.len();
    let first = objects[0].0;
    out.extend_from_slice(format!("xref\n{first} {}\n", objects.len()).as_bytes());
    for (_, at) in offsets {
        let mut entry = format!("{at:010} 00000 n");
        while entry.len() + 1 < entry_bytes {
            entry.push(' ');
        }
        out.extend_from_slice(entry.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(
        format!("trailer\n<< /Size {size} /Root 1 0 R /Prev {prev} >>\nstartxref\n{table}\n%%EOF\n")
            .as_bytes(),
    );
    table
}

/// A document of one page with `updates` incremental updates after its table, each with one
/// object: a string of 200 bytes. The entries of their tables are `entry_bytes` bytes to a line.
fn document_with_updates(updates: usize, entry_bytes: usize) -> (Vec<u8>, usize) {
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    pdf.object(
        3,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>",
    );
    pdf.stream(4, "<< /Length 4 >>", b"q Q");
    let main = pdf.data.len();
    let mut out = pdf.finish("<< /Size 5 /Root 1 0 R >>");
    let mut prev = main;
    for update in 0..updates {
        let object = 5 + update;
        prev = add_update(
            &mut out,
            &[(object, format!("({})", "x".repeat(200)))],
            entry_bytes,
            prev,
            6 + update,
        );
    }
    (out, 5 + updates - 1)
}

#[test]
fn tables_in_lines_are_read() {
    // Each table is looked through for its trailer from its own start. The entries are not 20
    // bytes to a line, so the table is read line by line.
    let (source, last) = document_with_updates(400, 19);
    let size = source.len();
    let reader = PdfReader::from_bytes(source).expect("document");
    assert_eq!(reader.page_count().expect("page count"), 1);
    // The chain of tables reaches the oldest update.
    let oldest = reader
        .parser()
        .resolve(&PdfValue::IndirectRef(PdfIndirectRef {
            object_number: u32::try_from(last).unwrap(),
            generation: 0,
        }))
        .expect("the object of the oldest update");
    assert!(matches!(oldest, PdfValue::LiteralString(bytes) if bytes.len() == 200));
    let cost = reader.parser().read_cost();
    let share = cost.bytes_covered as f64 / covered_limit(size, cost.bytes_decoded) as f64;
    assert!(share < 0.25, "{share:.3}");
}

#[test]
fn a_chain_of_references_followed_again_and_again_is_refused() {
    // 1000 objects, each a reference to the next, and a page whose content names the first of
    // them 1001 times: 1000 steps for each name, and a limit of 1,000,000 steps for a document.
    const CHAIN: usize = 1000;
    const NAMES: usize = 1001;
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    let names = vec!["10 0 R"; NAMES].join(" ");
    pdf.object(
        3,
        &format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents [{names}] >>"),
    );
    for i in 0..CHAIN {
        pdf.object(10 + i, &format!("{} 0 R", 11 + i));
    }
    pdf.object(10 + CHAIN, "null");
    let source = pdf.finish(&format!("<< /Size {} /Root 1 0 R >>", 11 + CHAIN));

    let reader = PdfReader::from_bytes(source).expect("document");
    let page = reader.page(1).expect("page 1");
    assert_eq!(reader.parser().read_cost().chain_steps, 0);
    assert!(matches!(page.content_stream(), Err(PdfError::LimitExceeded(_))));
    assert!(reader.parser().read_cost().chain_steps > MAX_CHAIN_STEPS);
}

#[test]
fn a_long_parent_chain_walked_for_every_page_is_refused() {
    // 2000 pages whose parents form one chain. A page without a media box of its own walks the
    // chain up to the root, and beyond the 64th node every node is a step.
    const PAGES: usize = 2000;
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(
        2,
        &format!(
            "<< /Type /Pages /Count {PAGES} /MediaBox [0 0 200 200] /Kids [{}] >>",
            (10..10 + PAGES).map(|n| format!("{n} 0 R ")).collect::<String>()
        ),
    );
    for i in 0..PAGES {
        pdf.object(
            10 + i,
            &format!("<< /Type /Page /Parent {} 0 R >>", 10 + PAGES + i),
        );
        let parent = if i + 1 < PAGES { 10 + PAGES + i + 1 } else { 2 };
        pdf.object(10 + PAGES + i, &format!("<< /Parent {parent} 0 R >>"));
    }
    let source = pdf.finish(&format!("<< /Size {} /Root 1 0 R >>", 10 + 2 * PAGES));

    let reader = PdfReader::from_bytes(source).expect("document");
    let mut steps_at_refusal = 0;
    for number in 1..=PAGES {
        let page = reader.page(number).expect("page");
        match page.attribute("MediaBox", true) {
            Ok(Some(_)) => {}
            Err(PdfError::LimitExceeded(_)) => {
                steps_at_refusal = reader.parser().read_cost().chain_steps;
                break;
            }
            other => panic!("page {number}: {other:?}"),
        }
    }
    assert!(steps_at_refusal > MAX_CHAIN_STEPS);
}

/// A document of one page with `links` links that all name the annotation object `5`, whose
/// dictionary is `annotation`.
fn document_with_links(links: usize, annotation: &str) -> Vec<u8> {
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    let annots = vec!["5 0 R"; links].join(" ");
    pdf.object(
        3,
        &format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R /Annots [{annots}] >>"
        ),
    );
    pdf.stream(4, "<< /Length 4 >>", b"q Q");
    pdf.object(
        5,
        &format!("<< /Type /Annot /Subtype /Link /Rect [10 10 190 40] /A << /S /URI /URI (https://example.org) >> {annotation} >>"),
    );
    pdf.finish("<< /Size 6 /Root 1 0 R >>")
}

#[test]
fn links_with_many_values_are_refused() {
    // One link holds 40,000 border numbers, 26 links more than the 1,000,000 values a document may hold.
    let border = format!("/Border [{}]", "1 0 ".repeat(20_000));
    let reader = PdfReader::from_bytes(document_with_links(26, &border)).expect("document");
    let page = reader.page(1).expect("page 1");
    assert!(matches!(
        page.external_links(PageBoundary::CropBox),
        Err(PdfError::LimitExceeded(_))
    ));
}

#[test]
fn links_count_their_addresses_while_they_are_read() {
    // 30 links that each hold an address of 1000 bytes, against 10,000 bytes held for the output.
    let uri = format!("/A << /S /URI /URI (https://example.org/{}) >>", "x".repeat(1000));
    let source = document_with_links(30, &uri);
    let limits = ParserLimits::new().with_max_output_bytes(10_000);
    let parser = PdfParser::from_bytes_with_limits(source, limits).expect("document");
    let reader = PdfReader::new(parser);
    let page = reader.page(1).expect("page 1");
    assert!(matches!(
        page.external_links(PageBoundary::CropBox),
        Err(PdfError::LimitExceeded(_))
    ));
}

#[test]
fn a_string_in_the_output_counts_toward_its_size_limit() {
    // The page's resources hold a string of 30,000 bytes, against an output of at most 20,000.
    let mut pdf = Document::new();
    pdf.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    pdf.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    pdf.object(
        3,
        &format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R /Resources << /Note ({}) >> >>",
            "x".repeat(30_000)
        ),
    );
    pdf.stream(4, "<< /Length 4 >>", b"q Q");
    let source = pdf.finish("<< /Size 5 /Root 1 0 R >>");

    let limits = ParserLimits::new().with_max_output_bytes(20_000);
    let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Pt, PageSize::A4).with_limits(limits);
    fpdi.set_source_bytes(source).expect("source");
    let tpl = fpdi.import_page(1).expect("import");
    fpdi.add_page(None, None, 0).expect("page");
    fpdi.use_template(&tpl, UseTemplateOptions::new())
        .expect("template");
    assert!(matches!(fpdi.output(), Err(PdfError::LimitExceeded(_))));
}
