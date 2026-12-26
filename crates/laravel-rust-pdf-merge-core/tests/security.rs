//! Security, resource-limit, PDF 1.5+ compressed XRef/ObjStm, predictor, and adversarial parser tests.

use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use laravel_rust_pdf_merge_core::{
    DispositionKind, Fpdi, Orientation, PageSelection, PageSize, ParserLimits, PdfArray, PdfDictionary,
    PdfError, PdfMerger, PdfParser, PdfReader, PdfValue, Unit, UseTemplateOptions, content_disposition,
    decode_ascii85, decode_flate, decode_lzw, decode_predictor, validate_filename,
};
use tempfile::tempdir;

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
    let mut pdf = String::from("%PDF-1.4\n");
    let mut offsets = [0usize; 8];
    let mut object = |num: usize, body: &str| {
        offsets[num] = pdf.len();
        pdf.push_str(&format!("{num} 0 obj\n{body}\nendobj\n"));
    };
    object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    object(
        2,
        "<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 /Resources << /ProcSet [/PDF] /Font << /Shared-F0 7 0 R >> >>",
    );
    for num in 3..=5 {
        object(
            num,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 6 0 R >>",
        );
    }
    object(6, "<< /Length 4 >>\nstream\nq Q\nendstream");
    object(7, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
    let startxref = pdf.len();
    pdf.push_str("xref\n0 8\n0000000000 65535 f \n");
    for offset in offsets.into_iter().skip(1) {
        pdf.push_str(&format!("{offset:010} 00000 n \n"));
    }
    pdf.push_str(&format!(
        "trailer\n<< /Size 8 /Root 1 0 R >>\nstartxref\n{startxref}\n%%EOF\n"
    ));

    let mut merger = PdfMerger::new();
    merger
        .add_bytes(pdf.into_bytes(), PageSelection::All, None)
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
