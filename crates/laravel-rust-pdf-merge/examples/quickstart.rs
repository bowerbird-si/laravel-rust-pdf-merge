//! Quick start: the README shows this program, and CI builds and runs it.

use laravel_rust_pdf_merge::{
    Fpdi, Orientation, PageSelection, PageSize, PdfMerger, PdfReader, Unit, UseTemplateOptions,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Create two synthetic single-page PDFs in memory.
    let mut first = Fpdi::new(Orientation::Portrait, Unit::Mm, PageSize::A4);
    first.add_page(None, None, 0)?;
    let first_bytes = first.output()?;

    let mut second = Fpdi::new(Orientation::Landscape, Unit::Mm, PageSize::A4);
    second.add_page(None, None, 0)?;
    let second_bytes = second.output()?;

    // 2. Merge them with PdfMerger (webklex/laravel-pdfmerger API).
    let mut merger = PdfMerger::new();
    merger.set_file_name("quarterly-pack.pdf");
    merger.add_bytes(first_bytes.clone(), PageSelection::All, None)?;
    merger.add_bytes(second_bytes, PageSelection::All, None)?;
    merger.merge(None)?;
    let merged = merger.output()?;

    // 3. Overlay a page as a scaled Form XObject template (setasign/fpdi API).
    let mut stamped = Fpdi::new(Orientation::Portrait, Unit::Mm, PageSize::A4);
    stamped.set_source_bytes(first_bytes)?;
    let tpl = stamped.import_page(1)?;
    stamped.add_page(None, None, 0)?;
    stamped.use_template(&tpl, UseTemplateOptions::new().at(10.0, 10.0).with_width(190.0))?;
    let overlaid = stamped.output()?;

    let merged_pages = PdfReader::from_bytes(merged)?.page_count()?;
    let overlaid_pages = PdfReader::from_bytes(overlaid)?.page_count()?;
    println!("merged={merged_pages} pages, overlaid={overlaid_pages} page");
    Ok(())
}
