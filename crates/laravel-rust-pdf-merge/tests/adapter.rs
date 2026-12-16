//! Integration tests for the Laravel for Rust adapter: service provider, config, and HTTP responses.
#![allow(clippy::expect_used)]

use laravel::Application;
use laravel::config::{Config, Env};
use laravel::http::{StatusCode, header};
use laravel_rust_pdf_merge::{
    Fpdi, Orientation, PageSelection, PageSize, PdfError, PdfMergeConfig, PdfMergeServiceProvider,
    PdfMergerResponseExt, PdfMergerService, PdfReader, Unit,
};

#[tokio::test]
async fn service_provider_registers_and_boots_pdf_merger_service() {
    let app = Application::configure()
        .replace_env(Env::default())
        .with_providers(|providers| {
            providers.add(PdfMergeServiceProvider::new());
        })
        .create();

    let service = app.resolve::<PdfMergerService>().await;
    let second = app.resolve::<PdfMergerService>().await;
    assert!(std::ptr::eq(&*service, &*second));
    assert_eq!(service.config().default_filename, "undefined.pdf");

    let mut sample = service.fpdi_default();
    sample.add_page(None, None, 0).expect("add page");
    let pdf_bytes = sample.output().expect("render sample pdf");

    let mut merger = service.init();
    merger.set_file_name("report-2026.pdf");
    merger
        .add_bytes(pdf_bytes.clone(), PageSelection::All, None)
        .expect("add 1");
    merger
        .add_bytes(pdf_bytes, PageSelection::All, None)
        .expect("add 2");
    merger.merge(None).expect("merge");

    let download_resp = service.download(&mut merger).expect("download response");
    assert_eq!(download_resp.status(), StatusCode::OK);
    assert_eq!(
        download_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/pdf")
    );
    assert_eq!(
        download_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok()),
        Some("attachment; filename=\"report-2026.pdf\"")
    );
    assert!(download_resp.headers().get(header::CONTENT_LENGTH).is_some());

    let stream_resp = merger.stream().expect("inline stream response");
    assert_eq!(stream_resp.status(), StatusCode::OK);
    assert_eq!(
        stream_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok()),
        Some("inline; filename=\"report-2026.pdf\"")
    );

    let merged_bytes = merger.output().expect("output bytes");
    let reader = PdfReader::from_bytes(merged_bytes).expect("parse merged");
    assert_eq!(reader.page_count().expect("page count"), 2);
}

#[tokio::test]
async fn config_discovers_env_overrides_and_rejects_invalid_values() {
    let app = Application::configure()
        .replace_env(Env::default())
        .with_envs([
            ("PDF_MERGE_DEFAULT_FILENAME", "pack.pdf"),
            ("PDF_MERGE_MAX_INPUT_BYTES", "1048576"),
            ("PDF_MERGE_MAX_DECOMPRESSED_BYTES", "524288"),
            ("PDF_MERGE_MAX_PAGES", "250"),
        ])
        .with_providers(|providers| {
            providers.add(PdfMergeServiceProvider::new());
        })
        .create();

    let service = app.resolve::<PdfMergerService>().await;
    assert_eq!(service.config().default_filename, "pack.pdf");
    assert_eq!(service.config().max_input_bytes, 1_048_576);
    assert_eq!(service.config().max_decompressed_stream_bytes, 524_288);
    assert_eq!(service.config().max_pages, 250);

    let bad_env = Env::from_iter([("PDF_MERGE_MAX_PAGES", "not-a-number")]);
    let mut bad_cfg = Config::from_env(&bad_env);
    bad_cfg.discover("laravel_rust_pdf_merge", &bad_env);
    assert!(bad_cfg.section::<PdfMergeConfig>().validate().is_err());

    let crlf_env = Env::from_iter([("PDF_MERGE_DEFAULT_FILENAME", "evil\r\nX-Inject: 1")]);
    let mut crlf_cfg = Config::from_env(&crlf_env);
    crlf_cfg.discover("laravel_rust_pdf_merge", &crlf_env);
    assert!(crlf_cfg.section::<PdfMergeConfig>().validate().is_err());
}

#[test]
fn http_responses_reject_header_injection_in_filename() {
    let mut doc = Fpdi::new(Orientation::Portrait, Unit::Mm, PageSize::A4);
    doc.add_page(None, None, 0).expect("add page");
    let pdf = doc.output().expect("pdf");

    let service = PdfMergerService::new(PdfMergeConfig::default()).expect("service");
    let mut merger = service.init();
    merger.set_file_name("report.pdf\r\nSet-Cookie: bad=1");
    merger.add_bytes(pdf, PageSelection::All, None).expect("add");
    merger.merge(None).expect("merge");

    let err = merger.download().expect_err("must reject CRLF filename");
    assert!(matches!(err, PdfError::InvalidArgument(_)));
}
