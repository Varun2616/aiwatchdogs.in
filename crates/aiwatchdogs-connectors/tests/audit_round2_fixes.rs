#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::time::Duration;

use aiwatchdogs_connectors::{
    extract_pdf_pages_pure_rust, extract_pdf_pages_with_fallback, infer_format, load_dataset,
    polite_wait, ConnectorError, LoadDatasetOptions,
};
use aiwatchdogs_core::safety::compute_sha256;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use lopdf::{dictionary, Document as PdfDocument, Object, SaveOptions, Stream};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

mod common;
use common::EnvGuard;

fn build_repeated_compressed_pdf(payload: &str, pages: usize) -> Vec<u8> {
    let mut doc = PdfDocument::with_version("1.5");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => font_id,
        },
    });
    let raw_stream = format!("BT /F1 12 Tf 72 720 Td ({payload}) Tj ET");
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw_stream.as_bytes()).expect("zlib write");
    let compressed = enc.finish().expect("zlib finish");
    let mut kids = Vec::new();
    for _ in 0..pages {
        let stream = Stream::new(
            dictionary! { "Filter" => "FlateDecode" },
            compressed.clone(),
        );
        let content_id = doc.add_object(stream);
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Contents" => content_id,
            "Resources" => resources_id,
            "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        });
        kids.push(page_id.into());
    }
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => kids,
            "Count" => pages as i64,
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save pdf");
    out
}

fn build_minimal_pdf(text: &str) -> Vec<u8> {
    let stream_body = format!("BT /F1 12 Tf 72 720 Td ({text}) Tj ET");
    let obj1 = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n";
    let obj2 = "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n";
    let obj3 = "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n";
    let obj4 = format!(
        "4 0 obj\n<< /Length {} >>\nstream\n{stream_body}\nendstream\nendobj\n",
        stream_body.len()
    );
    let obj5 = "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n";

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = Vec::new();
    for obj in [obj1, obj2, obj3, obj4.as_str(), obj5] {
        offsets.push(pdf.len());
        pdf.extend_from_slice(obj.as_bytes());
    }
    let xref_offset = pdf.len();
    pdf.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
    for off in offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n").as_bytes(),
    );
    pdf
}

#[test]
fn aw008_multipage_pdf_bomb_returns_pdf_limit_exceeded_while_single_page_within_128mib_succeeds() {
    let _env = EnvGuard::read_blocking();
    // Single page decompressing to ~70 MiB (within 128 MiB cap; would exceed 128 MiB if double-decompressed).
    let single_payload = format!("AW008_OK{}", " ".repeat(70 * 1024 * 1024));
    let single_pdf = build_repeated_compressed_pdf(&single_payload, 1);
    let pages = extract_pdf_pages_pure_rust(&single_pdf, "single_70mib.pdf", 10, 500_000)
        .expect("single-page PDF within 128 MiB cumulative cap must succeed");
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0].raw_text, "AW008_OK");

    // 3-page PDF bomb: each page decompresses to ~45 MiB -> 135 MiB > 128 MiB cumulative cap.
    let page_45mib = format!("BOMB{}", " ".repeat(45 * 1024 * 1024));
    let bomb_pdf = build_repeated_compressed_pdf(&page_45mib, 3);
    let err = extract_pdf_pages_pure_rust(&bomb_pdf, "bomb_150mib.pdf", 10, 500_000)
        .expect_err("multi-page PDF bomb exceeding 128 MiB cumulative cap must fail");
    assert!(
        matches!(err, ConnectorError::PdfLimitExceeded(_)),
        "expected PdfLimitExceeded, got: {err:?}"
    );
}

fn build_compressed_tounicode_cmap_stream(pad_bytes: usize) -> Stream {
    let pad = " ".repeat(pad_bytes);
    let cmap = format!(
        "/CIDInit /ProcSet findresource begin\n\
         12 dict begin\n\
         begincmap\n\
         /CMapName /Adobe-Identity-UCS def\n\
         /CMapType 2 def\n\
         1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n\
         1 beginbfchar\n<0041> <0041>\nendbfchar\n\
         {pad}\n\
         endcmap\n\
         CMapName currentdict /CMap defineresource pop\n\
         end\n\
         end"
    );
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(cmap.as_bytes()).expect("zlib cmap write");
    Stream::new(
        dictionary! { "Filter" => "FlateDecode" },
        enc.finish().expect("zlib cmap finish"),
    )
}

fn build_objstm_pdf(extra_dicts: usize, dict_pad_bytes: usize, max_per_stm: usize) -> Vec<u8> {
    let mut doc = PdfDocument::with_version("1.5");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! { "F1" => font_id },
    });
    let content_id = doc.add_object(Stream::new(
        dictionary! {},
        b"BT /F1 12 Tf (ObjStm Ok) Tj ET".to_vec(),
    ));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Resources" => resources_id,
        "Contents" => content_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        }),
    );
    let mut info = dictionary! {
        "Title" => Object::string_literal("ObjStm Round2 Test"),
    };
    for i in 0..extra_dicts {
        let d_id = doc.add_object(dictionary! {
            "Pad" => Object::string_literal("X".repeat(dict_pad_bytes)),
        });
        info.set(format!("Extra{i}"), d_id);
    }
    let info_id = doc.add_object(info);
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    doc.trailer.set("Info", info_id);

    let save_opts = SaveOptions::builder()
        .use_object_streams(true)
        .use_xref_streams(true)
        .max_objects_per_stream(max_per_stm)
        .compression_level(1)
        .build();
    let mut out = Vec::new();
    doc.save_with_options(&mut out, save_opts)
        .expect("save objstm pdf");
    out
}

fn build_base_encoding_identity_h_tounicode_pdf(
    cmap_pad_bytes: usize,
    content_pad_bytes: usize,
) -> Vec<u8> {
    let mut doc = PdfDocument::with_version("1.5");
    let pages_id = doc.new_object_id();
    let cmap_id = doc.add_object(build_compressed_tounicode_cmap_stream(cmap_pad_bytes));
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type0",
        "Encoding" => dictionary! {
            "Type" => "Encoding",
            "BaseEncoding" => "Identity-H",
            "Differences" => vec![65.into(), Object::Name(b"A".to_vec())],
        },
        "ToUnicode" => cmap_id,
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! { "F1" => font_id },
    });
    let content_pad = " ".repeat(content_pad_bytes);
    let mut content_enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    content_enc
        .write_all(format!("BT /F1 12 Tf (A) Tj ET{content_pad}").as_bytes())
        .expect("zlib content write");
    let content_id = doc.add_object(Stream::new(
        dictionary! { "Filter" => "FlateDecode" },
        content_enc.finish().expect("zlib content finish"),
    ));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Resources" => resources_id,
        "Contents" => content_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save encoding dict pdf");
    out
}

fn build_shared_tounicode_fonts_pdf(distinct_fonts: usize, cmap_pad_bytes: usize) -> Vec<u8> {
    let mut doc = PdfDocument::with_version("1.5");
    let pages_id = doc.new_object_id();
    let shared_cmap_id = doc.add_object(build_compressed_tounicode_cmap_stream(cmap_pad_bytes));
    let mut font_map = lopdf::Dictionary::new();
    let mut ops = String::from("BT ");
    for i in 0..distinct_fonts {
        let font_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type0",
            "Encoding" => "Identity-H",
            "ToUnicode" => shared_cmap_id,
        });
        let fname = format!("F{i}");
        font_map.set(fname.as_bytes(), font_id);
        ops.push_str(&format!("/{fname} 12 Tf <0041> Tj "));
    }
    ops.push_str("ET");
    let resources_id = doc.add_object(dictionary! { "Font" => font_map });
    let content_id = doc.add_object(Stream::new(dictionary! {}, ops.into_bytes()));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Resources" => resources_id,
        "Contents" => content_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save shared tounicode pdf");
    out
}

#[test]
fn aw008_multi_objstm_cumulative_bomb_returns_pdf_limit_exceeded() {
    let _env = EnvGuard::read_blocking();
    // Positive control: single compressed /ObjStm (~70 MiB < 128 MiB cap) succeeds cleanly.
    let single_objstm_pdf = build_objstm_pdf(1, 70 * 1024 * 1024, 64);
    let ok_pages =
        extract_pdf_pages_pure_rust(&single_objstm_pdf, "single_objstm_70mib.pdf", 10, 500_000)
            .expect("single /ObjStm within 128 MiB cumulative cap must succeed");
    assert_eq!(ok_pages.len(), 1);
    assert_eq!(ok_pages[0].raw_text, "ObjStm Ok");
    drop(single_objstm_pdf);

    // 3 separate compressed /ObjStm streams, each ~60 MiB -> ~180 MiB > 128 MiB cap.
    let multi_objstm_bomb = build_objstm_pdf(3, 60 * 1024 * 1024, 1);
    let err =
        extract_pdf_pages_pure_rust(&multi_objstm_bomb, "multi_objstm_180mib.pdf", 10, 500_000)
            .expect_err("multi-/ObjStm PDF bomb exceeding 128 MiB cumulative cap must fail");
    assert!(
        matches!(err, ConnectorError::PdfLimitExceeded(_)),
        "expected PdfLimitExceeded, got: {err:?}"
    );
}

#[test]
fn aw008_base_encoding_identity_h_and_shared_tounicode_bombs_return_pdf_limit_exceeded() {
    let _env = EnvGuard::read_blocking();
    // 1a. Positive control: /Encoding << /Type /Encoding /BaseEncoding /Identity-H /Differences [65 /A] >>
    // with a ~70 MiB compressed /ToUnicode stream and small content stays within 128 MiB.
    let enc_dict_ok = build_base_encoding_identity_h_tounicode_pdf(70 * 1024 * 1024, 64);
    let ok_pages = extract_pdf_pages_pure_rust(&enc_dict_ok, "enc_dict_70mib_ok.pdf", 10, 500_000)
        .expect("/Encoding dict + 70 MiB /ToUnicode within 128 MiB cap must succeed");
    assert_eq!(ok_pages.len(), 1);
    assert_eq!(ok_pages[0].raw_text, "A");
    drop(enc_dict_ok);

    // 1b. /Encoding dict (/BaseEncoding /Identity-H) + ~70 MiB /ToUnicode + ~70 MiB page content = ~140 MiB > 128 MiB.
    let enc_dict_bomb =
        build_base_encoding_identity_h_tounicode_pdf(70 * 1024 * 1024, 70 * 1024 * 1024);
    let enc_err =
        extract_pdf_pages_pure_rust(&enc_dict_bomb, "enc_dict_140mib_bomb.pdf", 10, 500_000)
            .expect_err("/Encoding dict with /BaseEncoding /Identity-H + /ToUnicode bomb exceeding 128 MiB must fail");
    assert!(
        matches!(enc_err, ConnectorError::PdfLimitExceeded(_)),
        "expected PdfLimitExceeded for /Encoding dict /ToUnicode bomb, got: {enc_err:?}"
    );
    drop(enc_dict_bomb);

    // 2a. Positive control: single Font referencing ~70 MiB compressed /ToUnicode within 128 MiB succeeds.
    let single_font_ok = build_shared_tounicode_fonts_pdf(1, 70 * 1024 * 1024);
    let single_pages =
        extract_pdf_pages_pure_rust(&single_font_ok, "single_font_70mib_ok.pdf", 10, 500_000)
            .expect("single Font with 70 MiB /ToUnicode within 128 MiB cap must succeed");
    assert_eq!(single_pages.len(), 1);
    assert_eq!(single_pages[0].raw_text, "A");
    drop(single_font_ok);

    // 2b. 2 distinct Font dicts sharing one ~70 MiB compressed /ToUnicode stream -> ~140 MiB > 128 MiB cumulatively.
    let shared_bomb = build_shared_tounicode_fonts_pdf(2, 70 * 1024 * 1024);
    let shared_err = extract_pdf_pages_pure_rust(
        &shared_bomb,
        "shared_tounicode_140mib_bomb.pdf",
        10,
        500_000,
    )
    .expect_err("distinct Fonts sharing one /ToUnicode exceeding 128 MiB cumulatively must fail");
    assert!(
        matches!(shared_err, ConnectorError::PdfLimitExceeded(_)),
        "expected PdfLimitExceeded for shared /ToUnicode across distinct Fonts, got: {shared_err:?}"
    );
}

fn zlib_compress_bytes(input: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(input).expect("zlib write");
    enc.finish().expect("zlib finish")
}

fn build_hybrid_xref_objstm_pdf(
    preceding_info_producer: Option<&str>,
    xref_extra_dict: &str,
    indirect_length: bool,
    xref_plain_bytes: usize,
    objstm_pad_bytes: usize,
) -> Vec<u8> {
    let pad = "P".repeat(objstm_pad_bytes);
    let obj6_body = format!("<< /Title (Hybrid XRefStm Title) /Pad ({pad}) >>");
    let objstm_plain = format!("6 0 {obj6_body}");
    let objstm_compressed = zlib_compress_bytes(objstm_plain.as_bytes());
    drop(objstm_plain);
    drop(obj6_body);
    drop(pad);

    let mut xref_plain = Vec::with_capacity(xref_plain_bytes.max(7));
    xref_plain.push(2u8);
    xref_plain.extend_from_slice(&7u32.to_be_bytes());
    xref_plain.extend_from_slice(&0u16.to_be_bytes());
    xref_plain.resize(xref_plain_bytes.max(7), 0u8);
    let xref_compressed = zlib_compress_bytes(&xref_plain);
    drop(xref_plain);

    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.5\n");
    let mut offsets: BTreeMap<u32, usize> = BTreeMap::new();

    let mut push_obj = |id: u32, body: &[u8]| {
        offsets.insert(id, out.len());
        out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    };

    push_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>");
    push_obj(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    push_obj(
        3,
        b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /MediaBox [0 0 612 792] >>",
    );
    push_obj(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
    let page_stream = b"BT /F1 12 Tf (Hybrid Valid Text) Tj ET";
    push_obj(
        5,
        format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            page_stream.len(),
            std::str::from_utf8(page_stream).expect("utf8")
        )
        .as_bytes(),
    );

    if let Some(producer_lit) = preceding_info_producer {
        push_obj(8, format!("<< /Producer ({producer_lit}) >>").as_bytes());
    }

    let mut objstm_bytes = Vec::new();
    objstm_bytes.extend_from_slice(
        format!(
            "<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length {} >>\nstream\n",
            objstm_compressed.len()
        )
        .as_bytes(),
    );
    objstm_bytes.extend_from_slice(&objstm_compressed);
    objstm_bytes.extend_from_slice(b"\nendstream");
    push_obj(7, &objstm_bytes);

    if indirect_length {
        push_obj(10, format!("{}", xref_compressed.len()).as_bytes());
    }

    let length_entry = if indirect_length {
        "10 0 R".to_string()
    } else {
        format!("{}", xref_compressed.len())
    };
    let mut xref_obj = Vec::new();
    xref_obj.extend_from_slice(
        format!(
            "<< /Type /XRef /Size 11 /Index [6 1] /W [1 4 2] /Filter /FlateDecode /Length {length_entry} {xref_extra_dict}>>\nstream\n"
        )
        .as_bytes(),
    );
    xref_obj.extend_from_slice(&xref_compressed);
    xref_obj.extend_from_slice(b"\nendstream");
    push_obj(9, &xref_obj);

    let xref_stm_offset = offsets[&9];
    let xref_table_offset = out.len();
    let mut xref_tbl = String::from("xref\n0 11\n0000000000 65535 f \n");
    for id in 1u32..=10 {
        if let Some(off) = offsets.get(&id) {
            writeln!(xref_tbl, "{off:010} 00000 n ").expect("write xref entry");
        } else {
            writeln!(xref_tbl, "0000000000 65535 f ").expect("write free entry");
        }
    }
    writeln!(
        xref_tbl,
        "trailer\n<< /Size 11 /Root 1 0 R /Info 6 0 R /XRefStm {xref_stm_offset} >>\nstartxref\n{xref_table_offset}\n%%EOF"
    )
    .expect("write trailer");
    out.extend_from_slice(xref_tbl.as_bytes());
    out
}

#[test]
fn aw008_hybrid_xrefstm_objstm_bypass_variants_return_pdf_limit_exceeded() {
    let _env = EnvGuard::read_blocking();
    // ~75 MiB decompressed /Type /XRef stream + ~70 MiB /ObjStm = ~145 MiB > 128 MiB default cap.
    let xref_75mib_bytes = 75 * 1024 * 1024;
    let objstm_70mib_pad = 70 * 1024 * 1024;
    let objstm_10mib_pad = 10 * 1024 * 1024;

    // 1. Indirect /Length (`10 0 R`) on /Type /XRef stream + /ObjStm (~145 MiB > 128 MiB)
    let indirect_len_bomb =
        build_hybrid_xref_objstm_pdf(None, "", true, xref_75mib_bytes, objstm_70mib_pad);
    let err = extract_pdf_pages_pure_rust(
        &indirect_len_bomb,
        "hybrid_indirect_len_145mib.pdf",
        10,
        500_000,
    )
    .expect_err("hybrid /XRefStm with indirect /Length exceeding 128 MiB cap must fail");
    assert!(
        matches!(err, ConnectorError::PdfLimitExceeded(_)),
        "expected PdfLimitExceeded for indirect /Length on /XRef, got: {err:?}"
    );
    drop(indirect_len_bomb);

    // 2. Preceding object with `( stream\n)` / `(>> stream\n)` before /Type /XRef stream (~145 MiB > 128 MiB)
    for payload in [" stream\n", ">> stream\n"] {
        let false_stream_bomb = build_hybrid_xref_objstm_pdf(
            Some(payload),
            "",
            false,
            xref_75mib_bytes,
            objstm_70mib_pad,
        );
        let err = extract_pdf_pages_pure_rust(
            &false_stream_bomb,
            "hybrid_false_stream_145mib.pdf",
            10,
            500_000,
        )
        .expect_err("preceding literal stream string must not bypass /XRef + /ObjStm audit");
        assert!(
            matches!(err, ConnectorError::PdfLimitExceeded(_)),
            "expected PdfLimitExceeded for preceding literal {payload:?}, got: {err:?}"
        );
    }

    // 3. `/Producer (hello obj world)` inside /Type /XRef dictionary (~145 MiB > 128 MiB)
    let false_obj_bomb = build_hybrid_xref_objstm_pdf(
        None,
        "/Producer (hello obj world) ",
        false,
        xref_75mib_bytes,
        objstm_70mib_pad,
    );
    let err =
        extract_pdf_pages_pure_rust(&false_obj_bomb, "hybrid_false_obj_145mib.pdf", 10, 500_000)
            .expect_err("`/Producer (hello obj world)` inside /XRef dict must not bypass audit");
    assert!(
        matches!(err, ConnectorError::PdfLimitExceeded(_)),
        "expected PdfLimitExceeded for false obj inside /XRef dict, got: {err:?}"
    );
    drop(false_obj_bomb);

    // 4. Positive control: valid hybrid /XRefStm (~75 MiB) + /ObjStm (~10 MiB) = ~85 MiB <= 128 MiB succeeds cleanly
    let valid_hybrid_ok =
        build_hybrid_xref_objstm_pdf(None, "", false, xref_75mib_bytes, objstm_10mib_pad);
    let pages =
        extract_pdf_pages_pure_rust(&valid_hybrid_ok, "hybrid_valid_85mib.pdf", 10, 500_000)
            .expect("valid hybrid /XRefStm + /ObjStm within 128 MiB cap must succeed");
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0].raw_text, "Hybrid Valid Text");
}

#[test]
fn aw009_pdf_with_bom_and_whitespace_preamble_detected_while_html_csv_json_not_misclassified() {
    let _env = EnvGuard::read_blocking();
    let base_pdf = build_minimal_pdf("Budget Statement 2025");
    let mut preambled = Vec::from(b"\xEF\xBB\xBF  \r\n\t".as_slice());
    preambled.extend_from_slice(&base_pdf);

    assert_eq!(
        infer_format(&preambled, "https://data.gov.in/download/file", "", ""),
        "pdf",
        "UTF-8 BOM + whitespace preamble before %PDF- must be detected as pdf"
    );

    let pages =
        extract_pdf_pages_with_fallback(&preambled, "preambled.pdf", 10, 50_000, Some(false))
            .expect("extract preambled PDF");
    assert_eq!(pages.len(), 1);
    assert!(pages[0].raw_text.contains("Budget Statement 2025"));

    // HTML, CSV, and JSON merely mentioning "%PDF-" must NOT be classified as "pdf"
    let html_bytes = b"<!doctype html><html><body>Error: expected %PDF-1.4 header</body></html>";
    assert_ne!(
        infer_format(html_bytes, "https://data.gov.in/doc.pdf", "text/html", ""),
        "pdf"
    );

    let csv_bytes = b"col_a,col_b\nrow1,%PDF-1.4\nrow2,ok\n";
    assert_ne!(
        infer_format(csv_bytes, "https://data.gov.in/export", "text/csv", ""),
        "pdf"
    );

    let json_bytes = br#"{"note":"rejected non-pdf payload %PDF-1.7"}"#;
    assert_ne!(
        infer_format(
            json_bytes,
            "https://data.gov.in/item",
            "application/json",
            ""
        ),
        "pdf"
    );
}

#[tokio::test]
async fn aw010_empty_home_uses_uid_scoped_cache_and_bad_lock_fails_closed() {
    let mut env = EnvGuard::write().await;
    let csv_body = b"department,amount\nhealth,12345\n";
    let csv_sha = compute_sha256(csv_body);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let body_owned = csv_body.to_vec();
    let server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = sock.read(&mut req_buf).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/csv\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_owned.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&body_owned).await;
        }
    });

    // 1. Empty HOME resolves cache dir to UID-scoped temp directory (`aiwatchdogs-cache-<uid>`), never `.cache` in CWD
    env.set("HOME", "");
    env.remove("AIWATCHDOGS_CACHE_DIR");
    env.remove("XDG_CACHE_HOME");
    env.remove("AIWATCHDOGS_DISABLE_CACHE");

    let url_uid = format!("http://{addr}/aw010-uid-cache.csv");
    let url_uid_hash = compute_sha256(url_uid.as_bytes());
    let uid_dir = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let uid = fs::metadata("/proc/self")
                .map(|m| m.uid().to_string())
                .unwrap_or_else(|_| format!("pid-{}", std::process::id()));
            std::env::temp_dir().join(format!("aiwatchdogs-cache-{uid}"))
        }
        #[cfg(not(unix))]
        {
            std::env::temp_dir().join(format!("aiwatchdogs-cache-pid-{}", std::process::id()))
        }
    };
    struct CacheCleanup(std::path::PathBuf, String);
    impl Drop for CacheCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.join(format!("{}.bin", self.1)));
            let _ = fs::remove_file(self.0.join(format!("{}.meta.json", self.1)));
        }
    }
    let _cleanup = CacheCleanup(uid_dir.clone(), url_uid_hash.clone());

    let ds_uid = load_dataset(
        &url_uid,
        &LoadDatasetOptions {
            expected_sha256: Some(csv_sha.clone()),
            require_https: false,
            allow_private_urls: true,
            respect_robots: false,
            use_cache: true,
            cache_dir: None,
            ..Default::default()
        },
    )
    .await
    .expect("load_dataset with empty HOME");
    assert_eq!(ds_uid.records.len(), 1);
    assert!(
        uid_dir.join(format!("{url_uid_hash}.bin")).is_file(),
        "AW-010: empty HOME must write cache inside UID-scoped temp dir {}",
        uid_dir.display()
    );
    assert!(
        !std::path::Path::new(".cache/aiwatchdogs")
            .join(format!("{url_uid_hash}.bin"))
            .exists(),
        "empty HOME must never resolve relative .cache/aiwatchdogs"
    );

    // 2. Symlink .cache.lock fails closed (dataset still loads, but cache is NOT written)
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = TempDir::new().expect("tmp");
        let sym_cdir = tmp.path().join("sym_cache");
        fs::create_dir_all(&sym_cdir).expect("mkdir");
        fs::set_permissions(&sym_cdir, fs::Permissions::from_mode(0o700)).expect("chmod");
        let decoy = tmp.path().join("decoy.txt");
        fs::write(&decoy, b"decoy").expect("write decoy");
        symlink(&decoy, sym_cdir.join(".cache.lock")).expect("symlink .cache.lock");

        let url_sym = format!("http://{addr}/aw010-symlink-lock.csv");
        let url_sym_hash = compute_sha256(url_sym.as_bytes());
        let ds_sym = load_dataset(
            &url_sym,
            &LoadDatasetOptions {
                expected_sha256: Some(csv_sha.clone()),
                require_https: false,
                allow_private_urls: true,
                respect_robots: false,
                use_cache: true,
                cache_dir: Some(sym_cdir.clone()),
                ..Default::default()
            },
        )
        .await
        .expect("load_dataset succeeds even when disk cache fails closed");
        assert_eq!(ds_sym.records.len(), 1);
        assert!(
            !sym_cdir.join(format!("{url_sym_hash}.bin")).exists(),
            "AW-010: symlink .cache.lock must fail closed and refuse disk cache persistence"
        );
        assert_eq!(fs::read(&decoy).expect("decoy"), b"decoy");
    }

    // 3. Directory .cache.lock fails closed on read too (does not serve unlocked disk cache)
    let tmp_dir = TempDir::new().expect("tmp_dir");
    let dir_cdir = tmp_dir.path().join("dir_cache");
    fs::create_dir_all(dir_cdir.join(".cache.lock")).expect("mkdir .cache.lock");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir_cdir, fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    let closed_url = "http://127.0.0.1:9/aw010-closed.csv";
    let closed_hash = compute_sha256(closed_url.as_bytes());
    fs::write(dir_cdir.join(format!("{closed_hash}.bin")), csv_body).expect("write fake bin");
    fs::write(
        dir_cdir.join(format!("{closed_hash}.meta.json")),
        serde_json::json!({
            "url": closed_url,
            "final_url": closed_url,
            "content_type": "text/csv",
            "sha256": csv_sha,
            "fetched_at": "2099-01-01T00:00:00Z",
            "has_pii": false
        })
        .to_string(),
    )
    .expect("write fake meta");

    let err_closed = load_dataset(
        closed_url,
        &LoadDatasetOptions {
            expected_sha256: Some(csv_sha),
            require_https: false,
            allow_private_urls: true,
            respect_robots: false,
            use_cache: true,
            cache_dir: Some(dir_cdir),
            ..Default::default()
        },
    )
    .await
    .expect_err("directory .cache.lock must fail closed and not serve unverified cache");
    assert!(!matches!(err_closed, ConnectorError::DigestMismatch { .. }));

    server.abort();
}

#[tokio::test]
async fn aw011_polite_wait_duration_max_does_not_panic() {
    let _env = EnvGuard::read().await;
    let host = "aw011-round2-test.example.gov.in";
    // First call initializes entry at `now` without panic
    polite_wait(host, Duration::MAX).await;

    // Second call triggers `last.checked_add(Duration::MAX)` overflow fallback without panicking
    let res =
        tokio::time::timeout(Duration::from_millis(20), polite_wait(host, Duration::MAX)).await;
    assert!(
        res.is_err(),
        "second polite_wait with Duration::MAX should safely wait via bounded fallback and time out cleanly"
    );
}

#[tokio::test]
async fn cli03_read_pinned_cached_artifact_bytes_honors_disable_cache_env() {
    let mut env = EnvGuard::write().await;
    let tmp = TempDir::new().expect("tmp");
    let cdir = tmp.path().join("cache_0700");
    std::fs::create_dir_all(&cdir).expect("mkdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cdir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }

    let url = "https://indiabudget.gov.in/cli03-disable-cache.pdf";
    let payload = b"%PDF-1.4\ncli03 disable cache check\n%%EOF\n";
    let sha = aiwatchdogs_core::safety::compute_sha256(payload);
    let url_hash = aiwatchdogs_core::safety::compute_sha256(url.as_bytes());
    std::fs::write(cdir.join(format!("{url_hash}.bin")), payload).expect("write bin");
    let meta = serde_json::json!({
        "url": url,
        "final_url": url,
        "content_type": "application/pdf",
        "sha256": sha,
        "byte_size": payload.len(),
        "fetched_at": "2026-12-27T00:00:00Z",
    });
    std::fs::write(
        cdir.join(format!("{url_hash}.meta.json")),
        serde_json::to_vec(&meta).unwrap(),
    )
    .expect("write meta");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            cdir.join(format!("{url_hash}.bin")),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("chmod bin");
        std::fs::set_permissions(
            cdir.join(format!("{url_hash}.meta.json")),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("chmod meta");
    }

    env.remove("AIWATCHDOGS_DISABLE_CACHE");
    let hit = aiwatchdogs_connectors::read_pinned_cached_artifact_bytes(
        &[url],
        &sha,
        1024 * 1024,
        Some(&cdir),
    );
    assert_eq!(hit.as_deref(), Some(payload.as_slice()));

    env.set("AIWATCHDOGS_DISABLE_CACHE", "1");
    let disabled = aiwatchdogs_connectors::read_pinned_cached_artifact_bytes(
        &[url],
        &sha,
        1024 * 1024,
        Some(&cdir),
    );
    assert!(
        disabled.is_none(),
        "CLI-03: AIWATCHDOGS_DISABLE_CACHE=1 must disable cached PDF lookup"
    );
}

#[test]
fn meta_every_test_in_file_holds_env_lock() {
    common::assert_every_test_holds_env_lock(
        include_str!("audit_round2_fixes.rs"),
        "audit_round2_fixes.rs",
    );
}
