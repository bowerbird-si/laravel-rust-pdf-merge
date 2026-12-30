<?php

declare(strict_types=1);

/**
 * Deterministic synthetic PDF generator for conformance fixtures.
 *
 * Every PDF is constructed in memory from synthetic placeholder content.
 * No third-party or upstream PDF files are copied.
 */

/**
 * Assemble a standard PDF 1.4 document with an exact 20-byte xref table.
 *
 * @param array<int, string> $objects Map of object number => object body (without `N 0 obj` / `endobj`).
 * @param int $rootObj Object number of the catalog (/Root).
 * @param string $version PDF version header (e.g. "1.4").
 * @param string $prefix Optional leading bytes before %PDF-.
 * @param string $extraTrailer Additional entries inside the trailer dictionary.
 */
function build_standard_pdf(
    array $objects,
    int $rootObj,
    string $version = '1.4',
    string $prefix = '',
    string $extraTrailer = '',
    string $startxrefKeyword = 'startxref',
    bool $irregularXref = false,
    bool $shiftSubSection = false
): string {
    ksort($objects);
    $maxObj = max(array_keys($objects));
    $buf = $prefix . "%PDF-{$version}\n";
    $offsets = [];

    foreach ($objects as $num => $body) {
        $offsets[$num] = strlen($buf) - strlen($prefix);
        $buf .= "{$num} 0 obj\n{$body}\nendobj\n";
    }

    $xrefOffset = strlen($buf) - strlen($prefix);
    $buf .= "xref\n";
    $size = $maxObj + 1;

    if ($shiftSubSection) {
        // Deliberately faulty subsection header "1 N" where the first entry is free object 0.
        $buf .= "1 {$size}\n";
    } else {
        $buf .= "0 {$size}\n";
    }

    if ($irregularXref) {
        // Shorter-than-20-byte lines to trigger FPDI's LineReader fallback.
        $buf .= "0000000000 65535 f\n";
        for ($i = 1; $i <= $maxObj; $i++) {
            if (isset($offsets[$i])) {
                $buf .= sprintf("%010d 00000 n\n", $offsets[$i]);
            } else {
                $buf .= "0000000000 65535 f\n";
            }
        }
    } else {
        $buf .= "0000000000 65535 f \n";
        for ($i = 1; $i <= $maxObj; $i++) {
            if (isset($offsets[$i])) {
                $buf .= sprintf("%010d 00000 n \n", $offsets[$i]);
            } else {
                $buf .= "0000000000 65535 f \n";
            }
        }
    }

    $buf .= "trailer\n<< /Size {$size} /Root {$rootObj} 0 R{$extraTrailer} >>\n";
    $buf .= "{$startxrefKeyword}\n{$xrefOffset}\n%%EOF\n";

    return $buf;
}

/**
 * Simple PDF stream object helper.
 */
function pdf_stream(string $dictEntries, string $data): string
{
    $len = strlen($data);
    $extra = trim($dictEntries);
    $space = $extra === '' ? '' : " {$extra}";
    return "<< /Length {$len}{$space} >>\nstream\n{$data}\nendstream";
}

/**
 * Minimal deterministic LZW encoder (PDF MSB-first, early change = 1, 9..12 bit codes).
 */
function lzw_encode_pdf(string $input): string
{
    $bits = 0;
    $bitCount = 0;
    $out = '';

    $emit = static function (int $code, int $width) use (&$bits, &$bitCount, &$out): void {
        $bits = ($bits << $width) | ($code & ((1 << $width) - 1));
        $bitCount += $width;
        while ($bitCount >= 8) {
            $bitCount -= 8;
            $out .= chr(($bits >> $bitCount) & 0xFF);
            $bits &= (1 << $bitCount) - 1;
        }
    };

    $table = [];
    for ($i = 0; $i < 256; $i++) {
        $table[chr($i)] = $i;
    }
    $nextCode = 258;
    $codeWidth = 9;

    // Clear table code
    $emit(256, $codeWidth);

    $len = strlen($input);
    if ($len > 0) {
        $w = $input[0];
        for ($i = 1; $i < $len; $i++) {
            $k = $input[$i];
            $wk = $w . $k;
            if (isset($table[$wk])) {
                $w = $wk;
            } else {
                $emit($table[$w], $codeWidth);
                if ($nextCode < 4096) {
                    $table[$wk] = $nextCode++;
                    if ($nextCode === 511) {
                        $codeWidth = 10;
                    } elseif ($nextCode === 1023) {
                        $codeWidth = 11;
                    } elseif ($nextCode === 2047) {
                        $codeWidth = 12;
                    }
                } else {
                    $emit(256, $codeWidth);
                    $table = [];
                    for ($j = 0; $j < 256; $j++) {
                        $table[chr($j)] = $j;
                    }
                    $nextCode = 258;
                    $codeWidth = 9;
                }
                $w = $k;
            }
        }
        $emit($table[$w], $codeWidth);
    }

    // EOD code
    $emit(257, $codeWidth);
    if ($bitCount > 0) {
        $out .= chr(($bits << (8 - $bitCount)) & 0xFF);
    }

    return $out;
}

/**
 * ASCII85 encoder matching PDF ASCII85Decode.
 */
function ascii85_encode_pdf(string $data): string
{
    $out = '<~';
    $len = strlen($data);
    for ($i = 0; $i < $len; $i += 4) {
        $chunk = substr($data, $i, 4);
        $n = strlen($chunk);
        if ($n === 4 && $chunk === "\x00\x00\x00\x00") {
            $out .= 'z';
            continue;
        }
        $padded = str_pad($chunk, 4, "\x00");
        $val = (ord($padded[0]) << 24)
            | (ord($padded[1]) << 16)
            | (ord($padded[2]) << 8)
            | ord($padded[3]);
        $val = (float) sprintf('%u', $val);
        $digits = [];
        for ($j = 4; $j >= 0; $j--) {
            $digits[$j] = (int) fmod($val, 85.0);
            $val = floor($val / 85.0);
        }
        for ($j = 0; $j < $n + 1; $j++) {
            $out .= chr($digits[$j] + 33);
        }
    }
    return $out . '~>';
}

/**
 * Build a PDF 1.5 document with a compressed /Type /XRef stream (Flate + PNG Up Predictor 12)
 * and a /Type /ObjStm compressed object stream.
 */
function build_compressed_xref_pdf(): string
{
    $buf = "%PDF-1.5\n";

    // Object 1 (Catalog), Object 2 (Pages), Object 3 (Page 1) live inside Object Stream 5.
    // Object 4 (Content stream) and Object 6 (Font) are regular uncompressed indirect objects.
    $content = "BT /F1 12 Tf 72 720 Td (Compressed XRef Synthetic Page) Tj ET";
    $flatedContent = gzcompress($content, 6);

    $offset4 = strlen($buf);
    $buf .= "4 0 obj\n" . pdf_stream('/Filter /FlateDecode', $flatedContent) . "\nendobj\n";

    $offset6 = strlen($buf);
    $buf .= "6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n";

    // Build Object Stream (object 5) containing objects 1, 2, 3.
    $o1 = '<< /Type /Catalog /Pages 2 0 R >>';
    $o2 = '<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>';
    $o3 = '<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 595.28 841.89 ] /Resources << /Font << /F1 6 0 R >> >> /Contents 4 0 R >>';

    $off1 = 0;
    $off2 = strlen($o1) + 1;
    $off3 = $off2 + strlen($o2) + 1;
    $header = "1 {$off1} 2 {$off2} 3 {$off3}\n";
    $first = strlen($header);
    $objStmData = $header . $o1 . "\n" . $o2 . "\n" . $o3 . "\n";
    $objStmCompressed = gzcompress($objStmData, 6);

    $offset5 = strlen($buf);
    $buf .= "5 0 obj\n" . pdf_stream("/Type /ObjStm /N 3 /First {$first} /Filter /FlateDecode", $objStmCompressed) . "\nendobj\n";

    // Build XRef Stream (object 7) with /W [1 3 1] and PNG Up predictor (Predictor 12, Columns 5).
    $offset7 = strlen($buf);
    $rows = [
        // obj 0: free
        [0, 0, 0, 0, 255],
        // obj 1: type 2, in objStm 5, index 0
        [2, 0, 0, 5, 0],
        // obj 2: type 2, in objStm 5, index 1
        [2, 0, 0, 5, 1],
        // obj 3: type 2, in objStm 5, index 2
        [2, 0, 0, 5, 2],
        // obj 4: type 1, offset4, gen 0
        [1, ($offset4 >> 16) & 0xFF, ($offset4 >> 8) & 0xFF, $offset4 & 0xFF, 0],
        // obj 5: type 1, offset5, gen 0
        [1, ($offset5 >> 16) & 0xFF, ($offset5 >> 8) & 0xFF, $offset5 & 0xFF, 0],
        // obj 6: type 1, offset6, gen 0
        [1, ($offset6 >> 16) & 0xFF, ($offset6 >> 8) & 0xFF, $offset6 & 0xFF, 0],
        // obj 7: type 1, offset7, gen 0
        [1, ($offset7 >> 16) & 0xFF, ($offset7 >> 8) & 0xFF, $offset7 & 0xFF, 0],
    ];

    // Apply PNG Up predictor (filter byte 2 per row)
    $prev = [0, 0, 0, 0, 0];
    $encodedXref = '';
    foreach ($rows as $row) {
        $encodedXref .= chr(2);
        for ($c = 0; $c < 5; $c++) {
            $encodedXref .= chr(($row[$c] - $prev[$c]) & 0xFF);
        }
        $prev = $row;
    }
    $xrefCompressed = gzcompress($encodedXref, 6);

    $buf .= "7 0 obj\n" . pdf_stream(
        '/Type /XRef /Size 8 /Root 1 0 R /W [ 1 3 1 ] /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 5 >>',
        $xrefCompressed
    ) . "\nendobj\n";
    $buf .= "startxref\n{$offset7}\n%%EOF\n";

    return $buf;
}

/**
 * Build all synthetic PDFs and return map of filename => binary PDF contents.
 *
 * @return array<string, string>
 */
function build_all_synthetic_pdfs(): array
{
    $pdfs = [];

    // 1. basic_single.pdf: 1-page A4 portrait, uncompressed stream
    $pdfs['basic_single.pdf'] = build_standard_pdf([
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>',
        3 => '<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 595.28 841.89 ] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>',
        4 => pdf_stream('', 'BT /F1 12 Tf 72 760 Td (Synthetic Basic Page One) Tj ET'),
        5 => '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    ], 1);

    // 2. multi_page_boxes.pdf: 3 pages (explicit boxes, multi-stream Contents array + non-zero origin, nested /Pages inheritance)
    $p1Stream = gzcompress('BT /F1 14 Tf 50 700 Td (Page One Boxes) Tj ET', 6);
    $p2PartA = gzcompress('q 0.9 g 20 30 100 50 re f Q', 6);
    $p2PartB = 'BT /F1 12 Tf 40 200 Td (Page Two Array Contents) Tj ET';
    $p3Stream = 'BT /F1 12 Tf 36 500 Td (Page Three Inherited) Tj ET';

    $pdfs['multi_page_boxes.pdf'] = build_standard_pdf([
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [ 3 0 R 4 0 R 8 0 R ] /Count 3 /MediaBox [ 0 0 595.28 841.89 ] /Resources << /Font << /F1 11 0 R >> >> >>',
        3 => '<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 612 792 ] /CropBox [ 20 30 592 762 ] /BleedBox [ 15 25 597 767 ] /TrimBox [ 25 35 587 757 ] /ArtBox [ 40 50 572 742 ] /Resources << /Font << /F1 11 0 R >> >> /Contents 5 0 R >>',
        4 => '<< /Type /Page /Parent 2 0 R /MediaBox [ 10 20 600 420 ] /Contents [ 6 0 R 7 0 R ] >>',
        5 => pdf_stream('/Filter /FlateDecode', $p1Stream),
        6 => pdf_stream('/Filter /FlateDecode', $p2PartA),
        7 => pdf_stream('', $p2PartB),
        8 => '<< /Type /Pages /Parent 2 0 R /Kids [ 9 0 R ] /Count 1 /Rotate 90 >>',
        9 => '<< /Type /Page /Parent 8 0 R /Contents 10 0 R >>',
        10 => pdf_stream('', $p3Stream),
        11 => '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    ], 1);

    // 3. rotations.pdf: 5 pages with Rotate 0, 90, 180, 270, -90 on [0 0 200 400]
    $pdfs['rotations.pdf'] = build_standard_pdf([
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [ 3 0 R 4 0 R 5 0 R 6 0 R 7 0 R ] /Count 5 /MediaBox [ 0 0 200 400 ] /Resources << /Font << /F1 13 0 R >> >> >>',
        3 => '<< /Type /Page /Parent 2 0 R /Rotate 0 /Contents 8 0 R >>',
        4 => '<< /Type /Page /Parent 2 0 R /Rotate 90 /Contents 9 0 R >>',
        5 => '<< /Type /Page /Parent 2 0 R /Rotate 180 /Contents 10 0 R >>',
        6 => '<< /Type /Page /Parent 2 0 R /Rotate 270 /Contents 11 0 R >>',
        7 => '<< /Type /Page /Parent 2 0 R /Rotate -90 /Contents 12 0 R >>',
        8 => pdf_stream('', 'BT /F1 10 Tf 10 100 Td (Rot 0) Tj ET'),
        9 => pdf_stream('', 'BT /F1 10 Tf 10 100 Td (Rot 90) Tj ET'),
        10 => pdf_stream('', 'BT /F1 10 Tf 10 100 Td (Rot 180) Tj ET'),
        11 => pdf_stream('', 'BT /F1 10 Tf 10 100 Td (Rot 270) Tj ET'),
        12 => pdf_stream('', 'BT /F1 10 Tf 10 100 Td (Rot -90) Tj ET'),
        13 => '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    ], 1);

    // 4. filters_all.pdf: 4 pages with Flate, ASCIIHex, ASCII85, LZW + chained [ASCIIHex, Flate]
    $fFlate = gzcompress('BT /F1 12 Tf 20 200 Td (Filter Flate) Tj ET', 6);
    $fHex = bin2hex('BT /F1 12 Tf 20 200 Td (Filter ASCIIHex) Tj ET') . '>';
    $fA85 = ascii85_encode_pdf("BT /F1 12 Tf 20 200 Td (Filter A85) Tj ET");
    $fLzw = lzw_encode_pdf('BT /F1 12 Tf 20 200 Td (Filter LZW) Tj ET');
    $fChained = bin2hex(gzcompress('BT /F1 12 Tf 20 180 Td (Filter Chained) Tj ET', 6)) . '>';

    $pdfs['filters_all.pdf'] = build_standard_pdf([
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [ 3 0 R 4 0 R 5 0 R 6 0 R ] /Count 4 /MediaBox [ 0 0 300 300 ] /Resources << /Font << /F1 12 0 R >> >> >>',
        3 => '<< /Type /Page /Parent 2 0 R /Contents 7 0 R >>',
        4 => '<< /Type /Page /Parent 2 0 R /Contents 8 0 R >>',
        5 => '<< /Type /Page /Parent 2 0 R /Contents 9 0 R >>',
        6 => '<< /Type /Page /Parent 2 0 R /Contents [ 10 0 R 11 0 R ] >>',
        7 => pdf_stream('/Filter /Fl', $fFlate),
        8 => pdf_stream('/Filter /AHx', $fHex),
        9 => pdf_stream('/Filter /A85', $fA85),
        10 => pdf_stream('/Filter /LZWDecode', $fLzw),
        11 => pdf_stream('/Filter [ /ASCIIHexDecode /FlateDecode ]', $fChained),
        12 => '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    ], 1);

    // 5. incremental_prev.pdf: two xref tables linked via /Prev (updates page 1 content and adds page 2)
    $basePdf = build_standard_pdf([
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>',
        3 => '<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 400 600 ] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>',
        4 => pdf_stream('', 'BT /F1 12 Tf 20 500 Td (Original Page One) Tj ET'),
        5 => '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    ], 1);
    preg_match('/startxref\n(\d+)\n%%EOF/', $basePdf, $m);
    $prevXrefOffset = (int) $m[1];

    $inc = $basePdf;
    $off2 = strlen($inc);
    $inc .= "2 0 obj\n<< /Type /Pages /Kids [ 3 0 R 6 0 R ] /Count 2 >>\nendobj\n";
    $off4 = strlen($inc);
    $inc .= "4 0 obj\n" . pdf_stream('', 'BT /F1 12 Tf 20 500 Td (Updated Page One) Tj ET') . "\nendobj\n";
    $off6 = strlen($inc);
    $inc .= "6 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 400 600 ] /Resources << /Font << /F1 5 0 R >> >> /Contents 7 0 R >>\nendobj\n";
    $off7 = strlen($inc);
    $inc .= "7 0 obj\n" . pdf_stream('', 'BT /F1 12 Tf 20 500 Td (Added Page Two) Tj ET') . "\nendobj\n";
    $newXrefOffset = strlen($inc);
    $inc .= "xref\n";
    $inc .= "2 1\n" . sprintf("%010d 00000 n \n", $off2);
    $inc .= "4 1\n" . sprintf("%010d 00000 n \n", $off4);
    $inc .= "6 2\n" . sprintf("%010d 00000 n \n", $off6) . sprintf("%010d 00000 n \n", $off7);
    $inc .= "trailer\n<< /Size 8 /Root 1 0 R /Prev {$prevXrefOffset} >>\n";
    $inc .= "startxref\n{$newXrefOffset}\n%%EOF\n";
    $pdfs['incremental_prev.pdf'] = $inc;

    // 6. quirky_xref.pdf: leading junk bytes, catalog /Version /1.6, irregular LineReader xref, startref typo
    $pdfs['quirky_xref.pdf'] = build_standard_pdf(
        [
            1 => '<< /Type /Catalog /Version /1.6 /Pages 2 0 R >>',
            2 => '<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>',
            3 => '<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 300 400 ] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>',
            4 => pdf_stream('', 'BT /F1 11 Tf 20 300 Td (Quirky LineReader XRef) Tj ET'),
            5 => '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        ],
        1,
        '1.4',
        "JUNK-PREFIX\n",
        '',
        'startref',
        true,
        false
    );

    // 7. shifted_xref.pdf: faulty subsection shift "1 6" starting at free entry 0
    $pdfs['shifted_xref.pdf'] = build_standard_pdf(
        [
            1 => '<< /Type /Catalog /Pages 2 0 R >>',
            2 => '<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>',
            3 => '<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 300 400 ] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>',
            4 => pdf_stream('', 'BT /F1 11 Tf 20 300 Td (Shifted SubSection) Tj ET'),
            5 => '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        ],
        1,
        '1.4',
        '',
        '',
        'startxref',
        false,
        true
    );

    // 8. links_external.pdf: 2 pages with external URI links (literal + hex URI, QuadPoints, rotated page)
    $uriHex = bin2hex('https://example.test/two');
    $pdfs['links_external.pdf'] = build_standard_pdf([
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [ 3 0 R 4 0 R ] /Count 2 /Resources << /Font << /F1 10 0 R >> >> >>',
        3 => '<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 500 700 ] /CropBox [ 10 20 490 680 ] /Contents 5 0 R /Annots [ 6 0 R 7 0 R ] >>',
        4 => '<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 400 600 ] /Rotate 90 /Contents 8 0 R /Annots [ 9 0 R ] >>',
        5 => pdf_stream('', 'BT /F1 12 Tf 50 600 Td (Link Page One) Tj ET'),
        6 => '<< /Type /Annot /Subtype /Link /Rect [ 50 580 200 610 ] /Border [ 0 0 1 ] /A << /S /URI /URI (https://example.test/one?a=1&b=2) >> /QuadPoints [ 50 610 200 610 50 580 200 580 ] >>',
        7 => "<< /Type /Annot /Subtype /Link /Rect [ 50 500 220 530 ] /A << /S /URI /URI <{$uriHex}> >> >>",
        8 => pdf_stream('', 'BT /F1 12 Tf 40 300 Td (Link Page Two Rotated) Tj ET'),
        9 => '<< /Type /Annot /Subtype /Link /Rect [ 40 280 180 310 ] /A << /S /URI /URI (https://example.test/rotated) >> >>',
        10 => '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    ], 1);

    // 9. overlay_stamp.pdf: A4 overlay letterhead / watermark
    $pdfs['overlay_stamp.pdf'] = build_standard_pdf([
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>',
        3 => '<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 595.28 841.89 ] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>',
        4 => pdf_stream('', 'q 0.8 0.2 0.2 RG 2 w 40 40 515.28 761.89 re S BT /F1 18 Tf 200 790 Td (SYNTHETIC STAMP) Tj ET Q'),
        5 => '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>',
    ], 1);

    // 10. empty_and_types.pdf: indirect Length, escaped names & strings, empty page (no /Contents), empty /Kids branch
    $cStream = 'BT /My#20Font 10 Tf 10 200 Td (Escaped \(paren\) \\\\ slash) Tj ET';
    $cLen = strlen($cStream);
    $pdfs['empty_and_types.pdf'] = build_standard_pdf([
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [ 3 0 R 4 0 R 5 0 R ] /Count 2 /MediaBox [ 0 0 300 400 ] >>',
        3 => '<< /Type /Pages /Parent 2 0 R /Kids [ ] /Count 0 >>',
        4 => '<< /Type /Page /Parent 2 0 R /Resources << /Font << /My#20Font 7 0 R >> >> /Contents 6 0 R >>',
        5 => '<< /Type /Page /Parent 2 0 R >>',
        6 => "<< /Length 8 0 R >>\nstream\n{$cStream}\nendstream",
        7 => '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
        8 => (string) $cLen,
    ], 1);

    // 11. encrypted.pdf: trailer contains /Encrypt
    $pdfs['encrypted.pdf'] = build_standard_pdf(
        [
            1 => '<< /Type /Catalog /Pages 2 0 R >>',
            2 => '<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>',
            3 => '<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 200 200 ] >>',
            4 => '<< /Filter /Standard /V 1 /R 2 /O (0123456789abcdef0123456789abcdef) /U (0123456789abcdef0123456789abcdef) /P -4 >>',
        ],
        1,
        '1.4',
        '',
        ' /Encrypt 4 0 R'
    );

    // 12. compressed_xref.pdf: PDF 1.5 with /Type /XRef stream + /Type /ObjStm
    $pdfs['compressed_xref.pdf'] = build_compressed_xref_pdf();

    // 13. cyclic_prev.pdf: trailer /Prev points back to itself
    $cyclicBase = build_standard_pdf([
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>',
        3 => '<< /Type /Page /Parent 2 0 R /MediaBox [ 0 0 200 200 ] >>',
    ], 1);
    preg_match('/startxref\n(\d+)\n%%EOF/', $cyclicBase, $cm);
    $selfXref = (int) $cm[1];
    $pdfs['cyclic_prev.pdf'] = str_replace(
        '/Root 1 0 R >>',
        "/Root 1 0 R /Prev {$selfXref} >>",
        $cyclicBase
    );

    // 14. cyclic_pages.pdf: /Pages node includes itself in /Kids
    $pdfs['cyclic_pages.pdf'] = build_standard_pdf([
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [ 3 0 R ] /Count 2 >>',
        3 => '<< /Type /Pages /Parent 2 0 R /Kids [ 2 0 R ] /Count 2 >>',
    ], 1);

    // 15. cyclic_ref.pdf: indirect object 3 points to 4 which points to 3
    $pdfs['cyclic_ref.pdf'] = build_standard_pdf([
        1 => '<< /Type /Catalog /Pages 2 0 R >>',
        2 => '<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>',
        3 => '4 0 R',
        4 => '3 0 R',
    ], 1);

    // Two subsections cover object 3. Swap their order to test both outcomes.
    $basic = $pdfs['basic_single.pdf'];
    $free = "3 1\n0000000000 00001 f \n";
    $pdfs['live_first.pdf'] = str_replace("trailer\n", $free . "trailer\n", $basic);
    $pdfs['free_first.pdf'] = str_replace("xref\n0 6", "xref\n" . $free . "0 6", $basic);

    foreach (['short_stream', 'wide_box'] as $name) {
        $box = $name === 'wide_box' ? '-1e308 0 1e308 100' : '0 0 100 100';
        $pdfs[$name . '.pdf'] = build_standard_pdf([
            1 => '<< /Type /Catalog /Pages 2 0 R >>',
            2 => '<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>',
            3 => "<< /Type /Page /Parent 2 0 R /MediaBox [ $box ] /Contents 4 0 R >>",
            4 => $name === 'short_stream' ? "<< /Length 9999 >>\nstream\nq Q\nendstream" : pdf_stream('', 'q Q'),
        ], 1);
    }

    return $pdfs;
}
