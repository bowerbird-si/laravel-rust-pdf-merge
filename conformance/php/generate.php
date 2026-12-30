<?php

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';
require __DIR__ . '/synthetic_pdfs.php';

use Illuminate\Filesystem\Filesystem;
use setasign\Fpdi\Fpdi;
use setasign\Fpdi\PdfParser\Filter\Ascii85;
use setasign\Fpdi\PdfParser\Filter\AsciiHex;
use setasign\Fpdi\PdfParser\Filter\Flate;
use setasign\Fpdi\PdfParser\Filter\Lzw;
use setasign\Fpdi\PdfParser\PdfParser;
use setasign\Fpdi\PdfParser\StreamReader;
use setasign\Fpdi\PdfParser\Type\PdfArray;
use setasign\Fpdi\PdfParser\Type\PdfDictionary;
use setasign\Fpdi\PdfParser\Type\PdfHexString;
use setasign\Fpdi\PdfParser\Type\PdfName;
use setasign\Fpdi\PdfParser\Type\PdfNull;
use setasign\Fpdi\PdfParser\Type\PdfNumeric;
use setasign\Fpdi\PdfParser\Type\PdfStream;
use setasign\Fpdi\PdfParser\Type\PdfString;
use setasign\Fpdi\PdfParser\Type\PdfType;
use setasign\Fpdi\PdfReader\DataStructure\Rectangle;
use setasign\Fpdi\PdfReader\PageBoundaries;
use setasign\Fpdi\PdfReader\PdfReader;
use Webklex\PDFMerger\PDFMerger;

// Minimal storage_path() shim so Webklex\PDFMerger::addString() works outside a full Laravel app.
$GLOBALS['__conformance_tmp_root'] = sys_get_temp_dir() . '/laravel-rust-pdf-merge-oracle';
if (!is_dir($GLOBALS['__conformance_tmp_root'] . '/tmp')) {
    mkdir($GLOBALS['__conformance_tmp_root'] . '/tmp', 0755, true);
}
if (!function_exists('storage_path')) {
    function storage_path(string $path = ''): string
    {
        $base = $GLOBALS['__conformance_tmp_root'];
        return $path === '' ? $base : $base . '/' . ltrim($path, '/');
    }
}

$casesDir = dirname(__DIR__) . '/cases';
$fixturesDir = dirname(__DIR__) . '/fixtures';
$pdfsDir = $fixturesDir . '/pdfs';

if (!is_dir($pdfsDir)) {
    mkdir($pdfsDir, 0755, true);
}

// 1. Write all deterministic synthetic PDFs
$syntheticPdfs = build_all_synthetic_pdfs();
ksort($syntheticPdfs);
foreach ($syntheticPdfs as $name => $bytes) {
    file_put_contents($pdfsDir . '/' . $name, $bytes);
}

$provenance = [
    'generator' => 'conformance/php/generate.php',
    'php' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION,
    'packages' => [
        'setasign/fpdi' => 'v2.6.12',
        'setasign/fpdf' => '1.9.0',
        'webklex/laravel-pdfmerger' => '1.3.2',
    ],
];

function round_num(float|int $v): float
{
    return round((float) $v, 4);
}

function rect_to_array(Rectangle $r): array
{
    return [
        round_num($r->getLlx()),
        round_num($r->getLly()),
        round_num($r->getUrx()),
        round_num($r->getUry()),
    ];
}

function decode_pdf_text_string(PdfType $val): ?string
{
    if ($val instanceof PdfString) {
        $raw = PdfString::unescape($val->value);
        if (str_starts_with($raw, "\xFE\xFF")) {
            return mb_convert_encoding(substr($raw, 2), 'UTF-8', 'UTF-16BE');
        }
        return $raw;
    }
    if ($val instanceof PdfHexString) {
        $raw = hex2bin(preg_replace('/\s+/', '', $val->value));
        if ($raw === false) {
            return null;
        }
        if (str_starts_with($raw, "\xFE\xFF")) {
            return mb_convert_encoding(substr($raw, 2), 'UTF-8', 'UTF-16BE');
        }
        return $raw;
    }
    return null;
}

/**
 * Inspect an output PDF produced by FPDI/FPDF/PDFMerger and return a normalized,
 * deterministic structural snapshot (ignoring CreationDate, Producer, IDs, and object numbering).
 */
function inspect_output_pdf(string $pdfBytes): array
{
    $parser = new PdfParser(StreamReader::createByString($pdfBytes));
    $reader = new PdfReader($parser);

    $version = $reader->getPdfVersion();
    $pageCount = $reader->getPageCount();

    $pages = [];
    for ($i = 1; $i <= $pageCount; $i++) {
        $page = $reader->getPage($i);
        $mediaBox = $page->getBoundary(PageBoundaries::MEDIA_BOX);
        $rotation = $page->getRotation();
        $contentStream = $page->getContentStream();

        // Inspect XObjects referenced in the page's Resources dictionary
        $xobjects = [];
        $resources = $page->getAttribute('Resources');
        if ($resources !== null) {
            $resDict = PdfType::resolve($resources, $parser);
            if ($resDict instanceof PdfDictionary) {
                $xobjDict = PdfType::resolve(PdfDictionary::get($resDict, 'XObject'), $parser);
                if ($xobjDict instanceof PdfDictionary) {
                    $names = array_keys($xobjDict->value);
                    sort($names);
                    foreach ($names as $name) {
                        $xobj = PdfType::resolve($xobjDict->value[$name], $parser);
                        if (!$xobj instanceof PdfStream) {
                            continue;
                        }
                        $dict = $xobj->value;
                        $subtype = PdfType::resolve(PdfDictionary::get($dict, 'Subtype'), $parser);
                        $formType = PdfType::resolve(PdfDictionary::get($dict, 'FormType'), $parser);
                        $bboxObj = PdfType::resolve(PdfDictionary::get($dict, 'BBox'), $parser);
                        $bbox = $bboxObj instanceof PdfArray ? rect_to_array(Rectangle::byPdfArray($bboxObj, $parser)) : null;

                        $matrixObj = PdfType::resolve(PdfDictionary::get($dict, 'Matrix'), $parser);
                        $matrix = null;
                        if ($matrixObj instanceof PdfArray) {
                            $matrix = [];
                            foreach ($matrixObj->value as $entry) {
                                $num = PdfNumeric::ensure(PdfType::resolve($entry, $parser));
                                $matrix[] = round_num($num->value);
                            }
                        }

                        $groupObj = PdfType::resolve(PdfDictionary::get($dict, 'Group'), $parser);
                        $hasTransparency = false;
                        if ($groupObj instanceof PdfDictionary) {
                            $sVal = PdfType::resolve(PdfDictionary::get($groupObj, 'S'), $parser);
                            $hasTransparency = ($sVal instanceof PdfName && $sVal->value === 'Transparency');
                        }

                        $xResObj = PdfType::resolve(PdfDictionary::get($dict, 'Resources'), $parser);
                        $resourceKeys = [];
                        if ($xResObj instanceof PdfDictionary) {
                            $resourceKeys = array_keys($xResObj->value);
                            sort($resourceKeys);
                        }

                        $xobjects[$name] = [
                            'subtype' => $subtype instanceof PdfName ? $subtype->value : null,
                            'form_type' => $formType instanceof PdfNumeric ? (int) $formType->value : null,
                            'bbox' => $bbox,
                            'matrix' => $matrix,
                            'has_transparency_group' => $hasTransparency,
                            'resource_keys' => $resourceKeys,
                            'content_stream' => $xobj->getUnfilteredStream(),
                        ];
                    }
                }
            }
        }

        // Inspect external URI link annotations on this output page
        $links = [];
        foreach ($page->getExternalLinks(PageBoundaries::MEDIA_BOX) as $link) {
            $quadPoints = array_map('round_num', $link['quadPoints']);
            $links[] = [
                'uri' => $link['uri'],
                'rect' => rect_to_array($link['rect']),
                'quad_points' => $quadPoints,
            ];
        }

        $pages[] = [
            'media_box' => $mediaBox instanceof Rectangle ? rect_to_array($mediaBox) : null,
            'rotation' => $rotation,
            'content_stream' => $contentStream,
            'xobjects' => $xobjects,
            'links' => $links,
        ];
    }

    // Inspect deterministic Info dictionary keys (excluding CreationDate and Producer)
    $info = [];
    $trailer = $parser->getCrossReference()->getTrailer();
    $infoObj = PdfType::resolve(PdfDictionary::get($trailer, 'Info'), $parser);
    if ($infoObj instanceof PdfDictionary) {
        foreach (['Title', 'Author', 'Subject', 'Keywords', 'Creator'] as $key) {
            if (isset($infoObj->value[$key])) {
                $val = PdfType::resolve($infoObj->value[$key], $parser);
                $decoded = decode_pdf_text_string($val);
                if ($decoded !== null) {
                    $info[$key] = $decoded;
                }
            }
        }
    }

    return [
        'pdf_version' => $version,
        'page_count' => $pageCount,
        'info' => $info,
        'pages' => $pages,
    ];
}

function write_fixture(string $path, array $provenance, string $group, array $results): void
{
    $payload = [
        'provenance' => $provenance,
        'group' => $group,
        'count' => count($results),
        'cases' => $results,
    ];
    file_put_contents(
        $path,
        json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n"
    );
}

// =========================================================================
// 1. Filters
// =========================================================================
$filterCases = json_decode(file_get_contents($casesDir . '/filters.json'), true, 512, JSON_THROW_ON_ERROR);
$filterResults = [];
foreach ($filterCases['cases'] as $c) {
    $id = $c['id'];
    $filter = $c['filter'];
    $row = ['id' => $id, 'filter' => $filter];
    try {
        if ($filter === 'FlateDecode') {
            $input = hex2bin($c['input_hex']);
            $out = (new Flate())->decode($input);
            $row['ok'] = true;
            $row['output_hex'] = bin2hex($out);
            $row['output_utf8'] = $out;
        } elseif ($filter === 'ASCIIHexDecode') {
            $out = (new AsciiHex())->decode($c['input_utf8']);
            $row['ok'] = true;
            $row['output_hex'] = bin2hex($out);
        } elseif ($filter === 'ASCIIHexEncode') {
            $out = (new AsciiHex())->encode($c['input_utf8'], (bool) $c['leave_eod']);
            $row['ok'] = true;
            $row['output_utf8'] = $out;
        } elseif ($filter === 'ASCII85Decode') {
            $out = (new Ascii85())->decode($c['input_utf8']);
            $row['ok'] = true;
            $row['output_hex'] = bin2hex($out);
        } elseif ($filter === 'LZWDecode') {
            $input = isset($c['input_synthetic_lzw'])
                ? lzw_encode_pdf($c['input_synthetic_lzw'])
                : hex2bin($c['input_hex']);
            $row['input_hex'] = bin2hex($input);
            $out = (new Lzw())->decode($input);
            $row['ok'] = true;
            $row['output_hex'] = bin2hex($out);
            $row['output_utf8'] = $out;
        }
    } catch (Throwable $e) {
        $row['ok'] = false;
        $row['error_class'] = get_class($e);
        $row['error_code'] = $e->getCode();
        $row['error_message'] = $e->getMessage();
    }
    $filterResults[] = $row;
}
write_fixture($fixturesDir . '/filters.json', $provenance, 'filters', $filterResults);

// =========================================================================
// 2. Parser & XRef
// =========================================================================
$parserCases = json_decode(file_get_contents($casesDir . '/parser_xref.json'), true, 512, JSON_THROW_ON_ERROR);
$parserResults = [];
foreach ($parserCases['cases'] as $c) {
    $id = $c['id'];
    $op = $c['op'];
    $row = ['id' => $id, 'op' => $op];
    try {
        if ($op === 'pdf_string_escape') {
            $row['ok'] = true;
            $row['output'] = PdfString::escape($c['input']);
        } elseif ($op === 'pdf_string_unescape') {
            $row['ok'] = true;
            $row['output_hex'] = bin2hex(PdfString::unescape($c['input']));
        } elseif ($op === 'pdf_name_escape') {
            $row['ok'] = true;
            $row['output'] = PdfName::escape($c['input']);
        } elseif ($op === 'pdf_name_unescape') {
            $row['ok'] = true;
            $row['output'] = PdfName::unescape($c['input']);
        } elseif ($op === 'pdf_version') {
            $parser = new PdfParser(StreamReader::createByString($syntheticPdfs[$c['pdf']]));
            $reader = new PdfReader($parser);
            $row['ok'] = true;
            $row['pdf_version'] = $reader->getPdfVersion();
        } elseif ($op === 'xref_summary') {
            $parser = new PdfParser(StreamReader::createByString($syntheticPdfs[$c['pdf']]));
            $xref = $parser->getCrossReference();
            $reader = new PdfReader($parser);
            $row['ok'] = true;
            $row['size'] = $xref->getSize();
            $row['reader_count'] = count($xref->getReaders());
            $row['page_count'] = $reader->getPageCount();
            $row['pdf_version'] = $reader->getPdfVersion();
        } elseif ($op === 'parse_raw_bytes') {
            $parser = new PdfParser(StreamReader::createByString($c['bytes_utf8']));
            $parser->getPdfVersion();
            $row['ok'] = true;
        } elseif ($op === 'import_width') {
            $doc = new Fpdi('P', 'pt');
            $doc->setSourceFile(StreamReader::createByString($syntheticPdfs[$c['pdf']]));
            $size = $doc->getTemplateSize($doc->importPage(1));
            $row['ok'] = true;
            $row['output'] = is_infinite($size['width']) ? 'infinite' : 'finite';
        } elseif ($op === 'resolve_page') {
            $parser = new PdfParser(StreamReader::createByString($syntheticPdfs[$c['pdf']]));
            $reader = new PdfReader($parser);
            $page = $reader->getPage((int) $c['page']);
            $page->getPageDictionary();
            $row['ok'] = true;
        }
    } catch (Throwable $e) {
        $row['ok'] = false;
        $row['error_class'] = get_class($e);
        $row['error_code'] = $e->getCode();
        $row['error_message'] = $e->getMessage();
    }
    $parserResults[] = $row;
}
write_fixture($fixturesDir . '/parser_xref.json', $provenance, 'parser_xref', $parserResults);

// =========================================================================
// 3. Reader & Pages
// =========================================================================
$readerCases = json_decode(file_get_contents($casesDir . '/reader_pages.json'), true, 512, JSON_THROW_ON_ERROR);
$readerResults = [];
foreach ($readerCases['cases'] as $c) {
    $id = $c['id'];
    $op = $c['op'];
    $row = ['id' => $id, 'op' => $op, 'pdf' => $c['pdf']];
    try {
        $parser = new PdfParser(StreamReader::createByString($syntheticPdfs[$c['pdf']]));
        $reader = new PdfReader($parser);

        if ($op === 'document_summary') {
            $row['ok'] = true;
            $row['pdf_version'] = $reader->getPdfVersion();
            $row['page_count'] = $reader->getPageCount();
        } elseif ($op === 'page_boxes') {
            $page = $reader->getPage((int) $c['page']);
            $fallback = (bool) $c['fallback'];
            $boxes = [];
            foreach (PageBoundaries::$all as $boxName) {
                $b = $page->getBoundary($boxName, $fallback);
                $boxes[$boxName] = $b instanceof Rectangle ? rect_to_array($b) : null;
            }
            $row['ok'] = true;
            $row['boxes'] = $boxes;
        } elseif ($op === 'page_summary') {
            $page = $reader->getPage((int) $c['page']);
            $wh = $page->getWidthAndHeight(PageBoundaries::CROP_BOX);
            $crop = $page->getBoundary(PageBoundaries::CROP_BOX);
            $row['ok'] = true;
            $row['rotation'] = $page->getRotation();
            $row['crop_box'] = $crop instanceof Rectangle ? rect_to_array($crop) : null;
            $row['width_height'] = [round_num($wh[0]), round_num($wh[1])];
            $row['content_stream'] = $page->getContentStream();
            $row['has_resources'] = $page->getAttribute('Resources') !== null;
        } elseif ($op === 'all_pages_summary') {
            $count = $reader->getPageCount();
            $pagesOut = [];
            for ($p = 1; $p <= $count; $p++) {
                $page = $reader->getPage($p);
                $wh = $page->getWidthAndHeight(PageBoundaries::CROP_BOX);
                $crop = $page->getBoundary(PageBoundaries::CROP_BOX);
                $pagesOut[] = [
                    'page' => $p,
                    'rotation' => $page->getRotation(),
                    'crop_box' => $crop instanceof Rectangle ? rect_to_array($crop) : null,
                    'width_height' => [round_num($wh[0]), round_num($wh[1])],
                    'content_stream' => $page->getContentStream(),
                ];
            }
            $row['ok'] = true;
            $row['page_count'] = $count;
            $row['pages'] = $pagesOut;
        } elseif ($op === 'external_links') {
            $count = $reader->getPageCount();
            $pagesLinks = [];
            for ($p = 1; $p <= $count; $p++) {
                $page = $reader->getPage($p);
                $links = [];
                foreach ($page->getExternalLinks(PageBoundaries::CROP_BOX) as $link) {
                    $links[] = [
                        'uri' => $link['uri'],
                        'rect' => rect_to_array($link['rect']),
                        'quad_points' => array_map('round_num', $link['quadPoints']),
                    ];
                }
                $pagesLinks[] = [
                    'page' => $p,
                    'links' => $links,
                ];
            }
            $row['ok'] = true;
            $row['pages'] = $pagesLinks;
        }
    } catch (Throwable $e) {
        $row['ok'] = false;
        $row['error_class'] = get_class($e);
        $row['error_code'] = $e->getCode();
        $row['error_message'] = $e->getMessage();
    }
    $readerResults[] = $row;
}
write_fixture($fixturesDir . '/reader_pages.json', $provenance, 'reader_pages', $readerResults);

// =========================================================================
// 4. FPDI Import, Templates & FPDF Writer
// =========================================================================
$fpdiCases = json_decode(file_get_contents($casesDir . '/fpdi_import.json'), true, 512, JSON_THROW_ON_ERROR);
$fpdiResults = [];
foreach ($fpdiCases['cases'] as $c) {
    $id = $c['id'];
    $row = ['id' => $id];
    try {
        $fpdi = new Fpdi($c['orientation'], $c['unit'], $c['size']);
        $fpdi->SetCompression((bool) $c['compress']);

        if (isset($c['metadata'])) {
            $m = $c['metadata'];
            if (isset($m['title'])) {
                $fpdi->SetTitle($m['title'], true);
            }
            if (isset($m['author'])) {
                $fpdi->SetAuthor($m['author'], true);
            }
            if (isset($m['subject'])) {
                $fpdi->SetSubject($m['subject'], true);
            }
            if (isset($m['keywords'])) {
                $fpdi->SetKeywords($m['keywords'], true);
            }
            if (isset($m['creator'])) {
                $fpdi->SetCreator($m['creator'], true);
            }
        }

        $aliases = [];
        $sourceCounts = [];
        $usedSizes = [];

        foreach ($c['steps'] as $step) {
            $op = $step['op'];
            if ($op === 'set_source') {
                $sourceCounts[] = $fpdi->setSourceFile(StreamReader::createByString($syntheticPdfs[$step['pdf']]));
            } elseif ($op === 'import_page') {
                $box = $step['box'] ?? PageBoundaries::CROP_BOX;
                $groupXObject = $step['group_xobject'] ?? true;
                $importLinks = $step['import_links'] ?? false;
                $aliases[$step['alias']] = $fpdi->importPage((int) $step['page'], $box, $groupXObject, $importLinks);
            } elseif ($op === 'begin_template') {
                $aliases[$step['alias']] = $fpdi->beginTemplate(
                    $step['width'] ?? null,
                    $step['height'] ?? null,
                    (bool) ($step['group_xobject'] ?? false)
                );
            } elseif ($op === 'end_template') {
                $fpdi->endTemplate();
            } elseif ($op === 'add_page') {
                $fpdi->AddPage(
                    $step['orientation'] ?? '',
                    $step['size'] ?? '',
                    (int) ($step['rotation'] ?? 0)
                );
            } elseif ($op === 'add_page_for_template') {
                $s = $fpdi->getTemplateSize($aliases[$step['alias']]);
                $orient = $step['orientation'] ?? $s['orientation'];
                $fpdi->AddPage($orient, [$s['width'], $s['height']]);
            } elseif ($op === 'add_duplex_blank_if_odd') {
                if ($fpdi->PageNo() % 2 === 1) {
                    $s = $fpdi->getTemplateSize($aliases[$step['alias']]);
                    $orient = $step['orientation'] ?? $s['orientation'];
                    $fpdi->AddPage($orient, [$s['width'], $s['height']]);
                }
            } elseif ($op === 'use_template') {
                $s = $fpdi->useTemplate(
                    $aliases[$step['alias']],
                    $step['x'] ?? 0,
                    $step['y'] ?? 0,
                    $step['width'] ?? null,
                    $step['height'] ?? null,
                    (bool) ($step['adjust_page_size'] ?? false)
                );
                $usedSizes[] = [
                    'width' => round_num($s['width']),
                    'height' => round_num($s['height']),
                    'orientation' => $s['orientation'],
                ];
            }
        }

        if (isset($c['size_queries'])) {
            $queries = [];
            foreach ($c['size_queries'] as $q) {
                $s = $fpdi->getTemplateSize($aliases[$q['alias']], $q['width'], $q['height']);
                $queries[] = [
                    'width' => round_num($s['width']),
                    'height' => round_num($s['height']),
                    'orientation' => $s['orientation'],
                ];
            }
            $row['size_queries'] = $queries;
        }

        if (!empty($c['check_dedup'])) {
            $row['dedup_same_id'] = ($aliases['a'] === $aliases['b']);
        }

        $bytes = $fpdi->Output('S');
        $row['ok'] = true;
        $row['source_counts'] = $sourceCounts;
        $row['used_sizes'] = $usedSizes;
        $row['output'] = inspect_output_pdf($bytes);
    } catch (Throwable $e) {
        $row['ok'] = false;
        $row['error_class'] = get_class($e);
        $row['error_code'] = $e->getCode();
        $row['error_message'] = $e->getMessage();
    }
    $fpdiResults[] = $row;
}
write_fixture($fixturesDir . '/fpdi_import.json', $provenance, 'fpdi_import', $fpdiResults);

// =========================================================================
// 5. Webklex PDFMerger
// =========================================================================
$mergerCases = json_decode(file_get_contents($casesDir . '/pdf_merger.json'), true, 512, JSON_THROW_ON_ERROR);
$mergerResults = [];
foreach ($mergerCases['cases'] as $c) {
    $id = $c['id'];
    $row = ['id' => $id, 'mode' => $c['mode']];
    try {
        $fs = new Filesystem();
        $merger = new PDFMerger($fs);
        $merger->setFileName('merged-synthetic.pdf');

        $relPdfsDir = '../fixtures/pdfs';
        if ($c['mode'] === 'merge_after_init' && isset($c['pre_inputs'])) {
            foreach ($c['pre_inputs'] as $inp) {
                $merger->addPDF($relPdfsDir . '/' . $inp['pdf'], $inp['pages'], $inp['orientation']);
            }
            $merger->init();
        }

        foreach ($c['inputs'] as $inp) {
            if ($inp['kind'] === 'string') {
                $merger->addString($syntheticPdfs[$inp['pdf']], $inp['pages'], $inp['orientation']);
            } else {
                $merger->addPDF($relPdfsDir . '/' . $inp['pdf'], $inp['pages'], $inp['orientation']);
            }
        }

        if ($c['mode'] === 'duplex_merge') {
            $merger->duplexMerge($c['orientation'] ?? 'P');
        } else {
            $merger->merge($c['orientation']);
        }

        $bytes = $merger->output();
        $row['ok'] = true;
        $row['output'] = inspect_output_pdf($bytes);
    } catch (Throwable $e) {
        $row['ok'] = false;
        $row['error_class'] = get_class($e);
        $row['error_code'] = $e->getCode();
        $row['error_message'] = $e->getMessage();
    }
    $mergerResults[] = $row;
}
write_fixture($fixturesDir . '/pdf_merger.json', $provenance, 'pdf_merger', $mergerResults);

echo "Generated conformance fixtures successfully.\n";
