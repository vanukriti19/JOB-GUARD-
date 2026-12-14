import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  buildUrlCoverageSummary,
  canDownloadUploadedFile,
  classifyEvidenceKind,
  extractDocumentAndOcrPresentation,
  formatModuleDisplayLabel,
  formatProviderReason,
  getScoreBarClass,
  sanitizeDisplayText,
} from '../src/lib/resultsPresentation.ts';
import type { InvestigationReport, UploadedFileRecord } from '../src/types/bureau.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, '..');

function makeBaseReport(overrides: Partial<InvestigationReport> = {}): InvestigationReport {
  return {
    case_id: 'JG-RES-001',
    module: 'job',
    title: 'Sample Investigation',
    subject_preview: 'Sample subject preview',
    deterministic_risk_score: 40,
    risk_score: 40,
    scoring_formula: 'min(100, deterministic_risk_score + ai_risk_adjustment)',
    verdict: 'Suspicious',
    verdict_key: 'suspicious',
    analysis_mode: 'hybrid_rule_and_ai',
    red_flags: [
      {
        code: 'PAY-01',
        title: 'Advance Fee Demand',
        severity: 'critical',
        explanation: 'Requests upfront onboarding deposit.',
        evidence_excerpt: '<script>alert(1)</script> Remit $150 deposit\x00now',
      },
    ],
    trust_indicators: ['Uses consistent role title.'],
    evidence: [
      {
        exhibit_code: 'EXH-01',
        source: 'Rule Engine (Phase 4)',
        summary: 'Advance Fee Demand',
        excerpt: 'Remit $150 deposit',
      },
    ],
    ai_explanation: 'Gemini identified advance-fee contradictions.',
    ai_analysis: {
      status: 'completed',
      provider: 'gemini',
      model: 'gemini-3.5-flash-lite',
      contextual_assessment: 'Payment requested prior to onboarding.',
      suspicious_patterns: ['Upfront charge combined with urgency'],
      supporting_observations: ['Mentions remote analyst title'],
      missing_information: ['Verified corporate registry record missing'],
      confidence: 'high',
      additional_precautions: ['Do not pay fees'],
      contextual_risk_level: 'high',
      ai_risk_adjustment: 20,
      fallback_reason: null,
    },
    recommended_precautions: ['Verify employer domain independently.'],
    external_verification: {
      google_safe_browsing: 'unavailable',
      virustotal: 'unavailable',
      whois_rdap: 'unavailable',
      notes: [],
    },
    persisted: false,
    is_saved: false,
    created_at: '2026-12-14T14:00:00Z',
    ...overrides,
  };
}

describe('Stage 3 Results Dossier Presentation & Safety Helpers', () => {
  it('parses document extraction metadata cleanly and omits panel for plain text reports', () => {
    const plainJob = makeBaseReport({ module: 'job' });
    assert.equal(extractDocumentAndOcrPresentation(plainJob), null);

    const pdfReport = makeBaseReport({
      module: 'document',
      evidence: [
        {
          exhibit_code: 'EXH-01',
          source: 'Document Parser (Phase 6)',
          summary: "Extracted untrusted PDF content from 'appointment_2026.pdf'.",
          excerpt:
            'status=extracted | pages=3 | urls_found=2 | warnings=Embedded hyperlink uses shortened redirector',
        },
      ],
      external_verification: {
        google_safe_browsing: 'verified_safe',
        virustotal: 'unavailable',
        whois_rdap: 'verified_safe',
        notes: [],
        url_inspections: [
          {
            url: 'https://bit.ly/job-onboard',
            local_status: 'valid',
            fetch_status: 'inspected',
            http_status: 200,
            final_url: 'https://bit.ly/job-onboard',
            redirect_chain: ['https://bit.ly/job-onboard'],
            content_type: 'text/html',
            page_title: 'Portal',
            registrable_domain: 'bit.ly',
            error_reason: null,
            gsb_checked: true,
            vt_checked: false,
            rdap_checked: true,
          },
        ],
      },
    });

    const parsed = extractDocumentAndOcrPresentation(pdfReport);
    assert.ok(parsed);
    assert.equal(parsed.safeFilename, 'appointment_2026.pdf');
    assert.equal(parsed.fileType, 'pdf');
    assert.equal(parsed.extractionStatus, 'extracted');
    assert.equal(parsed.textAvailability, 'extracted');
    assert.equal(parsed.pageCount, 3);
    assert.equal(parsed.extractedUrlsCount, 2);
    assert.deepEqual(parsed.extractedUrls, ['https://bit.ly/job-onboard']);
    assert.deepEqual(parsed.warnings, ['Embedded hyperlink uses shortened redirector']);
    assert.equal(parsed.ocrStatus, 'native');
    assert.equal(parsed.hasOcrSection, false);
  });

  it('distinguishes OCR-only, mixed native+OCR, and failed/unavailable OCR without falsifying success', () => {
    // 1. Mixed PDF (3 pages, 1 OCR'd)
    const mixedPdf = makeBaseReport({
      module: 'document',
      evidence: [
        {
          exhibit_code: 'EXH-01',
          source: 'Document Parser (Phase 6)',
          summary: "Extracted untrusted PDF content from 'mixed_packet.pdf'.",
          excerpt:
            'status=extracted | pages=3 | ocr_used=True (windows_ocr) | urls_found=0 | warnings=Applied local OCR to 1 scanned PDF page(s) (page 2)',
        },
      ],
    });
    const mixedParsed = extractDocumentAndOcrPresentation(mixedPdf);
    assert.ok(mixedParsed);
    assert.equal(mixedParsed.hasOcrSection, true);
    assert.equal(mixedParsed.ocrUsed, true);
    assert.equal(mixedParsed.ocrSucceeded, true);
    assert.equal(mixedParsed.ocrStatus, 'mixed');
    assert.equal(mixedParsed.ocrPagesCount, 1);
    assert.equal(mixedParsed.ocrEngine, 'windows_ocr');
    assert.match(mixedParsed.extractionModeLabel, /Mixed Native Text & OCR/i);

    // 2. Raster image OCR preserving returned module === 'document'
    const imageOcr = makeBaseReport({
      module: 'document',
      evidence: [
        {
          exhibit_code: 'EXH-01',
          source: 'Document Parser (Phase 6)',
          summary: "Extracted untrusted IMAGE content from 'telegram_shot.png'.",
          excerpt:
            'status=extracted | ocr_used=True (tesseract) | urls_found=1 | warnings=Extracted image text using local OCR (tesseract)',
        },
      ],
    });
    const imgParsed = extractDocumentAndOcrPresentation(imageOcr);
    assert.ok(imgParsed);
    assert.equal(imgParsed.ocrStatus, 'ocr_only');
    assert.equal(imgParsed.ocrSucceeded, true);
    assert.equal(imgParsed.ocrEngine, 'tesseract');
    assert.equal(imageOcr.module, 'document');
    assert.equal(formatModuleDisplayLabel(imageOcr), 'Document & Image OCR');
    assert.equal(formatModuleDisplayLabel(makeBaseReport({ module: 'image' })), 'Screenshot / Image OCR');

    // 3. OCR engine unavailable / unreadable -> MUST NEVER report ocrSucceeded=true
    const failedOcr = makeBaseReport({
      module: 'document',
      evidence: [
        {
          exhibit_code: 'EXH-01',
          source: 'Document Parser (Phase 6)',
          summary: "Extracted untrusted PDF content from 'scan.pdf'.",
          excerpt:
            'status=engine_unavailable | pages=2 | ocr_used=False | urls_found=0 | warnings=No local OCR engine binary is available',
        },
      ],
    });
    const failParsed = extractDocumentAndOcrPresentation(failedOcr);
    assert.ok(failParsed);
    assert.equal(failParsed.ocrRequired, true);
    assert.equal(failParsed.ocrSucceeded, false);
    assert.equal(failParsed.ocrStatus, 'unavailable_or_failed');
    assert.equal(failParsed.textAvailability, 'unavailable');
  });

  it('handles missing, null, or malformed document metadata gracefully', () => {
    const partialDoc = makeBaseReport({
      module: 'offer_letter',
      document_extraction: {
        file_type: 'docx',
        safe_filename: 'offer.docx',
        page_count: null,
        partial_extraction: true,
      },
      ocr_metadata: null,
      evidence: [
        {
          exhibit_code: 'EXH-01',
          source: 'Document Parser (Phase 6)',
          summary: 'Unusual summary format',
          excerpt: 'unstructured_excerpt_without_delimiters',
        },
      ],
    });
    const parsed = extractDocumentAndOcrPresentation(partialDoc);
    assert.ok(parsed);
    assert.equal(parsed.safeFilename, 'offer.docx');
    assert.equal(parsed.fileType, 'docx');
    assert.equal(parsed.pageCount, null);
    assert.equal(parsed.partialExtraction, true);
    assert.equal(parsed.textAvailability, 'partial');
    assert.equal(formatModuleDisplayLabel(partialDoc), 'Offer / Appointment Letter');
  });

  it('summarizes nested provider outcomes and partial URL coverage accurately', () => {
    const extReport = makeBaseReport({
      module: 'url',
      external_verification: {
        google_safe_browsing: 'verified_safe',
        virustotal: 'unavailable',
        whois_rdap: 'verified_safe',
        notes: ['VirusTotal checked 1 of 2 URLs due to cooldown.'],
        submitted_urls_count: 3,
        blocked_urls_count: 1,
        checked_urls: ['https://example.com/jobs', 'https://other.example/apply'],
        unchecked_urls: ['https://other.example/apply'],
        safe_browsing_result: {
          status: 'verified_safe',
          checked_urls: ['https://example.com/jobs', 'https://other.example/apply'],
          redacted_urls_count: 1,
          threat_types: [],
          matches_count: 0,
          reason: null,
          summary: 'Checked 2 URL(s) with zero matches.',
        },
        virustotal_result: {
          status: 'unavailable',
          checked_urls: ['https://example.com/jobs'],
          redacted_urls_count: 0,
          url_ids: [],
          malicious_count: 0,
          suspicious_count: 0,
          harmless_count: 12,
          undetected_count: 3,
          pending_analysis: true,
          submission_consented: false,
          reason: 'partial_rate_limit_coverage',
          summary: 'Partial rate-limit coverage.',
        },
        rdap_result: {
          status: 'verified_safe',
          domain: 'example.com',
          checked_domains: ['example.com'],
          rdap_status_flags: ['active'],
          creation_date: '2026-12-01T00:00:00Z',
          expiration_date: '2027-12-01T00:00:00Z',
          domain_age_days: 13,
          newly_registered: true,
          expired: false,
          warnings: ['Domain is newly registered (13 days old).'],
          reason: null,
          summary: 'RDAP creation date retrieved.',
        },
        url_inspections: [
          {
            url: 'http://127.0.0.1/admin',
            local_status: 'blocked',
            fetch_status: 'blocked',
            redirect_chain: [],
            error_reason: 'Private IP blocked',
            gsb_checked: false,
            vt_checked: false,
            rdap_checked: false,
          },
          {
            url: 'https://example.com/jobs',
            local_status: 'valid',
            fetch_status: 'inspected',
            http_status: 200,
            redirect_chain: ['https://example.com/jobs'],
            gsb_checked: true,
            vt_checked: true,
            rdap_checked: true,
          },
          {
            url: 'https://other.example/apply',
            local_status: 'valid',
            fetch_status: 'timeout',
            redirect_chain: [],
            error_reason: 'Read timed out',
            gsb_checked: true,
            vt_checked: false,
            rdap_checked: false,
          },
        ],
      },
    });

    const summary = buildUrlCoverageSummary(extReport.external_verification);
    assert.equal(summary.submittedCount, 3);
    assert.equal(summary.inspectedCount, 1);
    assert.equal(summary.blockedCount, 1);
    assert.equal(summary.unreachableOrTimeoutCount, 1);
    assert.equal(summary.uncheckedCount, 1);
    assert.deepEqual(summary.uncheckedUrls, ['https://other.example/apply']);
    assert.ok(summary.partialReasons.some((line) => /VirusTotal:.*rate-limit/i.test(line)));
    assert.match(formatProviderReason('not_indexed_no_consent') ?? '', /consent was disabled/i);
  });

  it('aligns risk score bar colors with backend Suspicious threshold >= 35', () => {
    assert.equal(getScoreBarClass(0), 'bg-forest');
    assert.equal(getScoreBarClass(34), 'bg-forest');
    assert.equal(getScoreBarClass(35), 'bg-amberwarn');
    assert.equal(getScoreBarClass(39), 'bg-amberwarn');
    assert.equal(getScoreBarClass(69), 'bg-amberwarn');
    assert.equal(getScoreBarClass(70), 'bg-burgundy');
    assert.equal(getScoreBarClass(100), 'bg-burgundy');
  });

  it('sanitizes untrusted evidence strings and guards uploaded_files downloads cleanly', () => {
    const dirty = 'Offer\x00Alert\x07 <img src=x onerror=alert(1)>';
    const cleaned = sanitizeDisplayText(dirty);
    assert.ok(!cleaned.includes('\x00'));
    assert.ok(!cleaned.includes('\x07'));
    assert.ok(cleaned.includes('<img src=x'));

    const validRetained: UploadedFileRecord = {
      id: 'file-uuid-1',
      analysis_id: 'ana-uuid-1',
      bucket_id: 'investigation-uploads',
      storage_path: 'user-1/uuid-offer.pdf',
      original_filename: 'offer.pdf',
      mime_type: 'application/pdf',
      size_bytes: 4096,
      sha256_hash: 'deadbeef12345678',
      retained: true,
      created_at: '2026-12-14T14:00:00Z',
    };
    assert.equal(canDownloadUploadedFile(validRetained, true), true);
    assert.equal(canDownloadUploadedFile(validRetained, false), false);
    assert.equal(canDownloadUploadedFile({ ...validRetained, id: null }, true), false);
    assert.equal(canDownloadUploadedFile({ ...validRetained, id: undefined }, true), false);
    assert.equal(canDownloadUploadedFile({ ...validRetained, storage_path: '' }, true), false);
    assert.equal(canDownloadUploadedFile({ ...validRetained, retained: false }, true), false);

    assert.equal(
      classifyEvidenceKind(
        { exhibit_code: 'EXH-01', source: 'Document Parser (Phase 6)', summary: 'PDF', excerpt: null },
        'High Risk'
      ),
      'info'
    );
    assert.equal(
      classifyEvidenceKind(
        { exhibit_code: 'EXH-02', source: 'External Verification Unavailable', summary: 'Timeout', excerpt: null },
        'Likely Genuine'
      ),
      'unverified'
    );
  });

  it('verifies ResultsPage renders excerpts, providers, OCR/doc sections, safe attachments, and threshold 35 without HTML injection', () => {
    const resultsSource = fs.readFileSync(
      path.join(frontendRoot, 'src', 'pages', 'ResultsPage.tsx'),
      'utf8'
    );

    assert.doesNotMatch(resultsSource, /dangerouslySetInnerHTML/);
    assert.doesNotMatch(resultsSource, /report\.risk_score >= 40/);
    assert.match(resultsSource, /getScoreBarClass\(report\.risk_score\)/);
    assert.match(resultsSource, /flag\.evidence_excerpt/);
    assert.match(resultsSource, /safe_browsing_result/);
    assert.match(resultsSource, /virustotal_result/);
    assert.match(resultsSource, /rdap_result/);
    assert.match(resultsSource, /canDownloadUploadedFile\(/);
    // Ensure storage_path is never displayed as visible DOM text in ResultsPage
    assert.doesNotMatch(resultsSource, /\{f\.storage_path\}/);
    assert.match(resultsSource, /I\. Rule-Based Findings — Phase 4/);
    assert.match(resultsSource, /II\. Contextual AI Assessment — Phase 5/);
    assert.match(resultsSource, /OCR Processing/);
    assert.match(resultsSource, /Partial External Provider Coverage Disclosure/);
  });
});
