import assert from 'node:assert/strict';
import { beforeEach, describe, it } from 'node:test';

import {
  applyGuestSavePromptToggle,
  clearGuestReports,
  clearPendingSaveDraft,
  dismissGuestSavePrompt,
  finalizeGuestReportArchival,
  formatEmailConfirmationNotice,
  getGuestReport,
  getPendingSaveDraft,
  isValidDocumentExtractionMetadata,
  isValidInvestigationReport,
  isValidOcrMetadata,
  isValidUploadedFileRecord,
  listGuestReports,
  readGuestReports,
  removeGuestReport,
  resolveAuthenticatedClearFallback,
  saveGuestReport,
  setPendingSaveDraft,
} from '../src/lib/guestReports.ts';
import { resolveSafeInternalRedirect } from '../src/lib/safeRedirect.ts';
import type { InvestigationReport } from '../src/types/bureau.ts';

class MemoryStorage implements Storage {
  private store = new Map<string, string>();

  get length(): number {
    return this.store.size;
  }

  clear(): void {
    this.store.clear();
  }

  getItem(key: string): string | null {
    return this.store.get(key) ?? null;
  }

  key(index: number): string | null {
    return Array.from(this.store.keys())[index] ?? null;
  }

  removeItem(key: string): void {
    this.store.delete(key);
  }

  setItem(key: string, value: string): void {
    this.store.set(key, String(value));
  }
}

const sessionMock = new MemoryStorage();
const localMock = new MemoryStorage();

Object.defineProperty(globalThis, 'window', {
  value: {
    sessionStorage: sessionMock,
    localStorage: localMock,
  },
  configurable: true,
});

function makeValidReport(caseId = 'JG-TEST0001'): InvestigationReport {
  return {
    case_id: caseId,
    module: 'job',
    title: 'Sample Suspect Listing',
    subject_preview: 'Urgent data entry role requiring $149 deposit',
    deterministic_risk_score: 75,
    risk_score: 75,
    verdict: 'High Risk',
    verdict_key: 'fake',
    red_flags: [
      {
        code: 'PAY-01',
        title: 'Advance Fee Demand',
        severity: 'critical',
        explanation: 'Requests upfront payment before onboarding.',
        evidence_excerpt: '$149 deposit',
      },
    ],
    trust_indicators: [],
    evidence: [
      {
        exhibit_code: 'EXH-01',
        source: 'Rule Engine (Phase 4)',
        summary: 'Advance Fee Demand',
        excerpt: '$149 deposit',
      },
    ],
    ai_explanation: 'Flagged by rule engine.',
    ai_analysis: null,
    recommended_precautions: ['Do not pay upfront deposits.'],
    external_verification: {
      google_safe_browsing: 'unavailable',
      virustotal: 'unavailable',
      whois_rdap: 'not_applicable',
      notes: ['No URL found.'],
    },
    persisted: false,
    is_saved: false,
    created_at: '2026-12-14T10:00:00Z',
  };
}

describe('guestReports sessionStorage validation and lifecycle', () => {
  beforeEach(() => {
    sessionMock.clear();
    localMock.clear();
  });

  it('uses sessionStorage exclusively and never touches localStorage', () => {
    saveGuestReport(makeValidReport('JG-SESS-1'));
    assert.equal(localMock.length, 0);
    assert.equal(sessionMock.length, 1);
    assert.equal(listGuestReports().length, 1);
  });

  it('recovers safely from malformed JSON and non-array payloads in sessionStorage', () => {
    sessionMock.setItem('jobguard.guest.reports.v1', '{not valid json');
    const badJson = readGuestReports();
    assert.equal(badJson.corrupted, true);
    assert.deepEqual(badJson.reports, []);
    assert.equal(sessionMock.getItem('jobguard.guest.reports.v1'), null);

    sessionMock.setItem('jobguard.guest.reports.v1', JSON.stringify({ case_id: 'JG-NOT-ARRAY' }));
    const nonArray = readGuestReports();
    assert.equal(nonArray.corrupted, true);
    assert.deepEqual(nonArray.reports, []);
  });

  it('discards invalid nested structures, unsupported modules, and spoofed DB flags safely', () => {
    const valid = makeValidReport('JG-VALID-1');
    const spoofedValid = {
      ...valid,
      case_id: 'JG-VALID-2',
      id: 'spoofed-db-uuid',
      persisted: true,
      is_saved: true,
    };

    const missingExt = { ...valid, case_id: 'JG-NO-EXT', external_verification: undefined };
    const badExtState = {
      ...valid,
      case_id: 'JG-BAD-EXT',
      external_verification: {
        google_safe_browsing: 'invented_status',
        virustotal: 'unavailable',
        whois_rdap: 'unavailable',
        notes: [],
      },
    };
    const badModule = { ...valid, case_id: 'JG-BAD-MOD', module: 'crypto_scam' };
    const badEvidence = {
      ...valid,
      case_id: 'JG-BAD-EV',
      evidence: [{ exhibit_code: 'EXH-01', source: 123 }],
    };
    const badFlags = {
      ...valid,
      case_id: 'JG-BAD-FLAG',
      red_flags: [{ code: 'X', title: 'Bad', severity: 'ultra', explanation: 'x' }],
    };
    const badAiNested = {
      ...valid,
      case_id: 'JG-BAD-AI',
      ai_analysis: { status: 'completed', suspicious_patterns: 'not-an-array' },
    };

    sessionMock.setItem(
      'jobguard.guest.reports.v1',
      JSON.stringify([
        null,
        missingExt,
        badExtState,
        badModule,
        badEvidence,
        badFlags,
        badAiNested,
        spoofedValid,
      ])
    );

    const res = readGuestReports();
    assert.equal(res.corrupted, true);
    assert.equal(res.reports.length, 1);
    assert.equal(res.reports[0].case_id, 'JG-VALID-2');
    // Tampered persistence flags in sessionStorage must never be trusted
    assert.equal(res.reports[0].id, undefined);
    assert.equal(res.reports[0].persisted, false);
    assert.equal(res.reports[0].is_saved, false);
  });

  it('rejects malformed pending save drafts and preserves valid ones cleanly', () => {
    const invalidDrafts: unknown[] = [
      'not-json',
      [],
      null,
      { caseId: 'JG-1', module: 'invalid_mod', payload: { content: 'hello' }, createdAt: '2026-12-14' },
      { caseId: 'JG-1', module: 'job', payload: ['not-an-object'], createdAt: '2026-12-14' },
      { caseId: 'JG-1', module: 'job', payload: {}, createdAt: '2026-12-14' },
      { caseId: 'JG-1', module: 'job', payload: { content: '   ' }, createdAt: '2026-12-14' },
      { caseId: '', module: 'job', payload: { content: 'valid' }, createdAt: '2026-12-14' },
    ];

    for (const bad of invalidDrafts) {
      sessionMock.setItem(
        'jobguard.guest.pendingSave.v1',
        typeof bad === 'string' ? bad : JSON.stringify(bad)
      );
      assert.equal(getPendingSaveDraft(), null);
      assert.equal(sessionMock.getItem('jobguard.guest.pendingSave.v1'), null);
    }

    setPendingSaveDraft({
      caseId: 'JG-100',
      module: 'job',
      payload: { content: 'Urgent remote hire with $150 deposit demand.' },
      createdAt: '2026-12-14T10:00:00Z',
    });
    assert.equal(getPendingSaveDraft('JG-OTHER'), null);
    assert.equal(getPendingSaveDraft('JG-100')?.caseId, 'JG-100');

    clearPendingSaveDraft();
    assert.equal(getPendingSaveDraft(), null);
  });

  it('removes only superseded archived temp dossier while keeping unrelated temporary reports', () => {
    saveGuestReport(makeValidReport('JG-KEEP-1'));
    saveGuestReport(makeValidReport('JG-ARCHIVED'));

    removeGuestReport('JG-ARCHIVED');
    assert.equal(getGuestReport('JG-ARCHIVED'), null);
    assert.equal(getGuestReport('JG-KEEP-1')?.case_id, 'JG-KEEP-1');
    assert.equal(listGuestReports().length, 1);

    clearGuestReports();
    assert.deepEqual(listGuestReports(), []);
  });

  it('selects remaining persisted report when clearing temp dossier while authenticated', () => {
    const tempOnly = makeValidReport('JG-TEMP-1');
    const persisted = { ...makeValidReport('JG-DB-9'), id: 'uuid-99', persisted: true };

    assert.equal(resolveAuthenticatedClearFallback([tempOnly]), null);
    assert.equal(resolveAuthenticatedClearFallback([tempOnly, persisted])?.case_id, 'JG-DB-9');
  });

  it('does not store pending draft when toggling Save prompt open and clears on dismiss or archive', () => {
    const openState = applyGuestSavePromptToggle(false);
    assert.equal(openState, true);
    assert.equal(sessionMock.getItem('jobguard.guest.pendingSave.v1'), null);

    setPendingSaveDraft({
      caseId: 'JG-TEMP-SAVE',
      module: 'job',
      payload: { content: 'Urgent remote hire requiring $149 deposit.' },
      createdAt: '2026-12-14T10:00:00Z',
    });
    assert.equal(dismissGuestSavePrompt(), false);
    assert.equal(sessionMock.getItem('jobguard.guest.pendingSave.v1'), null);

    // Finalizing archival clears both pending draft and superseded temporary report while keeping others
    saveGuestReport(makeValidReport('JG-UNRELATED'));
    saveGuestReport(makeValidReport('JG-TEMP-SAVE'));
    setPendingSaveDraft({
      caseId: 'JG-TEMP-SAVE',
      module: 'job',
      payload: { content: 'Urgent remote hire requiring $149 deposit.' },
      createdAt: '2026-12-14T10:00:00Z',
    });

    finalizeGuestReportArchival('JG-TEMP-SAVE');
    assert.equal(getPendingSaveDraft(), null);
    assert.equal(getGuestReport('JG-TEMP-SAVE'), null);
    assert.equal(getGuestReport('JG-UNRELATED')?.case_id, 'JG-UNRELATED');
  });

  it('formats email-confirmation tab-continuity notice without exposing submitted text', () => {
    const noticePending = formatEmailConfirmationNotice(true);
    const noticeStandard = formatEmailConfirmationNotice(false);

    assert.match(noticePending, /original JobGuard browser tab/i);
    assert.match(noticePending, /pending temporary guest report/i);
    assert.match(noticePending, /never placed into verification links/i);
    assert.doesNotMatch(noticeStandard, /pending temporary guest report/i);
  });
});

describe('resolveSafeInternalRedirect', () => {
  it('allows legitimate internal JobGuard routes with safe query params', () => {
    assert.equal(resolveSafeInternalRedirect('/workspace'), '/workspace');
    assert.equal(resolveSafeInternalRedirect('/workspace?type=email'), '/workspace?type=email');
    assert.equal(resolveSafeInternalRedirect('/results'), '/results');
    assert.equal(resolveSafeInternalRedirect('/results/JG-8EAAC6AC'), '/results/JG-8EAAC6AC');
    assert.equal(resolveSafeInternalRedirect('/dashboard'), '/dashboard');
    assert.equal(resolveSafeInternalRedirect('/archives'), '/archives');
  });

  it('rejects protocol-relative, backslash, external, encoded, and unallowlisted paths', () => {
    const unsafePaths: unknown[] = [
      null,
      undefined,
      '',
      '//evil.example.com',
      '/\\evil.example.com',
      'https://evil.example.com/login',
      'http://evil.example.com',
      'javascript:alert(1)',
      '/workspace@evil.example.com',
      '/%2fevil.example.com',
      '/%5cevil.example.com',
      '/workspace\nLocation: https://evil.com',
      '/results/../evil',
      '/nonexistent-route',
    ];

    for (const candidate of unsafePaths) {
      assert.equal(resolveSafeInternalRedirect(candidate, '/dashboard'), '/dashboard');
    }
  });
});

describe('URL module validation in guestReports', () => {
  beforeEach(() => {
    sessionMock.clear();
  });

  it('validates pending save drafts for url module and url_inspections telemetry', () => {
    setPendingSaveDraft({
      caseId: 'JG-URL-01',
      module: 'url',
      payload: {
        url: 'https://careers.example.com/apply',
        additional_urls: ['http://bit.ly/job-apply'],
        allow_virustotal_submission: false,
      },
      createdAt: '2026-12-14T11:00:00Z',
    });
    const validDraft = getPendingSaveDraft('JG-URL-01');
    assert.equal(validDraft?.module, 'url');
    assert.equal(validDraft?.payload.url, 'https://careers.example.com/apply');

    // Missing url inside a url module draft must be rejected cleanly
    sessionMock.setItem(
      'jobguard.guest.pendingSave.v1',
      JSON.stringify({
        caseId: 'JG-URL-BAD',
        module: 'url',
        payload: { additional_urls: [] },
        createdAt: '2026-12-14T11:00:00Z',
      })
    );
    assert.equal(getPendingSaveDraft('JG-URL-BAD'), null);

    const urlReport = makeValidReport('JG-URL-02');
    urlReport.module = 'url';
    urlReport.external_verification = {
      google_safe_browsing: 'verified_safe',
      virustotal: 'unavailable',
      whois_rdap: 'unavailable',
      notes: ['VirusTotal checked 2 of 3 URLs.'],
      submitted_urls_count: 1,
      unchecked_urls: ['https://careers.example.com/apply'],
      url_inspections: [
        {
          url: 'https://careers.example.com/apply',
          local_status: 'valid',
          fetch_status: 'inspected',
          http_status: 200,
          final_url: 'https://careers.example.com/apply',
          redirect_chain: ['https://careers.example.com/apply'],
          content_type: 'text/html',
          page_title: 'Careers Portal',
          registrable_domain: 'example.com',
          error_reason: null,
          gsb_checked: true,
          vt_checked: false,
          rdap_checked: false,
        },
      ],
    };
    saveGuestReport(urlReport);
    assert.equal(getGuestReport('JG-URL-02')?.external_verification.url_inspections?.length, 1);

    // Corrupted url_inspections item inside sessionStorage must discard safely without crashing
    const corruptedUrlReport = {
      ...urlReport,
      case_id: 'JG-URL-CORRUPT',
      external_verification: {
        ...urlReport.external_verification,
        url_inspections: [{ url: 123, fetch_status: null }],
      },
    };
    sessionMock.setItem('jobguard.guest.reports.v1', JSON.stringify([urlReport, corruptedUrlReport]));
    const parsed = listGuestReports();
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].case_id, 'JG-URL-02');
  });
});

describe('Stage 1 provider, file, OCR, and binary-draft security validation', () => {
  beforeEach(() => {
    sessionMock.clear();
    localMock.clear();
  });

  it('validates nested external provider results and discards malformed nested provider objects', () => {
    const richValid = makeValidReport('JG-EXT-OK');
    richValid.external_verification = {
      google_safe_browsing: 'verified_safe',
      virustotal: 'unavailable',
      whois_rdap: 'verified_safe',
      notes: ['RDAP age checked.'],
      blocked_urls_count: 0,
      submitted_urls_count: 1,
      checked_urls: ['https://careers.example.com/offer'],
      unchecked_urls: [],
      safe_browsing_result: {
        status: 'verified_safe',
        checked_urls: ['https://careers.example.com/offer'],
        redacted_urls_count: 0,
        threat_types: [],
        matches_count: 0,
        reason: null,
        summary: 'No threats listed.',
      },
      virustotal_result: {
        status: 'unavailable',
        checked_urls: [],
        redacted_urls_count: 0,
        url_ids: [],
        malicious_count: 0,
        suspicious_count: 0,
        harmless_count: 0,
        undetected_count: 0,
        pending_analysis: false,
        submission_consented: false,
        reason: 'not_indexed_no_consent',
        summary: 'Not submitted without explicit consent.',
      },
      rdap_result: {
        status: 'verified_safe',
        domain: 'example.com',
        checked_domains: ['example.com'],
        rdap_status_flags: ['active'],
        creation_date: '2018-01-01T00:00:00Z',
        expiration_date: '2029-01-01T00:00:00Z',
        domain_age_days: 3269,
        newly_registered: false,
        expired: false,
        warnings: [],
        reason: null,
        summary: 'Registered in 2018.',
      },
    };

    const badSafeBrowsing = {
      ...richValid,
      case_id: 'JG-BAD-GSB',
      external_verification: {
        ...richValid.external_verification,
        safe_browsing_result: { status: 'verified_safe', matches_count: -1 },
      },
    };
    const badVirusTotal = {
      ...richValid,
      case_id: 'JG-BAD-VT',
      external_verification: {
        ...richValid.external_verification,
        virustotal_result: {
          ...richValid.external_verification.virustotal_result,
          pending_analysis: 'not-a-boolean',
        },
      },
    };
    const badRdap = {
      ...richValid,
      case_id: 'JG-BAD-RDAP',
      external_verification: {
        ...richValid.external_verification,
        rdap_result: {
          ...richValid.external_verification.rdap_result,
          domain_age_days: -5,
        },
      },
    };

    sessionMock.setItem(
      'jobguard.guest.reports.v1',
      JSON.stringify([richValid, badSafeBrowsing, badVirusTotal, badRdap])
    );

    const readRes = readGuestReports();
    assert.equal(readRes.corrupted, true);
    assert.equal(readRes.reports.length, 1);
    assert.equal(readRes.reports[0].case_id, 'JG-EXT-OK');
    assert.equal(readRes.reports[0].external_verification.rdap_result?.domain_age_days, 3269);
  });

  it('handles nullable or optional uploaded_files id/created_at and rejects malformed or binary-leaking records', () => {
    const nullableFileSummary = {
      id: null,
      analysis_id: null,
      bucket_id: 'investigation-uploads',
      storage_path: 'user-1/offer.pdf',
      original_filename: 'offer.pdf',
      mime_type: 'application/pdf',
      size_bytes: 2048,
      sha256_hash: 'abc123def456',
      retained: true,
      created_at: null,
    };
    assert.equal(isValidUploadedFileRecord(nullableFileSummary), true);
    assert.equal(
      isValidUploadedFileRecord({
        bucket_id: 'investigation-uploads',
        storage_path: 'user-1/offer.pdf',
        original_filename: 'offer.pdf',
        mime_type: 'application/pdf',
        size_bytes: 512,
        sha256_hash: 'deadbeef',
        retained: false,
      }),
      true
    );
    assert.equal(isValidUploadedFileRecord({ ...nullableFileSummary, size_bytes: 0 }), false);
    assert.equal(
      isValidUploadedFileRecord({ ...nullableFileSummary, raw_bytes: 'AAAA' }),
      false
    );

    const docReportWithFile = {
      ...makeValidReport('JG-DOC-FILE'),
      module: 'offer_letter',
      uploaded_files: [nullableFileSummary],
    };
    assert.equal(isValidInvestigationReport(docReportWithFile), true);
    saveGuestReport(docReportWithFile);
    const reloaded = getGuestReport('JG-DOC-FILE');
    assert.ok(reloaded);
    assert.equal(reloaded.persisted, false);
    assert.equal(reloaded.uploaded_files, undefined);

    const invalidFileReport = {
      ...makeValidReport('JG-DOC-BAD-FILE'),
      module: 'document',
      uploaded_files: [{ original_filename: 'only-name.pdf' }],
    };
    assert.equal(isValidInvestigationReport(invalidFileReport), false);

    assert.equal(
      isValidDocumentExtractionMetadata({
        file_type: 'pdf',
        safe_filename: 'offer.pdf',
        page_count: 2,
        partial_extraction: false,
        extracted_urls_count: 1,
        ocr_used: true,
        ocr_engine: 'windows_ocr',
        ocr_pages_count: 1,
      }),
      true
    );
    assert.equal(
      isValidDocumentExtractionMetadata({ file_type: 'exe', safe_filename: 'bad.exe' }),
      false
    );
    assert.equal(isValidOcrMetadata({ ocr_used: true, ocr_engine: 'tesseract', ocr_pages_count: 1 }), true);
    assert.equal(isValidOcrMetadata({ ocr_used: 'yes' }), false);

    const corruptOcrReport = {
      ...makeValidReport('JG-BAD-OCR'),
      module: 'image',
      ocr_metadata: { ocr_used: 'invalid' },
    };
    assert.equal(isValidInvestigationReport(corruptOcrReport), false);
  });

  it('prevents binary modules and binary payloads from entering pending guest-save drafts', () => {
    for (const binaryModule of ['document', 'image', 'offer_letter'] as const) {
      setPendingSaveDraft({
        caseId: `JG-BIN-${binaryModule}`,
        module: binaryModule,
        payload: { title: 'Offer.pdf', context_notes: 'Check me' },
        createdAt: '2026-12-14T12:00:00Z',
      });
      assert.equal(sessionMock.getItem('jobguard.guest.pendingSave.v1'), null);
      assert.equal(getPendingSaveDraft(`JG-BIN-${binaryModule}`), null);

      sessionMock.setItem(
        'jobguard.guest.pendingSave.v1',
        JSON.stringify({
          caseId: `JG-BIN-${binaryModule}`,
          module: binaryModule,
          payload: { title: 'Injected' },
          createdAt: '2026-12-14T12:00:00Z',
        })
      );
      assert.equal(getPendingSaveDraft(`JG-BIN-${binaryModule}`), null);
      assert.equal(sessionMock.getItem('jobguard.guest.pendingSave.v1'), null);
    }

    setPendingSaveDraft({
      caseId: 'JG-TEXT-BINKEY',
      module: 'job',
      payload: { content: 'Normal content text', base64: 'JVBERi0xLjQ=' },
      createdAt: '2026-12-14T12:00:00Z',
    });
    assert.equal(getPendingSaveDraft('JG-TEXT-BINKEY'), null);
  });
});
