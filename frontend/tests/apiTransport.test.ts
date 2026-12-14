import assert from 'node:assert/strict';
import { afterEach, beforeEach, describe, it } from 'node:test';

import {
  ACTIVE_ANALYSIS_MODULES,
  API_BASE_URL,
  BureauApiError,
  dispatchBackendAnalysis,
  dispatchMultipartAnalysis,
  getAnalyzeEndpointForModule,
} from '../src/lib/api.ts';
import type { InvestigationReport, InvestigationTypeId } from '../src/types/bureau.ts';

function makeStubReport(module: InvestigationTypeId): InvestigationReport {
  return {
    case_id: 'JG-API-001',
    module,
    title: 'Sample Investigation',
    subject_preview: 'Extracted sample preview',
    deterministic_risk_score: 20,
    risk_score: 20,
    verdict: 'Likely Genuine',
    verdict_key: 'likely_genuine',
    red_flags: [],
    trust_indicators: ['No rule flags matched.'],
    evidence: [],
    ai_explanation: 'No flags detected.',
    ai_analysis: null,
    recommended_precautions: ['Verify employer domain independently.'],
    external_verification: {
      google_safe_browsing: 'unavailable',
      virustotal: 'unavailable',
      whois_rdap: 'not_applicable',
      notes: [],
    },
    persisted: false,
    is_saved: false,
    created_at: '2026-12-14T12:00:00Z',
  };
}

const originalFetch = globalThis.fetch;

describe('API module mappings and multipart transport', () => {
  beforeEach(() => {
    globalThis.fetch = originalFetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('maps all eight investigation modules to the exact FastAPI backend endpoints', () => {
    const expected: Record<InvestigationTypeId, string> = {
      job: '/api/analyze/job',
      internship: '/api/analyze/internship',
      message: '/api/analyze/message',
      email: '/api/analyze/email',
      url: '/api/analyze/url',
      document: '/api/analyze/document',
      image: '/api/analyze/document',
      offer_letter: '/api/analyze/offer-letter',
    };

    assert.equal(ACTIVE_ANALYSIS_MODULES.size, 8);
    for (const [moduleId, expectedPath] of Object.entries(expected)) {
      assert.equal(getAnalyzeEndpointForModule(moduleId as InvestigationTypeId), expectedPath);
    }
  });

  it('dispatches FormData via POST without manually setting Content-Type and omits Authorization for guests', async () => {
    const calls: Array<{ url: string; init: RequestInit | undefined }> = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(input), init });
      return new Response(JSON.stringify(makeStubReport('offer_letter')), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    const fd = new FormData();
    fd.append('file', new Blob(['%PDF-1.4\noffer text'], { type: 'application/pdf' }), 'offer.pdf');
    fd.append('claimed_company', 'Acme Corp');

    const result = await dispatchMultipartAnalysis('offer_letter', fd, null);
    assert.equal(result.case_id, 'JG-API-001');
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, `${API_BASE_URL}/api/analyze/offer-letter`);
    assert.equal(calls[0].init?.method, 'POST');
    assert.ok(calls[0].init?.body instanceof FormData);

    const headers = (calls[0].init?.headers ?? {}) as Record<string, string>;
    assert.equal(headers['Content-Type'], undefined);
    assert.equal(headers['content-type'], undefined);
    assert.equal(headers.Authorization, undefined);
    assert.equal(headers.authorization, undefined);

    // Also ensure whitespace-only tokens do not send empty Authorization header for guests
    await dispatchMultipartAnalysis('document', fd, '   ');
    assert.equal(calls[1].url, `${API_BASE_URL}/api/analyze/document`);
    const secondHeaders = (calls[1].init?.headers ?? {}) as Record<string, string>;
    assert.equal(secondHeaders.Authorization, undefined);
  });

  it('includes Bearer token when supplied for authenticated multipart and JSON requests', async () => {
    const calls: Array<{ url: string; headers: Record<string, string>; method?: string }> = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      calls.push({
        url: String(input),
        headers: (init?.headers ?? {}) as Record<string, string>,
        method: init?.method,
      });
      return new Response(JSON.stringify(makeStubReport('document')), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    const fd = new FormData();
    fd.append('file', new Blob(['PNG'], { type: 'image/png' }), 'screen.png');

    await dispatchMultipartAnalysis('image', fd, 'supabase-jwt-abc');
    assert.equal(calls[0].url, `${API_BASE_URL}/api/analyze/document`);
    assert.equal(calls[0].method, 'POST');
    assert.equal(calls[0].headers.Authorization, 'Bearer supabase-jwt-abc');
    assert.equal(calls[0].headers['Content-Type'], undefined);

    await dispatchBackendAnalysis('job', { content: 'Example remote role listing text.' }, 'supabase-jwt-abc');
    assert.equal(calls[1].url, `${API_BASE_URL}/api/analyze/job`);
    assert.equal(calls[1].headers.Authorization, 'Bearer supabase-jwt-abc');
    assert.equal(calls[1].headers['Content-Type'], 'application/json');
  });

  it('never retries a 401 response without authentication and never downgrades to guest', async () => {
    let fetchCount = 0;
    globalThis.fetch = (async () => {
      fetchCount += 1;
      return new Response(JSON.stringify({ detail: 'Invalid or expired session.' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    const fd = new FormData();
    fd.append('file', new Blob(['sample'], { type: 'text/plain' }), 'offer.txt');

    await assert.rejects(
      () => dispatchMultipartAnalysis('offer_letter', fd, 'expired.jwt.token'),
      (err: unknown) =>
        err instanceof BureauApiError &&
        err.status === 401 &&
        /invalid or expired session/i.test(err.message)
    );
    assert.equal(fetchCount, 1);

    fetchCount = 0;
    await assert.rejects(
      () => dispatchBackendAnalysis('url', { url: 'https://example.com' }, 'bad.jwt'),
      (err: unknown) => err instanceof BureauApiError && err.status === 401
    );
    assert.equal(fetchCount, 1);
  });

  it('handles 400, 413, 422, 503 (with Retry-After), and 504 errors safely without stack traces', async () => {
    const cases: Array<{
      status: number;
      detail: string;
      headers?: Record<string, string>;
      expectedRegex: RegExp;
      expectedRetryAfter: number | null;
    }> = [
      {
        status: 400,
        detail: "File signature does not match declared '.pdf' format.",
        expectedRegex: /file signature/i,
        expectedRetryAfter: null,
      },
      {
        status: 413,
        detail: 'File exceeds the maximum allowed size of 10 MB.',
        expectedRegex: /10 MB/i,
        expectedRetryAfter: null,
      },
      {
        status: 422,
        detail: 'Uploaded PDF is encrypted or password-protected.',
        expectedRegex: /encrypted/i,
        expectedRetryAfter: null,
      },
      {
        status: 503,
        detail: 'OCR worker pool is busy handling concurrent documents.',
        headers: { 'Retry-After': '4' },
        expectedRegex: /busy.*retry after 4s/i,
        expectedRetryAfter: 4,
      },
      {
        status: 504,
        detail: 'Document extraction timed out.',
        expectedRegex: /timed out/i,
        expectedRetryAfter: null,
      },
      {
        status: 500,
        detail: 'Traceback (most recent call last):\n  File "app/routes.py", line 99, in handle',
        expectedRegex: /HTTP 500/i,
        expectedRetryAfter: null,
      },
    ];

    for (const tc of cases) {
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ detail: tc.detail }), {
          status: tc.status,
          headers: { 'Content-Type': 'application/json', ...(tc.headers ?? {}) },
        })) as typeof fetch;

      const fd = new FormData();
      fd.append('file', new Blob(['hello'], { type: 'text/plain' }), 'sample.txt');

      await assert.rejects(
        () => dispatchMultipartAnalysis('document', fd, null),
        (err: unknown) => {
          assert.ok(err instanceof BureauApiError);
          assert.equal(err.status, tc.status);
          assert.equal(err.retryAfterSeconds, tc.expectedRetryAfter);
          assert.match(err.message, tc.expectedRegex);
          assert.doesNotMatch(err.message, /Traceback/i);
          return true;
        }
      );
    }
  });

  it('enforces method separation between JSON and multipart dispatch helpers', async () => {
    const fd = new FormData();
    await assert.rejects(
      () => dispatchBackendAnalysis('offer_letter', { content: 'ignored' }),
      /dispatchMultipartAnalysis/i
    );
    await assert.rejects(
      () => dispatchMultipartAnalysis('job', fd),
      /does not accept multipart/i
    );
  });
});
