import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { API_BASE_URL, getAnalyzeEndpointForModule } from '../src/lib/api.ts';
import {
  buildJsonAnalysisPayload,
  buildMultipartAnalysisFormData,
  executeWorkspaceSubmission,
  MAX_WORKSPACE_UPLOAD_BYTES,
  resolveEffectiveSubmissionConsent,
  validateWorkspaceFile,
  verifyWorkspaceFileSignature,
  WORKSPACE_DESK_DEFINITIONS,
  type WorkspaceFormState,
} from '../src/lib/workspaceIntake.ts';
import type { InvestigationReport, InvestigationTypeId } from '../src/types/bureau.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, '..');

function baseFormState(overrides: Partial<WorkspaceFormState> = {}): WorkspaceFormState {
  return {
    selectedType: 'job',
    subjectTitle: '',
    organizationName: '',
    compensationText: '',
    senderOrDomain: '',
    replyToEmail: '',
    rawHeaders: '',
    targetUrl: '',
    channelPlatform: 'WhatsApp',
    textContent: '',
    selectedFile: null,
    isAuthenticated: false,
    saveReport: false,
    retainOriginal: false,
    allowVirustotalSubmission: false,
    ...overrides,
  };
}

function makeReport(
  module: InvestigationTypeId,
  overrides: Partial<InvestigationReport> = {}
): InvestigationReport {
  return {
    case_id: 'JG-WS-101',
    module,
    title: 'Sample Investigation',
    subject_preview: 'Extracted submission preview',
    deterministic_risk_score: 42,
    risk_score: 42,
    verdict: 'Suspicious',
    verdict_key: 'suspicious',
    red_flags: [],
    trust_indicators: [],
    evidence: [],
    ai_explanation: 'Rule engine findings.',
    ai_analysis: null,
    recommended_precautions: ['Verify independently.'],
    external_verification: {
      google_safe_browsing: 'unavailable',
      virustotal: 'unavailable',
      whois_rdap: 'unavailable',
      notes: [],
    },
    persisted: false,
    is_saved: false,
    created_at: '2026-12-14T12:00:00Z',
    ...overrides,
  };
}

function makePdfFile(name = 'offer.pdf'): File {
  return new File(['%PDF-1.4\n1 0 obj\n<<>>\nendobj'], name, { type: 'application/pdf' });
}

function makePngFile(name = 'screenshot.png'): File {
  return new File(
    [new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00])],
    name,
    { type: 'image/png' }
  );
}

const originalFetch = globalThis.fetch;

describe('Stage 2 Workspace Intake — 8 modules, multipart dispatch & security', () => {
  beforeEach(() => {
    globalThis.fetch = originalFetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('keeps all eight modules selectable and removes file controls from text-only desks', () => {
    const ids = WORKSPACE_DESK_DEFINITIONS.map((d) => d.id);
    assert.deepEqual(ids, [
      'job',
      'internship',
      'email',
      'message',
      'url',
      'document',
      'image',
      'offer_letter',
    ]);

    const byId = Object.fromEntries(WORKSPACE_DESK_DEFINITIONS.map((d) => [d.id, d]));
    for (const textOnlyId of ['job', 'internship', 'email', 'message', 'url'] as const) {
      assert.equal(byId[textOnlyId].supportsFile, false);
      assert.match(
        validateWorkspaceFile(textOnlyId, makePdfFile()) ?? '',
        /only accepts text\/URL submissions/i
      );
    }

    assert.equal(byId.document.supportsFile, true);
    assert.equal(byId.image.supportsFile, true);
    assert.equal(byId.offer_letter.supportsFile, true);
  });

  it('enforces explicit Save Report, Retain Original, and VirusTotal consent defaults and guest clamping', () => {
    // Guests always clamp everything false regardless of raw state
    assert.deepEqual(
      resolveEffectiveSubmissionConsent({
        isAuthenticated: false,
        saveReport: true,
        retainOriginal: true,
        allowVirustotalSubmission: true,
      }),
      {
        saveReport: false,
        retainOriginal: false,
        allowVirustotalSubmission: false,
      }
    );

    // Authenticated retention cannot turn on without explicit Save Report
    assert.deepEqual(
      resolveEffectiveSubmissionConsent({
        isAuthenticated: true,
        saveReport: false,
        retainOriginal: true,
        allowVirustotalSubmission: false,
      }),
      {
        saveReport: false,
        retainOriginal: false,
        allowVirustotalSubmission: false,
      }
    );

    assert.deepEqual(
      resolveEffectiveSubmissionConsent({
        isAuthenticated: true,
        saveReport: true,
        retainOriginal: true,
        allowVirustotalSubmission: true,
      }),
      {
        saveReport: true,
        retainOriginal: true,
        allowVirustotalSubmission: true,
      }
    );

    const workspaceSource = fs.readFileSync(
      path.join(frontendRoot, 'src', 'pages', 'WorkspacePage.tsx'),
      'utf8'
    );
    assert.match(workspaceSource, /useState\(false\)[\s\S]*saveReport/);
    assert.match(workspaceSource, /setSaveReport\(false\)/);
    assert.match(workspaceSource, /setRetainOriginal\(false\)/);
    assert.match(workspaceSource, /setAllowVirustotalSubmission\(false\)/);
    // Ensure profile.retain_original_content no longer auto-enables retainOriginal silently
    assert.doesNotMatch(workspaceSource, /setRetainOriginal\(\s*profile\.retain_original_content/);
  });

  it('dispatches Document multipart FormData for guests without Authorization or persistence flags', async () => {
    const calls: Array<{ url: string; headers: Record<string, string>; body: FormData }> = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      calls.push({
        url: String(input),
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: init?.body as FormData,
      });
      return new Response(JSON.stringify(makeReport('document', { persisted: false })), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    const outcome = await executeWorkspaceSubmission(
      baseFormState({
        selectedType: 'document',
        subjectTitle: 'Suspicious Packet',
        textContent: 'Received as PDF attachment',
        selectedFile: makePdfFile('packet.pdf'),
        isAuthenticated: false,
        saveReport: true,
        retainOriginal: true,
        allowVirustotalSubmission: true,
      }),
      null
    );

    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, `${API_BASE_URL}/api/analyze/document`);
    assert.equal(calls[0].headers.Authorization, undefined);
    assert.equal(calls[0].headers['Content-Type'], undefined);
    assert.equal(calls[0].body.get('title'), 'Suspicious Packet');
    assert.equal(calls[0].body.get('context_notes'), 'Received as PDF attachment');
    assert.equal(calls[0].body.get('save_report'), 'false');
    assert.equal(calls[0].body.get('retain_original'), 'false');
    assert.equal(calls[0].body.get('allow_virustotal_submission'), 'false');
    assert.equal((calls[0].body.get('file') as File).name, 'packet.pdf');
    assert.equal(outcome.guestDraftPayload, undefined);
    assert.equal(outcome.requiresReuploadToArchive, true);
  });

  it('dispatches Image OCR via /api/analyze/document and preserves backend document module identity', async () => {
    const calls: Array<{ url: string; headers: Record<string, string>; body: FormData }> = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      calls.push({
        url: String(input),
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: init?.body as FormData,
      });
      // Backend OCR pipeline returns module='document'
      return new Response(JSON.stringify(makeReport('document', { case_id: 'JG-IMG-OCR' })), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    const outcome = await executeWorkspaceSubmission(
      baseFormState({
        selectedType: 'image',
        selectedFile: makePngFile('telegram_task_scam.png'),
        textContent: 'Telegram DM screenshot',
        isAuthenticated: false,
      }),
      null
    );

    assert.equal(calls[0].url, `${API_BASE_URL}/api/analyze/document`);
    assert.equal(calls[0].headers.Authorization, undefined);
    assert.equal((calls[0].body.get('file') as File).name, 'telegram_task_scam.png');
    assert.equal(outcome.report.module, 'document');
    assert.equal(outcome.guestDraftPayload, undefined);
  });

  it('dispatches Offer Letter multipart FormData to /api/analyze/offer-letter with backend schema fields', async () => {
    const calls: Array<{ url: string; headers: Record<string, string>; body: FormData }> = [];
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      calls.push({
        url: String(input),
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: init?.body as FormData,
      });
      return new Response(
        JSON.stringify(
          makeReport('offer_letter', {
            id: 'uuid-offer-1',
            persisted: true,
            is_saved: true,
          })
        ),
        {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }
      );
    }) as typeof fetch;

    const outcome = await executeWorkspaceSubmission(
      baseFormState({
        selectedType: 'offer_letter',
        subjectTitle: 'Apex Offer',
        organizationName: 'Apex Global Logistics',
        senderOrDomain: 'hr.apex@gmail.com',
        compensationText: '$115,000/yr',
        textContent: 'Sent via WhatsApp',
        selectedFile: makePdfFile('apex_offer.pdf'),
        isAuthenticated: true,
        saveReport: true,
        retainOriginal: true,
        allowVirustotalSubmission: true,
      }),
      'valid-jwt-token-xyz'
    );

    assert.equal(calls[0].url, `${API_BASE_URL}/api/analyze/offer-letter`);
    assert.equal(calls[0].headers.Authorization, 'Bearer valid-jwt-token-xyz');
    assert.equal(calls[0].headers['Content-Type'], undefined);
    assert.equal(calls[0].body.get('title'), 'Apex Offer');
    assert.equal(calls[0].body.get('claimed_company'), 'Apex Global Logistics');
    assert.equal(calls[0].body.get('recruiter_email'), 'hr.apex@gmail.com');
    assert.equal(calls[0].body.get('offered_compensation'), '$115,000/yr');
    assert.equal(calls[0].body.get('context_notes'), 'Sent via WhatsApp');
    assert.equal(calls[0].body.get('save_report'), 'true');
    assert.equal(calls[0].body.get('retain_original'), 'true');
    assert.equal(calls[0].body.get('allow_virustotal_submission'), 'true');
    assert.equal(outcome.report.module, 'offer_letter');
    assert.equal(outcome.requiresReuploadToArchive, false);

    // Authenticated without Save Report keeps save_report='false' and retain_original='false'
    const noSaveFd = buildMultipartAnalysisFormData(
      baseFormState({
        selectedType: 'offer_letter',
        selectedFile: makePdfFile('temp.pdf'),
        isAuthenticated: true,
        saveReport: false,
        retainOriginal: true,
        allowVirustotalSubmission: false,
      })
    );
    assert.equal(noSaveFd.get('save_report'), 'false');
    assert.equal(noSaveFd.get('retain_original'), 'false');
    assert.equal(noSaveFd.get('allow_virustotal_submission'), 'false');
  });

  it('rejects unsupported, MIME-mismatched, signature-spoofed, empty, and >10 MB files cleanly', async () => {
    const badExe = new File(['MZ'], 'payload.exe', { type: 'application/x-msdownload' });
    assert.match(validateWorkspaceFile('document', badExe) ?? '', /unsupported file extension/i);

    const svgImage = new File(['<svg></svg>'], 'vector.svg', { type: 'image/svg+xml' });
    assert.match(validateWorkspaceFile('image', svgImage) ?? '', /unsupported file extension/i);

    const txtInImageDesk = new File(['hello'], 'notes.txt', { type: 'text/plain' });
    assert.match(validateWorkspaceFile('image', txtInImageDesk) ?? '', /unsupported file extension/i);

    const mimeMismatch = new File(['%PDF-1.4'], 'fake.pdf', { type: 'video/mp4' });
    assert.match(validateWorkspaceFile('document', mimeMismatch) ?? '', /MIME type/i);

    const emptyPdf = new File([], 'empty.pdf', { type: 'application/pdf' });
    assert.match(validateWorkspaceFile('offer_letter', emptyPdf) ?? '', /between 1 byte and 10 MB/i);

    const oversized = {
      name: 'huge.pdf',
      size: MAX_WORKSPACE_UPLOAD_BYTES + 1,
      type: 'application/pdf',
    };
    assert.match(validateWorkspaceFile('document', oversized) ?? '', /between 1 byte and 10 MB/i);

    const exeAsPdf = new File(['MZ\x90\x00not a pdf'], 'malware.pdf', { type: 'application/pdf' });
    assert.match((await verifyWorkspaceFileSignature(exeAsPdf)) ?? '', /file signature check failed/i);

    const nullByteTxt = new File([new Uint8Array([0x41, 0x00, 0x42])], 'bad.txt', {
      type: 'text/plain',
    });
    assert.match((await verifyWorkspaceFileSignature(nullByteTxt)) ?? '', /binary data detected/i);
  });

  it('preserves job, internship, email, message, and multi-URL analysis payloads and endpoint routing', async () => {
    const endpointChecks: Array<[InvestigationTypeId, string]> = [
      ['job', '/api/analyze/job'],
      ['internship', '/api/analyze/internship'],
      ['message', '/api/analyze/message'],
      ['email', '/api/analyze/email'],
      ['url', '/api/analyze/url'],
      ['document', '/api/analyze/document'],
      ['image', '/api/analyze/document'],
      ['offer_letter', '/api/analyze/offer-letter'],
    ];
    for (const [mod, route] of endpointChecks) {
      assert.equal(getAnalyzeEndpointForModule(mod), route);
    }

    const jobPayload = buildJsonAnalysisPayload(
      baseFormState({
        selectedType: 'job',
        subjectTitle: 'Data Clerk',
        organizationName: 'Acme Corp',
        senderOrDomain: 'hr@acme.example',
        compensationText: '$90k',
        textContent: 'Full job listing content with legitimate details.',
        isAuthenticated: false,
        saveReport: true,
        retainOriginal: true,
        allowVirustotalSubmission: true,
      })
    );
    assert.equal(jobPayload.company_name, 'Acme Corp');
    assert.equal(jobPayload.save_report, false);
    assert.equal(jobPayload.retain_original, false);
    assert.equal(jobPayload.allow_virustotal_submission, false);

    const internPayload = buildJsonAnalysisPayload(
      baseFormState({
        selectedType: 'internship',
        organizationName: 'EduSpark',
        compensationText: 'Stipend',
        textContent: 'Pay $65 training certificate registration fee now.',
      })
    );
    assert.equal(internPayload.organization_name, 'EduSpark');
    assert.equal(internPayload.stipend_text, 'Stipend');

    const emailPayload = buildJsonAnalysisPayload(
      baseFormState({
        selectedType: 'email',
        subjectTitle: 'Selected',
        senderOrDomain: 'hr@corp.example',
        replyToEmail: 'scammer@gmail.com',
        rawHeaders: 'Authentication-Results: spf=fail',
        textContent: 'Remit $120 courier fee for your onboarding badge today.',
      })
    );
    assert.equal(emailPayload.reply_to_email, 'scammer@gmail.com');

    const msgPayload = buildJsonAnalysisPayload(
      baseFormState({
        selectedType: 'message',
        channelPlatform: 'Telegram',
        senderOrDomain: '@mentor',
        textContent: 'Earn $250 daily clicking hotel listings in VIP tier.',
      })
    );
    assert.equal(msgPayload.platform, 'Telegram');

    const urlPayload = buildJsonAnalysisPayload(
      baseFormState({
        selectedType: 'url',
        targetUrl: 'https://first.example/apply\nhttps://second.example/verify\nhttp://third.example/a',
        textContent: 'Sent via SMS',
        isAuthenticated: true,
        saveReport: true,
        retainOriginal: false,
        allowVirustotalSubmission: true,
      })
    );
    assert.equal(urlPayload.url, 'https://first.example/apply');
    assert.deepEqual(urlPayload.additional_urls, [
      'https://second.example/verify',
      'http://third.example/a',
    ]);
    assert.equal(urlPayload.save_report, true);
    assert.equal(urlPayload.retain_original, false);
    assert.equal(urlPayload.allow_virustotal_submission, true);

    // Live dispatch mock check on guest URL run creates pending guest draft
    let seenUrl = '';
    globalThis.fetch = (async (input: string | URL | Request) => {
      seenUrl = String(input);
      return new Response(JSON.stringify(makeReport('url', { persisted: false })), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    const urlOutcome = await executeWorkspaceSubmission(
      baseFormState({
        selectedType: 'url',
        targetUrl: 'https://first.example/apply',
        isAuthenticated: false,
      }),
      null
    );
    assert.equal(seenUrl, `${API_BASE_URL}/api/analyze/url`);
    assert.ok(urlOutcome.guestDraftPayload);
    assert.equal(urlOutcome.guestDraftPayload.module, 'url');
  });

  it('removes unsafe direct browser-to-Supabase upload bypasses from workspace and bureauService', () => {
    const workspaceSource = fs.readFileSync(
      path.join(frontendRoot, 'src', 'pages', 'WorkspacePage.tsx'),
      'utf8'
    );
    const serviceSource = fs.readFileSync(
      path.join(frontendRoot, 'src', 'lib', 'bureauService.ts'),
      'utf8'
    );

    assert.doesNotMatch(workspaceSource, /uploadPrivateInvestigationFile/);
    assert.doesNotMatch(workspaceSource, /Upload to Private Vault/);
    assert.doesNotMatch(serviceSource, /uploadPrivateInvestigationFile/);
    assert.doesNotMatch(serviceSource, /\.storage\s*\.from\([^)]*\)\s*\.upload\(/);
  });

  it('resets the hidden file input value on change so the same file can be re-selected cleanly', () => {
    const workspaceSource = fs.readFileSync(
      path.join(frontendRoot, 'src', 'pages', 'WorkspacePage.tsx'),
      'utf8'
    );

    assert.match(
      workspaceSource,
      /<input[\s\S]*?id="ws-file-input"[\s\S]*?onChange=\{\(e\)\s*=>\s*\{[\s\S]*?e\.currentTarget\.value\s*=\s*''/
    );
  });

  it('keeps save_report and retain_original false when Save Report is unchecked across JSON/URL/multipart desks', async () => {
    const workspaceSource = fs.readFileSync(
      path.join(frontendRoot, 'src', 'pages', 'WorkspacePage.tsx'),
      'utf8'
    );
    assert.match(
      workspaceSource,
      /Save Report: persist this investigation to My Case Archives & Saved Reports upon completion \(off by default\)/
    );

    const jobDefault = buildJsonAnalysisPayload(
      baseFormState({
        selectedType: 'job',
        textContent: 'Pay $100 registration fee before onboarding.',
        isAuthenticated: true,
        saveReport: false,
        retainOriginal: true,
      })
    );
    assert.equal(jobDefault.save_report, false);
    assert.equal(jobDefault.retain_original, false);

    globalThis.fetch = (async () =>
      new Response(JSON.stringify(makeReport('job', { persisted: false, is_saved: false })), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })) as typeof fetch;

    const unsavedAuthOutcome = await executeWorkspaceSubmission(
      baseFormState({
        selectedType: 'job',
        textContent: 'Pay $100 registration fee before onboarding.',
        isAuthenticated: true,
        saveReport: false,
        retainOriginal: false,
      }),
      'valid.jwt.token'
    );
    assert.equal(unsavedAuthOutcome.report.persisted, false);
    assert.ok(unsavedAuthOutcome.guestDraftPayload);
    assert.equal(unsavedAuthOutcome.guestDraftPayload.module, 'job');
  });
});
