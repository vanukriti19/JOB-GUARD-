import type {
  HealthStatus,
  InvestigationReport,
  InvestigationTypeId,
  ModulesMetadataResponse,
} from '@/types/bureau';

const viteEnv = (import.meta as { env?: { VITE_API_BASE_URL?: string } }).env;

export const API_BASE_URL = viteEnv?.VITE_API_BASE_URL || 'http://localhost:8000';

// Preserved until WorkspacePage switches to Stage 2 active module controls.
export const PHASE4_ACTIVE_MODULES = new Set<InvestigationTypeId>([
  'job',
  'internship',
  'email',
  'message',
  'url',
]);

export const ACTIVE_ANALYSIS_MODULES = new Set<InvestigationTypeId>([
  'job',
  'internship',
  'email',
  'message',
  'url',
  'document',
  'image',
  'offer_letter',
]);

export const MULTIPART_ANALYSIS_MODULES = new Set<InvestigationTypeId>([
  'document',
  'image',
  'offer_letter',
]);

export class BureauApiError extends Error {
  status: number;
  retryAfterSeconds: number | null;

  constructor(message: string, status: number, retryAfterSeconds: number | null = null) {
    super(message);
    this.name = 'BureauApiError';
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export async function fetchBackendHealth(): Promise<HealthStatus | null> {
  try {
    const res = await fetch(`${API_BASE_URL}/api/health`);
    if (!res.ok) return null;
    return (await res.json()) as HealthStatus;
  } catch {
    return null;
  }
}

export async function fetchModulesMetadata(): Promise<ModulesMetadataResponse | null> {
  try {
    const res = await fetch(`${API_BASE_URL}/api/meta/modules`);
    if (!res.ok) return null;
    return (await res.json()) as ModulesMetadataResponse;
  } catch {
    return null;
  }
}

export function getAnalyzeEndpointForModule(moduleId: InvestigationTypeId): string {
  switch (moduleId) {
    case 'job':
      return '/api/analyze/job';
    case 'internship':
      return '/api/analyze/internship';
    case 'email':
      return '/api/analyze/email';
    case 'message':
      return '/api/analyze/message';
    case 'url':
      return '/api/analyze/url';
    case 'document':
    case 'image':
      return '/api/analyze/document';
    case 'offer_letter':
      return '/api/analyze/offer-letter';
  }
}

function buildAnalysisHeaders(
  accessToken: string | null | undefined,
  includeJsonContentType: boolean
): Record<string, string> {
  const headers: Record<string, string> = {};
  if (includeJsonContentType) {
    headers['Content-Type'] = 'application/json';
  }
  if (typeof accessToken === 'string') {
    const trimmed = accessToken.trim();
    if (trimmed.length > 0) {
      headers.Authorization = `Bearer ${trimmed}`;
    }
  }
  return headers;
}

function parseRetryAfterHeader(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const parsed = Number.parseInt(trimmed, 10);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
  }
  return null;
}

function sanitizeServerDetail(detail: unknown): string | null {
  let candidate: string | null = null;
  if (typeof detail === 'string') {
    candidate = detail;
  } else if (Array.isArray(detail) && detail.length > 0) {
    const firstMsg = (detail[0] as { msg?: unknown } | undefined)?.msg;
    if (typeof firstMsg === 'string') {
      candidate = firstMsg;
    }
  }
  if (!candidate) return null;

  const flattened = candidate.replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim();
  if (!flattened) return null;
  // Never surface stack traces or raw internals even if an upstream proxy forwards one.
  if (
    /traceback\s*\(most recent call last\)/i.test(flattened) ||
    /\bfile\s+"[^"]+",\s+line\s+\d+/i.test(flattened)
  ) {
    return null;
  }
  return flattened.slice(0, 320);
}

function formatHttpErrorMessage(
  status: number,
  detailMsg: string | null,
  retryAfterSeconds: number | null
): string {
  switch (status) {
    case 400:
      return detailMsg || 'Invalid request or unsupported uploaded file.';
    case 401:
      return (
        detailMsg ||
        'Authentication failed or session expired. Sign in again before retrying.'
      );
    case 413:
      return detailMsg || 'Uploaded file exceeds the maximum allowed size limit (10 MB).';
    case 422:
      return (
        detailMsg ||
        'Submitted content or uploaded document failed validation or could not be processed.'
      );
    case 503: {
      const base =
        detailMsg ||
        'Document extraction, OCR, or backend persistence service is temporarily unavailable.';
      if (retryAfterSeconds !== null && !base.toLowerCase().includes('retry')) {
        return `${base} Retry after ${retryAfterSeconds}s.`;
      }
      return base;
    }
    case 504:
      return (
        detailMsg ||
        'Processing timed out while extracting or analyzing the submitted document.'
      );
    default:
      return detailMsg || `Analysis endpoint returned HTTP ${status}.`;
  }
}

async function parseAnalysisResponse(response: Response): Promise<InvestigationReport> {
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const retryAfterSeconds = parseRetryAfterHeader(
      response.headers?.get ? response.headers.get('Retry-After') : null
    );
    const detailMsg = sanitizeServerDetail((body as { detail?: unknown }).detail);
    throw new BureauApiError(
      formatHttpErrorMessage(response.status, detailMsg, retryAfterSeconds),
      response.status,
      retryAfterSeconds
    );
  }
  return body as InvestigationReport;
}

export async function dispatchBackendAnalysis(
  moduleId: InvestigationTypeId,
  payload: Record<string, unknown>,
  accessToken?: string | null
): Promise<InvestigationReport> {
  if (MULTIPART_ANALYSIS_MODULES.has(moduleId)) {
    throw new BureauApiError(
      `Module "${moduleId}" requires multipart upload via dispatchMultipartAnalysis().`,
      400
    );
  }
  const endpoint = getAnalyzeEndpointForModule(moduleId);
  const headers = buildAnalysisHeaders(accessToken, true);

  const response = await fetch(`${API_BASE_URL}${endpoint}`, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
  });

  return parseAnalysisResponse(response);
}

export async function dispatchMultipartAnalysis(
  moduleId: InvestigationTypeId,
  formData: FormData,
  accessToken?: string | null
): Promise<InvestigationReport> {
  if (!MULTIPART_ANALYSIS_MODULES.has(moduleId)) {
    throw new BureauApiError(
      `Module "${moduleId}" does not accept multipart file uploads.`,
      400
    );
  }
  if (!(formData instanceof FormData)) {
    throw new BureauApiError('A valid FormData payload is required for file analysis.', 400);
  }

  const endpoint = getAnalyzeEndpointForModule(moduleId);
  // Deliberately omit Content-Type so the browser/fetch runtime sets the multipart boundary.
  const headers = buildAnalysisHeaders(accessToken, false);

  const response = await fetch(`${API_BASE_URL}${endpoint}`, {
    method: 'POST',
    headers,
    body: formData,
  });

  return parseAnalysisResponse(response);
}
