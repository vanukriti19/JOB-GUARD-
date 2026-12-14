import type {
  EvidenceItem,
  ExternalVerificationStatus,
  InvestigationReport,
  InvestigationTypeId,
  OfferLetterSignalsMetadata,
  UploadedFileRecord,
} from '@/types/bureau';

export type DocumentOcrStatus =
  | 'native'
  | 'ocr_only'
  | 'mixed'
  | 'ocr_hybrid'
  | 'unavailable_or_failed'
  | 'unknown';

export type TextAvailabilityStatus = 'extracted' | 'partial' | 'unavailable' | 'unknown';

export interface DocumentOcrPresentation {
  safeFilename: string | null;
  fileType: string | null;
  extractionStatus: string | null;
  textAvailability: TextAvailabilityStatus;
  pageCount: number | null;
  extractedUrlsCount: number | null;
  extractedUrls: string[];
  warnings: string[];
  sizeBytes: number | null;
  sha256Prefix: string | null;
  partialExtraction: boolean;
  hasOcrSection: boolean;
  ocrRequired: boolean;
  ocrUsed: boolean;
  ocrSucceeded: boolean;
  ocrEngine: string | null;
  ocrPagesCount: number | null;
  ocrStatus: DocumentOcrStatus;
  extractionModeLabel: string;
  offerSignals: OfferLetterSignalsMetadata | null;
}

export interface UrlCoverageSummary {
  submittedCount: number;
  inspectedCount: number;
  blockedCount: number;
  unreachableOrTimeoutCount: number;
  uncheckedUrls: string[];
  uncheckedCount: number;
  partialReasons: string[];
}

const PROVIDER_REASON_LABELS: Record<string, string> = {
  missing_api_key: 'Provider API key is not configured on the backend server.',
  not_indexed_no_consent:
    'URL was not indexed in VirusTotal; new submission skipped because explicit consent was disabled.',
  partial_rate_limit_coverage:
    'Provider rate-limit bounds applied; only a subset of submitted URLs was checked.',
  analysis_pending: 'VirusTotal submission is still queued/pending upstream analysis results.',
  not_indexed: 'URL is not currently indexed in VirusTotal.',
  rate_limited: 'Upstream provider returned a rate-limit (HTTP 429) response.',
  timeout: 'Provider request timed out before returning a verdict.',
  http_error: 'Provider returned an upstream HTTP error response.',
  invalid_response: 'Upstream provider returned an unexpected or unreadable payload.',
  no_urls: 'No public external HTTP/HTTPS URLs were found for reputation lookup.',
  no_domain: 'No registrable public domain was available for RDAP lookup.',
  no_registration_date: 'RDAP record did not include a domain registration creation timestamp.',
  ssrf_blocked: 'Target was blocked locally by SSRF/network safety guards.',
  network_error: 'Upstream provider could not be reached safely.',
};

const PARSER_SUMMARY_RE =
  /^Extracted untrusted ([A-Z0-9_]+) (?:content from|offer letter) '([^']+)'\.?$/i;

const APPLIED_OCR_PAGES_RE = /Applied local OCR to (\d+) scanned PDF page\(s\)/i;

export function sanitizeDisplayText(raw: string | null | undefined, maxLen = 1000): string {
  if (!raw || typeof raw !== 'string') return '';
  let out = '';
  for (let i = 0; i < raw.length && out.length < maxLen; i += 1) {
    const code = raw.charCodeAt(i);
    if (code === 0x0a || code === 0x0d || code === 0x09 || (code >= 0x20 && code !== 0x7f)) {
      out += raw[i];
    }
  }
  return out.trim();
}

export function getScoreBarClass(riskScore: number): 'bg-burgundy' | 'bg-amberwarn' | 'bg-forest' {
  if (!Number.isFinite(riskScore)) return 'bg-forest';
  if (riskScore >= 70) return 'bg-burgundy';
  if (riskScore >= 35) return 'bg-amberwarn';
  return 'bg-forest';
}

export function formatProviderReason(reason: string | null | undefined): string | null {
  if (!reason || typeof reason !== 'string') return null;
  const trimmed = sanitizeDisplayText(reason, 220);
  if (!trimmed) return null;
  if (trimmed in PROVIDER_REASON_LABELS) {
    return PROVIDER_REASON_LABELS[trimmed];
  }
  return trimmed.replace(/_/g, ' ');
}

function parseDocumentParserEvidence(evidence: EvidenceItem[]): {
  matched: boolean;
  fileType: string | null;
  safeFilename: string | null;
  extractionStatus: string | null;
  pageCount: number | null;
  ocrUsed: boolean | null;
  ocrEngine: string | null;
  extractedUrlsCount: number | null;
  warnings: string[];
  ocrPagesFromWarning: number | null;
} {
  const parserItem = evidence.find(
    (ev) => ev.source === 'Document Parser (Phase 6)' || ev.source.startsWith('Document Parser')
  );
  if (!parserItem) {
    return {
      matched: false,
      fileType: null,
      safeFilename: null,
      extractionStatus: null,
      pageCount: null,
      ocrUsed: null,
      ocrEngine: null,
      extractedUrlsCount: null,
      warnings: [],
      ocrPagesFromWarning: null,
    };
  }

  let fileType: string | null = null;
  let safeFilename: string | null = null;
  const summaryMatch = PARSER_SUMMARY_RE.exec(sanitizeDisplayText(parserItem.summary, 300));
  if (summaryMatch) {
    fileType = summaryMatch[1].toLowerCase();
    safeFilename = sanitizeDisplayText(summaryMatch[2], 160) || null;
  }

  let extractionStatus: string | null = null;
  let pageCount: number | null = null;
  let ocrUsed: boolean | null = null;
  let ocrEngine: string | null = null;
  let extractedUrlsCount: number | null = null;
  const warnings: string[] = [];

  const excerptRaw = sanitizeDisplayText(parserItem.excerpt, 900);
  if (excerptRaw) {
    const segments = excerptRaw.split(' | ');
    for (const seg of segments) {
      const part = seg.trim();
      if (part.startsWith('status=')) {
        extractionStatus = part.slice('status='.length).trim() || null;
      } else if (part.startsWith('pages=')) {
        const parsed = Number.parseInt(part.slice('pages='.length).trim(), 10);
        if (Number.isFinite(parsed) && parsed >= 0) {
          pageCount = parsed;
        }
      } else if (part.startsWith('ocr_used=True')) {
        ocrUsed = true;
        const engMatch = /\(([^)]+)\)/.exec(part);
        if (engMatch && engMatch[1].trim()) {
          ocrEngine = engMatch[1].trim();
        }
      } else if (part.startsWith('ocr_used=False')) {
        ocrUsed = false;
      } else if (part.startsWith('urls_found=')) {
        const parsed = Number.parseInt(part.slice('urls_found='.length).trim(), 10);
        if (Number.isFinite(parsed) && parsed >= 0) {
          extractedUrlsCount = parsed;
        }
      } else if (part.startsWith('warnings=')) {
        const rawWarnings = part.slice('warnings='.length);
        for (const w of rawWarnings.split(';')) {
          const clean = sanitizeDisplayText(w, 300);
          if (clean && !warnings.includes(clean)) {
            warnings.push(clean);
          }
        }
      }
    }
  }

  let ocrPagesFromWarning: number | null = null;
  for (const w of warnings) {
    const m = APPLIED_OCR_PAGES_RE.exec(w);
    if (m) {
      const parsed = Number.parseInt(m[1], 10);
      if (Number.isFinite(parsed) && parsed >= 0) {
        ocrPagesFromWarning = parsed;
      }
    }
  }

  return {
    matched: true,
    fileType,
    safeFilename,
    extractionStatus,
    pageCount,
    ocrUsed,
    ocrEngine,
    extractedUrlsCount,
    warnings,
    ocrPagesFromWarning,
  };
}

export function formatModuleDisplayLabel(
  report: Pick<InvestigationReport, 'module' | 'evidence' | 'document_extraction'>
): string {
  const docMeta = parseDocumentParserEvidence(report.evidence);
  const detectedFileType = report.document_extraction?.file_type || docMeta.fileType;

  const labels: Record<InvestigationTypeId, string> = {
    job: 'Job Listing',
    internship: 'Internship',
    email: 'Recruitment Email',
    message: 'Messaging App / SMS',
    url: 'Suspicious URL',
    document: detectedFileType === 'image' ? 'Document & Image OCR' : 'Document & EML',
    image: 'Screenshot / Image OCR',
    offer_letter: 'Offer / Appointment Letter',
  };
  return labels[report.module] || report.module;
}

export function extractDocumentAndOcrPresentation(
  report: InvestigationReport
): DocumentOcrPresentation | null {
  const parsed = parseDocumentParserEvidence(report.evidence);
  const docMeta = report.document_extraction ?? null;
  const ocrMeta = report.ocr_metadata ?? null;
  const firstFile = report.uploaded_files?.[0] ?? null;

  const hasAnySignal =
    parsed.matched ||
    Boolean(docMeta) ||
    Boolean(ocrMeta) ||
    ((report.module === 'document' ||
      report.module === 'image' ||
      report.module === 'offer_letter') &&
      Boolean(firstFile));

  if (!hasAnySignal) {
    return null;
  }

  const fileType = docMeta?.file_type ?? parsed.fileType ?? null;
  const safeFilename =
    sanitizeDisplayText(docMeta?.safe_filename ?? parsed.safeFilename ?? firstFile?.original_filename, 160) ||
    null;
  const extractionStatus =
    sanitizeDisplayText(docMeta?.extraction_status ?? parsed.extractionStatus, 60) || null;
  const pageCount = docMeta?.page_count ?? parsed.pageCount ?? null;
  const partialExtraction = Boolean(
    docMeta?.partial_extraction ?? (extractionStatus === 'partial')
  );

  const warnings = [...parsed.warnings];
  if (docMeta?.warnings) {
    for (const w of docMeta.warnings) {
      const clean = sanitizeDisplayText(w, 300);
      if (clean && !warnings.includes(clean)) {
        warnings.push(clean);
      }
    }
  }

  const ext = report.external_verification;
  const extractedUrls: string[] = [];
  for (const url of [
    ...(ext.url_inspections?.map((u) => u.url) ?? []),
    ...(ext.checked_urls ?? []),
    ...(ext.unchecked_urls ?? []),
  ]) {
    const clean = sanitizeDisplayText(url, 512);
    if (clean && !extractedUrls.includes(clean)) {
      extractedUrls.push(clean);
    }
  }

  const extractedUrlsCount =
    docMeta?.extracted_urls_count ??
    parsed.extractedUrlsCount ??
    (extractedUrls.length > 0 ? extractedUrls.length : null);

  const rawHash = docMeta?.sha256_hash ?? firstFile?.sha256_hash ?? null;
  const sha256Prefix = rawHash ? sanitizeDisplayText(rawHash, 64).slice(0, 12) : null;
  const sizeBytes = docMeta?.size_bytes ?? firstFile?.size_bytes ?? null;

  const ocrUsed = Boolean(ocrMeta?.ocr_used ?? docMeta?.ocr_used ?? parsed.ocrUsed ?? false);
  const ocrEngine =
    sanitizeDisplayText(ocrMeta?.ocr_engine ?? docMeta?.ocr_engine ?? parsed.ocrEngine, 80) ||
    null;
  const ocrPagesCount =
    ocrMeta?.ocr_pages_count ?? docMeta?.ocr_pages_count ?? parsed.ocrPagesFromWarning ?? null;

  const failedStatuses = new Set([
    'ocr_required',
    'engine_unavailable',
    'timed_out',
    'resource_limited',
    'unreadable',
    'encrypted',
    'malformed',
    'rejected',
  ]);
  const hasOcrFailureWarning = warnings.some((w) =>
    /local ocr failed|no readable text|ocr.*unavailable|ocr.*timed?\s*out|ocr.*required/i.test(w)
  );
  const ocrRequired = Boolean(
    extractionStatus === 'ocr_required' ||
      extractionStatus === 'engine_unavailable' ||
      fileType === 'image' ||
      report.module === 'image' ||
      ocrUsed ||
      hasOcrFailureWarning
  );

  let textAvailability: TextAvailabilityStatus = 'unknown';
  if (extractionStatus && failedStatuses.has(extractionStatus)) {
    textAvailability = 'unavailable';
  } else if (extractionStatus === 'partial' || partialExtraction) {
    textAvailability = 'partial';
  } else if (extractionStatus === 'extracted' || extractionStatus === 'completed') {
    textAvailability = 'extracted';
  }

  let ocrStatus: DocumentOcrStatus = 'unknown';
  let extractionModeLabel = 'Extraction Status Unspecified';
  let ocrSucceeded = false;

  if (
    extractionStatus &&
    ['ocr_required', 'engine_unavailable', 'timed_out', 'resource_limited', 'unreadable'].includes(
      extractionStatus
    )
  ) {
    ocrStatus = 'unavailable_or_failed';
    extractionModeLabel = 'OCR Unavailable or Unreadable';
    ocrSucceeded = false;
  } else if (hasOcrFailureWarning && !ocrUsed) {
    ocrStatus = 'unavailable_or_failed';
    extractionModeLabel = 'OCR Failed or Engine Unavailable';
    ocrSucceeded = false;
  } else if (ocrUsed) {
    ocrSucceeded = !hasOcrFailureWarning && textAvailability !== 'unavailable';
    if (fileType === 'image') {
      ocrStatus = 'ocr_only';
      extractionModeLabel = 'OCR-Based Extraction (Raster Image)';
    } else if (pageCount !== null && ocrPagesCount !== null && ocrPagesCount > 0) {
      if (ocrPagesCount < pageCount) {
        ocrStatus = 'mixed';
        extractionModeLabel = 'Mixed Native Text & OCR Extraction';
      } else {
        ocrStatus = 'ocr_only';
        extractionModeLabel = 'OCR-Based Extraction (Scanned Document)';
      }
    } else {
      ocrStatus = 'ocr_hybrid';
      extractionModeLabel = 'Hybrid Document Extraction (Native + OCR Applied)';
    }
  } else if (fileType === 'image' || report.module === 'image') {
    ocrStatus = hasOcrFailureWarning ? 'unavailable_or_failed' : 'unknown';
    extractionModeLabel = hasOcrFailureWarning
      ? 'OCR Unavailable or Failed'
      : 'Image File (OCR Metadata Not Recorded)';
    ocrSucceeded = false;
  } else if (extractionStatus === 'extracted' || extractionStatus === 'partial') {
    ocrStatus = 'native';
    extractionModeLabel = 'Native Text Extraction';
  }

  const hasOcrSection = Boolean(
    ocrRequired ||
      ocrUsed ||
      ocrMeta ||
      ocrPagesCount !== null ||
      fileType === 'image' ||
      report.module === 'image' ||
      hasOcrFailureWarning
  );

  return {
    safeFilename,
    fileType,
    extractionStatus,
    textAvailability,
    pageCount,
    extractedUrlsCount,
    extractedUrls,
    warnings,
    sizeBytes,
    sha256Prefix,
    partialExtraction,
    hasOcrSection,
    ocrRequired,
    ocrUsed,
    ocrSucceeded,
    ocrEngine,
    ocrPagesCount,
    ocrStatus,
    extractionModeLabel,
    offerSignals: docMeta?.offer_signals ?? null,
  };
}

export function buildUrlCoverageSummary(ext: ExternalVerificationStatus): UrlCoverageSummary {
  const inspections = ext.url_inspections ?? [];
  const inspectedCount = inspections.filter((item) => item.fetch_status === 'inspected').length;
  const blockedCount =
    typeof ext.blocked_urls_count === 'number'
      ? ext.blocked_urls_count
      : inspections.filter((item) => item.fetch_status === 'blocked').length;
  const unreachableOrTimeoutCount = inspections.filter((item) =>
    ['unreachable', 'timeout', 'response_limit_exceeded'].includes(item.fetch_status)
  ).length;
  const uncheckedUrls = ext.unchecked_urls ?? [];
  const submittedCount =
    typeof ext.submitted_urls_count === 'number'
      ? ext.submitted_urls_count
      : inspections.length > 0
        ? inspections.length
        : (ext.checked_urls?.length ?? 0);

  const partialReasons: string[] = [];
  for (const [providerLabel, res] of [
    ['Google Safe Browsing', ext.safe_browsing_result],
    ['VirusTotal', ext.virustotal_result],
    ['WHOIS / RDAP', ext.rdap_result],
  ] as const) {
    if (res && res.status === 'unavailable' && res.reason) {
      const formatted = formatProviderReason(res.reason);
      if (formatted) {
        const line = `${providerLabel}: ${formatted}`;
        if (!partialReasons.includes(line)) {
          partialReasons.push(line);
        }
      }
    }
  }

  return {
    submittedCount,
    inspectedCount,
    blockedCount,
    unreachableOrTimeoutCount,
    uncheckedUrls,
    uncheckedCount: uncheckedUrls.length,
    partialReasons,
  };
}

export function canDownloadUploadedFile(
  file: UploadedFileRecord,
  isAuthenticated: boolean
): boolean {
  if (!isAuthenticated || file.retained !== true) return false;
  if (typeof file.id !== 'string' || file.id.trim().length === 0) return false;
  if (
    typeof file.storage_path !== 'string' ||
    file.storage_path.trim().length === 0 ||
    file.storage_path.includes('..')
  ) {
    return false;
  }
  return true;
}

export function classifyEvidenceKind(
  ev: EvidenceItem,
  verdict: InvestigationReport['verdict']
): 'red-flag' | 'trust' | 'unverified' | 'info' {
  const srcLower = ev.source.toLowerCase();
  if (srcLower.includes('unavailable') || srcLower.includes('pending')) {
    return 'unverified';
  }
  if (ev.source === 'Document Parser (Phase 6)' || srcLower.startsWith('document parser')) {
    return 'info';
  }
  if (verdict === 'Likely Genuine') {
    return 'trust';
  }
  return 'red-flag';
}
