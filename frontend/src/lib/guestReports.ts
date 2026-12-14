import type {
  AIContextualAnalysis,
  DocumentExtractionMetadata,
  EvidenceItem,
  ExternalVerificationStatus,
  FlagItem,
  InvestigationReport,
  InvestigationTypeId,
  OcrExtractionMetadata,
  RdapProviderResult,
  SafeBrowsingProviderResult,
  UploadedFileRecord,
  UrlInspectionItem,
  VerificationState,
  VirusTotalProviderResult,
} from '@/types/bureau';

const GUEST_REPORTS_KEY = 'jobguard.guest.reports.v1';
const PENDING_SAVE_KEY = 'jobguard.guest.pendingSave.v1';
const MAX_SESSION_REPORTS = 10;

const VALID_MODULES = new Set<InvestigationTypeId>([
  'job',
  'internship',
  'email',
  'message',
  'url',
  'document',
  'image',
  'offer_letter',
]);

const CONTENT_REQUIRED_MODULES = new Set<InvestigationTypeId>([
  'job',
  'internship',
  'email',
  'message',
]);

export const BINARY_UPLOAD_MODULES = new Set<InvestigationTypeId>([
  'document',
  'image',
  'offer_letter',
]);

const VALID_DOC_FILE_TYPES = new Set<string>([
  'txt',
  'eml',
  'pdf',
  'docx',
  'image',
  'unknown',
]);

const DISALLOWED_BINARY_KEYS = new Set<string>([
  'file',
  'file_bytes',
  'raw_bytes',
  'content_bytes',
  'base64',
  'fileBase64',
  'contentBase64',
  'bytes',
  'buffer',
]);

const VALID_VERDICTS = new Set<string>(['Likely Genuine', 'Suspicious', 'High Risk']);
const VALID_VERDICT_KEYS = new Set<string>(['fake', 'suspicious', 'likely_genuine']);
const VALID_SEVERITIES = new Set<string>(['low', 'medium', 'high', 'critical']);
const VALID_VERIFICATION_STATES = new Set<VerificationState>([
  'verified_safe',
  'verified_malicious',
  'unavailable',
  'not_applicable',
]);
const VALID_AI_STATUSES = new Set<string>(['completed', 'unavailable', 'failed']);
const VALID_AI_CONFIDENCES = new Set<string>(['low', 'medium', 'high']);
const VALID_AI_RISK_LEVELS = new Set<string>(['low', 'moderate', 'high']);

export interface GuestPendingSaveDraft {
  caseId: string;
  module: InvestigationTypeId;
  payload: Record<string, unknown>;
  createdAt: string;
}

export interface GuestReportsReadResult {
  reports: InvestigationReport[];
  corrupted: boolean;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function isOptionalNullableString(value: unknown): boolean {
  return value === undefined || value === null || typeof value === 'string';
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

function isNonNegativeNumber(value: unknown): value is number {
  return isFiniteNumber(value) && value >= 0;
}

function isPositiveNumber(value: unknown): value is number {
  return isFiniteNumber(value) && value > 0;
}

function isVerificationState(value: unknown): value is VerificationState {
  return typeof value === 'string' && VALID_VERIFICATION_STATES.has(value as VerificationState);
}

function containsDisallowedBinaryPayload(value: Record<string, unknown>): boolean {
  for (const [key, entry] of Object.entries(value)) {
    if (DISALLOWED_BINARY_KEYS.has(key)) return true;
    if (entry instanceof ArrayBuffer || ArrayBuffer.isView(entry)) return true;
    if (typeof Blob !== 'undefined' && entry instanceof Blob) return true;
  }
  return false;
}

function isValidFlagItem(value: unknown): value is FlagItem {
  if (!isPlainObject(value)) return false;
  return (
    typeof value.code === 'string' &&
    typeof value.title === 'string' &&
    typeof value.severity === 'string' &&
    VALID_SEVERITIES.has(value.severity) &&
    typeof value.explanation === 'string' &&
    isOptionalNullableString(value.evidence_excerpt)
  );
}

function isValidEvidenceItem(value: unknown): value is EvidenceItem {
  if (!isPlainObject(value)) return false;
  return (
    typeof value.exhibit_code === 'string' &&
    typeof value.source === 'string' &&
    typeof value.summary === 'string' &&
    isOptionalNullableString(value.excerpt)
  );
}

function isValidUrlInspectionItem(value: unknown): value is UrlInspectionItem {
  if (!isPlainObject(value)) return false;
  return (
    typeof value.url === 'string' &&
    typeof value.local_status === 'string' &&
    typeof value.fetch_status === 'string' &&
    (value.http_status === undefined ||
      value.http_status === null ||
      isFiniteNumber(value.http_status)) &&
    isOptionalNullableString(value.final_url) &&
    isStringArray(value.redirect_chain) &&
    isOptionalNullableString(value.content_type) &&
    isOptionalNullableString(value.page_title) &&
    isOptionalNullableString(value.registrable_domain) &&
    isOptionalNullableString(value.error_reason) &&
    typeof value.gsb_checked === 'boolean' &&
    typeof value.vt_checked === 'boolean' &&
    typeof value.rdap_checked === 'boolean'
  );
}

function isValidSafeBrowsingResult(value: unknown): value is SafeBrowsingProviderResult {
  if (!isPlainObject(value)) return false;
  return (
    isVerificationState(value.status) &&
    isStringArray(value.checked_urls) &&
    isNonNegativeNumber(value.redacted_urls_count) &&
    isStringArray(value.threat_types) &&
    isNonNegativeNumber(value.matches_count) &&
    isOptionalNullableString(value.reason) &&
    typeof value.summary === 'string'
  );
}

function isValidVirusTotalResult(value: unknown): value is VirusTotalProviderResult {
  if (!isPlainObject(value)) return false;
  return (
    isVerificationState(value.status) &&
    isStringArray(value.checked_urls) &&
    isNonNegativeNumber(value.redacted_urls_count) &&
    isStringArray(value.url_ids) &&
    isNonNegativeNumber(value.malicious_count) &&
    isNonNegativeNumber(value.suspicious_count) &&
    isNonNegativeNumber(value.harmless_count) &&
    isNonNegativeNumber(value.undetected_count) &&
    typeof value.pending_analysis === 'boolean' &&
    typeof value.submission_consented === 'boolean' &&
    isOptionalNullableString(value.reason) &&
    typeof value.summary === 'string'
  );
}

function isValidRdapResult(value: unknown): value is RdapProviderResult {
  if (!isPlainObject(value)) return false;
  return (
    isVerificationState(value.status) &&
    isOptionalNullableString(value.domain) &&
    isStringArray(value.checked_domains) &&
    isStringArray(value.rdap_status_flags) &&
    isOptionalNullableString(value.creation_date) &&
    isOptionalNullableString(value.expiration_date) &&
    (value.domain_age_days === undefined ||
      value.domain_age_days === null ||
      isNonNegativeNumber(value.domain_age_days)) &&
    typeof value.newly_registered === 'boolean' &&
    typeof value.expired === 'boolean' &&
    isStringArray(value.warnings) &&
    isOptionalNullableString(value.reason) &&
    typeof value.summary === 'string'
  );
}

export function isValidUploadedFileRecord(value: unknown): value is UploadedFileRecord {
  if (!isPlainObject(value) || containsDisallowedBinaryPayload(value)) return false;
  return (
    isOptionalNullableString(value.id) &&
    isOptionalNullableString(value.analysis_id) &&
    typeof value.bucket_id === 'string' &&
    value.bucket_id.trim().length > 0 &&
    typeof value.storage_path === 'string' &&
    value.storage_path.trim().length > 0 &&
    typeof value.original_filename === 'string' &&
    value.original_filename.trim().length > 0 &&
    typeof value.mime_type === 'string' &&
    value.mime_type.trim().length > 0 &&
    isPositiveNumber(value.size_bytes) &&
    typeof value.sha256_hash === 'string' &&
    value.sha256_hash.trim().length > 0 &&
    typeof value.retained === 'boolean' &&
    isOptionalNullableString(value.created_at)
  );
}

export function isValidOcrMetadata(value: unknown): value is OcrExtractionMetadata {
  if (!isPlainObject(value) || containsDisallowedBinaryPayload(value)) return false;
  return (
    typeof value.ocr_used === 'boolean' &&
    isOptionalNullableString(value.ocr_engine) &&
    (value.ocr_pages_count === undefined || isNonNegativeNumber(value.ocr_pages_count))
  );
}

function isValidOfferLetterSignals(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  return (
    typeof value.has_position === 'boolean' &&
    typeof value.has_compensation === 'boolean' &&
    typeof value.has_joining_date === 'boolean' &&
    typeof value.has_company_or_contact === 'boolean' &&
    isStringArray(value.missing_elements) &&
    isStringArray(value.corporate_domains)
  );
}

export function isValidDocumentExtractionMetadata(
  value: unknown
): value is DocumentExtractionMetadata {
  if (!isPlainObject(value) || containsDisallowedBinaryPayload(value)) return false;
  if (typeof value.file_type !== 'string' || !VALID_DOC_FILE_TYPES.has(value.file_type)) {
    return false;
  }
  if (typeof value.safe_filename !== 'string' || !value.safe_filename.trim()) {
    return false;
  }
  if (!isOptionalNullableString(value.sha256_hash)) return false;
  if (value.size_bytes !== undefined && !isNonNegativeNumber(value.size_bytes)) return false;
  if (
    value.page_count !== undefined &&
    value.page_count !== null &&
    !isNonNegativeNumber(value.page_count)
  ) {
    return false;
  }
  if (value.partial_extraction !== undefined && typeof value.partial_extraction !== 'boolean') {
    return false;
  }
  if (
    value.extracted_urls_count !== undefined &&
    !isNonNegativeNumber(value.extracted_urls_count)
  ) {
    return false;
  }
  if (!isOptionalNullableString(value.extraction_status)) return false;
  if (value.warnings !== undefined && !isStringArray(value.warnings)) return false;
  if (value.ocr_used !== undefined && typeof value.ocr_used !== 'boolean') return false;
  if (!isOptionalNullableString(value.ocr_engine)) return false;
  if (value.ocr_pages_count !== undefined && !isNonNegativeNumber(value.ocr_pages_count)) {
    return false;
  }
  if (value.retain_original !== undefined && typeof value.retain_original !== 'boolean') {
    return false;
  }
  if (value.offer_signals !== undefined && !isValidOfferLetterSignals(value.offer_signals)) {
    return false;
  }
  return true;
}

function isValidExternalVerification(value: unknown): value is ExternalVerificationStatus {
  if (!isPlainObject(value)) return false;
  if (value.unchecked_urls !== undefined && !isStringArray(value.unchecked_urls)) {
    return false;
  }
  if (value.checked_urls !== undefined && !isStringArray(value.checked_urls)) {
    return false;
  }
  if (!isOptionalNullableString(value.checked_domain)) {
    return false;
  }
  if (value.blocked_urls_count !== undefined && !isNonNegativeNumber(value.blocked_urls_count)) {
    return false;
  }
  if (
    value.submitted_urls_count !== undefined &&
    !isNonNegativeNumber(value.submitted_urls_count)
  ) {
    return false;
  }
  if (
    value.url_inspections !== undefined &&
    (!Array.isArray(value.url_inspections) ||
      !value.url_inspections.every(isValidUrlInspectionItem))
  ) {
    return false;
  }
  if (
    value.safe_browsing_result !== undefined &&
    value.safe_browsing_result !== null &&
    !isValidSafeBrowsingResult(value.safe_browsing_result)
  ) {
    return false;
  }
  if (
    value.virustotal_result !== undefined &&
    value.virustotal_result !== null &&
    !isValidVirusTotalResult(value.virustotal_result)
  ) {
    return false;
  }
  if (
    value.rdap_result !== undefined &&
    value.rdap_result !== null &&
    !isValidRdapResult(value.rdap_result)
  ) {
    return false;
  }
  return (
    isVerificationState(value.google_safe_browsing) &&
    isVerificationState(value.virustotal) &&
    isVerificationState(value.whois_rdap) &&
    isStringArray(value.notes)
  );
}

function isValidAIContextualAnalysis(value: unknown): value is AIContextualAnalysis {
  if (!isPlainObject(value)) return false;
  return (
    typeof value.status === 'string' &&
    VALID_AI_STATUSES.has(value.status) &&
    typeof value.provider === 'string' &&
    isOptionalNullableString(value.model) &&
    typeof value.contextual_assessment === 'string' &&
    isStringArray(value.suspicious_patterns) &&
    isStringArray(value.supporting_observations) &&
    isStringArray(value.missing_information) &&
    typeof value.confidence === 'string' &&
    VALID_AI_CONFIDENCES.has(value.confidence) &&
    isStringArray(value.additional_precautions) &&
    (value.contextual_risk_level === undefined ||
      value.contextual_risk_level === null ||
      (typeof value.contextual_risk_level === 'string' &&
        VALID_AI_RISK_LEVELS.has(value.contextual_risk_level))) &&
    typeof value.ai_risk_adjustment === 'number' &&
    Number.isFinite(value.ai_risk_adjustment) &&
    value.ai_risk_adjustment >= 0 &&
    isOptionalNullableString(value.fallback_reason)
  );
}

export function isValidInvestigationReport(value: unknown): value is InvestigationReport {
  if (!isPlainObject(value) || containsDisallowedBinaryPayload(value)) return false;
  if (typeof value.case_id !== 'string' || !value.case_id.trim()) return false;
  if (typeof value.module !== 'string' || !VALID_MODULES.has(value.module as InvestigationTypeId)) {
    return false;
  }
  if (typeof value.title !== 'string' || typeof value.subject_preview !== 'string') return false;
  if (
    typeof value.risk_score !== 'number' ||
    !Number.isFinite(value.risk_score) ||
    value.risk_score < 0 ||
    value.risk_score > 100
  ) {
    return false;
  }
  if (
    value.deterministic_risk_score !== undefined &&
    value.deterministic_risk_score !== null &&
    (typeof value.deterministic_risk_score !== 'number' ||
      !Number.isFinite(value.deterministic_risk_score) ||
      value.deterministic_risk_score < 0 ||
      value.deterministic_risk_score > 100)
  ) {
    return false;
  }
  if (typeof value.verdict !== 'string' || !VALID_VERDICTS.has(value.verdict)) return false;
  if (
    value.verdict_key !== undefined &&
    value.verdict_key !== null &&
    (typeof value.verdict_key !== 'string' || !VALID_VERDICT_KEYS.has(value.verdict_key))
  ) {
    return false;
  }
  if (!Array.isArray(value.red_flags) || !value.red_flags.every(isValidFlagItem)) return false;
  if (!isStringArray(value.trust_indicators)) return false;
  if (!Array.isArray(value.evidence) || !value.evidence.every(isValidEvidenceItem)) return false;
  if (typeof value.ai_explanation !== 'string') return false;
  if (
    value.ai_analysis !== undefined &&
    value.ai_analysis !== null &&
    !isValidAIContextualAnalysis(value.ai_analysis)
  ) {
    return false;
  }
  if (!isStringArray(value.recommended_precautions)) return false;
  if (
    value.recommendations !== undefined &&
    value.recommendations !== null &&
    !isStringArray(value.recommendations)
  ) {
    return false;
  }
  if (
    value.reasons !== undefined &&
    value.reasons !== null &&
    !isStringArray(value.reasons)
  ) {
    return false;
  }
  if (!isValidExternalVerification(value.external_verification)) return false;
  if (typeof value.created_at !== 'string') return false;
  if (value.uploaded_files !== undefined && value.uploaded_files !== null) {
    if (!Array.isArray(value.uploaded_files) || !value.uploaded_files.every(isValidUploadedFileRecord)) {
      return false;
    }
  }
  if (
    value.document_extraction !== undefined &&
    value.document_extraction !== null &&
    !isValidDocumentExtractionMetadata(value.document_extraction)
  ) {
    return false;
  }
  if (
    value.ocr_metadata !== undefined &&
    value.ocr_metadata !== null &&
    !isValidOcrMetadata(value.ocr_metadata)
  ) {
    return false;
  }
  return true;
}

function sanitizeGuestReport(report: InvestigationReport): InvestigationReport {
  // Never trust persistence/database flags stored in browser sessionStorage.
  return {
    ...report,
    id: undefined,
    persisted: false,
    is_saved: false,
    saved: false,
    is_sample: false,
    uploaded_files: undefined,
  };
}

function getSessionStorage(): Storage | null {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      return window.sessionStorage;
    }
  } catch {
    // Ignore storage access errors in restricted environments.
  }
  return null;
}

export function readGuestReports(): GuestReportsReadResult {
  const storage = getSessionStorage();
  if (!storage) return { reports: [], corrupted: false };
  try {
    const raw = storage.getItem(GUEST_REPORTS_KEY);
    if (!raw) return { reports: [], corrupted: false };
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      storage.removeItem(GUEST_REPORTS_KEY);
      return { reports: [], corrupted: true };
    }
    const validReports: InvestigationReport[] = [];
    for (const item of parsed) {
      if (isValidInvestigationReport(item)) {
        validReports.push(sanitizeGuestReport(item));
      }
    }
    const corrupted = validReports.length !== parsed.length;
    if (corrupted) {
      if (validReports.length > 0) {
        storage.setItem(GUEST_REPORTS_KEY, JSON.stringify(validReports.slice(0, MAX_SESSION_REPORTS)));
      } else {
        storage.removeItem(GUEST_REPORTS_KEY);
      }
    }
    return { reports: validReports, corrupted };
  } catch {
    try {
      storage.removeItem(GUEST_REPORTS_KEY);
    } catch {
      // Ignore storage cleanup issues.
    }
    return { reports: [], corrupted: true };
  }
}

export function listGuestReports(): InvestigationReport[] {
  return readGuestReports().reports;
}

export function saveGuestReport(report: InvestigationReport): void {
  const storage = getSessionStorage();
  if (!storage || !isValidInvestigationReport(report)) return;
  try {
    const sanitized = sanitizeGuestReport(report);
    const existing = listGuestReports().filter((item) => item.case_id !== sanitized.case_id);
    const updated = [sanitized, ...existing].slice(0, MAX_SESSION_REPORTS);
    storage.setItem(GUEST_REPORTS_KEY, JSON.stringify(updated));
  } catch {
    // Ignore sessionStorage quota issues.
  }
}

export function getGuestReport(caseId?: string): InvestigationReport | null {
  const reports = listGuestReports();
  if (reports.length === 0) return null;
  if (!caseId) return reports[0];
  return reports.find((item) => item.case_id === caseId) ?? null;
}

export function removeGuestReport(caseId: string): void {
  const storage = getSessionStorage();
  if (!storage || !caseId) return;
  try {
    const remaining = listGuestReports().filter((item) => item.case_id !== caseId);
    if (remaining.length > 0) {
      storage.setItem(GUEST_REPORTS_KEY, JSON.stringify(remaining));
    } else {
      storage.removeItem(GUEST_REPORTS_KEY);
    }
  } catch {
    // Ignore storage cleanup issues.
  }
}

export function clearGuestReports(): void {
  const storage = getSessionStorage();
  if (!storage) return;
  try {
    storage.removeItem(GUEST_REPORTS_KEY);
    storage.removeItem(PENDING_SAVE_KEY);
  } catch {
    // Ignore storage cleanup issues.
  }
}

function isValidPendingSaveDraft(value: unknown): value is GuestPendingSaveDraft {
  if (!isPlainObject(value)) return false;
  if (typeof value.caseId !== 'string' || !value.caseId.trim()) return false;
  if (typeof value.module !== 'string' || !VALID_MODULES.has(value.module as InvestigationTypeId)) {
    return false;
  }
  const mod = value.module as InvestigationTypeId;
  // Binary upload modules must never enter pending guest-save drafts or attempt file reconstruction.
  if (BINARY_UPLOAD_MODULES.has(mod)) {
    return false;
  }
  if (!isPlainObject(value.payload) || containsDisallowedBinaryPayload(value.payload)) return false;
  if (Object.keys(value.payload).length === 0) return false;
  if (CONTENT_REQUIRED_MODULES.has(mod)) {
    if (typeof value.payload.content !== 'string' || !value.payload.content.trim()) {
      return false;
    }
  } else if (mod === 'url') {
    if (typeof value.payload.url !== 'string' || !value.payload.url.trim()) {
      return false;
    }
    if (
      value.payload.additional_urls !== undefined &&
      !isStringArray(value.payload.additional_urls)
    ) {
      return false;
    }
  }
  if (typeof value.createdAt !== 'string' || !value.createdAt.trim()) return false;
  return true;
}

export function setPendingSaveDraft(draft: GuestPendingSaveDraft): void {
  const storage = getSessionStorage();
  if (!storage || !isValidPendingSaveDraft(draft)) return;
  try {
    storage.setItem(PENDING_SAVE_KEY, JSON.stringify(draft));
  } catch {
    // Ignore storage quota issues.
  }
}

export function getPendingSaveDraft(caseId?: string): GuestPendingSaveDraft | null {
  const storage = getSessionStorage();
  if (!storage) return null;
  try {
    const raw = storage.getItem(PENDING_SAVE_KEY);
    if (!raw) return null;
    const parsed: unknown = JSON.parse(raw);
    if (!isValidPendingSaveDraft(parsed)) {
      storage.removeItem(PENDING_SAVE_KEY);
      return null;
    }
    if (caseId && parsed.caseId !== caseId) {
      return null;
    }
    return parsed;
  } catch {
    try {
      storage.removeItem(PENDING_SAVE_KEY);
    } catch {
      // Ignore storage cleanup issues.
    }
    return null;
  }
}

export function resolveAuthenticatedClearFallback(
  reports: InvestigationReport[]
): InvestigationReport | null {
  const persisted = reports.filter((item) => Boolean(item.id));
  return persisted.length > 0 ? persisted[0] : null;
}

export function clearPendingSaveDraft(): void {
  const storage = getSessionStorage();
  if (!storage) return;
  try {
    storage.removeItem(PENDING_SAVE_KEY);
  } catch {
    // Ignore storage cleanup issues.
  }
}

export function applyGuestSavePromptToggle(isCurrentlyOpen: boolean): boolean {
  const nextOpen = !isCurrentlyOpen;
  if (!nextOpen) {
    clearPendingSaveDraft();
  }
  return nextOpen;
}

export function dismissGuestSavePrompt(): boolean {
  clearPendingSaveDraft();
  return false;
}

export function finalizeGuestReportArchival(archivedCaseId: string): void {
  clearPendingSaveDraft();
  removeGuestReport(archivedCaseId);
}

export function formatEmailConfirmationNotice(
  pendingSaveWorkflow: boolean
): string {
  return pendingSaveWorkflow
    ? 'Confirm the link in your inbox, then return to this original JobGuard browser tab to sign in and finish saving your pending temporary guest report. For your privacy, pending guest submissions stay in browser session storage and are never placed into verification links or URL parameters.'
    : 'Confirm the link in your inbox, then return to this original JobGuard browser tab to sign in. For your privacy, temporary guest submissions stay in browser session storage and are never placed into verification links or URL parameters.';
}
