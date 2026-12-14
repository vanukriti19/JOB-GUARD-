import {
  dispatchBackendAnalysis,
  dispatchMultipartAnalysis,
  MULTIPART_ANALYSIS_MODULES,
} from './api.ts';
import type { InvestigationReport, InvestigationTypeId } from '@/types/bureau';

export const MAX_WORKSPACE_UPLOAD_BYTES = 10 * 1024 * 1024;

export const ALLOWED_MIME_BY_EXTENSION: Record<string, readonly string[]> = {
  '.pdf': ['application/pdf'],
  '.docx': [
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/zip',
    'application/octet-stream',
  ],
  '.png': ['image/png'],
  '.jpg': ['image/jpeg'],
  '.jpeg': ['image/jpeg'],
  '.webp': ['image/webp'],
  '.eml': ['message/rfc822', 'text/plain', 'application/octet-stream'],
  '.txt': ['text/plain'],
};

export const DESK_ALLOWED_EXTENSIONS: Record<'document' | 'image' | 'offer_letter', readonly string[]> = {
  document: ['.pdf', '.docx', '.txt', '.eml', '.png', '.jpg', '.jpeg', '.webp'],
  image: ['.png', '.jpg', '.jpeg', '.webp'],
  offer_letter: ['.pdf', '.docx', '.txt', '.eml', '.png', '.jpg', '.jpeg', '.webp'],
};

export interface WorkspaceMetadataDesk {
  id: InvestigationTypeId;
  code: string;
  label: string;
  supportsFile: boolean;
  accept?: string;
  allowedExtensions?: readonly string[];
  fileHint?: string;
  placeholder: string;
  sampleText: string;
  sampleUrl?: string;
  sampleSender?: string;
  sampleOrg?: string;
  sampleComp?: string;
  sampleReplyTo?: string;
}

export interface WorkspaceFormState {
  selectedType: InvestigationTypeId;
  subjectTitle: string;
  organizationName: string;
  compensationText: string;
  senderOrDomain: string;
  replyToEmail: string;
  rawHeaders: string;
  targetUrl: string;
  channelPlatform: string;
  textContent: string;
  selectedFile: File | null;
  isAuthenticated: boolean;
  saveReport: boolean;
  retainOriginal: boolean;
  allowVirustotalSubmission: boolean;
}

export interface EffectiveSubmissionConsent {
  saveReport: boolean;
  retainOriginal: boolean;
  allowVirustotalSubmission: boolean;
}

export interface WorkspaceDispatchOutcome {
  report: InvestigationReport;
  requiresReuploadToArchive: boolean;
  guestDraftPayload?: {
    caseId: string;
    module: InvestigationTypeId;
    payload: Record<string, unknown>;
    createdAt: string;
  };
}

export const WORKSPACE_DESK_DEFINITIONS: readonly WorkspaceMetadataDesk[] = [
  {
    id: 'job',
    code: 'MOD-01',
    label: 'Job Listing',
    supportsFile: false,
    placeholder:
      'Paste the full job posting, compensation details, duties, and application instructions...',
    sampleOrg: 'QuickHire Remote Solutions',
    sampleComp: '$4,800/week part-time',
    sampleSender: 'hr.quickhire@gmail.com',
    sampleText:
      'Urgent Remote Data Entry Specialist — $4,800/week part-time! No interview required. Must purchase company-approved software license ($149 refundable after 30 days) via Zelle before training starts. Contact hr.quickhire@gmail.com.',
  },
  {
    id: 'internship',
    code: 'MOD-02',
    label: 'Internship Offer',
    supportsFile: false,
    placeholder: 'Paste the internship description, stipend details, or training fee terms...',
    sampleOrg: 'EduSpark Global Placement',
    sampleComp: 'Unpaid -> Stipend after fee',
    sampleSender: 'internships.desk@yahoo.com',
    sampleText:
      'Guaranteed Fortune-500 Certificate Internship! Pay $65 registration and certificate verification fee today to lock your seat. Limited 5 slots remaining.',
  },
  {
    id: 'email',
    code: 'MOD-03',
    label: 'Email',
    supportsFile: false,
    placeholder: 'Paste the recruitment email body (or inspect raw .eml files in MOD-06)...',
    sampleSender: 'talent-board@globalcorp-careers.info',
    sampleReplyTo: 'globalcorp.hr.desk@gmail.com',
    sampleText:
      'Congratulations, your resume was selected without an interview. Send a copy of your passport scan and remit a $120 courier fee for your onboarding badge within 24 hours.',
  },
  {
    id: 'message',
    code: 'MOD-04',
    label: 'WhatsApp / Telegram / SMS',
    supportsFile: false,
    placeholder:
      'Paste the WhatsApp, Telegram, or SMS transcript (or inspect screenshots in MOD-07)...',
    sampleSender: '+1-555-0194',
    sampleText:
      'Hello dear, I am Sarah from Talent Partner Agency. Earn $250 daily rating hotel listings from home. Reply YES to receive our Telegram mentor code and recharge wallet to unlock VIP task tier.',
  },
  {
    id: 'url',
    code: 'MOD-05',
    label: 'Suspicious URL',
    supportsFile: false,
    placeholder: 'Optional notes on where you received the link (SMS, LinkedIn DM, QR code)...',
    sampleUrl:
      'https://careers-meridianhr-onboarding.example/apply\nhttp://careers-verify.example/onboarding',
    sampleText: 'Received via unsolicited SMS claiming to be an urgent interview portal.',
  },
  {
    id: 'document',
    code: 'MOD-06',
    label: 'Document & EML',
    supportsFile: true,
    accept: '.pdf,.docx,.txt,.eml,.png,.jpg,.jpeg,.webp',
    allowedExtensions: DESK_ALLOWED_EXTENSIONS.document,
    fileHint:
      'Drop PDF, DOCX, TXT, EML, or scan/image (PNG, JPG, WEBP) up to 10 MB — analyzed via secure backend parser & OCR',
    placeholder:
      'Optional context notes about who sent this file or what role it claims (submitted alongside your uploaded file)...',
    sampleText:
      'Received recruitment document from recruiter; please inspect extracted text, embedded links, and sender claims.',
  },
  {
    id: 'image',
    code: 'MOD-07',
    label: 'Screenshot / Image',
    supportsFile: true,
    accept: '.png,.jpg,.jpeg,.webp',
    allowedExtensions: DESK_ALLOWED_EXTENSIONS.image,
    fileHint:
      'Drop PNG, JPG, JPEG, or WEBP screenshot (max 10 MB) for server-side local OCR extraction via /api/analyze/document',
    placeholder:
      'Optional context notes or visible sender handle from the screenshot (submitted alongside your uploaded image)...',
    sampleText:
      'Screenshot shared in chat claiming rapid onboarding rewards after payment or verification link.',
  },
  {
    id: 'offer_letter',
    code: 'MOD-08',
    label: 'Offer / Appointment Letter',
    supportsFile: true,
    accept: '.pdf,.docx,.txt,.eml,.png,.jpg,.jpeg,.webp',
    allowedExtensions: DESK_ALLOWED_EXTENSIONS.offer_letter,
    fileHint:
      'Upload offer/appointment letter (PDF, DOCX, TXT, EML, PNG, JPG, WEBP, max 10 MB) for dedicated offer-letter fraud analysis',
    placeholder:
      'Optional context notes about the interview timeline, fee requests, or how you received this offer...',
    sampleOrg: 'Apex Global Logistics',
    sampleComp: '$115,000/yr remote',
    sampleSender: 'hr.apexlogistics@gmail.com',
    sampleText:
      'Candidate asked to confirm offer within 12 hours and pay refundable laptop security deposit before onboarding.',
  },
];

export function resolveEffectiveSubmissionConsent(options: {
  isAuthenticated: boolean;
  saveReport: boolean;
  retainOriginal: boolean;
  allowVirustotalSubmission: boolean;
}): EffectiveSubmissionConsent {
  if (!options.isAuthenticated) {
    return {
      saveReport: false,
      retainOriginal: false,
      allowVirustotalSubmission: false,
    };
  }
  const effectiveSave = Boolean(options.saveReport);
  // Original file/content retention requires explicit authenticated Save Report opt-in first.
  const effectiveRetain = Boolean(effectiveSave && options.retainOriginal);
  return {
    saveReport: effectiveSave,
    retainOriginal: effectiveRetain,
    allowVirustotalSubmission: Boolean(options.allowVirustotalSubmission),
  };
}

export function parseWorkspaceUrlInputs(rawText: string): { valid: string[]; invalid: string[] } {
  const lines = rawText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  const valid: string[] = [];
  const invalid: string[] = [];
  for (const line of lines) {
    if (/\s/.test(line)) {
      invalid.push(line);
      continue;
    }
    try {
      const parsed = new URL(line);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        invalid.push(line);
        continue;
      }
      valid.push(line);
    } catch {
      invalid.push(line);
    }
  }
  return { valid, invalid };
}

export function validateWorkspaceFile(
  moduleId: InvestigationTypeId,
  file: Pick<File, 'name' | 'size' | 'type'> | null | undefined
): string | null {
  if (!MULTIPART_ANALYSIS_MODULES.has(moduleId)) {
    return `Module "${moduleId}" only accepts text/URL submissions and does not accept file attachments.`;
  }
  if (!file) {
    return 'Please attach a supported file before running this investigation.';
  }

  const allowedExts =
    DESK_ALLOWED_EXTENSIONS[moduleId as keyof typeof DESK_ALLOWED_EXTENSIONS] ??
    DESK_ALLOWED_EXTENSIONS.document;
  const trimmedName = (file.name || '').trim();
  const dotIdx = trimmedName.lastIndexOf('.');
  const ext = dotIdx >= 0 ? trimmedName.slice(dotIdx).toLowerCase() : '';

  if (!ext || !allowedExts.includes(ext)) {
    return `Unsupported file extension "${ext || 'none'}" for this desk. Allowed: ${allowedExts
      .map((item) => item.slice(1).toUpperCase())
      .join(', ')}.`;
  }

  if (!Number.isFinite(file.size) || file.size <= 0 || file.size > MAX_WORKSPACE_UPLOAD_BYTES) {
    return `File "${trimmedName || 'upload'}" must be between 1 byte and 10 MB.`;
  }

  const normalizedMime = (file.type || '').split(';', 1)[0].trim().toLowerCase();
  const allowedMimes = ALLOWED_MIME_BY_EXTENSION[ext];
  if (normalizedMime && allowedMimes && !allowedMimes.includes(normalizedMime)) {
    return `File MIME type "${normalizedMime}" does not match the declared "${ext}" format.`;
  }

  return null;
}

export async function verifyWorkspaceFileSignature(file: File): Promise<string | null> {
  if (typeof file.slice !== 'function') return null;
  const dotIdx = file.name.lastIndexOf('.');
  const ext = dotIdx >= 0 ? file.name.slice(dotIdx).toLowerCase() : '';
  if (!ext) return null;

  let headerBytes: Uint8Array;
  try {
    const buffer = await file.slice(0, 12).arrayBuffer();
    headerBytes = new Uint8Array(buffer);
  } catch {
    return null;
  }

  const startsWithAscii = (expected: string) =>
    headerBytes.length >= expected.length &&
    expected.split('').every((ch, idx) => headerBytes[idx] === ch.charCodeAt(0));

  if (ext === '.pdf' && !startsWithAscii('%PDF-')) {
    return 'File signature check failed: the selected .pdf file does not start with a PDF header.';
  }
  if (ext === '.docx' && !(headerBytes[0] === 0x50 && headerBytes[1] === 0x4b && headerBytes[2] === 0x03 && headerBytes[3] === 0x04)) {
    return 'File signature check failed: the selected .docx file is not a valid ZIP/DOCX container.';
  }
  if (
    ext === '.png' &&
    !(
      headerBytes.length >= 8 &&
      headerBytes[0] === 0x89 &&
      headerBytes[1] === 0x50 &&
      headerBytes[2] === 0x4e &&
      headerBytes[3] === 0x47 &&
      headerBytes[4] === 0x0d &&
      headerBytes[5] === 0x0a &&
      headerBytes[6] === 0x1a &&
      headerBytes[7] === 0x0a
    )
  ) {
    return 'File signature check failed: the selected .png file does not match the PNG header.';
  }
  if (
    (ext === '.jpg' || ext === '.jpeg') &&
    !(headerBytes.length >= 3 && headerBytes[0] === 0xff && headerBytes[1] === 0xd8 && headerBytes[2] === 0xff)
  ) {
    return 'File signature check failed: the selected JPEG image does not match the JPEG header.';
  }
  if (
    ext === '.webp' &&
    !(
      headerBytes.length >= 12 &&
      startsWithAscii('RIFF') &&
      headerBytes[8] === 0x57 &&
      headerBytes[9] === 0x45 &&
      headerBytes[10] === 0x42 &&
      headerBytes[11] === 0x50
    )
  ) {
    return 'File signature check failed: the selected .webp file does not match the WEBP header.';
  }
  if ((ext === '.txt' || ext === '.eml') && headerBytes.includes(0x00)) {
    return `Binary data detected inside "${file.name}". Upload genuine plain-text or EML files only.`;
  }

  return null;
}

export function validateWorkspaceTextOrUrlSubmission(state: WorkspaceFormState): string | null {
  if (state.selectedType === 'url') {
    const { valid, invalid } = parseWorkspaceUrlInputs(state.targetUrl);
    if (valid.length === 0 && invalid.length === 0) {
      return 'Please enter at least one HTTP or HTTPS URL (one per line) to investigate.';
    }
    if (invalid.length > 0) {
      return `Invalid URL format: "${invalid[0]}". Enter full http:// or https:// URLs, one per line.`;
    }
    return null;
  }

  const minChars = state.selectedType === 'message' ? 10 : 15;
  if (state.textContent.trim().length < minChars) {
    return `Please enter at least ${minChars} characters of content to analyze.`;
  }
  return null;
}

export function buildJsonAnalysisPayload(state: WorkspaceFormState): Record<string, unknown> {
  const consent = resolveEffectiveSubmissionConsent({
    isAuthenticated: state.isAuthenticated,
    saveReport: state.saveReport,
    retainOriginal: state.retainOriginal,
    allowVirustotalSubmission: state.allowVirustotalSubmission,
  });

  switch (state.selectedType) {
    case 'job':
      return {
        title: state.subjectTitle.trim() || undefined,
        company_name: state.organizationName.trim() || undefined,
        recruiter_contact: state.senderOrDomain.trim() || undefined,
        salary_text: state.compensationText.trim() || undefined,
        content: state.textContent.trim(),
        retain_original: consent.retainOriginal,
        allow_virustotal_submission: consent.allowVirustotalSubmission,
        save_report: consent.saveReport,
      };
    case 'internship':
      return {
        title: state.subjectTitle.trim() || undefined,
        organization_name: state.organizationName.trim() || undefined,
        recruiter_contact: state.senderOrDomain.trim() || undefined,
        stipend_text: state.compensationText.trim() || undefined,
        content: state.textContent.trim(),
        retain_original: consent.retainOriginal,
        allow_virustotal_submission: consent.allowVirustotalSubmission,
        save_report: consent.saveReport,
      };
    case 'message':
      return {
        title: state.subjectTitle.trim() || undefined,
        platform: state.channelPlatform,
        sender_handle: state.senderOrDomain.trim() || undefined,
        content: state.textContent.trim(),
        retain_original: consent.retainOriginal,
        allow_virustotal_submission: consent.allowVirustotalSubmission,
        save_report: consent.saveReport,
      };
    case 'email':
      return {
        subject: state.subjectTitle.trim() || undefined,
        sender_email: state.senderOrDomain.trim() || undefined,
        reply_to_email: state.replyToEmail.trim() || undefined,
        raw_headers: state.rawHeaders.trim() || undefined,
        content: state.textContent.trim(),
        retain_original: consent.retainOriginal,
        allow_virustotal_submission: consent.allowVirustotalSubmission,
        save_report: consent.saveReport,
      };
    case 'url': {
      const { valid } = parseWorkspaceUrlInputs(state.targetUrl);
      const [primaryUrl, ...additionalUrls] = valid;
      return {
        title: state.subjectTitle.trim() || undefined,
        url: primaryUrl,
        additional_urls: additionalUrls,
        context_notes: state.textContent.trim() || undefined,
        retain_original: consent.retainOriginal,
        allow_virustotal_submission: consent.allowVirustotalSubmission,
        save_report: consent.saveReport,
      };
    }
    default:
      return {};
  }
}

export function buildMultipartAnalysisFormData(state: WorkspaceFormState): FormData {
  if (!MULTIPART_ANALYSIS_MODULES.has(state.selectedType)) {
    throw new Error(`Module "${state.selectedType}" does not support multipart FormData submission.`);
  }
  if (!state.selectedFile) {
    throw new Error('A validated file is required before constructing multipart FormData.');
  }

  const consent = resolveEffectiveSubmissionConsent({
    isAuthenticated: state.isAuthenticated,
    saveReport: state.saveReport,
    retainOriginal: state.retainOriginal,
    allowVirustotalSubmission: state.allowVirustotalSubmission,
  });

  const fd = new FormData();
  fd.append('file', state.selectedFile, state.selectedFile.name);

  if (state.subjectTitle.trim()) {
    fd.append('title', state.subjectTitle.trim());
  }
  if (state.textContent.trim()) {
    fd.append('context_notes', state.textContent.trim());
  }
  if (state.selectedType === 'offer_letter') {
    if (state.organizationName.trim()) {
      fd.append('claimed_company', state.organizationName.trim());
    }
    if (state.senderOrDomain.trim()) {
      fd.append('recruiter_email', state.senderOrDomain.trim());
    }
    if (state.compensationText.trim()) {
      fd.append('offered_compensation', state.compensationText.trim());
    }
  }

  fd.append('retain_original', String(consent.retainOriginal));
  fd.append('allow_virustotal_submission', String(consent.allowVirustotalSubmission));
  fd.append('save_report', String(consent.saveReport));
  return fd;
}

// Uploaded files kept in page memory only (never browser storage), so an unsaved
// report can be archived later. A page reload clears them.
const unsavedUploads = new Map<string, { module: InvestigationTypeId; formData: FormData }>();

export function hasUnsavedUpload(caseId: string): boolean {
  return unsavedUploads.has(caseId);
}

export async function archiveUnsavedUpload(
  caseId: string,
  accessToken: string
): Promise<InvestigationReport> {
  const upload = unsavedUploads.get(caseId);
  if (!upload) {
    throw new Error('The uploaded file is no longer in memory. Please upload it again.');
  }
  upload.formData.set('save_report', 'true');
  const report = await dispatchMultipartAnalysis(upload.module, upload.formData, accessToken);
  if (!report.persisted) {
    throw new Error('The server did not save this report. Please sign in again and retry.');
  }
  unsavedUploads.delete(caseId);
  return report;
}

export async function executeWorkspaceSubmission(
  state: WorkspaceFormState,
  accessToken: string | null | undefined
): Promise<WorkspaceDispatchOutcome> {
  const token =
    typeof accessToken === 'string' && accessToken.trim().length > 0
      ? accessToken.trim()
      : null;

  if (MULTIPART_ANALYSIS_MODULES.has(state.selectedType)) {
    const fileErr = validateWorkspaceFile(state.selectedType, state.selectedFile);
    if (fileErr) {
      throw new Error(fileErr);
    }
    if (state.selectedFile) {
      const sigErr = await verifyWorkspaceFileSignature(state.selectedFile);
      if (sigErr) {
        throw new Error(sigErr);
      }
    }

    const formData = buildMultipartAnalysisFormData(state);
    const report = await dispatchMultipartAnalysis(state.selectedType, formData, token);
    if (!report.persisted) {
      unsavedUploads.clear();
      unsavedUploads.set(report.case_id, { module: state.selectedType, formData });
    }
    return {
      report,
      requiresReuploadToArchive: !report.persisted,
    };
  }

  const textErr = validateWorkspaceTextOrUrlSubmission(state);
  if (textErr) {
    throw new Error(textErr);
  }

  const payload = buildJsonAnalysisPayload(state);
  const report = await dispatchBackendAnalysis(state.selectedType, payload, token);

  if (!token || !report.persisted) {
    return {
      report,
      requiresReuploadToArchive: false,
      guestDraftPayload: {
        caseId: report.case_id,
        module: state.selectedType,
        payload,
        createdAt: new Date().toISOString(),
      },
    };
  }

  return {
    report,
    requiresReuploadToArchive: false,
  };
}
