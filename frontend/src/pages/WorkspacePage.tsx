import { useCallback, useEffect, useState, type DragEvent, type FormEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  Briefcase,
  Eraser,
  ExternalLink,
  FileSearch,
  FileText,
  FileUp,
  GraduationCap,
  Link2,
  Loader2,
  Lock,
  Mail,
  MessageSquareWarning,
  ScanEye,
  ScrollText,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { BureauShell } from '@/components/layout/BureauShell';
import { ArchivalFolder } from '@/components/bureau/ArchivalFolder';
import { BureauAlert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { useAuth } from '@/contexts/AuthContext';
import { ACTIVE_ANALYSIS_MODULES, MULTIPART_ANALYSIS_MODULES } from '@/lib/api';
import {
  deletePrivateFile,
  getPrivateFileSignedUrl,
  listUserUploadedFiles,
} from '@/lib/bureauService';
import { saveGuestReport } from '@/lib/guestReports';
import {
  executeWorkspaceSubmission,
  parseWorkspaceUrlInputs,
  resolveEffectiveSubmissionConsent,
  validateWorkspaceFile,
  verifyWorkspaceFileSignature,
  WORKSPACE_DESK_DEFINITIONS,
  type WorkspaceFormState,
  type WorkspaceMetadataDesk,
} from '@/lib/workspaceIntake';
import { cn } from '@/lib/utils';
import type { InvestigationTypeId, UploadedFileRecord } from '@/types/bureau';

interface WorkspaceDeskUI extends WorkspaceMetadataDesk {
  icon: typeof Briefcase;
}

const DESK_ICON_BY_ID: Record<InvestigationTypeId, typeof Briefcase> = {
  job: Briefcase,
  internship: GraduationCap,
  email: Mail,
  message: MessageSquareWarning,
  url: Link2,
  document: FileText,
  image: ScanEye,
  offer_letter: ScrollText,
};

const WORKSPACE_DESKS: WorkspaceDeskUI[] = WORKSPACE_DESK_DEFINITIONS.map((desk) => ({
  ...desk,
  icon: DESK_ICON_BY_ID[desk.id],
}));

export function WorkspacePage() {
  const { user, session, profile } = useAuth();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialType = (searchParams.get('type') as InvestigationTypeId) || 'job';
  const validInitial = WORKSPACE_DESKS.some((d) => d.id === initialType) ? initialType : 'job';

  const [selectedType, setSelectedType] = useState<InvestigationTypeId>(validInitial);
  const [subjectTitle, setSubjectTitle] = useState('');
  const [organizationName, setOrganizationName] = useState('');
  const [compensationText, setCompensationText] = useState('');
  const [senderOrDomain, setSenderOrDomain] = useState('');
  const [replyToEmail, setReplyToEmail] = useState('');
  const [rawHeaders, setRawHeaders] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [channelPlatform, setChannelPlatform] = useState('WhatsApp');
  const [textContent, setTextContent] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [saveReport, setSaveReport] = useState(false);
  const [retainOriginal, setRetainOriginal] = useState(false);
  const [allowVirustotalSubmission, setAllowVirustotalSubmission] = useState(false);
  const [dragActive, setDragActive] = useState(false);

  const [vaultFiles, setVaultFiles] = useState<UploadedFileRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [fileNotice, setFileNotice] = useState<string | null>(null);
  const [vaultNotice, setVaultNotice] = useState<string | null>(null);

  const activeDesk = WORKSPACE_DESKS.find((d) => d.id === selectedType) ?? WORKSPACE_DESKS[0];
  const isMultipartDesk = MULTIPART_ANALYSIS_MODULES.has(selectedType);
  const isAuthenticated = Boolean(user && session?.access_token);
  const effectiveConsent = resolveEffectiveSubmissionConsent({
    isAuthenticated,
    saveReport,
    retainOriginal,
    allowVirustotalSubmission,
  });

  const loadVaultFiles = useCallback(async () => {
    if (!user) {
      setVaultFiles([]);
      return;
    }
    try {
      const files = await listUserUploadedFiles(user.id);
      setVaultFiles(files);
    } catch {
      // Quiet if storage table is unavailable
    }
  }, [user]);

  useEffect(() => {
    loadVaultFiles();
  }, [loadVaultFiles]);

  useEffect(() => {
    if (!user) {
      setSaveReport(false);
      setRetainOriginal(false);
      setAllowVirustotalSubmission(false);
    }
  }, [user]);

  useEffect(() => {
    const paramType = searchParams.get('type') as InvestigationTypeId | null;
    if (paramType && WORKSPACE_DESKS.some((d) => d.id === paramType)) {
      setSelectedType(paramType);
    }
  }, [searchParams]);

  function handleSelectDesk(id: InvestigationTypeId) {
    setSelectedType(id);
    setSearchParams({ type: id });
    setSelectedFile(null);
    setErrorMsg(null);
    setFileNotice(null);
  }

  async function validateAndAttachFile(file: File) {
    setErrorMsg(null);
    setFileNotice(null);
    const basicError = validateWorkspaceFile(selectedType, file);
    if (basicError) {
      setSelectedFile(null);
      setErrorMsg(basicError);
      return;
    }
    const signatureError = await verifyWorkspaceFileSignature(file);
    if (signatureError) {
      setSelectedFile(null);
      setErrorMsg(signatureError);
      return;
    }
    setSelectedFile(file);
    setFileNotice(
      `Ready for backend analysis: "${file.name}" (${(file.size / 1024).toFixed(1)} KB${file.type ? `, ${file.type}` : ''}).`
    );
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void validateAndAttachFile(file);
    }
  }

  function handleSaveReportToggle(checked: boolean) {
    setSaveReport(checked);
    if (!checked) {
      setRetainOriginal(false);
    }
  }

  async function handleOpenSignedUrl(storagePath: string) {
    setErrorMsg(null);
    try {
      const url = await getPrivateFileSignedUrl(storagePath);
      window.open(url, '_blank', 'noopener,noreferrer');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to generate signed URL.');
    }
  }

  async function handleDeleteVaultFile(file: UploadedFileRecord) {
    if (!user) return;
    setErrorMsg(null);
    try {
      await deletePrivateFile(user.id, file.id, file.storage_path);
      setVaultFiles((prev) => prev.filter((f) => f.id !== file.id));
      setVaultNotice(`Deleted "${file.original_filename}" from private storage.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to delete file.');
    }
  }

  function loadSampleInput() {
    setErrorMsg(null);
    setFileNotice(null);
    setSubjectTitle(`Sample ${activeDesk.label} Test`);
    setOrganizationName(activeDesk.sampleOrg || '');
    setCompensationText(activeDesk.sampleComp || '');
    setSenderOrDomain(activeDesk.sampleSender || '');
    setReplyToEmail(activeDesk.sampleReplyTo || '');
    setTargetUrl(activeDesk.sampleUrl || '');
    setRawHeaders(
      selectedType === 'email'
        ? `From: <${activeDesk.sampleSender || 'sender@example.com'}>\nReply-To: <${activeDesk.sampleReplyTo || 'hr@gmail.com'}>\nAuthentication-Results: spf=fail`
        : ''
    );
    setTextContent(activeDesk.sampleText);
    if (isMultipartDesk && !selectedFile) {
      setFileNotice(
        'Sample context notes loaded. Attach a local file above to run this file-based investigation.'
      );
    }
  }

  function clearDesk() {
    setSubjectTitle('');
    setOrganizationName('');
    setCompensationText('');
    setSenderOrDomain('');
    setReplyToEmail('');
    setRawHeaders('');
    setTargetUrl('');
    setTextContent('');
    setSaveReport(false);
    setRetainOriginal(false);
    setAllowVirustotalSubmission(false);
    setSelectedFile(null);
    setErrorMsg(null);
    setFileNotice(null);
    setVaultNotice(null);
  }

  async function handleAnalyze(e: FormEvent) {
    e.preventDefault();
    setErrorMsg(null);

    const formState: WorkspaceFormState = {
      selectedType,
      subjectTitle,
      organizationName,
      compensationText,
      senderOrDomain,
      replyToEmail,
      rawHeaders,
      targetUrl,
      channelPlatform,
      textContent,
      selectedFile,
      isAuthenticated,
      saveReport: effectiveConsent.saveReport,
      retainOriginal: effectiveConsent.retainOriginal,
      allowVirustotalSubmission: effectiveConsent.allowVirustotalSubmission,
    };

    setLoading(true);
    try {
      const outcome = await executeWorkspaceSubmission(
        formState,
        session?.access_token ?? null
      );
      const { report, guestDraftPayload } = outcome;

      if (report.uploaded_files && report.uploaded_files.length > 0) {
        void loadVaultFiles();
      }

      if (!session?.access_token || !report.persisted) {
        saveGuestReport(report);
        navigate(`/results/${report.case_id}`, {
          state: {
            report,
            ...(guestDraftPayload ? { guestDraftPayload } : {}),
          },
        });
      } else {
        navigate(`/results/${report.case_id}`, { state: { report } });
      }
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Failed to run analysis against FastAPI backend.'
      );
    } finally {
      setLoading(false);
    }
  }

  const maxTextChars =
    selectedType === 'message' || selectedType === 'url' || isMultipartDesk ? 15000 : 25000;

  const badgeLabel =
    selectedType === 'url'
      ? 'URL + External Intel Active'
      : selectedType === 'document'
        ? 'Document Parser & OCR Active'
        : selectedType === 'image'
          ? 'Local Image OCR (/document) Active'
          : selectedType === 'offer_letter'
            ? 'Offer-Letter Engine Active'
            : 'Hybrid Rule + AI Active';

  const submitLabel = loading
    ? selectedType === 'image' || selectedType === 'document'
      ? 'Extracting & Running OCR...'
      : selectedType === 'offer_letter'
        ? 'Inspecting Offer Letter...'
        : 'Analyzing...'
    : 'Run Investigation';

  return (
    <BureauShell
      title="Detection Workspace"
      subtitle={
        user
          ? 'Investigate job listings, internships, messages, emails, suspicious URLs, documents, screenshots (OCR), and offer letters with explicit archive controls.'
          : 'Investigate suspect listings, messages, emails, URLs, documents, screenshots (OCR), and offer letters immediately without signing in—guest runs never persist.'
      }
      sectionCode="WORKSPACE // 8 DETECTION DESKS"
      actions={
        <Link to="/demo-dossier">
          <Button variant="outline" size="sm">
            Inspect Demo Dossier
          </Button>
        </Link>
      }
    >
      <div className="space-y-6">
        {!user && (
          <BureauAlert tone="info" title="Guest Access Active — No Registration Required">
            <span>
              You can run full investigations across all eight modules now without an account. Guest
              reports remain <strong>temporary</strong> in your browser session (never written to
              the database or Supabase Storage, and no file bytes are stored in sessionStorage) and
              can be downloaded locally as JSON. Original retention and VirusTotal new-URL
              submissions stay disabled for guests.{' '}
            </span>
            <Link
              to="/login"
              state={{ from: '/workspace' }}
              className="font-semibold text-olive underline"
            >
              Sign in
            </Link>{' '}
            or{' '}
            <Link
              to="/register"
              state={{ from: '/workspace' }}
              className="font-semibold text-olive underline"
            >
              create an optional account
            </Link>{' '}
            to save permanent archives.
          </BureauAlert>
        )}

        {/* 8-Module Selector Grid */}
        <section aria-label="Investigation type selector">
          <span className="typewriter-label block pb-2">
            Step 1 — Select Investigation Desk
          </span>
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            {WORKSPACE_DESKS.map((desk) => {
              const Icon = desk.icon;
              const isSelected = desk.id === selectedType;
              const active = ACTIVE_ANALYSIS_MODULES.has(desk.id);
              return (
                <button
                  key={desk.id}
                  type="button"
                  onClick={() => handleSelectDesk(desk.id)}
                  className={cn(
                    'flex flex-col items-start gap-1.5 rounded-dossier border p-3 text-left transition-colors',
                    isSelected
                      ? 'border-olive bg-olive text-parchment shadow-sm'
                      : 'border-rule-strong bg-parchment-ivory text-ink hover:bg-parchment-deep'
                  )}
                >
                  <div className="flex w-full items-center justify-between">
                    <span
                      className={cn(
                        'font-mono text-[10px] uppercase tracking-wider',
                        isSelected ? 'text-brass-light' : 'text-brass-dark'
                      )}
                    >
                      {desk.code} {active ? '• LIVE' : '• STANDBY'}
                    </span>
                    <Icon className="h-4 w-4" />
                  </div>
                  <span className="font-serif text-sm font-bold leading-snug">{desk.label}</span>
                </button>
              );
            })}
          </div>
        </section>

        {/* Submission Folder */}
        <ArchivalFolder
          caseId={activeDesk.code}
          classification={`DESK // ${activeDesk.label.toUpperCase()}`}
          title={`${activeDesk.label} Investigation Intake`}
          subtitle="All submitted text, URLs, and extracted file contents are treated strictly as untrusted data—never executed or treated as AI instructions."
          headerRight={<Badge variant="forest">{badgeLabel}</Badge>}
        >
          <form onSubmit={handleAnalyze} className="space-y-5">
            {errorMsg && (
              <BureauAlert tone="danger" title="Analysis / Intake Error">
                {errorMsg}
              </BureauAlert>
            )}

            {fileNotice && (
              <BureauAlert tone="info" title="File Attachment Validated">
                {fileNotice}
              </BureauAlert>
            )}

            {vaultNotice && (
              <BureauAlert tone="success" title="Private Storage Vault">
                {vaultNotice}
              </BureauAlert>
            )}

            {selectedType === 'image' && (
              <BureauAlert tone="info" title="Server-Side OCR Extraction Notice">
                Uploaded PNG, JPG, JPEG, and WEBP images undergo local backend OCR extraction via{' '}
                <code>/api/analyze/document</code> (browser-side OCR is never used and raw image
                bytes are never stored in sessionStorage). Resulting dossiers preserve the backend
                module identifier (<code>document</code>) along with OCR extraction telemetry.
              </BureauAlert>
            )}

            {(selectedType === 'internship' ||
              selectedType === 'email' ||
              selectedType === 'message') && (
              <p className="rounded-dossier border border-rule bg-parchment/60 px-3.5 py-2 font-sans text-xs text-ink-secondary">
                {selectedType === 'email'
                  ? 'Text-based email analysis desk. To upload a raw .eml or PDF/DOCX file for extraction, switch to MOD-06 Document & EML.'
                  : selectedType === 'message'
                    ? 'Text transcript analysis desk. To run OCR on a WhatsApp, Telegram, or SMS screenshot, switch to MOD-07 Screenshot / Image.'
                    : 'Text-based internship analysis desk. To analyze an internship brochure PDF/DOCX or scanned image, switch to MOD-06 Document & EML.'}
              </p>
            )}

            {/* Drag and Drop File Upload Area for Multipart Desks (Guests + Signed-In Users) */}
            {activeDesk.supportsFile && (
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2 pb-1.5">
                  <span className="typewriter-label">
                    {selectedType === 'image'
                      ? 'Screenshot / Image Upload (PNG, JPG, JPEG, WEBP) *'
                      : selectedType === 'offer_letter'
                        ? 'Offer / Appointment Letter File (PDF, DOCX, TXT, EML, PNG, JPG, JPEG, WEBP) *'
                        : 'Recruitment Document or Scan Upload (PDF, DOCX, TXT, EML, PNG, JPG, JPEG, WEBP) *'}
                  </span>
                  <span className="font-mono text-[11px] text-ink-muted">
                    Max 10 MB • Backend-validated
                  </span>
                </div>
                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragActive(true);
                  }}
                  onDragLeave={() => setDragActive(false)}
                  onDrop={handleDrop}
                  className={cn(
                    'flex flex-col items-center justify-center rounded-dossier border-2 border-dashed px-4 py-6 text-center transition-colors',
                    dragActive
                      ? 'border-olive bg-forest-tint/50'
                      : 'border-rule-strong bg-parchment/70 hover:bg-parchment-deep/50'
                  )}
                >
                  <FileUp className="h-7 w-7 text-olive" />
                  <p className="mt-2 font-sans text-sm font-medium text-ink">
                    Drag and drop a file here, or choose from disk
                  </p>
                  <p className="mt-0.5 max-w-xl font-mono text-[11px] text-ink-muted">
                    {activeDesk.fileHint}
                  </p>
                  <label className="mt-3 cursor-pointer">
                    <span className="inline-flex items-center rounded-dossier border border-rule-strong bg-parchment-ivory px-3 py-1.5 font-sans text-xs font-semibold text-ink hover:bg-parchment-deep">
                      Choose File
                    </span>
                    <input
                      key={selectedType}
                      id="ws-file-input"
                      type="file"
                      accept={activeDesk.accept}
                      className="sr-only"
                      disabled={loading}
                      onChange={(e) => {
                        const file = e.target.files?.[0];
                        e.currentTarget.value = '';
                        if (file) {
                          void validateAndAttachFile(file);
                        }
                      }}
                    />
                  </label>

                  {selectedFile && (
                    <div className="mt-4 flex flex-wrap items-center justify-center gap-3 rounded-dossier border border-forest bg-forest-tint px-3 py-2 font-mono text-xs text-forest">
                      <span>
                        {selectedFile.name} • {(selectedFile.size / 1024).toFixed(1)} KB
                        {selectedFile.type ? ` • ${selectedFile.type}` : ''}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedFile(null);
                          setFileNotice(null);
                        }}
                        className="inline-flex items-center gap-1 text-burgundy hover:underline"
                        aria-label="Remove attached file"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>Remove</span>
                      </button>
                    </div>
                  )}
                </div>
                {!user && (
                  <p className="mt-2 flex items-start gap-1.5 font-sans text-xs text-ink-secondary">
                    <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-ink-muted" />
                    <span>
                      Guest uploads are processed in memory by the FastAPI backend without storing
                      files in Supabase or browser storage. You can view and download your JSON
                      dossier immediately; to archive a binary file analysis permanently later, sign
                      in and re-upload the original file.
                    </span>
                  </p>
                )}
              </div>
            )}

            {/* Context-specific metadata inputs */}
            <div className="grid gap-4 sm:grid-cols-2">
              <div className={isMultipartDesk ? 'sm:col-span-2' : undefined}>
                <label className="typewriter-label block pb-1.5" htmlFor="ws-title">
                  {selectedType === 'email'
                    ? 'Email Subject (Optional)'
                    : 'Case Label / Role Title (Optional)'}
                </label>
                <Input
                  id="ws-title"
                  maxLength={selectedType === 'email' ? 240 : 200}
                  placeholder={
                    selectedType === 'email'
                      ? 'e.g., Immediate Executive Assistant Offer'
                      : selectedType === 'offer_letter'
                        ? 'e.g., Senior Analyst Appointment Letter'
                        : 'e.g., Remote Data Analyst'
                  }
                  value={subjectTitle}
                  onChange={(e) => setSubjectTitle(e.target.value)}
                />
              </div>

              {selectedType === 'url' ? (
                <div className="sm:col-span-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-1.5">
                    <label className="typewriter-label" htmlFor="ws-url">
                      Suspicious URL(s) — One Per Line *
                    </label>
                    <span className="font-mono text-[11px] text-ink-muted">
                      {parseWorkspaceUrlInputs(targetUrl).valid.length} URL(s) queued • SSRF-shielded
                    </span>
                  </div>
                  <Textarea
                    id="ws-url"
                    rows={4}
                    placeholder={
                      'https://example-careers.tld/apply\nhttps://bit.ly/job-onboarding-portal'
                    }
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    className="font-mono text-xs"
                  />
                  <p className="mt-1.5 font-sans text-xs text-ink-muted">
                    Enter one or more full HTTP/HTTPS URLs, one per line. All URLs undergo local
                    structural inspection and bounded SSRF-safe header/title retrieval without
                    arbitrary count limits.
                  </p>
                </div>
              ) : selectedType === 'message' ? (
                <div>
                  <label className="typewriter-label block pb-1.5" htmlFor="ws-platform">
                    Messaging Channel
                  </label>
                  <Select
                    id="ws-platform"
                    value={channelPlatform}
                    onChange={(e) => setChannelPlatform(e.target.value)}
                  >
                    <option value="WhatsApp">WhatsApp</option>
                    <option value="Telegram">Telegram</option>
                    <option value="SMS">SMS / Text Message</option>
                    <option value="LinkedIn DM">LinkedIn / Social DM</option>
                  </Select>
                </div>
              ) : selectedType === 'document' || selectedType === 'image' ? null : (
                <div>
                  <label className="typewriter-label block pb-1.5" htmlFor="ws-sender">
                    {selectedType === 'email'
                      ? 'Sender Email Address (Optional)'
                      : selectedType === 'offer_letter'
                        ? 'Recruiter Email Address (Optional)'
                        : 'Recruiter Email / Contact (Optional)'}
                  </label>
                  <Input
                    id="ws-sender"
                    maxLength={200}
                    placeholder="e.g., hr@company.com or +1-555-0199"
                    value={senderOrDomain}
                    onChange={(e) => setSenderOrDomain(e.target.value)}
                  />
                </div>
              )}
            </div>

            {(selectedType === 'job' ||
              selectedType === 'internship' ||
              selectedType === 'offer_letter') && (
              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label className="typewriter-label block pb-1.5" htmlFor="ws-org">
                    {selectedType === 'internship'
                      ? 'Claimed Organization (Optional)'
                      : 'Claimed Company Name (Optional)'}
                  </label>
                  <Input
                    id="ws-org"
                    maxLength={160}
                    placeholder="e.g., Apex Global Logistics"
                    value={organizationName}
                    onChange={(e) => setOrganizationName(e.target.value)}
                  />
                </div>
                <div>
                  <label className="typewriter-label block pb-1.5" htmlFor="ws-comp">
                    {selectedType === 'job'
                      ? 'Advertised Salary / Pay (Optional)'
                      : selectedType === 'offer_letter'
                        ? 'Offered Compensation (Optional)'
                        : 'Advertised Stipend / Fee (Optional)'}
                  </label>
                  <Input
                    id="ws-comp"
                    maxLength={120}
                    placeholder="e.g., $4,800/week or $115,000/yr"
                    value={compensationText}
                    onChange={(e) => setCompensationText(e.target.value)}
                  />
                </div>
              </div>
            )}

            {selectedType === 'email' && (
              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label className="typewriter-label block pb-1.5" htmlFor="ws-replyto">
                    Reply-To Address (Optional)
                  </label>
                  <Input
                    id="ws-replyto"
                    maxLength={200}
                    placeholder="e.g., hr.desk@gmail.com"
                    value={replyToEmail}
                    onChange={(e) => setReplyToEmail(e.target.value)}
                  />
                </div>
                <div>
                  <label className="typewriter-label block pb-1.5" htmlFor="ws-headers">
                    Raw Email Headers (Optional)
                  </label>
                  <Input
                    id="ws-headers"
                    maxLength={10000}
                    placeholder="Paste Reply-To / Authentication-Results lines..."
                    value={rawHeaders}
                    onChange={(e) => setRawHeaders(e.target.value)}
                  />
                </div>
              </div>
            )}

            {selectedType === 'message' && (
              <div>
                <label className="typewriter-label block pb-1.5" htmlFor="ws-handle">
                  Sender Phone / Username (Optional)
                </label>
                <Input
                  id="ws-handle"
                  maxLength={160}
                  placeholder="e.g., +1-555-0194 or @talent_mentor"
                  value={senderOrDomain}
                  onChange={(e) => setSenderOrDomain(e.target.value)}
                />
              </div>
            )}

            {/* Text / Context Notes Submission */}
            <div>
              <div className="flex items-center justify-between pb-1.5">
                <label className="typewriter-label" htmlFor="ws-content">
                  {selectedType === 'url' || isMultipartDesk
                    ? 'Context Notes (Optional)'
                    : 'Submitted Content / Evidence Excerpt'}
                </label>
                <span className="font-mono text-[11px] text-ink-muted">
                  {textContent.length} / {maxTextChars.toLocaleString()} chars
                </span>
              </div>
              <Textarea
                id="ws-content"
                rows={isMultipartDesk ? 4 : 7}
                maxLength={maxTextChars}
                placeholder={activeDesk.placeholder}
                value={textContent}
                onChange={(e) => setTextContent(e.target.value)}
              />
            </div>

            {/* External Intelligence Consent (VirusTotal) */}
            {(selectedType === 'url' || isMultipartDesk) && (
              <div className="rounded-dossier border border-rule bg-parchment/60 px-3.5 py-2.5">
                <label
                  className={cn(
                    'flex items-start gap-2 font-sans text-xs',
                    user
                      ? 'cursor-pointer text-ink-secondary'
                      : 'cursor-not-allowed text-ink-muted'
                  )}
                >
                  <input
                    id="ws-vt-consent"
                    type="checkbox"
                    checked={user ? allowVirustotalSubmission : false}
                    disabled={!user}
                    onChange={(e) => setAllowVirustotalSubmission(e.target.checked)}
                    className="mt-0.5 accent-olive"
                  />
                  <span>
                    {user
                      ? 'Allow VirusTotal submission for previously unindexed URLs (off by default; passive VirusTotal lookups still run without uploading new URLs)'
                      : 'VirusTotal new-URL submission is disabled in guest mode (passive lookups still run when configured, with query parameters stripped)'}
                  </span>
                </label>
              </div>
            )}

            {/* Explicit Saving, Retention Policy & Action Bar */}
            <div className="space-y-3 border-t border-rule pt-4">
              <div className="space-y-2 rounded-dossier border border-rule bg-parchment/60 px-3.5 py-3">
                <label
                  className={cn(
                    'flex items-start gap-2 font-sans text-xs',
                    user
                      ? 'cursor-pointer text-ink-secondary'
                      : 'cursor-not-allowed text-ink-muted'
                  )}
                >
                  <input
                    id="ws-save-report"
                    type="checkbox"
                    checked={user ? saveReport : false}
                    disabled={!user}
                    onChange={(e) => handleSaveReportToggle(e.target.checked)}
                    className="mt-0.5 accent-olive"
                  />
                  <span>
                    {user
                      ? 'Save Report: persist this investigation to My Case Archives & Saved Reports upon completion (off by default)'
                      : 'Save Report is disabled in guest mode (results remain temporary in browser session only)'}
                  </span>
                </label>

                <label
                  className={cn(
                    'flex items-start gap-2 font-sans text-xs',
                    user && saveReport
                      ? 'cursor-pointer text-ink-secondary'
                      : 'cursor-not-allowed text-ink-muted'
                  )}
                >
                  <input
                    id="ws-retain-original"
                    type="checkbox"
                    checked={user && saveReport ? retainOriginal : false}
                    disabled={!user || !saveReport}
                    onChange={(e) => setRetainOriginal(e.target.checked)}
                    className="mt-0.5 accent-olive"
                  />
                  <span>
                    {user
                      ? isMultipartDesk
                        ? `Retain Original: also store uploaded file & excerpt in encrypted private storage (requires Save Report; off by default${profile?.retain_original_content ? ' — explicit opt-in still required per upload' : ''})`
                        : 'Retain Original: store original submitted text excerpt in my private archive (requires Save Report; off by default)'
                      : 'Original file/content retention is unavailable in guest mode'}
                  </span>
                </label>
              </div>

              <div className="flex flex-wrap items-center justify-end gap-2">
                <Button type="button" variant="outline" size="sm" onClick={loadSampleInput}>
                  <Sparkles className="h-3.5 w-3.5" />
                  Load Test Sample
                </Button>
                <Button type="button" variant="ghost" size="sm" onClick={clearDesk}>
                  <Eraser className="h-3.5 w-3.5" />
                  Clear Desk
                </Button>
                <Button type="submit" variant="primary" disabled={loading}>
                  {loading ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <FileSearch className="h-4 w-4" />
                  )}
                  {submitLabel}
                </Button>
              </div>
            </div>
          </form>
        </ArchivalFolder>

        {/* Private Uploaded Files Vault List (Read/Download/Delete Previously Saved Retained Files) */}
        {vaultFiles.length > 0 && (
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle>My Private Evidence Uploads</CardTitle>
                <Badge variant="forest">Signed URL Access Only</Badge>
              </div>
            </CardHeader>
            <CardContent className="space-y-2.5">
              {vaultFiles.map((file) => (
                <div
                  key={file.id ?? file.storage_path}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-dossier border border-rule bg-parchment/70 px-3.5 py-2.5"
                >
                  <div>
                    <p className="font-mono text-xs font-semibold text-ink">
                      {file.original_filename}
                    </p>
                    <p className="font-mono text-[11px] text-ink-muted">
                      {file.mime_type} • {(file.size_bytes / 1024).toFixed(1)} KB • SHA256:{' '}
                      {file.sha256_hash.slice(0, 10)}...
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => handleOpenSignedUrl(file.storage_path)}
                    >
                      <ExternalLink className="h-3.5 w-3.5" />
                      Signed URL
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      onClick={() => handleDeleteVaultFile(file)}
                      className="text-burgundy hover:bg-burgundy-tint"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              ))}
            </CardContent>
          </Card>
        )}
      </div>
    </BureauShell>
  );
}
