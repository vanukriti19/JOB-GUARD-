import { useEffect, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import {
  AlertCircle,
  Bookmark,
  CheckCircle2,
  Clock,
  Cpu,
  Download,
  ExternalLink,
  FileSearch,
  FileText,
  Flag,
  Globe,
  HelpCircle,
  Loader2,
  LogIn,
  MessageSquarePlus,
  ScanEye,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserPlus,
} from 'lucide-react';
import { BureauShell } from '@/components/layout/BureauShell';
import { ArchivalFolder } from '@/components/bureau/ArchivalFolder';
import { BureauStamp } from '@/components/bureau/BureauStamp';
import { EvidenceCard } from '@/components/bureau/EvidenceCard';
import { BureauAlert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Select } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { useAuth } from '@/contexts/AuthContext';
import { dispatchBackendAnalysis } from '@/lib/api';
import {
  fetchUserAnalyses,
  fetchUserAnalysisDetail,
  getPrivateFileSignedUrl,
  submitUserFeedback,
  toggleSavedAnalysis,
} from '@/lib/bureauService';
import {
  applyGuestSavePromptToggle,
  BINARY_UPLOAD_MODULES,
  clearGuestReports,
  dismissGuestSavePrompt,
  finalizeGuestReportArchival,
  getGuestReport,
  getPendingSaveDraft,
  isValidInvestigationReport,
  readGuestReports,
  resolveAuthenticatedClearFallback,
  saveGuestReport,
  setPendingSaveDraft,
  type GuestPendingSaveDraft,
} from '@/lib/guestReports';
import { archiveUnsavedUpload, hasUnsavedUpload } from '@/lib/workspaceIntake';
import {
  buildUrlCoverageSummary,
  canDownloadUploadedFile,
  classifyEvidenceKind,
  extractDocumentAndOcrPresentation,
  formatModuleDisplayLabel,
  formatProviderReason,
  getScoreBarClass,
  sanitizeDisplayText,
} from '@/lib/resultsPresentation';
import { cn } from '@/lib/utils';
import type { InvestigationReport, VerificationState } from '@/types/bureau';

const VERIFICATION_LABEL: Record<
  VerificationState,
  { label: string; variant: 'forest' | 'burgundy' | 'brass' | 'neutral' }
> = {
  verified_safe: { label: 'Verified Safe', variant: 'forest' },
  verified_malicious: { label: 'Flagged Malicious', variant: 'burgundy' },
  unavailable: { label: 'Unavailable', variant: 'brass' },
  not_applicable: { label: 'Not Applicable', variant: 'neutral' },
};

export function ResultsPage() {
  const { caseId } = useParams<{ caseId: string }>();
  const location = useLocation();
  const navigate = useNavigate();
  const { user, session, loading: authLoading } = useAuth();

  const routeState =
    (location.state as {
      report?: InvestigationReport;
      guestDraftPayload?: GuestPendingSaveDraft;
    } | null) ?? null;

  const rawPassedReport = routeState?.report ?? null;
  const passedReport = isValidInvestigationReport(rawPassedReport) ? rawPassedReport : null;
  const passedDraft = routeState?.guestDraftPayload ?? null;

  const [initialGuestRead] = useState(() => readGuestReports());
  const initialReport =
    passedReport && (!caseId || passedReport.case_id === caseId)
      ? passedReport
      : getGuestReport(caseId);

  const [allReports, setAllReports] = useState<InvestigationReport[]>(() =>
    initialGuestRead.reports
  );
  const [report, setReport] = useState<InvestigationReport | null>(initialReport);
  const [loading, setLoading] = useState(!initialReport);
  const [corruptedNotice, setCorruptedNotice] = useState<string | null>(
    initialGuestRead.corrupted
      ? 'Corrupted temporary session data was safely discarded.'
      : null
  );
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);
  const [savePromptOpen, setSavePromptOpen] = useState(false);
  const [savingToArchive, setSavingToArchive] = useState(false);

  const [feedbackText, setFeedbackText] = useState('');
  const [feedbackType, setFeedbackType] = useState<'accuracy_note' | 'false_positive' | 'confirmed_scam'>(
    'accuracy_note'
  );
  const [feedbackNotice, setFeedbackNotice] = useState<string | null>(null);
  const [submittingFeedback, setSubmittingFeedback] = useState(false);

  const activeDraft =
    passedDraft && (!report || passedDraft.caseId === report.case_id)
      ? passedDraft
      : getPendingSaveDraft(report?.case_id ?? caseId);

  useEffect(() => {
    if (authLoading) return;
    let active = true;

    if (!user) {
      const guestRead = readGuestReports();
      setAllReports(guestRead.reports);
      if (guestRead.corrupted) {
        setCorruptedNotice('Corrupted temporary session data was safely discarded.');
      }
      const localMatch =
        passedReport && (!caseId || passedReport.case_id === caseId)
          ? passedReport
          : guestRead.reports.find((item) => (!caseId ? true : item.case_id === caseId)) ?? null;
      setReport(localMatch);
      setLoading(false);
      return;
    }

    if (!passedReport || (caseId && passedReport.case_id !== caseId)) {
      setLoading(true);
    }
    setErrorMsg(null);

    (async () => {
      try {
        const list = await fetchUserAnalyses(user.id);
        if (!active) return;
        setAllReports(list);

        if (passedReport && (!caseId || passedReport.case_id === caseId)) {
          setReport(passedReport);
          return;
        }

        if (caseId) {
          const detail = await fetchUserAnalysisDetail(user.id, caseId);
          if (!active) return;
          if (detail) {
            setReport(detail);
            return;
          }
          // Preserve temporary guest dossier after sign-in/registration so the user can save it cleanly.
          const matchingGuest = getGuestReport(caseId);
          setReport(matchingGuest);
          return;
        }

        if (list.length > 0) {
          const detail = await fetchUserAnalysisDetail(user.id, list[0].case_id);
          if (active) setReport(detail ?? list[0]);
          return;
        }

        const fallbackGuest = getGuestReport();
        if (active) setReport(fallbackGuest);
      } catch (err) {
        if (active && !passedReport) {
          const fallbackGuest = getGuestReport(caseId);
          if (fallbackGuest) {
            setReport(fallbackGuest);
          } else {
            setErrorMsg(err instanceof Error ? err.message : 'Unable to load analysis dossier.');
          }
        }
      } finally {
        if (active) setLoading(false);
      }
    })();

    return () => {
      active = false;
    };
  }, [authLoading, user, caseId, passedReport]);

  function stashDraftForAuthNavigation() {
    if (activeDraft) {
      setPendingSaveDraft(activeDraft);
    }
  }

  async function handleToggleSaved() {
    if (!report) return;

    if (!user) {
      setSavePromptOpen((prev) => applyGuestSavePromptToggle(prev));
      return;
    }

    if (!report.id) {
      await handleArchiveGuestReport();
      return;
    }

    const nextSaved = !(report.saved ?? report.is_saved);
    try {
      await toggleSavedAnalysis(user.id, report.id, nextSaved);
      setReport((prev) => (prev ? { ...prev, saved: nextSaved, is_saved: nextSaved } : prev));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update saved status.');
    }
  }

  async function handleArchiveGuestReport() {
    if (!user || !session?.access_token) {
      setSavePromptOpen(true);
      return;
    }
    const uploadCaseId = report && hasUnsavedUpload(report.case_id) ? report.case_id : null;
    if (!activeDraft && !uploadCaseId) {
      setErrorMsg(
        'Original submission inputs are not available in this session after reload. Open Detection Workspace while signed in to run and save a permanent copy.'
      );
      window.scrollTo({ top: 0, behavior: 'smooth' });
      return;
    }

    setSavingToArchive(true);
    setErrorMsg(null);
    setSaveNotice(null);
    try {
      const persisted = activeDraft
        ? await dispatchBackendAnalysis(
            activeDraft.module,
            { ...activeDraft.payload, save_report: true },
            session.access_token
          )
        : await archiveUnsavedUpload(uploadCaseId!, session.access_token);
      finalizeGuestReportArchival(activeDraft ? activeDraft.caseId : uploadCaseId!);
      const updated = { ...persisted, saved: true, is_saved: true };
      setReport(updated);
      setSavePromptOpen(false);
      setSaveNotice(
        `Saved ${updated.case_id} to your private archive via authoritative backend verification.`
      );
      const refreshedList = await fetchUserAnalyses(user.id).catch(() => [updated]);
      setAllReports(refreshedList);
      navigate(`/results/${updated.case_id}`, {
        replace: true,
        state: { report: updated },
      });
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Failed to save temporary investigation to your account archive.'
      );
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } finally {
      setSavingToArchive(false);
    }
  }

  async function handleClearTemporaryData() {
    clearGuestReports();
    setSavePromptOpen(false);
    setSaveNotice(null);
    setCorruptedNotice(null);

    if (!user) {
      setAllReports([]);
      setReport(null);
      navigate('/workspace');
      return;
    }

    const persistedReports = allReports.filter((item) => Boolean(item.id));
    setAllReports(persistedReports);
    const fallback = resolveAuthenticatedClearFallback(persistedReports);
    if (fallback) {
      const detail = await fetchUserAnalysisDetail(user.id, fallback.case_id).catch(() => fallback);
      const resolved = detail ?? fallback;
      setReport(resolved);
      navigate(`/results/${resolved.case_id}`, { replace: true, state: { report: resolved } });
    } else if (report && !report.id) {
      setReport(null);
    }
  }

  function handleDownloadJson() {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${report.case_id}-dossier.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  async function handleFeedbackSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!user || !report?.id || feedbackText.trim().length < 3) return;
    setSubmittingFeedback(true);
    setFeedbackNotice(null);
    setErrorMsg(null);
    try {
      await submitUserFeedback(user.id, report.id, feedbackType, feedbackText);
      setFeedbackNotice('Your accuracy feedback was recorded in user_feedback.');
      setFeedbackText('');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to record feedback.');
    } finally {
      setSubmittingFeedback(false);
    }
  }

  async function handleSignedDownload(storagePath: string) {
    try {
      const url = await getPrivateFileSignedUrl(storagePath);
      window.open(url, '_blank', 'noopener,noreferrer');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to fetch signed URL.');
    }
  }

  if (loading) {
    return (
      <BureauShell title="Investigation Results Dossier" sectionCode="DOSSIER // LOADING">
        <div className="flex items-center justify-center gap-2 py-16 font-mono text-xs text-ink-muted">
          <Loader2 className="h-4 w-4 animate-spin" />
          <span>
            {user ? 'Retrieving dossier...' : 'Loading temporary investigation dossier...'}
          </span>
        </div>
      </BureauShell>
    );
  }

  if (!report) {
    return (
      <BureauShell
        title="Investigation Results Dossier"
        subtitle={
          user
            ? 'Inspect structured findings for your saved analyses.'
            : 'View temporary guest dossiers or sign in to open your saved case archive.'
        }
        sectionCode="DOSSIER // EMPTY"
      >
        <div className="space-y-4">
          {corruptedNotice && (
            <BureauAlert tone="warning" title="Session Storage Notice">
              {corruptedNotice}
            </BureauAlert>
          )}
          {errorMsg && (
            <BureauAlert tone="danger" title="Database Notice">
              {errorMsg}
            </BureauAlert>
          )}
          <div className="paper-surface rounded-dossier border border-dashed border-rule-strong p-12 text-center">
            <FileSearch className="mx-auto h-9 w-9 text-ink-muted" />
            <h2 className="mt-3 font-serif text-2xl font-bold text-ink">
              {user
                ? 'No Investigation Dossiers Recorded Yet'
                : 'No Temporary Investigation Dossier Loaded'}
            </h2>
            <p className="mx-auto mt-1.5 max-w-md font-sans text-sm text-ink-secondary">
              {user
                ? 'Your authenticated case vault has no matching analyses yet. Visit the Detection Workspace to analyze a job listing, internship, email, or message.'
                : 'Run an immediate guest analysis in the Detection Workspace without signing in, or sign in to access saved private archives.'}
            </p>
            <div className="mt-5 flex flex-wrap justify-center gap-3">
              <Link to="/workspace">
                <Button variant="primary">Open Detection Workspace</Button>
              </Link>
              {!user && (
                <Link to="/login" state={{ from: '/results' }}>
                  <Button variant="outline">Sign In</Button>
                </Link>
              )}
              <Link to="/demo-dossier">
                <Button variant="outline">Inspect Public Demo Dossier</Button>
              </Link>
            </div>
          </div>
        </div>
      </BureauShell>
    );
  }

  const gsb = VERIFICATION_LABEL[report.external_verification.google_safe_browsing];
  const vt = VERIFICATION_LABEL[report.external_verification.virustotal];
  const rdap = VERIFICATION_LABEL[report.external_verification.whois_rdap];
  const isPersisted = Boolean(report.id && report.persisted !== false);
  const isSaved = Boolean(report.saved ?? report.is_saved);
  const hasAnyExternalResult = [
    report.external_verification.google_safe_browsing,
    report.external_verification.virustotal,
    report.external_verification.whois_rdap,
  ].some((state) => state === 'verified_safe' || state === 'verified_malicious');
  const recommendations = report.recommendations?.length
    ? report.recommendations
    : report.recommended_precautions;
  const ai = report.ai_analysis;
  const detScore = report.deterministic_risk_score ?? report.risk_score;
  const docOcr = extractDocumentAndOcrPresentation(report);
  const urlCoverage = buildUrlCoverageSummary(report.external_verification);
  const moduleDisplayLabel = formatModuleDisplayLabel(report);
  const isBinaryModuleReport =
    BINARY_UPLOAD_MODULES.has(report.module) || Boolean(docOcr);
  const safeBrowsingRes = report.external_verification.safe_browsing_result ?? null;
  const virusTotalRes = report.external_verification.virustotal_result ?? null;
  const rdapRes = report.external_verification.rdap_result ?? null;

  // Ensure temporary session dossiers stay selectable when returning from login/register
  const switcherReports =
    allReports.some((c) => c.case_id === report.case_id)
      ? allReports
      : [report, ...allReports];

  const handleReportSwitch = (targetCaseId: string) => {
    const localMatch = switcherReports.find((c) => c.case_id === targetCaseId);
    if (localMatch && !localMatch.id) {
      saveGuestReport(localMatch);
      navigate(`/results/${targetCaseId}`, { state: { report: localMatch } });
    } else {
      navigate(`/results/${targetCaseId}`);
    }
  };

  return (
    <BureauShell
      title="Investigation Results Dossier"
      subtitle="Rule-based findings (Phase 4), contextual AI assessment (Phase 5), and available external verification checks."
      sectionCode={isPersisted ? `DOSSIER // ${report.case_id}` : `TEMP DOSSIER // ${report.case_id}`}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          {!isPersisted && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={handleClearTemporaryData}
              className="text-burgundy hover:bg-burgundy-tint"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear Temporary Data
            </Button>
          )}
          {switcherReports.length > 1 && (
            <div className="w-56">
              <Select
                aria-label="Switch dossier"
                value={report.case_id}
                onChange={(e) => handleReportSwitch(e.target.value)}
              >
                {switcherReports.map((c) => (
                  <option key={c.id ?? c.case_id} value={c.case_id}>
                    {c.case_id} — {c.verdict} {!c.id ? '(Temp)' : ''}
                  </option>
                ))}
              </Select>
            </div>
          )}
        </div>
      }
    >
      <div className="space-y-6">
        {corruptedNotice && (
          <BureauAlert tone="warning" title="Session Storage Notice">
            {corruptedNotice}
          </BureauAlert>
        )}

        {errorMsg && (
          <BureauAlert tone="danger" title="Action Error">
            {errorMsg}
          </BureauAlert>
        )}

        {saveNotice && (
          <BureauAlert tone="success" title="Archived to Account">
            {saveNotice}
          </BureauAlert>
        )}

        {!isPersisted && !user && (
          <BureauAlert tone="warning" title="Temporary Guest Dossier — Not Saved to an Archive">
            This dossier was generated without an account (<code>persisted: false</code>). It is
            stored temporarily only in this browser tab&apos;s session and is not written to the
            database. Export a JSON copy locally, click <strong>Save Report</strong> to transfer
            into an account, or use <strong>Clear Temporary Data</strong> when done.
          </BureauAlert>
        )}

        {!isPersisted && user && (
          <BureauAlert tone="info" title="Temporary Dossier Ready to Archive">
            <div className="flex flex-wrap items-center justify-between gap-3 pt-0.5">
              <span>
                You are now signed in.{' '}
                {activeDraft || hasUnsavedUpload(report.case_id)
                  ? 'Confirm saving to re-run this investigation through the authoritative backend and save it to your private archive.'
                  : isBinaryModuleReport
                    ? 'Open Detection Workspace to re-upload your original file with Save Report enabled and archive a verified permanent copy.'
                    : 'Re-submit this case from Detection Workspace to save a verified copy in your private archive.'}
              </span>
              {activeDraft || hasUnsavedUpload(report.case_id) ? (
                <Button
                  type="button"
                  variant="forest"
                  size="sm"
                  disabled={savingToArchive}
                  onClick={handleArchiveGuestReport}
                >
                  {savingToArchive ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Bookmark className="h-3.5 w-3.5" />
                  )}
                  {savingToArchive ? 'Verifying & Saving...' : 'Confirm & Save to Archive'}
                </Button>
              ) : (
                <Link to="/workspace">
                  <Button type="button" variant="outline" size="sm">
                    Open Workspace
                  </Button>
                </Link>
              )}
            </div>
          </BureauAlert>
        )}

        {savePromptOpen && !user && (
          <Card className="border-olive bg-parchment-ivory">
            <CardHeader>
              <CardTitle>Account Required to Save Permanent Reports</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <p className="font-sans text-sm text-ink-secondary">
                Temporary guest dossiers are not stored in the Bureau database. Sign in or create an
                optional account to save reports in your private archive. To guarantee tamper-proof
                scoring and Row Level Security, JobGuard re-runs the authoritative backend analysis
                after sign-in rather than trusting browser-stored JSON.
              </p>
              {!activeDraft && (
                <p className="font-mono text-xs text-amberwarn">
                  {isBinaryModuleReport
                    ? 'Notice: Uploaded files are never stored in browser sessionStorage. After signing in, return to Detection Workspace and re-upload the original file with Save Report enabled.'
                    : 'Notice: Original input text was cleared from memory after a page reload. After signing in, paste the submission again in Detection Workspace to archive it.'}
                </p>
              )}
              <div className="flex flex-wrap items-center gap-2.5">
                <Link
                  to="/login"
                  state={{
                    from: activeDraft ? `/results/${report.case_id}` : '/workspace',
                  }}
                  onClick={stashDraftForAuthNavigation}
                >
                  <Button type="button" variant="primary" size="sm">
                    <LogIn className="h-3.5 w-3.5" />
                    Sign In to Save Report
                  </Button>
                </Link>
                <Link
                  to="/register"
                  state={{
                    from: activeDraft ? `/results/${report.case_id}` : '/workspace',
                  }}
                  onClick={stashDraftForAuthNavigation}
                >
                  <Button type="button" variant="outline" size="sm">
                    <UserPlus className="h-3.5 w-3.5" />
                    Create Account to Save
                  </Button>
                </Link>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => setSavePromptOpen(dismissGuestSavePrompt())}
                >
                  Dismiss
                </Button>
              </div>
            </CardContent>
          </Card>
        )}

        <ArchivalFolder
          caseId={report.case_id}
          classification={`MODULE // ${report.module.toUpperCase()}${!isPersisted ? ' // TEMP' : ''}`}
          title={report.title}
          subtitle={report.subject_preview}
          headerRight={
            <div className="flex flex-col items-end gap-1.5">
              <BureauStamp verdict={report.verdict} tilted />
              {report.verdict_key && (
                <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                  Classification Key: {report.verdict_key}
                </span>
              )}
            </div>
          }
        >
          <div className="space-y-6">
            {/* Combined Risk Score & Score Breakdown Strip */}
            <div className="grid gap-4 rounded-dossier border border-rule-strong bg-parchment/80 p-4 md:grid-cols-12 md:items-center">
              <div className="md:col-span-6 space-y-2">
                <div className="flex items-center justify-between font-mono text-xs">
                  <span className="uppercase tracking-wider text-ink-muted">
                    Combined Risk Score
                  </span>
                  <span className="font-bold text-ink">{report.risk_score} / 100</span>
                </div>
                <div className="h-3 w-full overflow-hidden rounded-dossier border border-rule-strong bg-parchment-ivory">
                  <div
                    className={cn(
                      'h-full transition-all',
                      getScoreBarClass(report.risk_score)
                    )}
                    style={{ width: `${report.risk_score}%` }}
                  />
                </div>
                <div className="flex flex-wrap gap-3 font-mono text-[11px] text-ink-secondary">
                  <span>Desk: {moduleDisplayLabel}</span>
                  <span>Rule Score (Phase 4): {detScore}/100</span>
                  {ai?.status === 'completed' && (
                    <span>AI Adjustment (Phase 5): +{ai.ai_risk_adjustment}</span>
                  )}
                  <span>
                    Mode:{' '}
                    {report.analysis_mode === 'hybrid_rule_and_ai'
                      ? 'Hybrid (Rules + Gemini AI)'
                      : 'Rule-Based Only'}
                  </span>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 md:col-span-6 md:justify-end">
                <Button
                  type="button"
                  variant={isSaved ? 'forest' : 'outline'}
                  size="sm"
                  disabled={savingToArchive}
                  onClick={handleToggleSaved}
                >
                  <Bookmark className="h-3.5 w-3.5" />
                  {!user
                    ? 'Save Report'
                    : !isPersisted
                    ? savingToArchive
                      ? 'Saving...'
                      : 'Save to Archive'
                    : isSaved
                    ? 'Saved'
                    : 'Save Report'}
                </Button>
                <Button type="button" variant="outline" size="sm" onClick={handleDownloadJson}>
                  <Download className="h-3.5 w-3.5" />
                  Download JSON
                </Button>
                <Link to="/workspace">
                  <Button variant="primary" size="sm">
                    Re-Investigate
                  </Button>
                </Link>
              </div>
            </div>

            {/* SECTION 1: Rule-Based Findings — Phase 4 */}
            <section className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule-strong pb-2">
                <h3 className="font-serif text-lg font-bold text-ink">
                  I. Rule-Based Findings — Phase 4
                </h3>
                <Badge variant="olive">Deterministic Score: {detScore}/100</Badge>
              </div>

              <div className="grid gap-6 lg:grid-cols-2">
                <Card>
                  <CardHeader>
                    <div className="flex items-center justify-between">
                      <CardTitle>Detected Red Flags</CardTitle>
                      <Badge variant={report.red_flags.length ? 'burgundy' : 'neutral'}>
                        {report.red_flags.length} Triggered
                      </Badge>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-3">
                    {report.red_flags.length === 0 ? (
                      <p className="font-sans text-sm text-ink-secondary">
                        No rule-based red flags matched. Absence of keyword flags does not verify
                        company legitimacy.
                      </p>
                    ) : (
                      report.red_flags.map((flag, idx) => (
                        <div
                          key={`${flag.code}-${idx}`}
                          className="rounded-dossier border border-rule bg-parchment/70 p-3"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-semibold text-burgundy">
                              <Flag className="mr-1 inline h-3 w-3" />
                              {flag.code} — {sanitizeDisplayText(flag.title, 200)}
                            </span>
                            <Badge variant="burgundy">{flag.severity}</Badge>
                          </div>
                          <p className="mt-1.5 font-sans text-xs leading-relaxed text-ink-secondary">
                            {sanitizeDisplayText(flag.explanation, 800)}
                          </p>
                          {flag.evidence_excerpt && (
                            <div className="mt-2 rounded-dossier border border-rule/80 bg-parchment-ivory px-2.5 py-1.5">
                              <span className="typewriter-label block text-[10px]">
                                Untrusted Evidence Excerpt
                              </span>
                              <p className="mt-0.5 break-words font-mono text-[11px] text-ink">
                                {sanitizeDisplayText(flag.evidence_excerpt, 500)}
                              </p>
                            </div>
                          )}
                        </div>
                      ))
                    )}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <div className="flex items-center justify-between">
                      <CardTitle>Heuristic Signals &amp; Precautions</CardTitle>
                      <Badge variant="forest">{report.trust_indicators.length} Notes</Badge>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <div>
                      <span className="typewriter-label block pb-2">Observed Signals</span>
                      {report.trust_indicators.length === 0 ? (
                        <p className="font-sans text-xs text-ink-muted">
                          No positive heuristic signals identified.
                        </p>
                      ) : (
                        <ul className="space-y-1.5">
                          {report.trust_indicators.map((item) => (
                            <li
                              key={item}
                              className="flex items-start gap-2 font-sans text-xs text-ink"
                            >
                              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-forest" />
                              <span>{item}</span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="bureau-rule pt-3">
                      <span className="typewriter-label block pb-2">Recommended Precautions</span>
                      <ul className="space-y-1.5">
                        {recommendations.map((step) => (
                          <li
                            key={step}
                            className="flex items-start gap-2 font-sans text-xs text-ink-secondary"
                          >
                            <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amberwarn" />
                            <span>{step}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </CardContent>
                </Card>
              </div>
            </section>

            {/* SECTION 2: Contextual AI Assessment — Phase 5 */}
            <section className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule-strong pb-2">
                <h3 className="flex items-center gap-2 font-serif text-lg font-bold text-ink">
                  <Cpu className="h-4 w-4 text-olive" />
                  <span>II. Contextual AI Assessment — Phase 5</span>
                </h3>
                {ai?.status === 'completed' ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="forest">Completed ({ai.model || 'gemini'})</Badge>
                    <Badge variant="brass">Confidence: {ai.confidence}</Badge>
                  </div>
                ) : (
                  <Badge variant="brass">
                    {ai?.status === 'failed' ? 'AI Fallback Active' : 'AI Unavailable'}
                  </Badge>
                )}
              </div>

              {ai?.status === 'completed' ? (
                <Card>
                  <CardContent className="space-y-5">
                    <div>
                      <span className="typewriter-label block pb-1.5">
                        Contextual Investigator Summary
                      </span>
                      <p className="font-sans text-sm leading-relaxed text-ink">
                        {ai.contextual_assessment}
                      </p>
                    </div>

                    <div className="grid gap-4 md:grid-cols-2">
                      <div className="rounded-dossier border border-rule bg-parchment/70 p-3.5">
                        <span className="typewriter-label block pb-2 text-burgundy">
                          Suspicious Patterns &amp; Contradictions
                        </span>
                        {ai.suspicious_patterns.length === 0 ? (
                          <p className="font-sans text-xs text-ink-muted">
                            No additional contextual contradictions flagged.
                          </p>
                        ) : (
                          <ul className="space-y-1.5 font-sans text-xs text-ink-secondary">
                            {ai.suspicious_patterns.map((p) => (
                              <li key={p} className="flex items-start gap-2">
                                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-burgundy" />
                                <span>{p}</span>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>

                      <div className="rounded-dossier border border-rule bg-parchment/70 p-3.5">
                        <span className="typewriter-label block pb-2 text-forest">
                          Supporting Observations
                        </span>
                        {ai.supporting_observations.length === 0 ? (
                          <p className="font-sans text-xs text-ink-muted">
                            No supporting observations recorded.
                          </p>
                        ) : (
                          <ul className="space-y-1.5 font-sans text-xs text-ink-secondary">
                            {ai.supporting_observations.map((obs) => (
                              <li key={obs} className="flex items-start gap-2">
                                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-forest" />
                                <span>{obs}</span>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>

                    <div className="grid gap-4 md:grid-cols-2">
                      <div className="rounded-dossier border border-rule bg-parchment/70 p-3.5">
                        <span className="typewriter-label block pb-2 text-amberwarn">
                          Missing Verifiable Information
                        </span>
                        {ai.missing_information.length === 0 ? (
                          <p className="font-sans text-xs text-ink-muted">
                            None specified.
                          </p>
                        ) : (
                          <ul className="space-y-1.5 font-sans text-xs text-ink-secondary">
                            {ai.missing_information.map((gap) => (
                              <li key={gap} className="flex items-start gap-2">
                                <HelpCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amberwarn" />
                                <span>{gap}</span>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>

                      <div className="rounded-dossier border border-rule bg-parchment/70 p-3.5">
                        <span className="typewriter-label block pb-2">
                          AI Additional Precautions
                        </span>
                        {ai.additional_precautions.length === 0 ? (
                          <p className="font-sans text-xs text-ink-muted">
                            Follow the standard precautions listed in Section I.
                          </p>
                        ) : (
                          <ul className="space-y-1.5 font-sans text-xs text-ink-secondary">
                            {ai.additional_precautions.map((step) => (
                              <li key={step} className="flex items-start gap-2">
                                <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-olive" />
                                <span>{step}</span>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ) : (
                <BureauAlert tone="warning" title="Contextual AI Assessment Unavailable">
                  {ai?.fallback_reason ||
                    report.ai_explanation ||
                    'Gemini contextual analysis did not run for this case. All Phase 4 deterministic rule findings above remain valid.'}
                </BureauAlert>
              )}
            </section>

            {/* Document Extraction & OCR Results (shown when file extraction or OCR telemetry is present) */}
            {docOcr && (
              <section className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule-strong pb-2">
                  <h3 className="flex items-center gap-2 font-serif text-lg font-bold text-ink">
                    <FileText className="h-4 w-4 text-olive" />
                    <span>Document Extraction{docOcr.hasOcrSection ? ' & OCR Processing' : ''}</span>
                  </h3>
                  <Badge
                    variant={
                      docOcr.textAvailability === 'extracted'
                        ? 'forest'
                        : docOcr.textAvailability === 'partial'
                          ? 'brass'
                          : docOcr.textAvailability === 'unavailable'
                            ? 'burgundy'
                            : 'neutral'
                    }
                  >
                    {docOcr.extractionStatus
                      ? `Status: ${docOcr.extractionStatus.replace(/_/g, ' ')}`
                      : 'File Metadata'}
                  </Badge>
                </div>

                <div className={cn('grid gap-4', docOcr.hasOcrSection && 'lg:grid-cols-2')}>
                  <Card>
                    <CardHeader>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <CardTitle>Document Extraction</CardTitle>
                        {docOcr.fileType && (
                          <Badge variant="olive">{docOcr.fileType.toUpperCase()}</Badge>
                        )}
                      </div>
                    </CardHeader>
                    <CardContent className="space-y-3 text-xs">
                      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 rounded-dossier border border-rule bg-parchment/70 p-3 font-mono text-[11px]">
                        <div>
                          <dt className="text-ink-muted">Filename</dt>
                          <dd className="break-all font-semibold text-ink">
                            {docOcr.safeFilename || 'Not reported'}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-ink-muted">Text Availability</dt>
                          <dd className="font-semibold text-ink">
                            {docOcr.textAvailability === 'extracted'
                              ? 'Extracted for inspection'
                              : docOcr.textAvailability === 'partial'
                                ? 'Partial extraction'
                                : docOcr.textAvailability === 'unavailable'
                                  ? 'Unavailable / incomplete'
                                  : 'Not reported'}
                          </dd>
                        </div>
                        {docOcr.pageCount !== null && (
                          <div>
                            <dt className="text-ink-muted">Page Count</dt>
                            <dd className="text-ink">{docOcr.pageCount} page(s)</dd>
                          </div>
                        )}
                        {docOcr.extractedUrlsCount !== null && (
                          <div>
                            <dt className="text-ink-muted">Extracted URLs</dt>
                            <dd className="text-ink">{docOcr.extractedUrlsCount} found</dd>
                          </div>
                        )}
                        {docOcr.sizeBytes !== null && (
                          <div>
                            <dt className="text-ink-muted">File Size</dt>
                            <dd className="text-ink">{(docOcr.sizeBytes / 1024).toFixed(1)} KB</dd>
                          </div>
                        )}
                        {docOcr.sha256Prefix && (
                          <div>
                            <dt className="text-ink-muted">SHA-256 Prefix</dt>
                            <dd className="text-ink">{docOcr.sha256Prefix}...</dd>
                          </div>
                        )}
                      </dl>

                      {docOcr.offerSignals && (
                        <div className="rounded-dossier border border-rule bg-parchment/70 p-3 space-y-1.5">
                          <span className="typewriter-label block text-[10px]">
                            Offer-Letter Structural Signals
                          </span>
                          <div className="flex flex-wrap gap-1.5">
                            <Badge variant={docOcr.offerSignals.has_position ? 'forest' : 'neutral'}>
                              Position: {docOcr.offerSignals.has_position ? 'Present' : 'Missing'}
                            </Badge>
                            <Badge
                              variant={docOcr.offerSignals.has_compensation ? 'forest' : 'neutral'}
                            >
                              Compensation:{' '}
                              {docOcr.offerSignals.has_compensation ? 'Present' : 'Missing'}
                            </Badge>
                            <Badge
                              variant={docOcr.offerSignals.has_joining_date ? 'forest' : 'neutral'}
                            >
                              Start Date:{' '}
                              {docOcr.offerSignals.has_joining_date ? 'Present' : 'Missing'}
                            </Badge>
                          </div>
                          {docOcr.offerSignals.corporate_domains.length > 0 && (
                            <p className="font-mono text-[11px] text-ink-secondary">
                              Corporate domains:{' '}
                              {docOcr.offerSignals.corporate_domains
                                .map((dom) => sanitizeDisplayText(dom, 120))
                                .join(', ')}
                            </p>
                          )}
                          {docOcr.offerSignals.missing_elements.length > 0 && (
                            <p className="font-sans text-[11px] text-ink-muted">
                              Missing fields ({docOcr.offerSignals.missing_elements.join(', ')}) do
                              not prove fraud alone.
                            </p>
                          )}
                        </div>
                      )}

                      {docOcr.extractedUrls.length > 0 &&
                        !(report.external_verification.url_inspections?.length) && (
                          <details className="rounded-dossier border border-rule bg-parchment/60 p-2.5">
                            <summary className="cursor-pointer font-mono text-[11px] font-semibold text-ink">
                              Extracted Hyperlinks &amp; URLs ({docOcr.extractedUrls.length})
                            </summary>
                            <ul className="mt-2 space-y-1 break-all font-mono text-[11px] text-ink-secondary">
                              {docOcr.extractedUrls.map((extractedUrl, idx) => (
                                <li key={`${extractedUrl}-${idx}`}>• {extractedUrl}</li>
                              ))}
                            </ul>
                          </details>
                        )}

                      {docOcr.warnings.length > 0 && (
                        <div className="space-y-1 rounded-dossier border border-rule bg-parchment/70 p-2.5">
                          <span className="typewriter-label block text-[10px] text-amberwarn">
                            Parser Warnings &amp; Limitations
                          </span>
                          <ul className="space-y-1 font-sans text-xs text-ink-secondary">
                            {docOcr.warnings.map((warning, idx) => (
                              <li key={`${warning}-${idx}`}>• {warning}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </CardContent>
                  </Card>

                  {docOcr.hasOcrSection && (
                    <Card>
                      <CardHeader>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <ScanEye className="h-4 w-4 text-olive" />
                            <CardTitle>OCR Processing</CardTitle>
                          </div>
                          <Badge
                            variant={
                              docOcr.ocrStatus === 'unavailable_or_failed'
                                ? 'burgundy'
                                : docOcr.ocrSucceeded
                                  ? 'forest'
                                  : 'brass'
                            }
                          >
                            {docOcr.ocrStatus === 'unavailable_or_failed'
                              ? 'OCR Unavailable / Failed'
                              : docOcr.ocrSucceeded
                                ? 'OCR Completed'
                                : 'OCR Status Unverified'}
                          </Badge>
                        </div>
                      </CardHeader>
                      <CardContent className="space-y-3 text-xs">
                        <p className="font-sans text-xs font-medium text-ink">
                          Mode: <span className="font-mono">{docOcr.extractionModeLabel}</span>
                        </p>
                        <dl className="grid grid-cols-2 gap-x-4 gap-y-2 rounded-dossier border border-rule bg-parchment/70 p-3 font-mono text-[11px]">
                          <div>
                            <dt className="text-ink-muted">OCR Required</dt>
                            <dd className="text-ink">{docOcr.ocrRequired ? 'Yes' : 'No'}</dd>
                          </div>
                          <div>
                            <dt className="text-ink-muted">OCR Succeeded</dt>
                            <dd
                              className={
                                docOcr.ocrSucceeded
                                  ? 'font-semibold text-forest'
                                  : 'font-semibold text-burgundy'
                              }
                            >
                              {docOcr.ocrSucceeded
                                ? 'Yes'
                                : docOcr.ocrStatus === 'unavailable_or_failed'
                                  ? 'No (Failed / Unavailable)'
                                  : 'No / Unreported'}
                            </dd>
                          </div>
                          {docOcr.ocrEngine && (
                            <div>
                              <dt className="text-ink-muted">OCR Engine</dt>
                              <dd className="text-ink">{docOcr.ocrEngine}</dd>
                            </div>
                          )}
                          {docOcr.ocrPagesCount !== null && (
                            <div>
                              <dt className="text-ink-muted">Pages / Images OCR&apos;d</dt>
                              <dd className="text-ink">{docOcr.ocrPagesCount}</dd>
                            </div>
                          )}
                        </dl>
                        <p className="font-sans text-[11px] leading-relaxed text-ink-muted">
                          OCR-extracted text is sanitized and analyzed strictly as untrusted
                          evidence. Scanning artifacts can omit fine print; verify key numbers
                          against the original file.
                        </p>
                      </CardContent>
                    </Card>
                  )}
                </div>
              </section>
            )}

            {/* Attached Private Files */}
            {report.uploaded_files && report.uploaded_files.length > 0 && (
              <Card>
                <CardHeader>
                  <CardTitle>Private Evidence Attachments</CardTitle>
                </CardHeader>
                <CardContent className="space-y-2">
                  {report.uploaded_files.map((f, idx) => {
                    const downloadable = canDownloadUploadedFile(f, Boolean(user));
                    const hashPrefix = sanitizeDisplayText(f.sha256_hash, 64).slice(0, 12);
                    return (
                      <div
                        key={f.id ?? `${f.sha256_hash}-${idx}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-dossier border border-rule bg-parchment/70 px-3 py-2"
                      >
                        <div className="space-y-0.5">
                          <span className="block font-mono text-xs font-semibold text-ink">
                            {sanitizeDisplayText(f.original_filename, 160)} (
                            {(f.size_bytes / 1024).toFixed(1)} KB)
                          </span>
                          <span className="block font-mono text-[10px] text-ink-muted">
                            {sanitizeDisplayText(f.mime_type, 80)}
                            {hashPrefix ? ` • SHA-256: ${hashPrefix}...` : ''} •{' '}
                            {f.retained ? 'Retained' : 'Metadata Only'}
                          </span>
                        </div>
                        {downloadable ? (
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => handleSignedDownload(f.storage_path)}
                          >
                            <ExternalLink className="h-3.5 w-3.5" />
                            Signed Download (60s)
                          </Button>
                        ) : (
                          <Badge variant="neutral">Metadata Only (No Download Link)</Badge>
                        )}
                      </div>
                    );
                  })}
                </CardContent>
              </Card>
            )}

            {/* Evidence Exhibits */}
            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="font-serif text-lg font-bold text-ink">
                  Supporting Evidence Exhibits
                </h3>
                <span className="typewriter-label">{report.evidence.length} Exhibits Logged</span>
              </div>
              <div className="grid gap-3 md:grid-cols-2">
                {report.evidence.map((ev, idx) => (
                  <EvidenceCard
                    key={`${ev.exhibit_code}-${idx}`}
                    exhibitCode={ev.exhibit_code}
                    kind={classifyEvidenceKind(ev, report.verdict)}
                    title={sanitizeDisplayText(ev.summary, 300)}
                    source={sanitizeDisplayText(ev.source, 120)}
                    evidenceText={
                      ev.excerpt
                        ? sanitizeDisplayText(ev.excerpt, 900)
                        : 'No raw excerpt recorded.'
                    }
                  />
                ))}
              </div>
            </section>

            {/* SECTION 3: External Verification — Phase 6 */}
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Globe className="h-4 w-4 text-olive" />
                    <CardTitle>III. External Verification &amp; URL Coverage</CardTitle>
                  </div>
                  <Badge variant={hasAnyExternalResult ? 'forest' : 'brass'}>
                    {hasAnyExternalResult
                      ? 'Checks Recorded'
                      : 'Optional Provider Availability'}
                  </Badge>
                </div>
              </CardHeader>
              <CardContent className="space-y-4">
                <div className="grid gap-3 md:grid-cols-3">
                  {/* Google Safe Browsing Card */}
                  <div className="flex flex-col justify-between gap-2 rounded-dossier border border-rule bg-parchment/70 p-3">
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-ink">
                          Google Safe Browsing
                        </span>
                        <Badge variant={gsb.variant}>{gsb.label}</Badge>
                      </div>
                      {safeBrowsingRes && (
                        <div className="mt-2 space-y-1.5 text-xs text-ink-secondary">
                          {safeBrowsingRes.summary && (
                            <p className="font-sans leading-relaxed">
                              {sanitizeDisplayText(safeBrowsingRes.summary, 300)}
                            </p>
                          )}
                          <p className="font-mono text-[11px] text-ink-muted">
                            Checked: {safeBrowsingRes.checked_urls.length} • Matches:{' '}
                            {safeBrowsingRes.matches_count}
                            {safeBrowsingRes.redacted_urls_count > 0
                              ? ` • Redacted queries: ${safeBrowsingRes.redacted_urls_count}`
                              : ''}
                          </p>
                          {safeBrowsingRes.threat_types.length > 0 && (
                            <div className="flex flex-wrap gap-1">
                              {safeBrowsingRes.threat_types.map((t) => (
                                <Badge key={t} variant="burgundy">
                                  {t}
                                </Badge>
                              ))}
                            </div>
                          )}
                          {(report.external_verification.google_safe_browsing === 'unavailable' ||
                            report.external_verification.google_safe_browsing ===
                              'not_applicable') &&
                            safeBrowsingRes.reason && (
                              <p className="font-sans text-[11px] italic text-ink-muted">
                                {formatProviderReason(safeBrowsingRes.reason)}
                              </p>
                            )}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* VirusTotal Card */}
                  <div className="flex flex-col justify-between gap-2 rounded-dossier border border-rule bg-parchment/70 p-3">
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-ink">
                          VirusTotal
                        </span>
                        <Badge variant={vt.variant}>{vt.label}</Badge>
                      </div>
                      {virusTotalRes && (
                        <div className="mt-2 space-y-1.5 text-xs text-ink-secondary">
                          {virusTotalRes.summary && (
                            <p className="font-sans leading-relaxed">
                              {sanitizeDisplayText(virusTotalRes.summary, 300)}
                            </p>
                          )}
                          {virusTotalRes.pending_analysis && (
                            <Badge variant="brass">
                              <Clock className="h-3 w-3" />
                              Analysis Pending
                            </Badge>
                          )}
                          {(virusTotalRes.checked_urls.length > 0 ||
                            virusTotalRes.malicious_count +
                              virusTotalRes.suspicious_count +
                              virusTotalRes.harmless_count +
                              virusTotalRes.undetected_count >
                              0) && (
                            <p className="font-mono text-[11px] text-ink-muted">
                              Malicious: {virusTotalRes.malicious_count} • Suspicious:{' '}
                              {virusTotalRes.suspicious_count} • Harmless:{' '}
                              {virusTotalRes.harmless_count} • Undetected:{' '}
                              {virusTotalRes.undetected_count}
                            </p>
                          )}
                          <p className="font-mono text-[10px] text-ink-muted">
                            {virusTotalRes.submission_consented
                              ? 'New URL Submission: Explicit Consent Enabled'
                              : 'Passive Lookup Only (New URLs Not Submitted)'}
                          </p>
                          {virusTotalRes.reason && (
                            <p className="font-sans text-[11px] italic text-ink-muted">
                              {formatProviderReason(virusTotalRes.reason)}
                            </p>
                          )}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* WHOIS / RDAP Card */}
                  <div className="flex flex-col justify-between gap-2 rounded-dossier border border-rule bg-parchment/70 p-3">
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-ink">
                          WHOIS / RDAP
                        </span>
                        <Badge variant={rdap.variant}>{rdap.label}</Badge>
                      </div>
                      {rdapRes && (
                        <div className="mt-2 space-y-1.5 text-xs text-ink-secondary">
                          {rdapRes.summary && (
                            <p className="font-sans leading-relaxed">
                              {sanitizeDisplayText(rdapRes.summary, 300)}
                            </p>
                          )}
                          {(rdapRes.domain || rdapRes.checked_domains.length > 0) && (
                            <p className="break-all font-mono text-[11px] text-ink">
                              Domain:{' '}
                              {rdapRes.checked_domains.length > 0
                                ? rdapRes.checked_domains.join(', ')
                                : rdapRes.domain}
                            </p>
                          )}
                          {(rdapRes.creation_date || typeof rdapRes.domain_age_days === 'number') && (
                            <p className="font-mono text-[11px] text-ink-muted">
                              {rdapRes.creation_date
                                ? `Registered: ${sanitizeDisplayText(rdapRes.creation_date.slice(0, 10), 32)}`
                                : ''}
                              {rdapRes.creation_date &&
                              typeof rdapRes.domain_age_days === 'number'
                                ? ' • '
                                : ''}
                              {typeof rdapRes.domain_age_days === 'number'
                                ? `Age: ${rdapRes.domain_age_days} days`
                                : ''}
                            </p>
                          )}
                          {rdapRes.expiration_date && (
                            <p className="font-mono text-[11px] text-ink-muted">
                              Expires: {sanitizeDisplayText(rdapRes.expiration_date.slice(0, 10), 32)}
                            </p>
                          )}
                          {(rdapRes.newly_registered || rdapRes.expired) && (
                            <div className="flex flex-wrap gap-1">
                              {rdapRes.newly_registered && (
                                <Badge variant="brass">Newly Registered</Badge>
                              )}
                              {rdapRes.expired && <Badge variant="burgundy">Expired</Badge>}
                            </div>
                          )}
                          {rdapRes.warnings.map((w, idx) => (
                            <p key={`${w}-${idx}`} className="font-sans text-[11px] text-amberwarn">
                              • {sanitizeDisplayText(w, 220)}
                            </p>
                          ))}
                          {rdapRes.reason && (
                            <p className="font-sans text-[11px] italic text-ink-muted">
                              {formatProviderReason(rdapRes.reason)}
                            </p>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                </div>

                <p className="font-sans text-xs text-ink-secondary">
                  Third-party provider availability, timeouts, or quota bounds affect optional URL
                  and domain checks. Unchecked or unavailable targets are never treated as verified
                  safe.
                </p>

                {report.external_verification.notes.map((note, idx) => (
                  <p key={`${note}-${idx}`} className="font-mono text-[11px] text-ink-muted">
                    • {sanitizeDisplayText(note, 300)}
                  </p>
                ))}

                {/* URL Coverage Summary Strip */}
                {(urlCoverage.submittedCount > 0 ||
                  urlCoverage.inspectedCount > 0 ||
                  urlCoverage.blockedCount > 0 ||
                  urlCoverage.uncheckedCount > 0) && (
                  <div className="flex flex-wrap items-center gap-2 rounded-dossier border border-rule bg-parchment/60 px-3 py-2 font-mono text-[11px]">
                    <span className="font-semibold text-ink">URL Coverage:</span>
                    <Badge variant="neutral">Submitted: {urlCoverage.submittedCount}</Badge>
                    <Badge variant="forest">Inspected Locally: {urlCoverage.inspectedCount}</Badge>
                    <Badge variant="burgundy">
                      Blocked (SSRF / Policy): {urlCoverage.blockedCount}
                    </Badge>
                    {urlCoverage.unreachableOrTimeoutCount > 0 && (
                      <Badge variant="brass">
                        Unreachable / Timeout: {urlCoverage.unreachableOrTimeoutCount}
                      </Badge>
                    )}
                    <Badge variant={urlCoverage.uncheckedCount > 0 ? 'brass' : 'neutral'}>
                      Unchecked by Providers: {urlCoverage.uncheckedCount}
                    </Badge>
                  </div>
                )}

                {urlCoverage.uncheckedCount > 0 && (
                  <BureauAlert
                    tone="warning"
                    title="Partial External Provider Coverage Disclosure"
                  >
                    <div className="space-y-2">
                      <p>
                        {urlCoverage.uncheckedCount} submitted URL(s) did not complete full
                        third-party reputation verification. An unchecked URL is never a verified
                        safe URL.
                      </p>
                      {urlCoverage.partialReasons.length > 0 && (
                        <ul className="space-y-0.5 text-xs">
                          {urlCoverage.partialReasons.map((reasonLine, idx) => (
                            <li key={`${reasonLine}-${idx}`}>• {reasonLine}</li>
                          ))}
                        </ul>
                      )}
                      <details>
                        <summary className="cursor-pointer font-mono text-[11px] font-semibold">
                          View Unchecked URLs ({urlCoverage.uncheckedCount})
                        </summary>
                        <ul className="mt-1.5 max-h-36 space-y-0.5 overflow-y-auto break-all font-mono text-[11px]">
                          {urlCoverage.uncheckedUrls.map((u, idx) => (
                            <li key={`${u}-${idx}`}>• {sanitizeDisplayText(u, 320)}</li>
                          ))}
                        </ul>
                      </details>
                    </div>
                  </BureauAlert>
                )}

                {report.external_verification.url_inspections &&
                  report.external_verification.url_inspections.length > 0 && (
                    <div className="space-y-2.5 border-t border-rule pt-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h4 className="typewriter-label text-ink">
                          Per-URL Inspection Telemetry &amp; Provider Coverage (
                          {report.external_verification.url_inspections.length})
                        </h4>
                      </div>

                      <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
                        {report.external_verification.url_inspections.map((item, idx) => {
                          const fetchBadge =
                            item.fetch_status === 'blocked'
                              ? { label: 'Blocked (SSRF / Policy)', variant: 'burgundy' as const }
                              : item.fetch_status === 'inspected'
                                ? {
                                    label: item.http_status
                                      ? `Locally Inspected (HTTP ${item.http_status})`
                                      : 'Locally Inspected',
                                    variant: 'forest' as const,
                                  }
                                : item.fetch_status === 'timeout'
                                  ? { label: 'Timed Out', variant: 'brass' as const }
                                  : item.fetch_status === 'response_limit_exceeded'
                                    ? { label: 'Size Limit Exceeded', variant: 'brass' as const }
                                    : item.fetch_status === 'unreachable'
                                      ? { label: 'Unreachable', variant: 'brass' as const }
                                      : { label: 'Not Fetched', variant: 'neutral' as const };

                          return (
                            <div
                              key={`${item.url}-${idx}`}
                              className="rounded-dossier border border-rule bg-parchment/75 p-3"
                            >
                              <div className="flex flex-wrap items-start justify-between gap-2">
                                <span className="break-all font-mono text-xs font-medium text-ink">
                                  {sanitizeDisplayText(item.url, 360)}
                                </span>
                                <Badge variant={fetchBadge.variant}>{fetchBadge.label}</Badge>
                              </div>

                              <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[10px]">
                                <Badge variant={item.gsb_checked ? 'forest' : 'neutral'}>
                                  {item.gsb_checked
                                    ? 'Google Safe Browsing: Checked'
                                    : 'Google Safe Browsing: Unchecked'}
                                </Badge>
                                <Badge variant={item.vt_checked ? 'forest' : 'neutral'}>
                                  {item.vt_checked
                                    ? 'VirusTotal: Checked'
                                    : 'VirusTotal: Unchecked'}
                                </Badge>
                                <Badge variant={item.rdap_checked ? 'forest' : 'neutral'}>
                                  {item.rdap_checked && item.registrable_domain
                                    ? `RDAP: Queried (${sanitizeDisplayText(item.registrable_domain, 120)})`
                                    : item.registrable_domain
                                      ? `RDAP: Unchecked (${sanitizeDisplayText(item.registrable_domain, 120)})`
                                      : 'RDAP: N/A'}
                                </Badge>
                              </div>

                              {item.page_title && (
                                <p className="mt-2 font-sans text-xs text-ink-secondary">
                                  <span className="font-mono text-[11px] uppercase text-ink-muted">
                                    Page Title:{' '}
                                  </span>
                                  {sanitizeDisplayText(item.page_title, 200)}
                                </p>
                              )}

                              {item.final_url && item.final_url !== item.url && (
                                <p className="mt-1 break-all font-mono text-[11px] text-ink-secondary">
                                  Final Destination: {sanitizeDisplayText(item.final_url, 360)}
                                </p>
                              )}

                              {item.redirect_chain.length > 1 && (
                                <p className="mt-1 break-all font-mono text-[11px] text-ink-muted">
                                  Redirect Chain ({item.redirect_chain.length - 1} hop
                                  {item.redirect_chain.length - 1 === 1 ? '' : 's'}):{' '}
                                  {item.redirect_chain
                                    .map((hop) => sanitizeDisplayText(hop, 260))
                                    .join(' -> ')}
                                </p>
                              )}

                              {item.content_type && (
                                <p className="mt-1 font-mono text-[11px] text-ink-muted">
                                  Content-Type: {sanitizeDisplayText(item.content_type, 100)}
                                </p>
                              )}

                              {item.error_reason && (
                                <p className="mt-1 font-sans text-xs italic text-burgundy">
                                  {sanitizeDisplayText(item.error_reason, 220)}
                                </p>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
              </CardContent>
            </Card>

            {/* User Accuracy Feedback */}
            <Card>
              <CardHeader>
                <div className="flex items-center gap-2">
                  <ShieldCheck className="h-4 w-4 text-forest" />
                  <CardTitle>Submit Dossier Accuracy Feedback</CardTitle>
                </div>
              </CardHeader>
              <CardContent className="space-y-3">
                {!user || !report.id ? (
                  <p className="font-sans text-xs text-ink-secondary">
                    Accuracy feedback attaches to persisted private dossiers in your account
                    archive. Save this dossier to an account above if you wish to submit
                    false-positive or confirmed-scam notes.
                  </p>
                ) : (
                  <>
                    {feedbackNotice && (
                      <BureauAlert tone="success" title="Feedback Logged">
                        {feedbackNotice}
                      </BureauAlert>
                    )}
                    <form onSubmit={handleFeedbackSubmit} className="space-y-3">
                      <div className="w-full sm:w-64">
                        <Select
                          value={feedbackType}
                          onChange={(e) =>
                            setFeedbackType(
                              e.target.value as 'accuracy_note' | 'false_positive' | 'confirmed_scam'
                            )
                          }
                          aria-label="Feedback category"
                        >
                          <option value="accuracy_note">General Accuracy Note</option>
                          <option value="confirmed_scam">Confirmed Scam Outcome</option>
                          <option value="false_positive">False Positive Report</option>
                        </Select>
                      </div>
                      <Textarea
                        rows={3}
                        placeholder="Report a false positive, confirm a real scam, or add investigator context..."
                        value={feedbackText}
                        onChange={(e) => setFeedbackText(e.target.value)}
                      />
                      <Button
                        type="submit"
                        variant="outline"
                        size="sm"
                        disabled={submittingFeedback}
                      >
                        <MessageSquarePlus className="h-3.5 w-3.5" />
                        {submittingFeedback ? 'Submitting...' : 'Submit Feedback'}
                      </Button>
                    </form>
                  </>
                )}
              </CardContent>
            </Card>
          </div>
        </ArchivalFolder>
      </div>
    </BureauShell>
  );
}
