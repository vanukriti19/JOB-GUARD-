import { API_BASE_URL } from '@/lib/api';
import {
  isValidDocumentExtractionMetadata,
  isValidOcrMetadata,
} from '@/lib/guestReports';
import { supabase } from '@/lib/supabase';
import type {
  AIContextualAnalysis,
  CommunityScamReport,
  DocumentExtractionMetadata,
  InvestigationReport,
  InvestigationTypeId,
  OcrExtractionMetadata,
  UploadedFileRecord,
} from '@/types/bureau';

export const PRIVATE_UPLOAD_BUCKET = 'investigation-uploads';
export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
export const ALLOWED_EXTENSIONS = new Set([
  '.pdf',
  '.docx',
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.eml',
  '.txt',
]);

function mapAnalysisRow(row: Record<string, unknown>, flags: Record<string, unknown>[] = []): InvestigationReport {
  const meta =
    row.submitted_metadata && typeof row.submitted_metadata === 'object'
      ? (row.submitted_metadata as Record<string, unknown>)
      : {};
  const aiAnalysis =
    meta.ai_analysis && typeof meta.ai_analysis === 'object'
      ? (meta.ai_analysis as AIContextualAnalysis)
      : null;
  const documentExtraction: DocumentExtractionMetadata | null =
    isValidDocumentExtractionMetadata(meta) ? meta : null;
  const ocrMetadata: OcrExtractionMetadata | null = isValidOcrMetadata(meta)
    ? {
        ocr_used: meta.ocr_used,
        ocr_engine: meta.ocr_engine ?? null,
        ocr_pages_count: meta.ocr_pages_count,
      }
    : null;

  return {
    id: String(row.id),
    case_id: String(row.case_id),
    module: row.module as InvestigationTypeId,
    title: String(row.title || 'Untitled Case'),
    subject_preview: String(row.subject_preview || ''),
    deterministic_risk_score:
      typeof meta.deterministic_risk_score === 'number'
        ? meta.deterministic_risk_score
        : Number(row.risk_score ?? 0),
    risk_score: Number(row.risk_score ?? 0),
    scoring_formula:
      typeof meta.scoring_formula === 'string' ? meta.scoring_formula : 'deterministic_rule_score',
    analysis_mode:
      typeof meta.analysis_mode === 'string' ? meta.analysis_mode : 'rule_based_only',
    verdict: row.verdict as InvestigationReport['verdict'],
    red_flags: flags.map((f) => ({
      code: String(f.code),
      title: String(f.title),
      severity: (f.severity as InvestigationReport['red_flags'][number]['severity']) || 'medium',
      explanation: String(f.explanation),
      evidence_excerpt: f.evidence_excerpt ? String(f.evidence_excerpt) : null,
    })),
    trust_indicators: Array.isArray(row.trust_indicators)
      ? (row.trust_indicators as string[])
      : [],
    evidence: Array.isArray(row.evidence)
      ? (row.evidence as InvestigationReport['evidence'])
      : [],
    ai_explanation: String(row.ai_explanation || ''),
    ai_analysis: aiAnalysis,
    recommended_precautions: Array.isArray(row.recommended_precautions)
      ? (row.recommended_precautions as string[])
      : [],
    external_verification: (row.external_verification as InvestigationReport['external_verification']) || {
      google_safe_browsing: 'unavailable',
      virustotal: 'unavailable',
      whois_rdap: 'unavailable',
      notes: [],
    },
    created_at: String(row.created_at),
    is_sample: false,
    saved: Boolean(row.is_saved),
    investigator_note: String(row.investigator_note || ''),
    document_extraction: documentExtraction,
    ocr_metadata: ocrMetadata,
  };
}

export async function fetchUserAnalyses(userId: string): Promise<InvestigationReport[]> {
  if (!supabase) return [];
  const { data: analysesData, error } = await supabase
    .from('analyses')
    .select('*')
    .eq('user_id', userId)
    .order('created_at', { ascending: false });

  if (error) throw new Error(error.message);
  if (!analysesData || analysesData.length === 0) return [];

  const analysisIds = analysesData.map((a) => a.id);
  const { data: flagsData } = await supabase
    .from('analysis_flags')
    .select('*')
    .in('analysis_id', analysisIds);

  const flagsByAnalysis = new Map<string, Record<string, unknown>[]>();
  for (const flag of flagsData || []) {
    const key = String(flag.analysis_id);
    flagsByAnalysis.set(key, [...(flagsByAnalysis.get(key) || []), flag]);
  }

  return analysesData.map((row) => mapAnalysisRow(row, flagsByAnalysis.get(String(row.id)) || []));
}

export async function fetchUserAnalysisDetail(
  userId: string,
  caseIdOrUuid: string
): Promise<InvestigationReport | null> {
  if (!supabase) return null;
  const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
    caseIdOrUuid
  );
  const query = supabase
    .from('analyses')
    .select('*')
    .eq('user_id', userId)
    .eq(isUuid ? 'id' : 'case_id', caseIdOrUuid)
    .maybeSingle();

  const { data: row, error } = await query;
  if (error) throw new Error(error.message);
  if (!row) return null;

  const [{ data: flags }, { data: files }] = await Promise.all([
    supabase.from('analysis_flags').select('*').eq('analysis_id', row.id).eq('user_id', userId),
    supabase.from('uploaded_files').select('*').eq('analysis_id', row.id).eq('user_id', userId),
  ]);

  const mapped = mapAnalysisRow(row, flags || []);
  mapped.uploaded_files = (files || []) as UploadedFileRecord[];
  return mapped;
}

export async function toggleSavedAnalysis(
  userId: string,
  analysisId: string,
  isSaved: boolean
): Promise<void> {
  if (!supabase) throw new Error('Supabase is not configured.');
  const { error } = await supabase
    .from('analyses')
    .update({ is_saved: isSaved })
    .eq('id', analysisId)
    .eq('user_id', userId);
  if (error) throw new Error(error.message);
}

export async function updateAnalysisNote(
  userId: string,
  analysisId: string,
  note: string
): Promise<void> {
  if (!supabase) throw new Error('Supabase is not configured.');
  const { error } = await supabase
    .from('analyses')
    .update({ investigator_note: note.slice(0, 2000) })
    .eq('id', analysisId)
    .eq('user_id', userId);
  if (error) throw new Error(error.message);
}

export async function deleteUserAnalysis(
  userId: string,
  analysisId: string,
  accessToken?: string
): Promise<void> {
  if (accessToken) {
    try {
      const resp = await fetch(`${API_BASE_URL}/api/analyses/${analysisId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (resp.ok) return;
    } catch {
      // Fallback to direct RLS-enforced Supabase cleanup below
    }
  }

  if (!supabase) throw new Error('Supabase is not configured.');
  const { data: linkedFiles } = await supabase
    .from('uploaded_files')
    .select('id, bucket_id, storage_path')
    .eq('analysis_id', analysisId)
    .eq('user_id', userId);

  if (linkedFiles && linkedFiles.length > 0) {
    const paths = linkedFiles.map((f) => String(f.storage_path));
    await supabase.storage.from(PRIVATE_UPLOAD_BUCKET).remove(paths);
    await supabase
      .from('uploaded_files')
      .delete()
      .eq('analysis_id', analysisId)
      .eq('user_id', userId);
  }

  const { error } = await supabase
    .from('analyses')
    .delete()
    .eq('id', analysisId)
    .eq('user_id', userId);
  if (error) throw new Error(error.message);
}

export async function listUserUploadedFiles(userId: string): Promise<UploadedFileRecord[]> {
  if (!supabase) return [];
  const { data, error } = await supabase
    .from('uploaded_files')
    .select('*')
    .eq('user_id', userId)
    .order('created_at', { ascending: false });
  if (error) throw new Error(error.message);
  return (data || []) as UploadedFileRecord[];
}

export async function getPrivateFileSignedUrl(storagePath: string): Promise<string> {
  if (!supabase) throw new Error('Supabase is not configured.');
  const { data, error } = await supabase.storage
    .from(PRIVATE_UPLOAD_BUCKET)
    .createSignedUrl(storagePath, 60);
  if (error || !data?.signedUrl) {
    throw new Error(error?.message || 'Unable to generate signed URL.');
  }
  return data.signedUrl;
}

export async function deletePrivateFile(
  userId: string,
  fileId: string | null | undefined,
  storagePath: string
): Promise<void> {
  if (!supabase) throw new Error('Supabase is not configured.');
  if (!fileId) throw new Error('Uploaded file record ID is missing.');
  const { error: storageErr } = await supabase.storage
    .from(PRIVATE_UPLOAD_BUCKET)
    .remove([storagePath]);
  if (storageErr) throw new Error(storageErr.message);

  const { error: dbErr } = await supabase
    .from('uploaded_files')
    .delete()
    .eq('id', fileId)
    .eq('user_id', userId);
  if (dbErr) throw new Error(dbErr.message);
}

export async function fetchPublicCommunityReports(): Promise<CommunityScamReport[]> {
  if (!supabase) return [];
  const { data, error } = await supabase
    .from('public_community_reports')
    .select('*')
    .order('created_at', { ascending: false });
  if (error) throw new Error(error.message);
  return (data || []).map((r) => ({
    id: String(r.report_code || r.id),
    reported_at: String(r.created_at).slice(0, 10),
    category: r.category as InvestigationTypeId,
    impersonated_brand: String(r.impersonated_brand),
    channel: String(r.channel || 'Unspecified'),
    suspicious_indicator: String(r.suspicious_indicator),
    summary: String(r.summary),
    verdict: r.verdict as CommunityScamReport['verdict'],
    corroborations: Number(r.corroborations ?? 1),
    is_sample: false,
  }));
}

export async function submitCommunityReport(
  userId: string,
  input: {
    category: InvestigationTypeId;
    impersonated_brand: string;
    channel: string;
    suspicious_indicator: string;
    summary: string;
  }
): Promise<void> {
  if (!supabase) throw new Error('Supabase is not configured.');
  const code = `COM-${new Date().getFullYear()}-${crypto.randomUUID().slice(0, 6).toUpperCase()}`;
  const { error } = await supabase.from('community_reports').insert({
    reporter_id: userId,
    report_code: code,
    category: input.category,
    impersonated_brand: input.impersonated_brand.trim(),
    channel: input.channel.trim() || 'Unspecified',
    suspicious_indicator: input.suspicious_indicator.trim(),
    summary: input.summary.trim(),
    moderation_status: 'pending',
  });
  if (error) throw new Error(error.message);
}

export async function submitUserFeedback(
  userId: string,
  analysisId: string | null,
  feedbackType: 'false_positive' | 'confirmed_scam' | 'accuracy_note',
  comment: string
): Promise<void> {
  if (!supabase) throw new Error('Supabase is not configured.');
  const { error } = await supabase.from('user_feedback').insert({
    user_id: userId,
    analysis_id: analysisId,
    feedback_type: feedbackType,
    comment: comment.trim(),
  });
  if (error) throw new Error(error.message);
}

export async function exportPersonalDataBundle(
  userId: string,
  email: string | undefined,
  accessToken?: string
): Promise<Record<string, unknown>> {
  if (accessToken) {
    try {
      const resp = await fetch(`${API_BASE_URL}/api/account/export`, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (resp.ok) {
        return (await resp.json()) as Record<string, unknown>;
      }
    } catch {
      // Fallback to direct RLS-enforced Supabase queries
    }
  }

  if (!supabase) throw new Error('Supabase is not configured.');

  const [profileRes, analysesRes, flagsRes, filesRes, feedbackRes] = await Promise.all([
    supabase.from('profiles').select('*').eq('id', userId).maybeSingle(),
    supabase.from('analyses').select('*').eq('user_id', userId),
    supabase.from('analysis_flags').select('*').eq('user_id', userId),
    supabase
      .from('uploaded_files')
      .select('id, analysis_id, original_filename, mime_type, size_bytes, sha256_hash, retained, created_at')
      .eq('user_id', userId),
    supabase.from('user_feedback').select('*').eq('user_id', userId),
  ]);

  return {
    exported_at: new Date().toISOString(),
    account: { id: userId, email: email ?? null },
    profile: profileRes.data ?? null,
    analyses: analysesRes.data ?? [],
    analysis_flags: flagsRes.data ?? [],
    uploaded_files: filesRes.data ?? [],
    user_feedback: feedbackRes.data ?? [],
  };
}

export async function deleteAccountPermanently(accessToken: string): Promise<void> {
  const resp = await fetch(`${API_BASE_URL}/api/account/me`, {
    method: 'DELETE',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${accessToken}`,
    },
    body: JSON.stringify({ confirm: 'DELETE' }),
  });

  if (!resp.ok) {
    const body = await resp.json().catch(() => ({}));
    throw new Error(
      (body as { detail?: string }).detail ||
        `Account deletion failed (HTTP ${resp.status}). Ensure FastAPI backend is running with SUPABASE_SERVICE_ROLE_KEY.`
    );
  }
}
