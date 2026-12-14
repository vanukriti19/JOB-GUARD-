import type { VerdictType } from '@/styles/bureau-tokens';

export type InvestigationTypeId =
  | 'job'
  | 'internship'
  | 'email'
  | 'message'
  | 'url'
  | 'document'
  | 'image'
  | 'offer_letter';

export type VerificationState =
  | 'verified_safe'
  | 'verified_malicious'
  | 'unavailable'
  | 'not_applicable';

export interface EvidenceItem {
  exhibit_code: string;
  source: string;
  summary: string;
  excerpt?: string | null;
}

export interface FlagItem {
  code: string;
  title: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  explanation: string;
  evidence_excerpt?: string | null;
}

export type VerdictKey = 'fake' | 'suspicious' | 'likely_genuine';

export interface AIContextualAnalysis {
  status: 'completed' | 'unavailable' | 'failed';
  provider: string;
  model?: string | null;
  contextual_assessment: string;
  suspicious_patterns: string[];
  supporting_observations: string[];
  missing_information: string[];
  confidence: 'low' | 'medium' | 'high';
  additional_precautions: string[];
  contextual_risk_level?: 'low' | 'moderate' | 'high' | null;
  ai_risk_adjustment: number;
  fallback_reason?: string | null;
}

export interface UrlInspectionItem {
  url: string;
  local_status: string;
  fetch_status: string;
  http_status?: number | null;
  final_url?: string | null;
  redirect_chain: string[];
  content_type?: string | null;
  page_title?: string | null;
  registrable_domain?: string | null;
  error_reason?: string | null;
  gsb_checked: boolean;
  vt_checked: boolean;
  rdap_checked: boolean;
}

export interface SafeBrowsingProviderResult {
  status: VerificationState;
  checked_urls: string[];
  redacted_urls_count: number;
  threat_types: string[];
  matches_count: number;
  reason?: string | null;
  summary: string;
}

export interface VirusTotalProviderResult {
  status: VerificationState;
  checked_urls: string[];
  redacted_urls_count: number;
  url_ids: string[];
  malicious_count: number;
  suspicious_count: number;
  harmless_count: number;
  undetected_count: number;
  pending_analysis: boolean;
  submission_consented: boolean;
  reason?: string | null;
  summary: string;
}

export interface RdapProviderResult {
  status: VerificationState;
  domain?: string | null;
  checked_domains: string[];
  rdap_status_flags: string[];
  creation_date?: string | null;
  expiration_date?: string | null;
  domain_age_days?: number | null;
  newly_registered: boolean;
  expired: boolean;
  warnings: string[];
  reason?: string | null;
  summary: string;
}

export interface ExternalVerificationStatus {
  google_safe_browsing: VerificationState;
  virustotal: VerificationState;
  whois_rdap: VerificationState;
  notes: string[];
  checked_urls?: string[];
  checked_domain?: string | null;
  blocked_urls_count?: number;
  submitted_urls_count?: number;
  unchecked_urls?: string[];
  url_inspections?: UrlInspectionItem[];
  safe_browsing_result?: SafeBrowsingProviderResult | null;
  virustotal_result?: VirusTotalProviderResult | null;
  rdap_result?: RdapProviderResult | null;
}

export type PartialCoverageSummary = Pick<
  ExternalVerificationStatus,
  'submitted_urls_count' | 'blocked_urls_count' | 'checked_urls' | 'unchecked_urls' | 'url_inspections'
>;

export interface UploadedFileRecord {
  id?: string | null;
  analysis_id?: string | null;
  bucket_id: string;
  storage_path: string;
  original_filename: string;
  mime_type: string;
  size_bytes: number;
  sha256_hash: string;
  retained: boolean;
  created_at?: string | null;
}

export type UploadedFileSummary = UploadedFileRecord;

export type DocumentFileType = 'txt' | 'eml' | 'pdf' | 'docx' | 'image' | 'unknown';

export interface OcrExtractionMetadata {
  ocr_used: boolean;
  ocr_engine?: string | null;
  ocr_pages_count?: number;
}

export interface OfferLetterSignalsMetadata {
  has_position: boolean;
  has_compensation: boolean;
  has_joining_date: boolean;
  has_company_or_contact: boolean;
  missing_elements: string[];
  corporate_domains: string[];
}

export interface DocumentExtractionMetadata {
  file_type: DocumentFileType;
  safe_filename: string;
  sha256_hash?: string;
  size_bytes?: number;
  page_count?: number | null;
  partial_extraction?: boolean;
  extracted_urls_count?: number;
  extraction_status?: string;
  warnings?: string[];
  ocr_used?: boolean;
  ocr_engine?: string | null;
  ocr_pages_count?: number;
  retain_original?: boolean;
  offer_signals?: OfferLetterSignalsMetadata;
}

export interface DetectionModuleInfo {
  id: InvestigationTypeId;
  label: string;
  endpoint: string;
  status: string;
}

export interface ModulesMetadataResponse {
  modules: DetectionModuleInfo[];
}

export interface InvestigationReport {
  id?: string;
  case_id: string;
  module: InvestigationTypeId;
  title: string;
  subject_preview: string;
  deterministic_risk_score?: number;
  risk_score: number;
  scoring_formula?: string;
  verdict: VerdictType;
  verdict_key?: VerdictKey;
  analysis_mode?: string;
  reasons?: string[];
  red_flags: FlagItem[];
  trust_indicators: string[];
  evidence: EvidenceItem[];
  ai_explanation: string;
  ai_analysis?: AIContextualAnalysis | null;
  recommendations?: string[];
  recommended_precautions: string[];
  external_verification: ExternalVerificationStatus;
  persisted?: boolean;
  is_saved?: boolean;
  created_at: string;
  is_sample?: boolean;
  saved?: boolean;
  investigator_note?: string;
  uploaded_files?: UploadedFileRecord[];
  document_extraction?: DocumentExtractionMetadata | null;
  ocr_metadata?: OcrExtractionMetadata | null;
}

export interface CommunityScamReport {
  id: string;
  reported_at: string;
  category: InvestigationTypeId;
  impersonated_brand: string;
  channel: string;
  suspicious_indicator: string;
  summary: string;
  verdict: VerdictType;
  corroborations: number;
  is_sample: boolean;
}

export interface HealthStatus {
  status: string;
  service: string;
  environment?: string;
  phase: string;
  integrations?: Record<string, boolean>;
  missing_credentials?: string[];
}

export interface UserProfile {
  id: string;
  display_name: string;
  retain_original_content: boolean;
  high_risk_alerts: boolean;
  created_at?: string;
  updated_at?: string;
}
