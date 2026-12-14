-- JobGuard Phase 3 Migration 001: Core Database Schema
-- Non-destructive migration. Review carefully before executing in the Supabase SQL Editor.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Shared updated_at trigger helper (immutable search_path for security)
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

-- 1. User Profiles (minimal non-sensitive profile & privacy preferences)
CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  display_name text NOT NULL DEFAULT '' CHECK (char_length(display_name) <= 120),
  retain_original_content boolean NOT NULL DEFAULT false,
  high_risk_alerts boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

DROP TRIGGER IF EXISTS trg_profiles_updated_at ON public.profiles;
CREATE TRIGGER trg_profiles_updated_at
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

-- Automatically provision a profile row when a new Supabase Auth user signs up
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_display_name text;
  v_retain boolean;
BEGIN
  v_display_name := COALESCE(NULLIF(trim(NEW.raw_user_meta_data ->> 'display_name'), ''), '');
  v_retain := LOWER(COALESCE(NEW.raw_user_meta_data ->> 'retain_original_content', 'false')) = 'true';

  INSERT INTO public.profiles (id, display_name, retain_original_content)
  VALUES (NEW.id, left(v_display_name, 120), v_retain)
  ON CONFLICT (id) DO NOTHING;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW
  EXECUTE FUNCTION public.handle_new_user();

-- 2. Analyses (user-owned investigation dossiers)
CREATE TABLE IF NOT EXISTS public.analyses (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  case_id text NOT NULL UNIQUE,
  module text NOT NULL CHECK (
    module IN ('job', 'internship', 'email', 'message', 'url', 'document', 'image', 'offer_letter')
  ),
  title text NOT NULL DEFAULT '' CHECK (char_length(title) <= 240),
  subject_preview text NOT NULL DEFAULT '' CHECK (char_length(subject_preview) <= 600),
  submitted_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  retained_excerpt text,
  risk_score integer NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  verdict text NOT NULL CHECK (verdict IN ('Likely Genuine', 'Suspicious', 'High Risk')),
  trust_indicators jsonb NOT NULL DEFAULT '[]'::jsonb,
  evidence jsonb NOT NULL DEFAULT '[]'::jsonb,
  ai_explanation text NOT NULL DEFAULT '',
  recommended_precautions jsonb NOT NULL DEFAULT '[]'::jsonb,
  external_verification jsonb NOT NULL DEFAULT '{}'::jsonb,
  is_saved boolean NOT NULL DEFAULT false,
  investigator_note text NOT NULL DEFAULT '' CHECK (char_length(investigator_note) <= 2000),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_analyses_user_created
  ON public.analyses (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_analyses_user_verdict
  ON public.analyses (user_id, verdict);
CREATE INDEX IF NOT EXISTS idx_analyses_user_saved
  ON public.analyses (user_id, is_saved)
  WHERE is_saved = true;

DROP TRIGGER IF EXISTS trg_analyses_updated_at ON public.analyses;
CREATE TRIGGER trg_analyses_updated_at
  BEFORE UPDATE ON public.analyses
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

-- 3. Analysis Flags (detected red flags linked to an analysis)
CREATE TABLE IF NOT EXISTS public.analysis_flags (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  analysis_id uuid NOT NULL REFERENCES public.analyses(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  code text NOT NULL CHECK (char_length(code) <= 40),
  title text NOT NULL CHECK (char_length(title) <= 200),
  severity text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  explanation text NOT NULL,
  evidence_excerpt text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_analysis_flags_analysis
  ON public.analysis_flags (analysis_id);
CREATE INDEX IF NOT EXISTS idx_analysis_flags_user
  ON public.analysis_flags (user_id);

-- 4. Uploaded Files (metadata for private Supabase Storage objects)
CREATE TABLE IF NOT EXISTS public.uploaded_files (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  analysis_id uuid REFERENCES public.analyses(id) ON DELETE SET NULL,
  bucket_id text NOT NULL DEFAULT 'investigation-uploads',
  storage_path text NOT NULL UNIQUE,
  original_filename text NOT NULL CHECK (char_length(original_filename) <= 255),
  mime_type text NOT NULL CHECK (char_length(mime_type) <= 120),
  size_bytes bigint NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 10485760),
  sha256_hash text NOT NULL CHECK (char_length(sha256_hash) = 64),
  retained boolean NOT NULL DEFAULT false,
  deleted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_uploaded_files_user_created
  ON public.uploaded_files (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_uploaded_files_analysis
  ON public.uploaded_files (analysis_id);

DROP TRIGGER IF EXISTS trg_uploaded_files_updated_at ON public.uploaded_files;
CREATE TRIGGER trg_uploaded_files_updated_at
  BEFORE UPDATE ON public.uploaded_files
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

-- 5. Community Scam Reports (moderated public intelligence ledger without reporter PII)
CREATE TABLE IF NOT EXISTS public.community_reports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  reporter_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  report_code text NOT NULL UNIQUE,
  category text NOT NULL CHECK (
    category IN ('job', 'internship', 'email', 'message', 'url', 'document', 'image', 'offer_letter')
  ),
  impersonated_brand text NOT NULL CHECK (char_length(impersonated_brand) BETWEEN 2 AND 180),
  channel text NOT NULL DEFAULT 'Unspecified' CHECK (char_length(channel) <= 120),
  suspicious_indicator text NOT NULL CHECK (char_length(suspicious_indicator) BETWEEN 3 AND 240),
  summary text NOT NULL CHECK (char_length(summary) BETWEEN 15 AND 2000),
  verdict text NOT NULL DEFAULT 'Suspicious' CHECK (
    verdict IN ('Likely Genuine', 'Suspicious', 'High Risk')
  ),
  corroborations integer NOT NULL DEFAULT 1 CHECK (corroborations >= 1),
  moderation_status text NOT NULL DEFAULT 'pending' CHECK (
    moderation_status IN ('pending', 'approved', 'rejected')
  ),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_community_reports_status_created
  ON public.community_reports (moderation_status, created_at DESC);

DROP TRIGGER IF EXISTS trg_community_reports_updated_at ON public.community_reports;
CREATE TRIGGER trg_community_reports_updated_at
  BEFORE UPDATE ON public.community_reports
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

-- Public safe projection omitting reporter_id completely and running with caller's RLS permissions
CREATE OR REPLACE VIEW public.public_community_reports
WITH (security_invoker = true) AS
SELECT
  id,
  report_code,
  category,
  impersonated_brand,
  channel,
  suspicious_indicator,
  summary,
  verdict,
  corroborations,
  created_at
FROM public.community_reports
WHERE moderation_status = 'approved';

-- 6. User Feedback (accuracy & false-positive reports on private analyses)
CREATE TABLE IF NOT EXISTS public.user_feedback (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  analysis_id uuid REFERENCES public.analyses(id) ON DELETE CASCADE,
  feedback_type text NOT NULL DEFAULT 'accuracy_note' CHECK (
    feedback_type IN ('false_positive', 'confirmed_scam', 'accuracy_note')
  ),
  comment text NOT NULL CHECK (char_length(comment) BETWEEN 3 AND 2000),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_user_feedback_user_created
  ON public.user_feedback (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_user_feedback_analysis
  ON public.user_feedback (analysis_id);
