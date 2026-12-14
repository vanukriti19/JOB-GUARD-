-- JobGuard Phase 3 Migration 002: Row Level Security (RLS) & Least-Privilege Grants
-- Non-destructive migration. Review carefully before executing in the Supabase SQL Editor.

-- Enable and force RLS across all 6 application tables
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles FORCE ROW LEVEL SECURITY;

ALTER TABLE public.analyses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.analyses FORCE ROW LEVEL SECURITY;

ALTER TABLE public.analysis_flags ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.analysis_flags FORCE ROW LEVEL SECURITY;

ALTER TABLE public.uploaded_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.uploaded_files FORCE ROW LEVEL SECURITY;

ALTER TABLE public.community_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.community_reports FORCE ROW LEVEL SECURITY;

ALTER TABLE public.user_feedback ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_feedback FORCE ROW LEVEL SECURITY;

-- Strip implicit/anonymous access on all private tables
REVOKE ALL ON public.profiles FROM PUBLIC, anon;
REVOKE ALL ON public.analyses FROM PUBLIC, anon;
REVOKE ALL ON public.analysis_flags FROM PUBLIC, anon;
REVOKE ALL ON public.uploaded_files FROM PUBLIC, anon;
REVOKE ALL ON public.user_feedback FROM PUBLIC, anon;

-- Grant explicit least-privilege table/column rights to authenticated users
GRANT SELECT, INSERT, UPDATE, DELETE ON public.profiles TO authenticated;

GRANT SELECT, INSERT, DELETE ON public.analyses TO authenticated;
-- Prevent authenticated users from modifying risk_score, verdict, or evidence directly
GRANT UPDATE (is_saved, investigator_note) ON public.analyses TO authenticated;

GRANT SELECT, INSERT, DELETE ON public.analysis_flags TO authenticated;

GRANT SELECT, INSERT, DELETE ON public.uploaded_files TO authenticated;
GRANT UPDATE (retained) ON public.uploaded_files TO authenticated;

GRANT SELECT, INSERT, DELETE ON public.user_feedback TO authenticated;

-- 1. PROFILES policies
DROP POLICY IF EXISTS "profiles_select_own" ON public.profiles;
CREATE POLICY "profiles_select_own"
  ON public.profiles
  FOR SELECT
  TO authenticated
  USING ((SELECT auth.uid()) = id);

DROP POLICY IF EXISTS "profiles_insert_own" ON public.profiles;
CREATE POLICY "profiles_insert_own"
  ON public.profiles
  FOR INSERT
  TO authenticated
  WITH CHECK ((SELECT auth.uid()) = id);

DROP POLICY IF EXISTS "profiles_update_own" ON public.profiles;
CREATE POLICY "profiles_update_own"
  ON public.profiles
  FOR UPDATE
  TO authenticated
  USING ((SELECT auth.uid()) = id)
  WITH CHECK ((SELECT auth.uid()) = id);

DROP POLICY IF EXISTS "profiles_delete_own" ON public.profiles;
CREATE POLICY "profiles_delete_own"
  ON public.profiles
  FOR DELETE
  TO authenticated
  USING ((SELECT auth.uid()) = id);

-- 2. ANALYSES policies
DROP POLICY IF EXISTS "analyses_select_own" ON public.analyses;
CREATE POLICY "analyses_select_own"
  ON public.analyses
  FOR SELECT
  TO authenticated
  USING ((SELECT auth.uid()) = user_id);

DROP POLICY IF EXISTS "analyses_insert_own" ON public.analyses;
CREATE POLICY "analyses_insert_own"
  ON public.analyses
  FOR INSERT
  TO authenticated
  WITH CHECK ((SELECT auth.uid()) = user_id);

DROP POLICY IF EXISTS "analyses_update_own" ON public.analyses;
CREATE POLICY "analyses_update_own"
  ON public.analyses
  FOR UPDATE
  TO authenticated
  USING ((SELECT auth.uid()) = user_id)
  WITH CHECK ((SELECT auth.uid()) = user_id);

DROP POLICY IF EXISTS "analyses_delete_own" ON public.analyses;
CREATE POLICY "analyses_delete_own"
  ON public.analyses
  FOR DELETE
  TO authenticated
  USING ((SELECT auth.uid()) = user_id);

-- 3. ANALYSIS_FLAGS policies (also enforces referenced analysis belongs to caller)
DROP POLICY IF EXISTS "analysis_flags_select_own" ON public.analysis_flags;
CREATE POLICY "analysis_flags_select_own"
  ON public.analysis_flags
  FOR SELECT
  TO authenticated
  USING ((SELECT auth.uid()) = user_id);

DROP POLICY IF EXISTS "analysis_flags_insert_own" ON public.analysis_flags;
CREATE POLICY "analysis_flags_insert_own"
  ON public.analysis_flags
  FOR INSERT
  TO authenticated
  WITH CHECK (
    (SELECT auth.uid()) = user_id
    AND EXISTS (
      SELECT 1 FROM public.analyses a
      WHERE a.id = analysis_id AND a.user_id = (SELECT auth.uid())
    )
  );

DROP POLICY IF EXISTS "analysis_flags_delete_own" ON public.analysis_flags;
CREATE POLICY "analysis_flags_delete_own"
  ON public.analysis_flags
  FOR DELETE
  TO authenticated
  USING ((SELECT auth.uid()) = user_id);

-- 4. UPLOADED_FILES policies (also prevents linking files to another user's analysis_id)
DROP POLICY IF EXISTS "uploaded_files_select_own" ON public.uploaded_files;
CREATE POLICY "uploaded_files_select_own"
  ON public.uploaded_files
  FOR SELECT
  TO authenticated
  USING ((SELECT auth.uid()) = user_id);

DROP POLICY IF EXISTS "uploaded_files_insert_own" ON public.uploaded_files;
CREATE POLICY "uploaded_files_insert_own"
  ON public.uploaded_files
  FOR INSERT
  TO authenticated
  WITH CHECK (
    (SELECT auth.uid()) = user_id
    AND bucket_id = 'investigation-uploads'
    AND (
      analysis_id IS NULL
      OR EXISTS (
        SELECT 1 FROM public.analyses a
        WHERE a.id = analysis_id AND a.user_id = (SELECT auth.uid())
      )
    )
  );

DROP POLICY IF EXISTS "uploaded_files_update_own" ON public.uploaded_files;
CREATE POLICY "uploaded_files_update_own"
  ON public.uploaded_files
  FOR UPDATE
  TO authenticated
  USING ((SELECT auth.uid()) = user_id)
  WITH CHECK ((SELECT auth.uid()) = user_id);

DROP POLICY IF EXISTS "uploaded_files_delete_own" ON public.uploaded_files;
CREATE POLICY "uploaded_files_delete_own"
  ON public.uploaded_files
  FOR DELETE
  TO authenticated
  USING ((SELECT auth.uid()) = user_id);

-- 5. COMMUNITY_REPORTS policies & column-level privacy protection
-- Never allow anon or authenticated roles to read reporter_id, and block ordinary user moderation.
REVOKE ALL ON public.community_reports FROM PUBLIC, anon, authenticated;

GRANT SELECT (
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
) ON public.community_reports TO anon;

GRANT SELECT (
  id,
  report_code,
  category,
  impersonated_brand,
  channel,
  suspicious_indicator,
  summary,
  verdict,
  corroborations,
  moderation_status,
  created_at,
  updated_at
) ON public.community_reports TO authenticated;

GRANT INSERT (
  reporter_id,
  report_code,
  category,
  impersonated_brand,
  channel,
  suspicious_indicator,
  summary,
  moderation_status
) ON public.community_reports TO authenticated;

REVOKE ALL ON public.public_community_reports FROM PUBLIC;
GRANT SELECT ON public.public_community_reports TO anon, authenticated;

DROP POLICY IF EXISTS "community_reports_select_approved_anon" ON public.community_reports;
CREATE POLICY "community_reports_select_approved_anon"
  ON public.community_reports
  FOR SELECT
  TO anon
  USING (moderation_status = 'approved');

DROP POLICY IF EXISTS "community_reports_select_approved_or_own" ON public.community_reports;
CREATE POLICY "community_reports_select_approved_or_own"
  ON public.community_reports
  FOR SELECT
  TO authenticated
  USING (
    moderation_status = 'approved'
    OR (SELECT auth.uid()) = reporter_id
  );

DROP POLICY IF EXISTS "community_reports_insert_pending_own" ON public.community_reports;
CREATE POLICY "community_reports_insert_pending_own"
  ON public.community_reports
  FOR INSERT
  TO authenticated
  WITH CHECK (
    (SELECT auth.uid()) IS NOT NULL
    AND (SELECT auth.uid()) = reporter_id
    AND moderation_status = 'pending'
  );
-- Note: UPDATE / DELETE / moderation approval are reserved strictly for privileged service_role backend operations.

-- 6. USER_FEEDBACK policies
DROP POLICY IF EXISTS "user_feedback_select_own" ON public.user_feedback;
CREATE POLICY "user_feedback_select_own"
  ON public.user_feedback
  FOR SELECT
  TO authenticated
  USING ((SELECT auth.uid()) = user_id);

DROP POLICY IF EXISTS "user_feedback_insert_own" ON public.user_feedback;
CREATE POLICY "user_feedback_insert_own"
  ON public.user_feedback
  FOR INSERT
  TO authenticated
  WITH CHECK (
    (SELECT auth.uid()) = user_id
    AND (
      analysis_id IS NULL
      OR EXISTS (
        SELECT 1 FROM public.analyses a
        WHERE a.id = analysis_id AND a.user_id = (SELECT auth.uid())
      )
    )
  );

DROP POLICY IF EXISTS "user_feedback_delete_own" ON public.user_feedback;
CREATE POLICY "user_feedback_delete_own"
  ON public.user_feedback
  FOR DELETE
  TO authenticated
  USING ((SELECT auth.uid()) = user_id);
