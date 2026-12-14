-- JobGuard Phase 3 Migration 003: Private Storage Bucket & Ownership Policies
-- Non-destructive migration. Review carefully before executing in the Supabase SQL Editor.

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'investigation-uploads',
  'investigation-uploads',
  false,
  10485760,
  ARRAY[
    'application/pdf',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'image/png',
    'image/jpeg',
    'image/webp',
    'message/rfc822',
    'text/plain'
  ]
)
ON CONFLICT (id) DO UPDATE SET
  public = false,
  file_size_limit = EXCLUDED.file_size_limit,
  allowed_mime_types = EXCLUDED.allowed_mime_types;

-- Restrict objects inside 'investigation-uploads' strictly to authenticated owners (<user_id>/...)
-- No anon/public policy and no UPDATE policy are granted on investigation-uploads.
DROP POLICY IF EXISTS "storage_select_own_investigation_uploads" ON storage.objects;
CREATE POLICY "storage_select_own_investigation_uploads"
  ON storage.objects
  FOR SELECT
  TO authenticated
  USING (
    bucket_id = 'investigation-uploads'
    AND (SELECT auth.uid()) IS NOT NULL
    AND (storage.foldername(name))[1] = (SELECT auth.uid())::text
  );

DROP POLICY IF EXISTS "storage_insert_own_investigation_uploads" ON storage.objects;
CREATE POLICY "storage_insert_own_investigation_uploads"
  ON storage.objects
  FOR INSERT
  TO authenticated
  WITH CHECK (
    bucket_id = 'investigation-uploads'
    AND (SELECT auth.uid()) IS NOT NULL
    AND (storage.foldername(name))[1] = (SELECT auth.uid())::text
  );

DROP POLICY IF EXISTS "storage_delete_own_investigation_uploads" ON storage.objects;
CREATE POLICY "storage_delete_own_investigation_uploads"
  ON storage.objects
  FOR DELETE
  TO authenticated
  USING (
    bucket_id = 'investigation-uploads'
    AND (SELECT auth.uid()) IS NOT NULL
    AND (storage.foldername(name))[1] = (SELECT auth.uid())::text
  );
