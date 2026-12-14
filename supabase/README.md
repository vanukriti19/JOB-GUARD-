# Supabase Database, Auth & Storage Setup (Phase 3)

## Migration Files
Execute these scripts **in order** inside your new Supabase project's **SQL Editor** (only after reviewing and confirming):

1. `migrations/001_schema.sql` — Creates `profiles`, `analyses`, `analysis_flags`, `uploaded_files`, `community_reports` (+ `public_community_reports` safe view), `user_feedback`, indexes, and signup profile trigger.
2. `migrations/002_rls_policies.sql` — Enables & forces Row Level Security (RLS) on all tables, isolates private user data, blocks ordinary users from moderating or seeing `reporter_id`.
3. `migrations/003_storage.sql` — Provisions the private `investigation-uploads` bucket (10 MB cap, MIME whitelist, owner-scoped folder policies).

## Required Dashboard Settings
1. **Authentication -> Providers -> Email**: Ensure **Enable Email provider** and **Confirm email** are turned ON.
2. **Authentication -> URL Configuration**:
   - **Site URL**: `http://localhost:5173` (update to your Vercel URL in production)
   - **Redirect URLs**: Add `http://localhost:5173/login`, `http://localhost:5173/dashboard`, `http://localhost:5173/login?mode=update-password`
3. **Storage -> Buckets**: Confirm `investigation-uploads` shows **Private** (`public = false`).
4. **API Keys**:
   - Copy **Project URL** & **anon public key** into `frontend/.env` (`VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`) and `backend/.env`.
   - Copy **service_role secret** & **JWT Secret** ONLY into `backend/.env` (`SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_JWT_SECRET`). **Never** place `service_role` in `frontend/`.
