# JobGuard Bureau API Documentation (Phase 5)

Base URL (local development): `http://localhost:8000`
Interactive Swagger Docs: `GET /api/docs`

---

## Authentication & Security

- Analysis endpoints (`/api/analyze/job`, `/api/analyze/internship`, `/api/analyze/message`, `/api/analyze/email`, `/api/analyze/url`, `/api/analyze/document`, `/api/analyze/offer-letter`) support **guest access** (no `Authorization` header required) as well as **authenticated access** (`Authorization: Bearer <supabase_access_token>`):
  - **Guest requests** return complete temporary results (`id: null`, `persisted: false`) without writing to PostgreSQL or Storage, and always force `retain_original: false` and `allow_virustotal_submission: false`.
  - **Malformed, invalid, or expired Bearer tokens** always fail with `401 Unauthorized` (never downgraded to guest).
- Private archive, account, and storage endpoints (`/api/analyses*`, `/api/account/*`, `/api/files/*`) strictly require a valid Supabase Auth JWT.
- User identity (`user_id`) is derived strictly from the verified JWT. Requests containing unexpected fields (such as spoofed `user_id` or `risk_score`) are rejected with `422 Unprocessable Entity`.
- **Abuse & Flood Safeguards:** Analysis endpoints apply process-local, in-memory infrastructure sliding-window flood limits (`RATE_LIMIT_PER_MINUTE`, default `30/min`), concurrency protection (`ANALYSIS_MAX_CONCURRENT`), and trusted-proxy IP resolution (`TRUSTED_PROXY_IPS`) without imposing arbitrary per-user/guest quotas. Before deploying behind a reverse proxy (such as Render), configure `TRUSTED_PROXY_IPS` with your hosting provider's verified proxy IPs/CIDRs—if left empty, untrusted `X-Forwarded-For` headers are ignored and multiple visitors behind the proxy may share one rate-limit bucket. Multi-worker production scaling requires replacing the process-local limiter with a shared store such as Redis.
- **Persistence under RLS:** For authenticated callers, FastAPI forwards the verified JWT using `SUPABASE_ANON_KEY` to insert and read `public.analyses` and `public.analysis_flags` under PostgreSQL Row Level Security.

---

## 1. Health & Module Discovery

### `GET /api/health`
Public readiness endpoint reporting active phase and non-sensitive integration booleans.

### `GET /api/meta/modules`
Lists all 7 bureau modules and marks Phase 4 active endpoints vs upcoming Phase 6 modules.

---

## 2. Detection Endpoints (Phase 4 Rule-Based Engine)

### `POST /api/analyze/job`
**Request:**
```json
{
  "title": "Remote Data Entry Specialist",
  "company_name": "QuickHire Solutions",
  "recruiter_contact": "hr.quickhire@gmail.com",
  "salary_text": "$4,800/week",
  "content": "No interview required. Remit $149 refundable deposit via Zelle within 24 hours.",
  "retain_original": false
}
```

### `POST /api/analyze/internship`
**Request:**
```json
{
  "title": "Cloud Internship",
  "organization_name": "EduSpark",
  "recruiter_contact": "placement@yahoo.com",
  "stipend_text": "Unpaid",
  "content": "Guaranteed MNC certificate internship! Pay $65 registration fee today.",
  "retain_original": false
}
```

### `POST /api/analyze/message`
**Request:**
```json
{
  "title": "WhatsApp Task Solicitation",
  "platform": "WhatsApp",
  "sender_handle": "+1-555-0194",
  "content": "Earn $250 daily rating hotel listings. Reply YES and recharge wallet to unlock VIP task tier.",
  "retain_original": false
}
```

### `POST /api/analyze/email`
**Request:**
```json
{
  "subject": "Immediate Executive Offer",
  "sender_email": "careers@example-corp.info",
  "reply_to_email": "offer.desk@gmail.com",
  "raw_headers": "Authentication-Results: spf=fail",
  "content": "Send passport scan and $120 courier fee within 24 hours.",
  "retain_original": false
}
```

### `POST /api/analyze/url`
Validates all submitted HTTP/HTTPS URLs (primary + optional `additional_urls`), performs bounded `HEAD`/conditional HTML `<title>` inspection via pinned-IP SSRF transport, runs deterministic URL heuristics across every URL, merges Gemini contextual analysis, and reconciles Google Safe Browsing, passive/consented VirusTotal, and RDAP checks. Query parameters are stripped unless an authenticated user explicitly passes `retain_original: true`; `allow_virustotal_submission` defaults to `false` and is always forced `false` for guests.

**Request:**
```json
{
  "title": "Suspicious Onboarding Portal Links",
  "url": "https://careers-quickhire.top/apply?token=redacted",
  "additional_urls": [
    "http://bit.ly/job-onboarding"
  ],
  "context_notes": "Sent via WhatsApp asking for ID upload and registration fee.",
  "retain_original": false,
  "allow_virustotal_submission": false,
  "save_report": false
}
```

### `POST /api/analyze/document`
Accepts multipart/form-data document and screenshot uploads (**PDF**, **DOCX**, **TXT**, **EML**, **PNG**, **JPG/JPEG**, **WEBP**, `<= 10 MB`), extracts bounded text/metadata/URLs via `SecureDocumentParser` (using local OCR automatically for raster images and scanned/image-only PDF pages while keeping native text extraction for text pages), runs deterministic rules, Gemini contextual analysis, and SSRF-safe embedded URL checks, and returns an `InvestigationReport`.

- **Multipart fields:** `file` (required binary upload), `title` (optional), `context_notes` (optional), `retain_original` (default `false`), `allow_virustotal_submission` (default `false`), `save_report` (default `false`).
- **Persistence & retention:** Guests never persist to PostgreSQL or Storage (`id: null`, `persisted: false`, `is_saved: false`). Authenticated users persist reports only when `save_report=true`, and retain original files in private `investigation-uploads` Storage only when both `save_report=true` and `retain_original=true`.

### `POST /api/analyze/offer-letter`
Dedicated offer-letter and appointment-letter fraud investigation endpoint accepting the same multipart/form-data document and screenshot formats (**PDF**, **DOCX**, **TXT**, **EML**, **PNG**, **JPG/JPEG**, **WEBP**, `<= 10 MB`). Reuses `SecureDocumentParser`, local OCR for raster images and scanned PDF pages, dedicated offer-letter deterministic rules, Gemini contextual analysis, and SSRF-safe embedded URL inspection, returning an `InvestigationReport` with `module: "offer_letter"`.

- **Multipart fields:** `file` (required binary upload), `title` (optional), `claimed_company` (optional), `recruiter_email` (optional), `offered_compensation` (optional), `context_notes` (optional), `retain_original` (default `false`), `allow_virustotal_submission` (default `false`), `save_report` (default `false`).
- **Persistence & retention:** Same guest-first non-persistence and authenticated `save_report` / `retain_original` private-storage controls as `/api/analyze/document`.

### Standard Response (`200 OK`)
```json
{
  "id": "b6d8e0b2-...",
  "case_id": "JG-8A12F3C4",
  "module": "job",
  "title": "Remote Data Entry Specialist",
  "subject_preview": "Remote Data Entry Specialist QuickHire Solutions...",
  "deterministic_risk_score": 84,
  "risk_score": 100,
  "scoring_formula": "min(100, deterministic_risk_score + ai_risk_adjustment)",
  "verdict": "High Risk",
  "verdict_key": "fake",
  "analysis_mode": "hybrid_rule_and_ai",
  "reasons": [
    "[PAY-01] Advance Fee or Security Deposit Demand: ..."
  ],
  "red_flags": [
    {
      "code": "PAY-01",
      "title": "Advance Fee or Security Deposit Demand",
      "severity": "critical",
      "explanation": "...",
      "evidence_excerpt": "...remit a $149 refundable..."
    }
  ],
  "trust_indicators": [],
  "evidence": [
    {
      "exhibit_code": "EXH-01",
      "source": "Rule Engine (Phase 4)",
      "summary": "Advance Fee or Security Deposit Demand",
      "excerpt": "..."
    }
  ],
  "ai_explanation": "Contextual assessment explaining how the upfront payment clause and consumer webmail contradict legitimate hiring...",
  "ai_analysis": {
    "status": "completed",
    "provider": "gemini",
    "model": "gemini-3.5-flash-lite",
    "contextual_assessment": "...",
    "suspicious_patterns": ["..."],
    "supporting_observations": ["..."],
    "missing_information": ["Official corporate domain verification is pending Phase 6."],
    "confidence": "high",
    "additional_precautions": ["..."],
    "contextual_risk_level": "high",
    "ai_risk_adjustment": 35,
    "fallback_reason": null
  },
  "recommendations": [
    "Never pay upfront deposits, training charges, or equipment fees to secure a job or internship."
  ],
  "recommended_precautions": [
    "Never pay upfront deposits, training charges, or equipment fees to secure a job or internship."
  ],
  "external_verification": {
    "google_safe_browsing": "unavailable",
    "virustotal": "unavailable",
    "whois_rdap": "unavailable",
    "notes": [
      "Phase 4 runs deterministic rules only; company verification and URL reputation checks are not active yet."
    ]
  },
  "persisted": true,
  "is_saved": false,
  "investigator_note": "",
  "created_at": "2026-12-13T10:45:00Z"
}
```

---

## 3. Private Case History & Account Endpoints

- `GET /api/analyses` — List authenticated user's persisted analyses (RLS-scoped).
- `GET /api/analyses/{analysis_id}` — Fetch single analysis by UUID or `case_id` (RLS-scoped).
- `DELETE /api/analyses/{analysis_id}` — Delete user-owned analysis and linked storage files.
- `POST /api/files/upload` — Upload validated attachment (`<= 10 MB`) to private `investigation-uploads` bucket.
- `GET /api/files/{file_id}/signed-url` — Generate 60-second signed download URL for owner.
- `DELETE /api/files/{file_id}` — Delete owned attachment from private bucket & database.
- `GET /api/account/me` | `GET /api/account/export` | `DELETE /api/account/me`
