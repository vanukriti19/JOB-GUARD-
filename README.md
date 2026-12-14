# JobGuard — Bureau of Employment Fraud & Recruitment Intelligence

An independent, AI-powered fraud detection and investigation platform built with a **1940s Vintage Investigative Bureau** aesthetic.

## Architecture

- **`frontend/`**: React + TypeScript + Vite + Tailwind CSS + shadcn/ui-compatible primitives + Lucide React
- **`backend/`**: Python + FastAPI + Pydantic v2
- **`supabase/`**: PostgreSQL schema, Row Level Security (RLS), Auth & Private Storage configuration (Phase 3)

## Phase Roadmap

1. **Phase 1**: Project initialization, folder structure, configuration, and Vintage Investigative Bureau design system *(Current)*
2. **Phase 2**: Complete vintage frontend & 12 responsive pages
3. **Phase 3**: Supabase schema, RLS policies, Auth & private storage buckets
4. **Phase 4**: FastAPI core endpoints, auth verification, rate limiting & security middleware
5. **Phase 5**: Hybrid rule-based + AI detection engine
6. **Phase 6**: PyMuPDF, Tesseract OCR, python-docx, email & SSRF-safe URL/WHOIS/Safe Browsing/VirusTotal modules
7. **Phase 7**: Dashboard, case archives, saved reports & community scam reports integration
8. **Phase 8**: Security audit, accuracy evaluation, and Vercel/Render deployment preparation

## Quick Start (Phase 1)

### Frontend
```bash
cd frontend
cp .env.example .env
npm install
npm run dev
```

### Backend
```bash
cd backend
cp .env.example .env
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
