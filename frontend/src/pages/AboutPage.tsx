import { Link } from 'react-router-dom';
import { Cpu, FileText, Globe, Scale, ShieldAlert } from 'lucide-react';
import { PublicLayout } from '@/components/layout/PublicLayout';
import { ArchivalFolder } from '@/components/bureau/ArchivalFolder';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';

export function AboutPage() {
  return (
    <PublicLayout>
      <div className="mx-auto max-w-5xl space-y-8 px-4 py-10 sm:px-6">
        <ArchivalFolder
          caseId="BUREAU // DOSSIER"
          classification="ABOUT JOBGUARD"
          title="About the JobGuard Investigative Bureau"
          subtitle="Built from scratch as an independent recruitment-fraud investigation platform."
          headerRight={<Badge variant="brass">Hybrid Detection Architecture</Badge>}
        >
          <div className="space-y-6">
            <p className="font-sans text-base leading-relaxed text-ink-secondary">
              Employment fraud targets job seekers and students through forged offer letters,
              paid-internship traps, spoofed HR emails, task-scam WhatsApp messages, and
              lookalike portals. JobGuard combines deterministic fraud rules, structured AI
              reasoning, document/OCR forensics, and external threat intelligence into clear,
              inspectable case dossiers.
            </p>

            <div className="grid gap-4 md:grid-cols-3">
              <Card>
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="h-4 w-4 text-burgundy" />
                    <CardTitle>Rule-Based Guard</CardTitle>
                  </div>
                </CardHeader>
                <CardContent className="font-sans text-sm text-ink-secondary">
                  Detects upfront payment demands, unrealistic compensation, artificial urgency,
                  free-webmail impersonation, and premature identity requests.
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <Cpu className="h-4 w-4 text-olive" />
                    <CardTitle>Contextual AI Engine</CardTitle>
                  </div>
                </CardHeader>
                <CardContent className="font-sans text-sm text-ink-secondary">
                  Evaluates intent and linguistic inconsistencies with Pydantic-validated JSON
                  schemas—strictly treating user content as untrusted data.
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <div className="flex items-center gap-2">
                    <Globe className="h-4 w-4 text-forest" />
                    <CardTitle>External Verification</CardTitle>
                  </div>
                </CardHeader>
                <CardContent className="font-sans text-sm text-ink-secondary">
                  Integrates modular adapters for Google Safe Browsing, VirusTotal, and
                  WHOIS/RDAP, degrading gracefully when credentials are absent.
                </CardContent>
              </Card>
            </div>

            <div className="rounded-dossier border border-rule-strong bg-parchment/80 p-5">
              <div className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-ink">
                <FileText className="h-4 w-4 text-brass-dark" />
                <span>Document &amp; Evidence Processing Stack</span>
              </div>
              <p className="mt-2 font-sans text-sm leading-relaxed text-ink-secondary">
                Backend pipelines support FastAPI + Pydantic v2, Supabase PostgreSQL/Auth/Storage,
                PyMuPDF for PDFs, python-docx for Word offer letters, Tesseract OCR for
                screenshots, and Python email header parsing.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <Link to="/workspace">
                <Button variant="primary">
                  <Scale className="h-4 w-4" />
                  Launch Detection Workspace
                </Button>
              </Link>
              <Link to="/community">
                <Button variant="outline">View Community Scam Ledger</Button>
              </Link>
            </div>
          </div>
        </ArchivalFolder>
      </div>
    </PublicLayout>
  );
}
