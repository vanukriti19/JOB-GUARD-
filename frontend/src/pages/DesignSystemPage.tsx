import { useEffect, useState } from 'react';
import {
  FileSearch,
  Mail,
  MessageSquareWarning,
  Link2,
  FileText,
  ScanEye,
  Briefcase,
  GraduationCap,
  Lock,
  CheckCircle2,
  AlertCircle,
} from 'lucide-react';
import { Masthead } from '@/components/bureau/Masthead';
import { ArchivalFolder } from '@/components/bureau/ArchivalFolder';
import { BureauStamp } from '@/components/bureau/BureauStamp';
import { EvidenceCard } from '@/components/bureau/EvidenceCard';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  BUREAU_PALETTE,
  DETECTION_MODULES,
  VERDICT_META,
  type VerdictType,
} from '@/styles/bureau-tokens';

interface HealthPayload {
  status: string;
  service: string;
  phase: string;
  integrations?: Record<string, boolean>;
}

const MODULE_ICONS: Record<string, typeof Briefcase> = {
  job: Briefcase,
  internship: GraduationCap,
  email: Mail,
  message: MessageSquareWarning,
  url: Link2,
  document: FileText,
  image: ScanEye,
};

const PALETTE_SWATCHES = [
  { name: 'Antique Parchment', hex: BUREAU_PALETTE.parchment, role: 'Primary Ground' },
  { name: 'Aged Parchment', hex: BUREAU_PALETTE.parchmentDeep, role: 'Folder & Panel Base' },
  { name: 'Deep Olive', hex: BUREAU_PALETTE.olive, role: 'Header & Primary Action' },
  { name: 'Forest Green', hex: BUREAU_PALETTE.forest, role: 'Cleared / Verified Ink' },
  { name: 'Archival Ink', hex: BUREAU_PALETTE.ink, role: 'Headings & Body Copy' },
  { name: 'Muted Burgundy', hex: BUREAU_PALETTE.burgundy, role: 'High-Risk Warning' },
  { name: 'Antique Brass', hex: BUREAU_PALETTE.brass, role: 'Accents & Seal Trim' },
];

export function DesignSystemPage() {
  const [apiStatus, setApiStatus] = useState<'checking' | 'online' | 'offline'>('checking');
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [selectedVerdict, setSelectedVerdict] = useState<VerdictType>('High Risk');

  const apiBase = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';

  useEffect(() => {
    let active = true;
    fetch(`${apiBase}/api/health`)
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return (await res.json()) as HealthPayload;
      })
      .then((data) => {
        if (!active) return;
        setHealth(data);
        setApiStatus('online');
      })
      .catch(() => {
        if (!active) return;
        setApiStatus('offline');
      });

    return () => {
      active = false;
    };
  }, [apiBase]);

  return (
    <div className="min-h-screen pb-16">
      <Masthead apiStatus={apiStatus} />

      <main className="mx-auto max-w-6xl space-y-10 px-4 pt-8 sm:px-6">
        {/* Broadsheet Lead Section */}
        <section className="grid gap-6 lg:grid-cols-12">
          <div className="lg:col-span-8">
            <div className="paper-surface rounded-dossier border border-rule-strong p-6 shadow-dossier">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule pb-3">
                <span className="typewriter-label">Dispatch No. JG-001 // System Architecture</span>
                <Badge variant="olive">Phase 1 Ready</Badge>
              </div>

              <h2 className="mt-4 font-serif text-3xl font-bold leading-tight text-ink sm:text-4xl">
                A 1940s Investigative Bureau Reimagined for Modern Recruitment Fraud Defense
              </h2>

              <p className="mt-3 font-sans text-base leading-relaxed text-ink-secondary">
                JobGuard examines suspicious job listings, internship offers, recruitment emails,
                chat messages, URLs, PDFs, and screenshots using a hybrid rule-based, AI
                contextual, and external verification pipeline. Every finding is anchored to
                inspectable evidence—never unverified claims.
              </p>

              <div className="mt-6 flex flex-wrap items-center gap-3">
                <Button variant="primary">
                  <FileSearch className="h-4 w-4" />
                  Inspect Detection Modules
                </Button>
                <Button variant="outline">
                  <Lock className="h-4 w-4" />
                  Security &amp; RLS Architecture
                </Button>
              </div>
            </div>
          </div>

          {/* Live Backend Readiness Card */}
          <div className="lg:col-span-4">
            <Card className="h-full">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <span className="typewriter-label">Bureau Telemetry</span>
                  <Badge variant={apiStatus === 'online' ? 'forest' : 'brass'}>
                    {apiStatus === 'online' ? 'Online' : 'Offline / Standby'}
                  </Badge>
                </div>
                <CardTitle>FastAPI Service Readiness</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <p className="font-mono text-xs text-ink-muted">
                  Endpoint: <span className="text-ink">{apiBase}/api/health</span>
                </p>

                {health ? (
                  <div className="space-y-2 rounded-dossier border border-rule bg-parchment/70 p-3">
                    <div className="flex items-center justify-between font-mono text-xs">
                      <span>Service</span>
                      <span className="font-semibold text-forest">{health.service}</span>
                    </div>
                    <div className="flex items-center justify-between font-mono text-xs">
                      <span>Phase</span>
                      <span>{health.phase}</span>
                    </div>
                    {health.integrations && (
                      <div className="border-t border-rule pt-2">
                        <span className="typewriter-label block pb-1.5">
                          Configured Credentials
                        </span>
                        <ul className="space-y-1 font-mono text-[11px]">
                          {Object.entries(health.integrations).map(([key, configured]) => (
                            <li key={key} className="flex items-center justify-between">
                              <span className="uppercase">{key}</span>
                              {configured ? (
                                <span className="inline-flex items-center gap-1 text-forest">
                                  <CheckCircle2 className="h-3 w-3" /> Set
                                </span>
                              ) : (
                                <span className="inline-flex items-center gap-1 text-ink-muted">
                                  <AlertCircle className="h-3 w-3" /> Missing Key
                                </span>
                              )}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="rounded-dossier border border-rule bg-parchment/70 p-3 font-mono text-xs text-ink-secondary">
                    Start the FastAPI backend on port 8000 to verify live integration status and
                    missing credential diagnostics.
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </section>

        {/* Color Palette & Typography */}
        <section className="space-y-4">
          <div className="flex items-baseline justify-between border-b border-rule-strong pb-2">
            <h2 className="font-serif text-2xl font-bold text-ink">
              I. Archival Color &amp; Typography Tokens
            </h2>
            <span className="typewriter-label">Design System Specification</span>
          </div>

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-7">
            {PALETTE_SWATCHES.map((swatch) => (
              <div
                key={swatch.hex}
                className="paper-surface rounded-dossier border border-rule-strong p-2.5 shadow-sm"
              >
                <div
                  className="h-14 w-full rounded-dossier border border-ink/20"
                  style={{ backgroundColor: swatch.hex }}
                />
                <p className="mt-2 font-serif text-sm font-bold leading-tight text-ink">
                  {swatch.name}
                </p>
                <p className="font-mono text-[11px] text-ink-muted">{swatch.hex}</p>
                <p className="mt-0.5 font-sans text-[11px] text-ink-secondary">{swatch.role}</p>
              </div>
            ))}
          </div>

          <div className="grid gap-4 md:grid-cols-3">
            <Card>
              <CardContent className="space-y-1.5">
                <span className="typewriter-label">Display Serif // Playfair Display</span>
                <p className="font-serif text-2xl font-bold text-ink">
                  Case File Verdict Summary
                </p>
                <p className="font-editorial text-lg italic text-ink-secondary">
                  Cormorant Garamond editorial subheadings
                </p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="space-y-1.5">
                <span className="typewriter-label">Body Sans // DM Sans</span>
                <p className="font-sans text-sm leading-relaxed text-ink">
                  Clean, legible body typography for explanations, precautions, and long-form
                  investigative findings.
                </p>
              </CardContent>
            </Card>
            <Card>
              <CardContent className="space-y-1.5">
                <span className="typewriter-label">Typewriter Mono // IBM Plex Mono</span>
                <p className="font-mono text-xs leading-relaxed text-ink">
                  CASE-2026-0419 | RISK: 84/100 | RDAP: UNVERIFIED
                </p>
              </CardContent>
            </Card>
          </div>
        </section>

        {/* Interactive Stamp & Archival Dossier Preview */}
        <ArchivalFolder
          caseId="CASE-2026-0001"
          classification="DESIGN SYSTEM EXHIBIT"
          title="Sample Investigative Dossier & Evidence Exhibits"
          subtitle="Demonstration of bureau stamps, verdict classifications, and structured exhibit cards."
          headerRight={<BureauStamp verdict={selectedVerdict} tilted />}
        >
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4 rounded-dossier border border-rule bg-parchment/80 p-4">
              <div>
                <span className="typewriter-label">Preview Stamp Classification</span>
                <p className="mt-1 font-sans text-sm text-ink-secondary">
                  {VERDICT_META[selectedVerdict].description}
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {(['Likely Genuine', 'Suspicious', 'High Risk'] as VerdictType[]).map((v) => (
                  <Button
                    key={v}
                    size="sm"
                    variant={selectedVerdict === v ? 'primary' : 'outline'}
                    onClick={() => setSelectedVerdict(v)}
                  >
                    {v}
                  </Button>
                ))}
              </div>
            </div>

            <div className="grid gap-4 md:grid-cols-3">
              <EvidenceCard
                exhibitCode="EXH-01"
                kind="red-flag"
                title="Advance Security Deposit Demand"
                source="Rule Engine // Payment Guard"
                evidenceText='"Payable refundable laptop registration fee of $185 prior to onboarding."'
              />
              <EvidenceCard
                exhibitCode="EXH-02"
                kind="unverified"
                title="Domain Registration Pending RDAP"
                source="External Intel // WHOIS"
                evidenceText="Recruiter domain verification awaits live WHOIS/RDAP check in Phase 6."
              />
              <EvidenceCard
                exhibitCode="EXH-03"
                kind="trust"
                title="Standard HTTPS Portal Structure"
                source="URL Inspector // TLS"
                evidenceText="Target link uses standard HTTPS without credential-harvesting query tokens."
              />
            </div>

            {/* UI Primitives Row */}
            <div className="bureau-rule pt-5">
              <span className="typewriter-label block pb-3">Form &amp; Action Primitives</span>
              <div className="flex flex-wrap items-center gap-3">
                <div className="w-full max-w-xs">
                  <Input placeholder="Enter Case ID or suspect domain..." aria-label="Sample input" />
                </div>
                <Button variant="primary">Primary Olive</Button>
                <Button variant="forest">Forest Verified</Button>
                <Button variant="burgundy">Flag Fraud</Button>
                <Button variant="brass">Brass Seal</Button>
                <Button variant="outline">Outline Paper</Button>
              </div>
            </div>
          </div>
        </ArchivalFolder>

        {/* 7 Detection Modules Overview */}
        <section className="space-y-4">
          <div className="flex items-baseline justify-between border-b border-rule-strong pb-2">
            <h2 className="font-serif text-2xl font-bold text-ink">
              II. Planned Investigation Modules
            </h2>
            <span className="typewriter-label">7 Specialized Desks</span>
          </div>

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {DETECTION_MODULES.map((mod) => {
              const Icon = MODULE_ICONS[mod.id] ?? FileSearch;
              return (
                <Card key={mod.id} className="transition-colors hover:border-olive">
                  <CardContent className="space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-semibold text-brass-dark">
                        {mod.code}
                      </span>
                      <Badge variant="neutral">{mod.inputMode}</Badge>
                    </div>
                    <div className="flex items-center gap-2.5">
                      <div className="flex h-9 w-9 items-center justify-center rounded-dossier border border-rule-strong bg-parchment-deep">
                        <Icon className="h-4 w-4 text-olive" />
                      </div>
                      <h3 className="font-serif text-lg font-bold text-ink">{mod.title}</h3>
                    </div>
                    <p className="font-sans text-sm leading-relaxed text-ink-secondary">
                      {mod.description}
                    </p>
                  </CardContent>
                </Card>
              );
            })}
          </div>
        </section>
      </main>
    </div>
  );
}
