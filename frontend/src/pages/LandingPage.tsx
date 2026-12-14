import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Briefcase,
  CheckCircle2,
  Cpu,
  FileSearch,
  FileText,
  Globe,
  GraduationCap,
  Link2,
  Lock,
  Mail,
  MessageSquareWarning,
  ScanEye,
  ShieldAlert,
} from 'lucide-react';
import { PublicLayout } from '@/components/layout/PublicLayout';
import { ArchivalFolder } from '@/components/bureau/ArchivalFolder';
import { BureauStamp } from '@/components/bureau/BureauStamp';
import { EvidenceCard } from '@/components/bureau/EvidenceCard';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';

const SCAM_THREATS = [
  'Fake job listings & ghost postings',
  'Paid-internship & certificate traps',
  'Fraudulent recruitment emails',
  'WhatsApp, Telegram & SMS task scams',
  'Phishing links & lookalike portals',
  'Forged offer & appointment letters',
  'Suspicious certificates & documents',
  'Screenshot-based recruitment scams',
  'Company & recruiter impersonation',
  'Advance fee & payment demands',
];

const DESKS = [
  { icon: Briefcase, code: 'DESK-01', title: 'Job Listings', desc: 'Unrealistic pay, fee traps & ghost-job markers.' },
  { icon: GraduationCap, code: 'DESK-02', title: 'Internships', desc: 'Training-fee schemes & fake campus tie-ups.' },
  { icon: Mail, code: 'DESK-03', title: 'Emails', desc: 'Reply-To spoofing & free-webmail impersonation.' },
  { icon: MessageSquareWarning, code: 'DESK-04', title: 'Messages', desc: 'WhatsApp/Telegram prepaid task-scam scripts.' },
  { icon: Link2, code: 'DESK-05', title: 'Suspicious URLs', desc: 'RDAP age, Safe Browsing & VirusTotal checks.' },
  { icon: FileText, code: 'DESK-06', title: 'PDF & Offer Letters', desc: 'PyMuPDF & python-docx metadata forensics.' },
  { icon: ScanEye, code: 'DESK-07', title: 'Screenshots', desc: 'Tesseract OCR extraction on chat captures.' },
];

export function LandingPage() {
  return (
    <PublicLayout>
      {/* Hero Broadsheet Dispatch */}
      <section className="mx-auto max-w-6xl px-4 pt-10 sm:px-6">
        <div className="paper-surface rounded-dossier border-2 border-ink p-6 shadow-dossier sm:p-10">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-rule-strong pb-4">
            <span className="typewriter-label">
              Official Dispatch // Recruitment Fraud Intelligence Desk
            </span>
            <BureauStamp verdict="High Risk" />
          </div>

          <div className="mt-6 grid gap-8 lg:grid-cols-12 lg:items-center">
            <div className="lg:col-span-7">
              <h1 className="font-serif text-4xl font-extrabold leading-[1.1] text-ink sm:text-5xl">
                Verify Every Job Offer Before You Trust It.
              </h1>
              <p className="mt-4 font-sans text-base leading-relaxed text-ink-secondary sm:text-lg">
                JobGuard is an AI-powered fraud investigation bureau for job seekers and campus
                placement teams. Submit listings, offer letters, recruitment emails, chat
                messages, URLs, or screenshots to receive structured evidence—never guesswork.
              </p>

              <div className="mt-7 flex flex-wrap items-center gap-3">
                <Link to="/workspace">
                  <Button variant="primary" size="lg">
                    <FileSearch className="h-4 w-4" />
                    Open Detection Workspace
                  </Button>
                </Link>
                <Link to="/demo-dossier">
                  <Button variant="outline" size="lg">
                    Inspect Sample Dossier
                    <ArrowRight className="h-4 w-4" />
                  </Button>
                </Link>
                <Link to="/dashboard">
                  <Button variant="ghost" size="lg">
                    Control Room
                  </Button>
                </Link>
              </div>

              <div className="mt-6 flex flex-wrap gap-4 border-t border-rule pt-4 font-mono text-xs text-ink-muted">
                <span className="inline-flex items-center gap-1.5">
                  <Lock className="h-3.5 w-3.5 text-forest" /> Untrusted-Input Isolation
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Cpu className="h-3.5 w-3.5 text-olive" /> Hybrid Rule + AI Engine
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Globe className="h-3.5 w-3.5 text-brass-dark" /> Evidence-Backed Verdicts
                </span>
              </div>
            </div>

            {/* Right Column: Sample Dossier Card */}
            <div className="lg:col-span-5">
              <ArchivalFolder
                caseId="JG-SAMPLE-0142"
                classification="SAMPLE EXHIBIT"
                title="Offer Letter Triage"
                subtitle="Preview of structured bureau output"
                headerRight={<BureauStamp verdict="High Risk" tilted />}
              >
                <div className="space-y-3">
                  <div className="flex items-center justify-between rounded-dossier border border-rule bg-parchment/80 px-3 py-2 font-mono text-xs">
                    <span>Composite Risk Index</span>
                    <span className="font-bold text-burgundy">88 / 100</span>
                  </div>
                  <EvidenceCard
                    exhibitCode="EXH-01"
                    kind="red-flag"
                    title="Refundable Laptop Deposit Demand"
                    source="Rule Guard"
                    evidenceText='"Remit $185 refundable workstation deposit prior to onboarding."'
                  />
                  <EvidenceCard
                    exhibitCode="EXH-02"
                    kind="unverified"
                    title="Domain Reputation Status"
                    source="External Intel"
                    evidenceText="Sample preview — live RDAP/Safe Browsing activates in Phase 6."
                  />
                </div>
              </ArchivalFolder>
            </div>
          </div>
        </div>
      </section>

      {/* 10 Scam Categories Banner */}
      <section className="mx-auto mt-12 max-w-6xl px-4 sm:px-6">
        <div className="parchment-surface rounded-dossier border border-rule-strong p-6">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule-strong pb-3">
            <h2 className="font-serif text-2xl font-bold text-ink">
              Ten Fraud Typologies Under Bureau Surveillance
            </h2>
            <Badge variant="burgundy">
              <ShieldAlert className="h-3 w-3" /> Active Coverage Scope
            </Badge>
          </div>
          <div className="mt-4 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
            {SCAM_THREATS.map((threat, idx) => (
              <div
                key={threat}
                className="flex items-start gap-2 rounded-dossier border border-rule bg-parchment-ivory px-3 py-2.5"
              >
                <span className="font-mono text-[11px] font-semibold text-brass-dark">
                  {String(idx + 1).padStart(2, '0')}
                </span>
                <span className="font-sans text-xs font-medium text-ink">{threat}</span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Investigation Desks */}
      <section className="mx-auto mt-12 max-w-6xl px-4 sm:px-6">
        <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-rule-strong pb-2">
          <h2 className="font-serif text-2xl font-bold text-ink">
            Specialized Investigation Desks
          </h2>
          <Link to="/workspace" className="font-mono text-xs font-semibold text-olive hover:underline">
            Launch Workspace -&gt;
          </Link>
        </div>

        <div className="mt-5 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {DESKS.map((desk) => {
            const Icon = desk.icon;
            return (
              <Card key={desk.code} className="hover:border-olive transition-colors">
                <CardContent className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[11px] font-semibold text-brass-dark">
                      {desk.code}
                    </span>
                    <Icon className="h-4 w-4 text-olive" />
                  </div>
                  <h3 className="font-serif text-lg font-bold text-ink">{desk.title}</h3>
                  <p className="font-sans text-xs leading-relaxed text-ink-secondary">
                    {desk.desc}
                  </p>
                </CardContent>
              </Card>
            );
          })}

          <Card className="border-olive bg-olive text-parchment">
            <CardContent className="flex h-full flex-col justify-between space-y-3">
              <div>
                <span className="font-mono text-[11px] uppercase tracking-widest text-brass-light">
                  DESK-08 // Combined
                </span>
                <h3 className="mt-1 font-serif text-lg font-bold text-parchment">
                  Offer &amp; Appointment Letters
                </h3>
                <p className="mt-1 font-sans text-xs leading-relaxed text-parchment/80">
                  Submit PDFs, DOCX files, or pasted appointment clauses for combined document and
                  impersonation review.
                </p>
              </div>
              <Link to="/workspace?type=offer_letter">
                <Button variant="brass" size="sm" className="w-full">
                  Inspect Offer Letter
                </Button>
              </Link>
            </CardContent>
          </Card>
        </div>
      </section>

      {/* Hybrid Verification Methodology */}
      <section className="mx-auto mt-12 max-w-6xl px-4 sm:px-6">
        <div className="grid gap-5 md:grid-cols-3">
          {[
            {
              step: 'STAGE 01',
              title: 'Deterministic Rule Engine',
              desc: 'Flags advance-fee clauses, urgency coercion, sensitive PII requests, and unofficial free-webmail domains.',
            },
            {
              step: 'STAGE 02',
              title: 'Sandboxed AI Context Engine',
              desc: 'Analyzes intent and anomalies while treating all submitted text as untrusted data—never executable instructions.',
            },
            {
              step: 'STAGE 03',
              title: 'External Intel & Attestation',
              desc: 'Queries Google Safe Browsing, VirusTotal, and WHOIS/RDAP (Phase 6). Unavailable checks stay clearly marked.',
            },
          ].map((item) => (
            <div
              key={item.step}
              className="paper-surface rounded-dossier border border-rule-strong p-5 shadow-card"
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-semibold text-brass-dark">{item.step}</span>
                <CheckCircle2 className="h-4 w-4 text-forest" />
              </div>
              <h3 className="mt-2 font-serif text-xl font-bold text-ink">{item.title}</h3>
              <p className="mt-1.5 font-sans text-sm leading-relaxed text-ink-secondary">
                {item.desc}
              </p>
            </div>
          ))}
        </div>
      </section>
    </PublicLayout>
  );
}
