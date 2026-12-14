import { Link } from 'react-router-dom';
import { ArrowLeft, CheckCircle2, ShieldAlert } from 'lucide-react';
import { PublicLayout } from '@/components/layout/PublicLayout';
import { ArchivalFolder } from '@/components/bureau/ArchivalFolder';
import { BureauStamp } from '@/components/bureau/BureauStamp';
import { EvidenceCard } from '@/components/bureau/EvidenceCard';
import { BureauAlert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { SAMPLE_CASES } from '@/data/sampleCases';

export function DemoDossierPage() {
  const demo = SAMPLE_CASES[0];

  return (
    <PublicLayout>
      <div className="mx-auto max-w-5xl space-y-6 px-4 py-10 sm:px-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Link to="/">
            <Button variant="outline" size="sm">
              <ArrowLeft className="h-3.5 w-3.5" />
              Back to Landing
            </Button>
          </Link>
          <Link to="/register">
            <Button variant="primary" size="sm">
              Create Private Account
            </Button>
          </Link>
        </div>

        <BureauAlert tone="warning" title="Explicit Public Demo Exhibit">
          This page displays an illustrative sample dossier ({demo.case_id}) so prospective
          users can inspect the report layout before registering. Authenticated user views never mix
          sample records with your private investigations.
        </BureauAlert>

        <ArchivalFolder
          caseId={demo.case_id}
          classification="PUBLIC DEMO EXHIBIT"
          title={demo.title}
          subtitle={demo.subject_preview}
          headerRight={<BureauStamp verdict={demo.verdict} tilted />}
        >
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-dossier border border-rule bg-parchment/80 p-4 font-mono text-xs">
              <span>Risk Score: {demo.risk_score} / 100</span>
              <Badge variant="brass">Demo Data Only</Badge>
            </div>

            <p className="font-sans text-sm leading-relaxed text-ink-secondary">
              {demo.ai_explanation}
            </p>

            <div className="grid gap-3 md:grid-cols-2">
              {demo.evidence.map((ev) => (
                <EvidenceCard
                  key={ev.exhibit_code}
                  exhibitCode={ev.exhibit_code}
                  kind={ev.source.toLowerCase().includes('pending') ? 'unverified' : 'red-flag'}
                  title={ev.summary}
                  source={ev.source}
                  evidenceText={ev.excerpt || ''}
                />
              ))}
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div className="rounded-dossier border border-rule bg-parchment/75 p-4">
                <span className="typewriter-label block pb-2">Trust Signals</span>
                {demo.trust_indicators.map((t) => (
                  <p key={t} className="flex items-start gap-2 font-sans text-xs text-ink">
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-forest" />
                    <span>{t}</span>
                  </p>
                ))}
              </div>
              <div className="rounded-dossier border border-rule bg-parchment/75 p-4">
                <span className="typewriter-label block pb-2">Recommended Precautions</span>
                <ul className="space-y-1.5">
                  {demo.recommended_precautions.map((p) => (
                    <li
                      key={p}
                      className="flex items-start gap-2 font-sans text-xs text-ink-secondary"
                    >
                      <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amberwarn" />
                      <span>{p}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </ArchivalFolder>
      </div>
    </PublicLayout>
  );
}
