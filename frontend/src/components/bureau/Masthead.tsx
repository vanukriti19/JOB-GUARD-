import { Scale, Shield } from 'lucide-react';
import { Badge } from '@/components/ui/badge';

interface MastheadProps {
  apiStatus: 'checking' | 'online' | 'offline';
}

export function Masthead({ apiStatus }: MastheadProps) {
  return (
    <header className="border-b border-rule-strong bg-parchment-deep/75">
      {/* Top Dispatch Bar */}
      <div className="border-b border-rule bg-olive px-4 py-1.5 text-parchment">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-2 font-mono text-[11px] uppercase tracking-widest">
          <span>Bureau of Employment Fraud &amp; Recruitment Intelligence</span>
          <div className="flex items-center gap-3">
            <span>Phase 1 — Foundation &amp; Design System</span>
            <span className="inline-flex items-center gap-1.5 rounded-dossier border border-parchment/25 px-2 py-0.5">
              <span
                className={
                  apiStatus === 'online'
                    ? 'h-2 w-2 rounded-full bg-emerald-400'
                    : apiStatus === 'offline'
                    ? 'h-2 w-2 rounded-full bg-amber-400'
                    : 'h-2 w-2 rounded-full bg-parchment/60'
                }
              />
              <span>
                API:{' '}
                {apiStatus === 'online'
                  ? 'Connected'
                  : apiStatus === 'offline'
                  ? 'Standby'
                  : 'Probing'}
              </span>
            </span>
          </div>
        </div>
      </div>

      {/* Broadsheet Title Block */}
      <div className="mx-auto max-w-6xl px-4 py-6 sm:px-6">
        <div className="flex flex-col items-start justify-between gap-4 sm:flex-row sm:items-end">
          <div className="flex items-center gap-3.5">
            <div className="flex h-12 w-12 items-center justify-center rounded-dossier border-2 border-olive bg-parchment-ivory shadow-sm">
              <Scale className="h-6 w-6 text-olive" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="typewriter-label">Archival Division // Est. 2026</span>
                <Badge variant="brass">Independent Architecture</Badge>
              </div>
              <h1 className="font-serif text-3xl font-extrabold tracking-tight text-ink sm:text-4xl">
                JOBGUARD BUREAU
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2 font-mono text-xs text-ink-secondary">
            <Shield className="h-4 w-4 text-forest" />
            <span>Evidence-First Recruitment Fraud Verification</span>
          </div>
        </div>

        <div className="bureau-double-rule mt-5" />
      </div>
    </header>
  );
}
