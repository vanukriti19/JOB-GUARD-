import { FileWarning, CheckCircle2, Info } from 'lucide-react';
import { cn } from '@/lib/utils';
import { Badge } from '@/components/ui/badge';

export type EvidenceKind = 'red-flag' | 'trust' | 'unverified' | 'info';

interface EvidenceCardProps {
  exhibitCode: string;
  kind: EvidenceKind;
  title: string;
  evidenceText: string;
  source: string;
  className?: string;
}

const KIND_STYLES: Record<
  EvidenceKind,
  {
    border: string;
    badge: 'burgundy' | 'forest' | 'brass' | 'olive';
    label: string;
    Icon: typeof FileWarning;
  }
> = {
  'red-flag': {
    border: 'border-l-4 border-l-burgundy',
    badge: 'burgundy',
    label: 'Red Flag',
    Icon: FileWarning,
  },
  trust: {
    border: 'border-l-4 border-l-forest',
    badge: 'forest',
    label: 'Trust Signal',
    Icon: CheckCircle2,
  },
  unverified: {
    border: 'border-l-4 border-l-brass',
    badge: 'brass',
    label: 'Unverified',
    Icon: Info,
  },
  info: {
    border: 'border-l-4 border-l-olive',
    badge: 'olive',
    label: 'Extraction / Telemetry',
    Icon: Info,
  },
};

export function EvidenceCard({
  exhibitCode,
  kind,
  title,
  evidenceText,
  source,
  className,
}: EvidenceCardProps) {
  const style = KIND_STYLES[kind];
  const Icon = style.Icon;

  return (
    <article
      className={cn(
        'rounded-dossier border border-rule bg-parchment-ivory p-4 shadow-sm',
        style.border,
        className
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs font-semibold text-ink-muted">
            {exhibitCode}
          </span>
          <Badge variant={style.badge}>
            <Icon className="h-3 w-3" />
            {style.label}
          </Badge>
        </div>
        <span className="typewriter-label">{source}</span>
      </div>

      <h4 className="mt-2 font-serif text-base font-bold text-ink">{title}</h4>
      <p className="mt-1.5 rounded-dossier border border-rule/80 bg-parchment/70 px-3 py-2 font-mono text-xs leading-relaxed text-ink-secondary">
        {evidenceText}
      </p>
    </article>
  );
}
