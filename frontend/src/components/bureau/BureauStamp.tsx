import { ShieldCheck, AlertTriangle, ShieldAlert } from 'lucide-react';
import { cn } from '@/lib/utils';
import { VERDICT_META, type VerdictType } from '@/styles/bureau-tokens';

interface BureauStampProps {
  verdict: VerdictType;
  tilted?: boolean;
  className?: string;
}

const VERDICT_ICONS: Record<VerdictType, typeof ShieldCheck> = {
  'Likely Genuine': ShieldCheck,
  Suspicious: AlertTriangle,
  'High Risk': ShieldAlert,
};

export function BureauStamp({ verdict, tilted = false, className }: BureauStampProps) {
  const meta = VERDICT_META[verdict];
  const Icon = VERDICT_ICONS[verdict];

  return (
    <span
      className={cn(
        'bureau-stamp rounded-dossier text-xs select-none',
        meta.stampClass,
        tilted && '-rotate-2',
        className
      )}
      aria-label={`Bureau verdict: ${verdict}`}
    >
      <Icon className="h-3.5 w-3.5 shrink-0" />
      <span>{verdict}</span>
      <span className="border-l border-current/30 pl-1.5 text-[10px] opacity-80">
        {meta.code}
      </span>
    </span>
  );
}
