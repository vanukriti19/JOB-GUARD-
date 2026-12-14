import * as React from 'react';
import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import { cn } from '@/lib/utils';

type AlertTone = 'info' | 'warning' | 'danger' | 'success';

interface BureauAlertProps {
  tone?: AlertTone;
  title: string;
  children: React.ReactNode;
  className?: string;
}

const TONE_MAP: Record<
  AlertTone,
  { wrap: string; icon: typeof Info; iconClass: string }
> = {
  info: {
    wrap: 'border-brass-dark bg-brass-tint/85 text-ink',
    icon: Info,
    iconClass: 'text-brass-dark',
  },
  warning: {
    wrap: 'border-amberwarn bg-amberwarn-tint/90 text-ink',
    icon: AlertTriangle,
    iconClass: 'text-amberwarn',
  },
  danger: {
    wrap: 'border-burgundy bg-burgundy-tint/90 text-ink',
    icon: ShieldAlert,
    iconClass: 'text-burgundy',
  },
  success: {
    wrap: 'border-forest bg-forest-tint/90 text-ink',
    icon: CheckCircle2,
    iconClass: 'text-forest',
  },
};

export function BureauAlert({
  tone = 'info',
  title,
  children,
  className,
}: BureauAlertProps) {
  const cfg = TONE_MAP[tone];
  const Icon = cfg.icon;

  return (
    <div
      role="status"
      className={cn(
        'flex items-start gap-3 rounded-dossier border px-4 py-3 text-sm shadow-sm',
        cfg.wrap,
        className
      )}
    >
      <Icon className={cn('mt-0.5 h-4 w-4 shrink-0', cfg.iconClass)} />
      <div className="space-y-0.5">
        <p className="font-mono text-xs font-semibold uppercase tracking-wider">{title}</p>
        <div className="font-sans text-xs leading-relaxed text-ink-secondary">{children}</div>
      </div>
    </div>
  );
}
