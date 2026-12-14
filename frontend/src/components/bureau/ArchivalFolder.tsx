import * as React from 'react';
import { FolderOpen } from 'lucide-react';
import { cn } from '@/lib/utils';

interface ArchivalFolderProps {
  caseId: string;
  classification?: string;
  title: string;
  subtitle?: string;
  headerRight?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}

export function ArchivalFolder({
  caseId,
  classification = 'INVESTIGATION DOSSIER',
  title,
  subtitle,
  headerRight,
  children,
  className,
}: ArchivalFolderProps) {
  return (
    <section className={cn('relative pt-7', className)}>
      {/* Manila Folder Tab */}
      <div className="absolute left-0 top-0 inline-flex items-center gap-2 rounded-t-folder border border-b-0 border-rule-strong bg-parchment-deep px-4 py-1.5">
        <FolderOpen className="h-3.5 w-3.5 text-brass-dark" />
        <span className="font-mono text-[11px] font-semibold uppercase tracking-widest text-ink">
          {caseId}
        </span>
        <span className="text-rule-strong">|</span>
        <span className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
          {classification}
        </span>
      </div>

      {/* Folder Body */}
      <div className="paper-surface rounded-b-folder rounded-tr-folder border border-rule-strong shadow-dossier">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-rule bg-parchment-deep/45 px-6 py-4">
          <div>
            <h2 className="font-serif text-xl font-bold text-ink sm:text-2xl">{title}</h2>
            {subtitle && (
              <p className="mt-1 font-sans text-sm text-ink-secondary">{subtitle}</p>
            )}
          </div>
          {headerRight && <div className="shrink-0">{headerRight}</div>}
        </div>
        <div className="p-6">{children}</div>
      </div>
    </section>
  );
}
