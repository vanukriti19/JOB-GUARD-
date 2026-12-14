import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

const badgeVariants = cva(
  'inline-flex items-center gap-1 rounded-dossier border px-2 py-0.5 font-mono text-[11px] font-medium uppercase tracking-wider',
  {
    variants: {
      variant: {
        neutral: 'border-rule-strong bg-parchment-deep text-ink-secondary',
        olive: 'border-olive bg-olive text-parchment',
        forest: 'border-forest bg-forest-tint text-forest',
        burgundy: 'border-burgundy bg-burgundy-tint text-burgundy',
        brass: 'border-brass-dark bg-brass-tint text-ink',
      },
    },
    defaultVariants: {
      variant: 'neutral',
    },
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
