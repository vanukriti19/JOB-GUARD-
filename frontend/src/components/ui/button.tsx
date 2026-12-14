import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

const buttonVariants = cva(
  'inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-dossier font-sans text-sm font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brass focus-visible:ring-offset-2 focus-visible:ring-offset-parchment disabled:pointer-events-none disabled:opacity-50',
  {
    variants: {
      variant: {
        primary:
          'bg-olive text-parchment border border-olive-dark shadow-sm hover:bg-olive-dark',
        forest:
          'bg-forest text-parchment border border-forest-deep shadow-sm hover:bg-forest-deep',
        burgundy:
          'bg-burgundy text-parchment border border-burgundy-dark shadow-sm hover:bg-burgundy-dark',
        brass:
          'bg-brass text-ink border border-brass-dark shadow-sm hover:bg-brass-dark hover:text-parchment',
        outline:
          'border border-rule-strong bg-parchment-ivory text-ink hover:bg-parchment-deep',
        ghost: 'text-ink-secondary hover:bg-parchment-deep hover:text-ink',
      },
      size: {
        sm: 'h-8 px-3 text-xs',
        md: 'h-10 px-4 py-2',
        lg: 'h-11 px-6 text-base',
      },
    },
    defaultVariants: {
      variant: 'primary',
      size: 'md',
    },
  }
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, ...props }, ref) => (
    <button
      ref={ref}
      className={cn(buttonVariants({ variant, size, className }))}
      {...props}
    />
  )
);
Button.displayName = 'Button';
