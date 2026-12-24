import * as React from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

const badgeVariants = cva(
  'inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-[11px] font-medium tracking-wide border whitespace-nowrap',
  {
    variants: {
      variant: {
        default: 'bg-bg-elevated text-text-secondary border-border-default',
        accent: 'bg-accent-muted text-accent border-accent-border',
        success: 'bg-status-success-bg text-status-success border-status-success-border',
        warning: 'bg-status-warning-bg text-status-warning border-status-warning-border',
        error: 'bg-status-error-bg text-status-error border-status-error-border',
        info: 'bg-status-info-bg text-status-info border-status-info-border',
        neutral: 'bg-status-neutral-bg text-status-neutral border-status-neutral-border',
      },
    },
    defaultVariants: {
      variant: 'default',
    },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
