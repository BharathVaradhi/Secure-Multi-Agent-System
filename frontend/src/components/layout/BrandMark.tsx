import { cn } from '@/lib/utils';

export function BrandMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 28 28"
      fill="none"
      aria-hidden="true"
      className={cn('h-6 w-6 shrink-0', className)}
    >
      <path
        d="M14 2.5L24 6.8V13.8C24 19.6 19.8 24 14 25.5C8.2 24 4 19.6 4 13.8V6.8L14 2.5Z"
        className="stroke-accent"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <path
        d="M9.5 11.2L14 9L18.5 11.2V16L14 18.2L9.5 16V11.2Z"
        className="fill-accent/20 stroke-text-primary"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />
      <circle cx="14" cy="13.6" r="1.5" className="fill-accent" />
    </svg>
  );
}
