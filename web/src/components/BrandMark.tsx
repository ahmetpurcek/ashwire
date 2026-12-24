/* Exact untouched Ashwire brand mark from brand/svg/ashwire-mark-dark.svg */
import { useId } from 'react';

export function BrandMark({ size = 28 }: { size?: number }) {
  const uid = useId().replace(/:/g, '');
  const gradId = `awGradDark_${uid}`;
  const glowId = `emberGlow_${uid}`;
  const h = Math.round((size * 80) / 108);

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 108 80"
      width={size}
      height={h}
      fill="none"
      aria-hidden="true"
      style={{ flexShrink: 0 }}
    >
      <defs>
        <linearGradient id={gradId} x1="14" y1="66" x2="91" y2="14" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#ECE8E2" />
          <stop offset="48%" stopColor="#F0343A" />
          <stop offset="100%" stopColor="#FAB024" />
        </linearGradient>
        <radialGradient id={glowId} cx="31" cy="51" r="9" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#F0343A" stopOpacity="0.55" />
          <stop offset="100%" stopColor="#F0343A" stopOpacity="0" />
        </radialGradient>
      </defs>
      <polyline
        points="14,66 31,14 48,66 61,28 74,66 91,14"
        stroke={`url(#${gradId})`}
        strokeWidth="7.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="31" cy="51" r="8.5" fill={`url(#${glowId})`} />
      <circle cx="31" cy="51" r="4.6" fill="#F0343A" />
      <circle cx="31" cy="51" r="2.1" fill="#FAB024" />
      <circle cx="14" cy="66" r="3.4" fill="#ECE8E2" />
      <circle cx="91" cy="14" r="3.8" fill="#FAB024" />
    </svg>
  );
}
