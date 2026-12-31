/* The Ashwire mark, the same drawing as brand/svg/ashwire-mark-dark.svg:
   one wire writes AW, its end is cut, and the red square is the attacker it no longer reaches. */
import { useId } from 'react';

export function BrandMark({ size = 28 }: { size?: number }) {
  const gradId = `awWire_${useId().replace(/:/g, '')}`;

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="2 22 126 89"
      width={size}
      height={Math.round((size * 89) / 126)}
      fill="none"
      aria-hidden="true"
      style={{ flexShrink: 0 }}
    >
      <defs>
        <linearGradient id={gradId} x1="14" y1="0" x2="108" y2="0" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#7F7B78" />
          <stop offset="0.14" stopColor="#AAA7A3" />
          <stop offset="0.24" stopColor="#FFFFFF" />
          <stop offset="0.36" stopColor="#AAA7A3" />
          <stop offset="0.47" stopColor="#7F7B78" />
          <stop offset="0.64" stopColor="#F0343A" />
          <stop offset="0.83" stopColor="#F46631" />
          <stop offset="1" stopColor="#FAB024" />
        </linearGradient>
      </defs>
      <path
        d="M13.74 110L34.83 50.46L53.31 105.9A6 6 0 0 0 64.67 105.97L75 76.26L85.33 105.97A6 6 0 0 0 96.67 105.97L111.27 63.97L99.93 60.03L91 85.73L80.67 56.03A6 6 0 0 0 69.33 56.03L59.12 85.39L40.69 30.1A6 6 0 0 0 29.34 30L1.01 110ZM19.59 75.5L16.58 84H52.33L49.5 75.5Z"
        fill={`url(#${gradId})`}
      />
      <path d="M113.04 24.46Q114.6 22.9 116.16 24.46L125.64 33.94Q127.2 35.5 125.64 37.06L116.16 46.54Q114.6 48.1 113.04 46.54L103.56 37.06Q102 35.5 103.56 33.94Z" fill="#F0343A" />
    </svg>
  );
}
