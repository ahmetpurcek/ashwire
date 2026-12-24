/* Authentic Ashwire brand signal mark from brand/svg/ashwire-mark-dark.svg (flat, crisp, no glow) */
export function BrandMark({ size = 24 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 105 80"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <polyline
        points="14,66 31,14 48,66 61,28 74,66 91,14"
        fill="none"
        stroke="#ECE8E2"
        strokeWidth="8.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="31" cy="51" r="6" fill="#F0343A" />
    </svg>
  );
}
