import { memo, useId } from 'react';

// Decorative vector artwork: no canvas, network requests or animation loop.
export const ConnectionGlobe = memo(function ConnectionGlobe() {
  const id = useId().replace(/:/g, '');
  return (
    <svg className="connection-globe" viewBox="0 0 480 260" fill="none" aria-hidden="true" focusable="false">
      <defs>
        <radialGradient id={`${id}-sphere`} cx=".45" cy=".1" r=".9">
          <stop stopColor="#183b54" stopOpacity=".75" />
          <stop offset=".7" stopColor="#0a1928" stopOpacity=".25" />
          <stop offset="1" stopColor="#07111d" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={`${id}-edge`} x1="240" y1="24" x2="240" y2="246" gradientUnits="userSpaceOnUse">
          <stop stopColor="#71b9f3" stopOpacity=".5" />
          <stop offset="1" stopColor="#336087" stopOpacity="0" />
        </linearGradient>
        <pattern id={`${id}-dots`} width="5" height="5" patternUnits="userSpaceOnUse">
          <circle cx="2" cy="2" r=".85" fill="#79adca" />
        </pattern>
        <clipPath id={`${id}-clip`}><ellipse cx="240" cy="143" rx="153" ry="112" /></clipPath>
        <mask id={`${id}-land`}>
          <path fill="white" d="m139 77 15-18 28-8 21 3 6 11-15 13-8 20-17 4-11-12-13 1-10 14-13-8 7-14Zm35 28 17 8 13 26 17 11-4 17-13 10-9 29-12 9-8-25 5-16-12-23-6-26Zm45-49 17-9 11 6 18-3 20 9 18-4 34 15 11 20-9 14-23 1-9-12-18 9-20-2-10 11-15-7-4-17-17-4 1-15-12-2Zm10 46 24-3 20 15 5 23-11 13-3 23-16 11-12-15-1-18-15-17-3-18Zm83 12 15 9 4 24-12-3-8-16Zm10 54 21-9 17 7 7 16-20 7-19-6Z" />
        </mask>
      </defs>
      <ellipse cx="240" cy="143" rx="153" ry="112" fill={`url(#${id}-sphere)`} />
      <g clipPath={`url(#${id}-clip)`} stroke="#527d9b" strokeOpacity=".17" strokeWidth=".7">
        <ellipse cx="240" cy="143" rx="153" ry="82" />
        <ellipse cx="240" cy="143" rx="153" ry="42" />
        <ellipse cx="240" cy="143" rx="111" ry="112" />
        <ellipse cx="240" cy="143" rx="57" ry="112" />
        <path d="M87 143h306M240 31v224" />
        <rect x="87" y="31" width="306" height="224" fill={`url(#${id}-dots)`} stroke="none" mask={`url(#${id}-land)`} opacity=".65" />
      </g>
      <ellipse cx="240" cy="143" rx="153" ry="112" stroke={`url(#${id}-edge)`} strokeWidth=".8" />
      <g stroke="#72b5e4" strokeWidth=".65">
        <ellipse cx="240" cy="143" rx="192" ry="48" transform="rotate(-17 240 143)" strokeOpacity=".22" />
        <path d="M87 167Q240 38 383 117" strokeOpacity=".3" strokeDasharray="2 5" />
        <path d="m143 104 91 53 86-69M234 157l87 49" strokeOpacity=".2" />
      </g>
      <g fill="#a4d5f3">
        <circle cx="143" cy="104" r="2" opacity=".7" />
        <circle cx="320" cy="88" r="2" opacity=".65" />
        <circle cx="234" cy="157" r="2.5" opacity=".8" />
        <circle cx="88" cy="188" r="1.5" opacity=".35" />
        <circle cx="383" cy="117" r="2" opacity=".45" />
        <circle cx="321" cy="206" r="1.5" opacity=".4" />
      </g>
    </svg>
  );
});
