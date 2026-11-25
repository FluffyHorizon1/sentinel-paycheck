/**
 * Inline SVG icons. Always decorative (aria-hidden): meaning is carried by adjacent visible text, so an
 * icon never stands alone as the only cue (WCAG 1.1.1, 1.4.1). Stroke uses currentColor, which also
 * makes icons follow Windows forced-colours themes.
 */
const PATHS = {
  check: 'M5 12.5l4.5 4.5L19 7.5',
  cross: 'M6 6l12 12M18 6L6 18',
  info: 'M12 8h.01M11 11.5h1v5h1M12 21a9 9 0 100-18 9 9 0 000 18z',
  circle: 'M12 21a9 9 0 100-18 9 9 0 000 18z',
  'circle-dot': 'M12 21a9 9 0 100-18 9 9 0 000 18zM12 13.5a1.5 1.5 0 100-3 1.5 1.5 0 000 3z',
  triangle: 'M12 3.5l9.5 16.5h-19z',
  warning: 'M12 3.5l9.5 16.5h-19zM12 9.5v4.5M12 17h.01',
  octagon: 'M8.2 3h7.6L21 8.2v7.6L15.8 21H8.2L3 15.8V8.2zM12 7.5v6M12 16.5h.01',
  shield: 'M12 3l8 3.5v5.5c0 4.7-3.4 8.2-8 9.5-4.6-1.3-8-4.8-8-9.5V6.5z',
  'shield-check': 'M12 3l8 3.5v5.5c0 4.7-3.4 8.2-8 9.5-4.6-1.3-8-4.8-8-9.5V6.5zM8.5 12l2.5 2.5 4.5-5',
  lock: 'M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 017 0v3',
  unlock: 'M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 016.8-1.2',
  eye: 'M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM12 15a3 3 0 100-6 3 3 0 000 6z',
  'eye-off': 'M4 4l16 16M9.9 5.8A9.7 9.7 0 0112 5.5c6 0 9.5 6.5 9.5 6.5a17 17 0 01-3 3.7M6.6 6.9C4 8.6 2.5 12 2.5 12S6 18.5 12 18.5a9 9 0 004.3-1.1M9.9 9.9a3 3 0 004.2 4.2',
  upload: 'M12 16V4M7 9l5-5 5 5M4 16v4h16v-4',
  download: 'M12 4v12M7 11l5 5 5-5M4 16v4h16v-4',
  file: 'M6 3h8l4 4v14H6zM14 3v4h4',
  mail: 'M3.5 6h17v12h-17zM4 6.5l8 6.5 8-6.5',
  phone: 'M7 3h3l1.5 4.5-2 1.5a12 12 0 005.5 5.5l1.5-2L21 14v3a2 2 0 01-2 2A16 16 0 015 5a2 2 0 012-2z',
  clock: 'M12 21a9 9 0 100-18 9 9 0 000 18zM12 7.5V12l3 2',
  key: 'M14.5 9.5a4.5 4.5 0 11-9 0 4.5 4.5 0 019 0zM13.5 12.5L21 20M17.5 16.5l2-2M19.5 18.5l1.5-1.5',
  signature: 'M3 18c3-1 4-9 6.5-9S9 18 12 16s2.5-4 4-4 1 3 2.5 3H21M3 21h18',
  user: 'M12 12a4 4 0 100-8 4 4 0 000 8zM4.5 20.5a7.5 7.5 0 0115 0',
  users: 'M9 11a3.5 3.5 0 100-7 3.5 3.5 0 000 7zM2.5 20a6.5 6.5 0 0113 0M16 4.5a3.5 3.5 0 010 6.5M18.5 14a6 6 0 013 6',
  queue: 'M4 6h16M4 12h16M4 18h10',
  chart: 'M4 20V4M4 20h16M8 16v-5M12 16V8M16 16v-3',
  scatter: 'M4 20V4M4 20h16M8.5 14.5h.01M12 9.5h.01M16 12.5h.01M14 6h.01M18.5 7.5h.01',
  building: 'M4 21V5l8-2v18M12 8h8v13M7 8h2M7 12h2M7 16h2M15 12h2M15 16h2M3 21h18',
  batch: 'M4 7h16v4H4zM4 13h16v4H4zM8 9h.01M8 15h.01',
  audit: 'M9 4h6v3H9zM7 5.5H5V21h14V5.5h-2M8.5 12l2 2 4.5-4.5M8.5 17.5h7',
  settings: 'M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1.1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.5-1.1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3H9a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5 1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8V9a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z',
  help: 'M12 21a9 9 0 100-18 9 9 0 000 18zM9.5 9.5a2.5 2.5 0 114 2c-.9.6-1.5 1.2-1.5 2.5M12 17h.01',
  logout: 'M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10',
  contrast: 'M12 21a9 9 0 100-18 9 9 0 000 18zM12 3v18',
  refresh: 'M20 11a8 8 0 00-14.5-4.5L4 8M4 4v4h4M4 13a8 8 0 0014.5 4.5L20 16M20 20v-4h-4',
  search: 'M10.5 17a6.5 6.5 0 100-13 6.5 6.5 0 000 13zM15.5 15.5L20 20',
  plus: 'M12 5v14M5 12h14',
  minus: 'M5 12h14',
  'chevron-left': 'M14.5 6l-6 6 6 6',
  'chevron-right': 'M9.5 6l6 6-6 6',
  external: 'M14 4h6v6M20 4l-9 9M18 14v6H4V6h6',
  pause: 'M12 21a9 9 0 100-18 9 9 0 000 18zM10 9v6M14 9v6',
  link: 'M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1',
  flag: 'M5 21V4M5 4h11l-2 4 2 4H5',
  fingerprint: 'M7.5 19.5c1.5-2 2-4 2-7a2.5 2.5 0 015 0c0 3-.5 5.5-2 8M4.5 15c.5-1 .7-2 .7-3a6.8 6.8 0 0113.6 0c0 2-.2 4-.8 6M12 12.5c0 3-1 5.5-3 8',
} as const;

export type IconName = keyof typeof PATHS;

export interface IconProps {
  name: IconName;
  className?: string;
}

export function Icon({ name, className }: IconProps) {
  return (
    <svg
      className={className ? `icon ${className}` : 'icon'}
      viewBox="0 0 24 24"
      width="20"
      height="20"
      aria-hidden="true"
      focusable="false"
    >
      <path d={PATHS[name]} fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
