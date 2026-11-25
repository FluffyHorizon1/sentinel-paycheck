/**
 * A QR-code-shaped placeholder for mock MFA enrolment. It is NOT scannable (the real server renders a
 * genuine QR code with segno); it only exercises the <img src="data:image/svg+xml;base64,…"> path and
 * includes a <script> element to prove that markup inside the SVG is never executed or injected.
 */
import { prng } from './util';

export function mockQrSvg(seedText: string): string {
  let seed = 0;
  for (const ch of seedText) seed = (seed * 31 + ch.charCodeAt(0)) >>> 0;
  const random = prng(seed);
  const n = 29;
  const cells: string[] = [];
  const finder = (x: number, y: number) =>
    `<rect x="${x}" y="${y}" width="7" height="7" fill="#000"/><rect x="${x + 1}" y="${y + 1}" width="5" height="5" fill="#fff"/><rect x="${x + 2}" y="${y + 2}" width="3" height="3" fill="#000"/>`;
  const inFinder = (x: number, y: number) => (x < 8 && y < 8) || (x > n - 9 && y < 8) || (x < 8 && y > n - 9);
  for (let y = 0; y < n; y += 1) {
    for (let x = 0; x < n; x += 1) {
      if (!inFinder(x, y) && random() > 0.52) cells.push(`<rect x="${x}" y="${y}" width="1" height="1" fill="#000"/>`);
    }
  }
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-2 -2 ${n + 4} ${n + 4}" shape-rendering="crispEdges">` +
    `<rect x="-2" y="-2" width="${n + 4}" height="${n + 4}" fill="#fff"/>${finder(0, 0)}${finder(n - 7, 0)}${finder(0, n - 7)}${cells.join('')}` +
    `<script>window.__qrScriptRan = true</script></svg>`
  );
}
