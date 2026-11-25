/**
 * Mock "sandbox-rendered page": an SVG drawing of the invoice, returned as a data: URL so the dev
 * console can show the split-screen review without a back end. Field positions come from one layout
 * table, which also produces the normalised bboxes the mock API returns, so highlights line up.
 */
import { ENCRYPTED_FIELDS } from '../api/contracts';
import type { FieldName } from '../api/contracts';

export const PAGE_W = 800;
export const PAGE_H = 1131;

interface Slot {
  x: number;
  y: number;
  w: number;
  h: number;
  label?: string;
  size?: number;
  bold?: boolean;
}

export const LAYOUT: Readonly<Partial<Record<FieldName, Slot>>> = {
  supplier_name: { x: 60, y: 86, w: 400, h: 34, size: 26, bold: true },
  phone: { x: 500, y: 70, w: 250, h: 18, label: 'Tel', size: 14 },
  email: { x: 500, y: 94, w: 250, h: 18, label: 'Email', size: 14 },
  invoice_number: { x: 500, y: 200, w: 250, h: 22, label: 'Invoice No', size: 16 },
  invoice_date: { x: 500, y: 230, w: 250, h: 22, label: 'Invoice Date', size: 16 },
  due_date: { x: 500, y: 260, w: 250, h: 22, label: 'Due Date', size: 16 },
  currency: { x: 440, y: 648, w: 56, h: 26, size: 18, bold: true },
  total_amount: { x: 500, y: 648, w: 250, h: 26, label: 'Total Due', size: 18, bold: true },
  account_name: { x: 76, y: 786, w: 430, h: 22, label: 'Account Name', size: 16 },
  sort_code: { x: 76, y: 816, w: 300, h: 22, label: 'Sort Code', size: 16 },
  account_number: { x: 76, y: 846, w: 300, h: 22, label: 'Account No', size: 16 },
  iban: { x: 76, y: 876, w: 460, h: 22, label: 'IBAN', size: 16 },
  vat_number: { x: 60, y: 1060, w: 320, h: 18, label: 'VAT Reg No', size: 13 },
  company_number: { x: 60, y: 1084, w: 320, h: 18, label: 'Company No', size: 13 },
};

export function bboxFor(field: FieldName): number[] | null {
  const slot = LAYOUT[field];
  if (!slot) return null;
  const top = slot.y - slot.h + 4;
  return [slot.x / PAGE_W, top / PAGE_H, (slot.x + slot.w) / PAGE_W, (top + slot.h + 6) / PAGE_H].map((v) => Math.round(v * 10_000) / 10_000);
}

function escapeXml(text: string): string {
  return text.replace(/[<>&'"]/g, (ch) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '"': '&quot;' })[ch] ?? ch);
}

export interface PageContent {
  printed: Partial<Record<FieldName, string>>;
  lines: readonly { description: string; amount: string }[];
  scanned: boolean;
  /** Black out bank and contact details and leave their text out entirely (the server's default view). */
  redacted?: boolean;
}

export function renderPageSvg(content: PageContent): string {
  const parts: string[] = [];
  const text = (x: number, y: number, value: string, size = 14, bold = false, fill = '#1b1b1b') =>
    `<text x="${x}" y="${y}" font-family="Helvetica, Arial, sans-serif" font-size="${size}"${bold ? ' font-weight="700"' : ''} fill="${fill}">${escapeXml(value)}</text>`;
  parts.push(`<rect width="${PAGE_W}" height="${PAGE_H}" fill="${content.scanned ? '#f7f4ec' : '#ffffff'}"/>`);
  if (content.scanned) {
    parts.push(`<rect x="0" y="0" width="${PAGE_W}" height="${PAGE_H}" fill="none" stroke="#e2dccb" stroke-width="18"/>`);
  }
  parts.push(`<rect x="0" y="0" width="${PAGE_W}" height="12" fill="#0f2f57"/>`);
  parts.push(text(60, 160, 'INVOICE', 34, true, '#0f2f57'));
  parts.push(text(60, 210, 'Bill to:', 14, true));
  parts.push(text(60, 232, 'Harbourside Accountancy Ltd', 14));
  parts.push(text(60, 252, '1 Quay Street, Plymouth PL1 0AA', 14));
  parts.push(`<line x1="60" y1="330" x2="740" y2="330" stroke="#0f2f57" stroke-width="2"/>`);
  parts.push(text(60, 320, 'Description', 14, true));
  parts.push(text(640, 320, 'Amount', 14, true));
  content.lines.forEach((line, index) => {
    const y = 362 + index * 30;
    parts.push(text(60, y, line.description, 14));
    parts.push(text(640, y, line.amount, 14));
    parts.push(`<line x1="60" y1="${y + 10}" x2="740" y2="${y + 10}" stroke="#e3e3e3" stroke-width="1"/>`);
  });
  parts.push(`<rect x="60" y="740" width="500" height="160" fill="none" stroke="#0f2f57" stroke-width="1.5" rx="6"/>`);
  parts.push(text(76, 760, 'Please pay by bank transfer to:', 14, true, '#0f2f57'));
  for (const [name, slot] of Object.entries(LAYOUT) as [FieldName, Slot][]) {
    const value = content.printed[name];
    if (!value) continue;
    if (content.redacted && ENCRYPTED_FIELDS.has(name)) {
      // Redaction removes the text, not just covers it: nothing to recover from the image.
      const box = bboxFor(name);
      if (box) {
        const [x0 = 0, y0 = 0, x1 = 0, y1 = 0] = box;
        parts.push(`<rect x="${x0 * PAGE_W}" y="${y0 * PAGE_H}" width="${(x1 - x0) * PAGE_W}" height="${(y1 - y0) * PAGE_H}" fill="#000000"/>`);
      }
      continue;
    }
    const label = slot.label ? `${slot.label}: ` : '';
    parts.push(text(slot.x, slot.y, `${label}${value}`, slot.size ?? 14, slot.bold ?? false));
  }
  parts.push(text(60, 1040, 'Thank you for your business.', 13, false, '#555555'));
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${PAGE_W} ${PAGE_H}" width="${PAGE_W}" height="${PAGE_H}">${parts.join('')}</svg>`;
}

export function svgDataUrl(svg: string): string {
  const bytes = new TextEncoder().encode(svg);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return `data:image/svg+xml;base64,${btoa(binary)}`;
}
