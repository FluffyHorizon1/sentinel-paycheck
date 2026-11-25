/**
 * Which roles may open which area. Navigation and route guards both read this table so they can never
 * disagree. It mirrors the role column of docs/specs/API.md; it is a usability layer only - the server
 * enforces every route independently.
 */
import type { Role } from '../api/contracts';
import type { IconName } from '../components/Icon';

const C: Role = 'FINANCE_CLERK';
const A: Role = 'FINANCE_APPROVER';
const S: Role = 'SECURITY_AUDITOR';
const X: Role = 'SYSTEM_ADMIN';

export const ACCESS = {
  queue: [C, A, S],
  invoice: [C, A, S],
  upload: [C],
  suppliers: [C, A, S],
  supplierCreate: [C, A],
  mandatePropose: [C, A],
  mandateActivate: [A],
  /** `supplier.write`: propose or retire a call-back number. */
  contactPropose: [C, A],
  contactRetire: [C, A],
  /** `supplier.contact.verify`. */
  contactVerify: [A],
  /** `callback.record` (only CONFIRMED is restricted by separation of duties). */
  callbackRecord: [C, A],
  payments: [A, S],
  paymentCreate: [A],
  paymentDownload: [A],
  analytics: [C, A, S],
  analyticsModel: [A, S],
  audit: [S],
  admin: [X],
} as const satisfies Record<string, readonly Role[]>;

export type AccessArea = keyof typeof ACCESS;

export interface NavItem {
  to: string;
  label: string;
  icon: IconName;
  roles: readonly Role[];
}

export const NAV_ITEMS: readonly NavItem[] = [
  { to: '/queue', label: 'Approval queue', icon: 'queue', roles: ACCESS.queue },
  { to: '/upload', label: 'Upload invoice', icon: 'upload', roles: ACCESS.upload },
  { to: '/suppliers', label: 'Suppliers', icon: 'building', roles: ACCESS.suppliers },
  { to: '/payments', label: 'Payment batches', icon: 'batch', roles: ACCESS.payments },
  { to: '/analytics', label: 'Fraud analytics', icon: 'chart', roles: ACCESS.analytics },
  { to: '/audit', label: 'Security audit', icon: 'audit', roles: ACCESS.audit },
  { to: '/admin/users', label: 'User administration', icon: 'users', roles: ACCESS.admin },
];

export function canAccess(roles: ReadonlySet<Role>, area: AccessArea): boolean {
  return ACCESS[area].some((role) => roles.has(role));
}

export function homePathFor(roles: ReadonlySet<Role>): string {
  return NAV_ITEMS.find((item) => item.roles.some((role) => roles.has(role)))?.to ?? '/help';
}

/** Only same-app paths may be used as a post-login destination (no open redirect via router state). */
export function safeReturnPath(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  if (!value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\')) return null;
  if (value.startsWith('/login') || value.startsWith('/mfa') || value.startsWith('/change-password')) return null;
  return value.slice(0, 500);
}
