import { lazy, Suspense } from 'react';
import type { ReactNode } from 'react';
import { Navigate, Route, Routes } from 'react-router';
import type { Role } from '../api/contracts';
import { RequireAuth, RequireRole } from '../auth/guards';
import { SessionProvider, useSession } from '../auth/session';
import { AnnouncerProvider } from '../components/Announcer';
import { Loading } from '../components/Feedback';
import { ChangePasswordPage } from '../features/auth/ChangePasswordPage';
import { LoginPage } from '../features/auth/LoginPage';
import { MfaPage } from '../features/auth/MfaPage';
import { HelpPage } from '../features/help/HelpPage';

// Signed-in views are split into separate chunks: the sign-in pages load only what they need, and a
// change to one view does not invalidate the cached code of the others. All chunks are same-origin
// files, so this is compatible with `script-src 'self'`.
const QueuePage = lazy(() => import('../features/queue/QueuePage').then((m) => ({ default: m.QueuePage })));
const UploadPage = lazy(() => import('../features/upload/UploadPage').then((m) => ({ default: m.UploadPage })));
const InvoicePage = lazy(() => import('../features/invoice/InvoicePage').then((m) => ({ default: m.InvoicePage })));
const ExtractionReviewPage = lazy(() => import('../features/invoice/ExtractionReviewPage').then((m) => ({ default: m.ExtractionReviewPage })));
const SuppliersPage = lazy(() => import('../features/suppliers/SuppliersPage').then((m) => ({ default: m.SuppliersPage })));
const SupplierCreatePage = lazy(() => import('../features/suppliers/SupplierCreatePage').then((m) => ({ default: m.SupplierCreatePage })));
const SupplierDetailPage = lazy(() => import('../features/suppliers/SupplierDetailPage').then((m) => ({ default: m.SupplierDetailPage })));
const PaymentsPage = lazy(() => import('../features/payments/PaymentsPage').then((m) => ({ default: m.PaymentsPage })));
const AnalyticsPage = lazy(() => import('../features/analytics/AnalyticsPage').then((m) => ({ default: m.AnalyticsPage })));
const AuditPage = lazy(() => import('../features/audit/AuditPage').then((m) => ({ default: m.AuditPage })));
const AdminUsersPage = lazy(() => import('../features/admin/AdminUsersPage').then((m) => ({ default: m.AdminUsersPage })));
const AccountPage = lazy(() => import('../features/account/AccountPage').then((m) => ({ default: m.AccountPage })));
const NotFoundPage = lazy(() => import('../features/help/NotFoundPage').then((m) => ({ default: m.NotFoundPage })));
import { ACCESS, homePathFor } from './access';
import { AuthLayout, Layout } from './Layout';
import { PreferencesProvider } from './preferences';

function HomeRedirect() {
  const { roles } = useSession();
  return <Navigate to={homePathFor(roles)} replace />;
}

/** Help is reachable signed in or out, inside whichever shell matches the session (WCAG 3.2.6). */
function AdaptiveLayout({ banner }: { banner?: ReactNode }) {
  const { session } = useSession();
  return session.stage === 'mfa_verified' ? <Layout banner={banner} /> : <AuthLayout banner={banner} />;
}

function guarded(roles: readonly Role[], element: ReactNode) {
  return (
    <RequireRole roles={roles}>
      <Suspense fallback={<Loading label="Loading this page…" />}>{element}</Suspense>
    </RequireRole>
  );
}

function deferred(element: ReactNode) {
  return <Suspense fallback={<Loading label="Loading this page…" />}>{element}</Suspense>;
}

export function AppRoutes({ banner }: { banner?: ReactNode }) {
  return (
    <Routes>
      <Route element={<AuthLayout banner={banner} />}>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/change-password" element={<ChangePasswordPage />} />
        <Route path="/mfa" element={<MfaPage />} />
      </Route>
      <Route element={<AdaptiveLayout banner={banner} />}>
        <Route path="/help" element={<HelpPage />} />
      </Route>
      <Route
        element={
          <RequireAuth>
            <Layout banner={banner} />
          </RequireAuth>
        }
      >
        <Route index element={<HomeRedirect />} />
        <Route path="/queue" element={guarded(ACCESS.queue, <QueuePage />)} />
        <Route path="/upload" element={guarded(ACCESS.upload, <UploadPage />)} />
        <Route path="/invoices/:id" element={guarded(ACCESS.invoice, <InvoicePage />)} />
        <Route path="/invoices/:id/review" element={guarded(ACCESS.invoice, <ExtractionReviewPage />)} />
        <Route path="/suppliers" element={guarded(ACCESS.suppliers, <SuppliersPage />)} />
        <Route path="/suppliers/new" element={guarded(ACCESS.supplierCreate, <SupplierCreatePage />)} />
        <Route path="/suppliers/:id" element={guarded(ACCESS.suppliers, <SupplierDetailPage />)} />
        <Route path="/payments" element={guarded(ACCESS.payments, <PaymentsPage />)} />
        <Route path="/analytics" element={guarded(ACCESS.analytics, <AnalyticsPage />)} />
        <Route path="/audit" element={guarded(ACCESS.audit, <AuditPage />)} />
        <Route path="/admin/users" element={guarded(ACCESS.admin, <AdminUsersPage />)} />
        <Route path="/account" element={deferred(<AccountPage />)} />
        <Route path="*" element={deferred(<NotFoundPage />)} />
      </Route>
    </Routes>
  );
}

/** Providers shared by the real entry point and the tests (which supply their own router). */
export function AppProviders({ children }: { children: ReactNode }) {
  return (
    <PreferencesProvider>
      <AnnouncerProvider>
        <SessionProvider>{children}</SessionProvider>
      </AnnouncerProvider>
    </PreferencesProvider>
  );
}
