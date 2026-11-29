/**
 * Application shell: skip link, banner, primary navigation, main and footer landmarks.
 *
 * - The help link sits in the same place on every page, signed in or not (WCAG 3.2.6 Consistent Help).
 * - On client-side navigation, focus moves to the new page's <h1> so screen-reader and keyboard users
 *   start at the new content, as they would after a full page load (WCAG 2.4.3).
 * - The header is not sticky, so it can never cover the focused element (WCAG 2.4.11).
 * - Right after a sign-in, the security notices about the account sit at the top of <main>, before the
 *   page heading (a labelled region, announced once; see features/account/SecurityNotices.tsx).
 */
import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router';
import { SessionTimeouts } from '../auth/SessionTimeouts';
import { SignInNotices } from '../features/account/SecurityNotices';
import { useSession } from '../auth/session';
import { Icon } from '../components/Icon';
import { ROLE_LABELS } from '../lib/labels';
import { homePathFor, NAV_ITEMS } from './access';
import { usePreferences } from './preferences';

function focusMain(): void {
  const target = document.getElementById('page-heading') ?? document.getElementById('main');
  target?.focus();
}

export function SkipLink() {
  return (
    <a
      className="skip-link"
      href="#main"
      onClick={(event) => {
        event.preventDefault();
        document.getElementById('main')?.focus();
      }}
    >
      Skip to main content
    </a>
  );
}

export function ContrastToggle() {
  const { resolvedTheme, setTheme } = usePreferences();
  const on = resolvedTheme === 'high-contrast';
  return (
    <button
      type="button"
      className="button button--ghost masthead__control"
      aria-pressed={on}
      onClick={() => {
        setTheme(on ? 'standard' : 'high-contrast');
      }}
    >
      <Icon name="contrast" />
      <span>High contrast</span>
    </button>
  );
}

function HelpLink() {
  return (
    <Link className="button button--ghost masthead__control" to="/help">
      <Icon name="help" />
      <span>Help</span>
    </Link>
  );
}

function Brand({ to }: { to: string }) {
  return (
    <Link to={to} className="brand">
      <Icon name="shield-check" className="brand__mark" />
      <span className="brand__name">PayCheck</span>
      <span className="brand__tagline">Invoice fraud control</span>
    </Link>
  );
}

function useFocusOnNavigation(): void {
  const { pathname, hash } = useLocation();
  // Keyed on the location rather than a "first render" flag, so React StrictMode's double-run of
  // effects in development cannot mistake the initial load for a navigation (which would steal focus
  // from the skip link).
  const previous = useRef<string | null>(null);
  useEffect(() => {
    const location = `${pathname}${hash}`;
    if (previous.current === null || previous.current === location) {
      previous.current = location;
      return;
    }
    previous.current = location;
    // A fragment link (e.g. /help#shortcuts) is handled by the page, which focuses that section.
    if (hash) return;
    focusMain();
  }, [pathname, hash]);
}

function Footer() {
  return (
    <footer className="footer">
      <p>PayCheck Web Console · Team Sentinel · Harbourside finance operations</p>
      <ul className="footer__links">
        <li>
          <Link to="/help">Help</Link>
        </li>
        <li>
          <Link to="/help#accessibility">Accessibility</Link>
        </li>
        <li>
          <Link to="/help#shortcuts">Keyboard shortcuts</Link>
        </li>
      </ul>
    </footer>
  );
}

export function Layout({ banner }: { banner?: ReactNode }) {
  const { user, roles, logout } = useSession();
  useFocusOnNavigation();
  const items = NAV_ITEMS.filter((item) => item.roles.some((role) => roles.has(role)));

  return (
    <div className="app">
      <SkipLink />
      {banner}
      <header className="masthead">
        <div className="masthead__inner">
          <Brand to={homePathFor(roles)} />
          <div className="masthead__session">
            {user ? (
              <p className="masthead__user">
                <Icon name="user" />
                <span>
                  <span className="masthead__name">{user.display_name}</span>
                  <span className="masthead__roles">{user.roles.map((role) => ROLE_LABELS[role]).join(' · ')}</span>
                </span>
              </p>
            ) : null}
            <HelpLink />
            <ContrastToggle />
            <button
              type="button"
              className="button button--ghost masthead__control"
              onClick={() => {
                void logout('user');
              }}
            >
              <Icon name="logout" />
              <span>Sign out</span>
            </button>
          </div>
        </div>
        <nav className="primary-nav" aria-label="Primary">
          <ul className="primary-nav__list">
            {items.map((item) => (
              <li key={item.to}>
                <NavLink to={item.to} className="primary-nav__link">
                  <Icon name={item.icon} />
                  <span>{item.label}</span>
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
      </header>
      <SessionTimeouts />
      <main id="main" tabIndex={-1} className="main">
        <SignInNotices />
        <Outlet />
      </main>
      <Footer />
    </div>
  );
}

/** Shell for the sign-in steps: same brand, help link and contrast toggle, no navigation. */
export function AuthLayout({ banner }: { banner?: ReactNode }) {
  useFocusOnNavigation();
  return (
    <div className="app app--auth">
      <SkipLink />
      {banner}
      <header className="masthead">
        <div className="masthead__inner">
          <Brand to="/login" />
          <div className="masthead__session">
            <HelpLink />
            <ContrastToggle />
          </div>
        </div>
      </header>
      <main id="main" tabIndex={-1} className="main main--auth">
        <Outlet />
      </main>
      <Footer />
    </div>
  );
}
