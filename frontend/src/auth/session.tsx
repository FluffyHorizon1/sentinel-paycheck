/**
 * Session state for the console.
 *
 * The server is the authority: the stage, roles and CSRF token always come from `SessionInfo`. The
 * client mirrors the server's 15-minute idle timeout from the time of the last successful API response
 * (it does not invent activity from mouse movement, so an unattended screen really does time out), and
 * mirrors the 8-hour absolute limit from `absolute_expires_at`.
 *
 * Several tabs share one server session, so tabs tell each other about server activity and sign-out
 * over a BroadcastChannel. Messages carry only a timestamp or an event name - never a token.
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { serverInstantToLocal, setCsrfToken, subscribeApiEvents } from '../api/client';
import { ROLES } from '../api/contracts';
import type { Role } from '../api/contracts';
import { api } from '../api/endpoints';
import type { SessionInfo, SessionStage, UserInfo } from '../api/types';
import { restorePreferences } from '../lib/preferences';

export const IDLE_TIMEOUT_MS = 15 * 60 * 1000;
export const IDLE_WARNING_SECONDS = 120;
export const ABSOLUTE_WARNING_SECONDS = 10 * 60;

export type EndReason = 'user' | 'idle' | 'expired' | 'absolute' | 'elsewhere' | 'signin-timeout';

const END_NOTICES: Readonly<Record<EndReason, string>> = {
  user: 'You have signed out.',
  idle: 'You were signed out after 15 minutes without activity, to protect payment data. Please sign in again.',
  expired: 'Your session has ended. Please sign in again.',
  absolute: 'Your session reached its 8-hour limit. Please sign in again.',
  elsewhere: 'You were signed out in another tab or window.',
  'signin-timeout': 'Signing in took longer than the time allowed, so it was cancelled to protect your account. Please start again.',
};

export const ANONYMOUS: SessionInfo = {
  stage: 'anonymous',
  user: null,
  csrf_token: null,
  idle_expires_at: null,
  absolute_expires_at: null,
};

const STAGES: ReadonlySet<string> = new Set<SessionStage>(['anonymous', 'password_change_required', 'password_verified', 'mfa_enrolment', 'mfa_verified']);
const ROLE_SET: ReadonlySet<string> = new Set(ROLES);

function asString(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

/** Defensive parse: the session object gates the whole UI, so a malformed one is treated as anonymous. */
export function parseSession(value: unknown): SessionInfo {
  if (typeof value !== 'object' || value === null) return ANONYMOUS;
  const record = value as Record<string, unknown>;
  const stage = record['stage'];
  if (typeof stage !== 'string' || !STAGES.has(stage)) return ANONYMOUS;
  let user: UserInfo | null = null;
  const rawUser = record['user'];
  if (typeof rawUser === 'object' && rawUser !== null) {
    const u = rawUser as Record<string, unknown>;
    const id = asString(u['id']);
    const username = asString(u['username']);
    const displayName = asString(u['display_name']);
    if (id !== null && username !== null && displayName !== null) {
      const roles = Array.isArray(u['roles'])
        ? (u['roles'] as unknown[]).filter((role): role is Role => typeof role === 'string' && ROLE_SET.has(role))
        : [];
      user = { id, username, display_name: displayName, roles };
    }
  }
  if (stage !== 'anonymous' && user === null) return ANONYMOUS;
  return {
    stage: stage as SessionStage,
    user,
    csrf_token: asString(record['csrf_token']),
    idle_expires_at: asString(record['idle_expires_at']),
    absolute_expires_at: asString(record['absolute_expires_at']),
  };
}


type ChannelMessage = { type: 'activity'; at: number } | { type: 'ended' };

function isChannelMessage(value: unknown): value is ChannelMessage {
  if (typeof value !== 'object' || value === null) return false;
  const record = value as Record<string, unknown>;
  return (record['type'] === 'activity' && typeof record['at'] === 'number') || record['type'] === 'ended';
}

export interface SessionContextValue {
  /** False until the first `GET /api/auth/session` has settled. */
  ready: boolean;
  session: SessionInfo;
  user: UserInfo | null;
  roles: ReadonlySet<Role>;
  hasAnyRole: (roles: readonly Role[]) => boolean;
  /** Epoch ms at which the server will consider the session idle. */
  idleDeadline: number | null;
  absoluteDeadline: number | null;
  /** One-off message for the sign-in page ("You were signed out…"). */
  notice: string | null;
  clearNotice: () => void;
  /**
   * True when this tab has just completed a sign-in (a pre-MFA stage became `mfa_verified` here), not when
   * an existing session was picked up by a reload - the cue for the security notices after sign-in. Kept in
   * memory only; cleared by {@link SessionContextValue.dismissSignInNotices} and when the session ends.
   */
  signInCompleted: boolean;
  dismissSignInNotices: () => void;
  login: (username: string, password: string) => Promise<SessionInfo>;
  verifyMfa: (code: string) => Promise<SessionInfo>;
  confirmEnrolment: (code: string) => Promise<SessionInfo>;
  logout: (reason?: EndReason) => Promise<void>;
  /**
   * Changes the password and then re-reads the session: the server rotates the session (and so the CSRF
   * token) on a password change, so the old token must not be used for anything afterwards.
   */
  changePassword: (current: string, next: string) => Promise<SessionInfo>;
  /** Re-reads the session; also resets the server idle timer ("Stay signed in"). */
  refresh: () => Promise<void>;
}

const SessionContext = createContext<SessionContextValue | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [ready, setReady] = useState(false);
  const [session, setSession] = useState<SessionInfo>(ANONYMOUS);
  const [idleDeadline, setIdleDeadline] = useState<number | null>(null);
  const [absoluteDeadline, setAbsoluteDeadline] = useState<number | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [signInCompleted, setSignInCompleted] = useState(false);
  const channelRef = useRef<BroadcastChannel | null>(null);
  const stageRef = useRef<SessionStage>('anonymous');
  const endingRef = useRef(false);

  const broadcast = useCallback((message: ChannelMessage) => {
    try {
      channelRef.current?.postMessage(message);
    } catch {
      // A closed channel is not an error worth surfacing.
    }
  }, []);

  const apply = useCallback((info: SessionInfo) => {
    const parsed = parseSession(info);
    const before = stageRef.current;
    setCsrfToken(parsed.stage === 'anonymous' ? null : parsed.csrf_token);
    stageRef.current = parsed.stage;
    setSession(parsed);
    if (parsed.stage === 'anonymous') setSignInCompleted(false);
    else if (parsed.stage === 'mfa_verified' && before !== 'mfa_verified' && before !== 'anonymous') setSignInCompleted(true);
    if (parsed.stage === 'anonymous') {
      setIdleDeadline(null);
      setAbsoluteDeadline(null);
    } else {
      const latest = Date.now() + IDLE_TIMEOUT_MS;
      if (parsed.stage === 'mfa_verified') {
        // Slides with activity, measured on the local clock from the moment the server last saw us.
        setIdleDeadline(latest);
      } else {
        // Sign-in stages do not slide: the server caps idle_expires_at at its fixed pre-MFA limit from
        // login (session_pre_mfa_minutes). Converted with the measured server clock offset.
        setIdleDeadline(Math.min(serverInstantToLocal(parsed.idle_expires_at) ?? latest, latest));
      }
      setAbsoluteDeadline(serverInstantToLocal(parsed.absolute_expires_at));
    }
    return parsed;
  }, []);

  const end = useCallback(
    async (reason: EndReason) => {
      if (endingRef.current) return;
      endingRef.current = true;
      try {
        if (reason === 'user' || reason === 'idle' || reason === 'absolute' || reason === 'signin-timeout') {
          // Revoke server-side too; failure (e.g. already expired) still ends the local session.
          await api.logout().catch(() => undefined);
          // The logout response carries Clear-Site-Data: "cache", "storage" - not "cookies", so the device
          // cookie that protects this browser's sign-ins survives; the session cookie is expired by the
          // server itself, and nothing here relies on cookies being cleared (the console never reads them).
          // "storage" also wipes the (non-sensitive) display preferences - a high-contrast user would lose
          // their theme at every sign-out - so they are written back.
          restorePreferences();
        }
      } finally {
        apply(ANONYMOUS);
        setNotice(END_NOTICES[reason]);
        if (reason !== 'elsewhere') broadcast({ type: 'ended' });
        endingRef.current = false;
      }
    },
    [apply, broadcast],
  );

  const refresh = useCallback(async () => {
    try {
      const before = stageRef.current;
      const parsed = apply(await api.session());
      if (parsed.stage === 'anonymous') {
        if (before !== 'anonymous') setNotice(END_NOTICES.expired);
      } else {
        broadcast({ type: 'activity', at: Date.now() });
      }
    } catch {
      // Network failure: keep the current state; the next request will surface the problem.
    }
  }, [apply, broadcast]);

  // Initial session probe (a reload re-fetches the CSRF token, which is never persisted).
  useEffect(() => {
    let cancelled = false;
    api.session().then(
      (info) => {
        if (cancelled) return;
        apply(info);
        setReady(true);
      },
      () => {
        if (cancelled) return;
        apply(ANONYMOUS);
        setNotice('The PayCheck service could not be reached. Check your connection and try again.');
        setReady(true);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [apply]);

  // React to API-level session events.
  useEffect(
    () =>
      subscribeApiEvents((event) => {
        if (event.type === 'unauthenticated') {
          if (stageRef.current !== 'anonymous') void end('expired');
        } else if (event.type === 'mfa-required') {
          void refresh();
        } else if (stageRef.current === 'mfa_verified') {
          setIdleDeadline(event.at + IDLE_TIMEOUT_MS);
          broadcast({ type: 'activity', at: event.at });
        }
      }),
    [broadcast, end, refresh],
  );

  // Cross-tab coordination.
  useEffect(() => {
    if (typeof BroadcastChannel === 'undefined') return undefined;
    const channel = new BroadcastChannel('paycheck-session');
    channelRef.current = channel;
    channel.onmessage = (event: MessageEvent<unknown>) => {
      if (!isChannelMessage(event.data)) return;
      if (event.data.type === 'ended') {
        if (stageRef.current !== 'anonymous') void end('elsewhere');
      } else if (stageRef.current === 'mfa_verified') {
        const at = Math.min(event.data.at, Date.now());
        setIdleDeadline((current) => Math.max(current ?? 0, at + IDLE_TIMEOUT_MS));
      }
    };
    return () => {
      channel.close();
      channelRef.current = null;
    };
  }, [end]);

  const login = useCallback(
    async (username: string, password: string) => {
      const info = await api.login({ username: username.trim().toLowerCase(), password });
      setNotice(null);
      return apply(info);
    },
    [apply],
  );

  const verifyMfa = useCallback(async (code: string) => apply(await api.verifyMfa({ code })), [apply]);
  const confirmEnrolment = useCallback(async (code: string) => apply(await api.confirmMfaEnrolment({ code })), [apply]);
  const logout = useCallback((reason: EndReason = 'user') => end(reason), [end]);
  const changePassword = useCallback(
    async (current: string, next: string) => {
      await api.changePassword({ current_password: current, new_password: next });
      return apply(await api.session());
    },
    [apply],
  );
  const clearNotice = useCallback(() => {
    setNotice(null);
  }, []);
  const dismissSignInNotices = useCallback(() => {
    setSignInCompleted(false);
  }, []);

  const value = useMemo<SessionContextValue>(() => {
    const roles: ReadonlySet<Role> = new Set(session.user?.roles ?? []);
    return {
      ready,
      session,
      user: session.user,
      roles,
      hasAnyRole: (wanted) => wanted.some((role) => roles.has(role)),
      idleDeadline,
      absoluteDeadline,
      notice,
      clearNotice,
      signInCompleted,
      dismissSignInNotices,
      login,
      verifyMfa,
      confirmEnrolment,
      logout,
      changePassword,
      refresh,
    };
  }, [ready, session, idleDeadline, absoluteDeadline, notice, clearNotice, signInCompleted, dismissSignInNotices, login, verifyMfa, confirmEnrolment, logout, changePassword, refresh]);

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionContextValue {
  const value = useContext(SessionContext);
  if (!value) throw new Error('useSession must be used inside <SessionProvider>');
  return value;
}
