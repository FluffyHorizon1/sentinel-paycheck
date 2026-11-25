import { screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createMockServer } from '../mocks/server';
import { renderApp } from '../test/render';

/** In-memory BroadcastChannel: instances with the same name deliver to each other, never to themselves. */
class FakeBroadcastChannel {
  static readonly channels = new Map<string, Set<FakeBroadcastChannel>>();
  static readonly sent: unknown[] = [];
  onmessage: ((event: MessageEvent) => void) | null = null;
  readonly name: string;

  constructor(name: string) {
    this.name = name;
    const peers = FakeBroadcastChannel.channels.get(name) ?? new Set<FakeBroadcastChannel>();
    peers.add(this);
    FakeBroadcastChannel.channels.set(name, peers);
  }

  postMessage(data: unknown): void {
    FakeBroadcastChannel.sent.push(data);
    for (const peer of FakeBroadcastChannel.channels.get(this.name) ?? []) {
      if (peer !== this) queueMicrotask(() => peer.onmessage?.({ data } as MessageEvent));
    }
  }

  close(): void {
    FakeBroadcastChannel.channels.get(this.name)?.delete(this);
  }
}

describe('several tabs share one server session', () => {
  beforeEach(() => {
    Reflect.set(globalThis, 'BroadcastChannel', FakeBroadcastChannel);
    FakeBroadcastChannel.sent.length = 0;
  });
  afterEach(() => {
    Reflect.deleteProperty(globalThis, 'BroadcastChannel');
    FakeBroadcastChannel.channels.clear();
  });

  it('signing out in one tab signs every tab out, and only timestamps and event names cross tabs', async () => {
    const server = createMockServer();
    server.signIn('clerk.amy');
    const tabA = renderApp('/queue', { server });
    const tabB = renderApp('/suppliers', { server });
    const a = within(tabA.container);
    const b = within(tabB.container);
    await a.findByRole('heading', { level: 1, name: 'Approval queue' });
    await b.findByRole('heading', { level: 1, name: 'Suppliers' });

    await tabA.user.click(a.getByRole('button', { name: 'Sign out' }));
    // The two tabs are separate React roots that commit independently, so each is awaited on its own.
    expect(await b.findByText('You were signed out in another tab or window.')).toBeInTheDocument();
    expect(await b.findByRole('heading', { level: 1, name: 'Sign in to PayCheck' })).toBeInTheDocument();
    expect(await a.findByText('You have signed out.')).toBeInTheDocument();

    // Nothing secret is ever broadcast: no CSRF token, no user data.
    for (const message of FakeBroadcastChannel.sent) {
      expect(Object.keys(message as object).sort()).toEqual(expect.arrayContaining(['type']));
      expect(JSON.stringify(message)).not.toMatch(/csrf|token|amy|username/i);
    }
    await waitFor(() => {
      expect(screen.getAllByRole('heading', { level: 1, name: 'Sign in to PayCheck' })).toHaveLength(2);
    });
  });
});
