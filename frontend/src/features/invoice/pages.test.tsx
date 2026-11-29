/**
 * Page previews: the server blacks out bank-detail regions by default, and the console asks for the
 * unredacted variant (`?view=revealed`) only while its audited reveal countdown is running. The redacted
 * preview is never called fully redacted: it says that the details the sandbox located are masked.
 */
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createMockServer } from '../../mocks/server';
import { findDialog, IDS, renderApp } from '../../test/render';

const ACCOUNT = '71239904'; // the lookalike invoice's printed account number

function decode(src: string | null): string {
  return atob((src ?? '').split(',')[1] ?? '');
}

async function openReview(revealSeconds = 60) {
  const server = createMockServer({ revealSeconds });
  const requested: string[] = [];
  const original = server.transport.resourceUrl.bind(server.transport);
  server.transport.resourceUrl = (path) => {
    requested.push(path);
    return original(path);
  };
  const app = renderApp(`/invoices/${IDS.invoices.lookalike}/review`, {
    as: 'clerk.amy',
    server,
    advanceTimers: (ms) => vi.advanceTimersByTime(ms),
  });
  await screen.findByRole('heading', { level: 1, name: 'Review the extracted fields' });
  return { ...app, requested, image: () => screen.getByRole('img', { name: /^(?:Un)?[Rr]edacted preview of page 1 of 1 of invoice ACM-1047/ }) };
}

async function reveal(user: ReturnType<typeof renderApp>['user']) {
  await user.click(screen.getByRole('button', { name: 'Reveal for verification' }));
  const dialog = within(await findDialog('Reveal bank details for verification'));
  await user.click(dialog.getByRole('radio', { name: /Verifying the payment details/ }));
  await user.click(dialog.getByRole('button', { name: 'Reveal and record access' }));
  await screen.findByText('Full bank details are visible');
}

describe('page previews', () => {
  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true, toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('are redacted by default and unredacted only while the reveal countdown runs', async () => {
    const { user, requested, image } = await openReview(60);
    expect(requested.length).toBeGreaterThan(0);
    expect(requested.every((path) => !path.includes('view=revealed'))).toBe(true);
    expect(image()).toHaveAccessibleName(/^Redacted preview of page 1 .*: the bank and contact details that the sandbox located are blacked out\./);
    expect(decode(image().getAttribute('src'))).not.toContain(ACCOUNT);

    await reveal(user);
    await waitFor(() => {
      expect(image()).toHaveAccessibleName(/^Unredacted preview of page 1 .*with bank and contact details visible\./);
    });
    expect(requested.at(-1)).toMatch(/\/pages\/0\?view=revealed$/);
    expect(decode(image().getAttribute('src'))).toContain(ACCOUNT);

    await act(async () => {
      vi.advanceTimersByTime(61_000);
      await Promise.resolve();
    });
    await waitFor(() => {
      expect(image()).toHaveAccessibleName(/^Redacted preview of page 1 .*: the bank and contact details that the sandbox located are blacked out\./);
    });
    expect(requested.at(-1)).toMatch(/\/pages\/0$/);
    expect(decode(image().getAttribute('src'))).not.toContain(ACCOUNT);
    // Defence in depth: the on-screen covers are back over the bank-detail boxes as well.
    expect(document.querySelectorAll('.page-viewer__overlay .redaction').length).toBeGreaterThan(0);
  });

  it('describe the redacted preview as masking what the sandbox located, never as fully redacted', async () => {
    await openReview(60);
    const caption = document.querySelector('.page-viewer__caption');
    expect(caption).toHaveTextContent(
      'Redacted preview: bank and contact details that the analysis sandbox located on the page are blacked out. Masking covers only what was located, so do not treat the page as fully redacted; review the original only through an audited reveal.',
    );
    // The only mention of "fully redacted" anywhere on the page is the warning not to assume it.
    const text = document.body.textContent;
    expect(text.split('fully redacted')).toHaveLength(2);
    expect(text).toContain('do not treat the page as fully redacted');
  });

  it('fall back to the redacted image if the server refuses the unredacted one', async () => {
    const { user, requested, image } = await openReview(60);
    await reveal(user);
    await waitFor(() => {
      expect(image()).toHaveAccessibleName(/^Unredacted preview of page 1 .*with bank and contact details visible\./);
    });
    fireEvent.error(image()); // e.g. the server's window closed a moment before the console's
    await waitFor(() => {
      expect(image()).toHaveAccessibleName(/^Redacted preview of page 1 .*: the bank and contact details that the sandbox located are blacked out\./);
    });
    expect(requested.at(-1)).toMatch(/\/pages\/0$/);
    expect(screen.queryByText('The page preview could not be loaded.')).not.toBeInTheDocument();
  });

  it('the mock server refuses the unredacted variant outside a reveal window', () => {
    const server = createMockServer();
    server.signIn('clerk.amy');
    const path = `/api/invoices/${IDS.invoices.lookalike}/pages/0`;
    expect(decode(server.transport.resourceUrl(path))).not.toContain(ACCOUNT);
    expect(server.transport.resourceUrl(`${path}?view=revealed`)).toBe('data:,');
  });
});
