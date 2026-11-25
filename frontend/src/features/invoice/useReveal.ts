/**
 * Time-limited, audited reveal of bank details.
 *
 * Unmasked values exist only in this hook's state. They are discarded when the server's
 * `expires_in_seconds` elapses (measured against the wall clock, so a throttled background tab cannot
 * stretch it), when the user presses "Mask now", or when the page unmounts or switches invoice. The
 * client also caps the window at five minutes in case the server ever sends an implausible value.
 */
import { useCallback, useEffect, useState } from 'react';
import { api } from '../../api/endpoints';
import type { ExtractedFieldView, RevealPurpose, RevealResponse } from '../../api/types';
import { useAnnounce } from '../../components/Announcer';
import { describeDuration } from '../../lib/format';
import { useSecondsUntil } from '../../lib/hooks';

export const MAX_REVEAL_SECONDS = 300;
const DEFAULT_REVEAL_SECONDS = 120;

export interface RevealState {
  response: RevealResponse;
  purpose: RevealPurpose;
  deadline: number;
  seconds: number;
}

export function revealSeconds(value: unknown): number {
  const seconds = typeof value === 'number' && Number.isFinite(value) ? Math.floor(value) : DEFAULT_REVEAL_SECONDS;
  return Math.min(MAX_REVEAL_SECONDS, Math.max(1, seconds));
}

export interface RevealController {
  revealed: RevealState | null;
  remaining: number | null;
  reveal: (purpose: RevealPurpose) => Promise<void>;
  mask: () => void;
}

export function useReveal(invoiceId: string): RevealController {
  const [revealed, setRevealed] = useState<RevealState | null>(null);
  const announce = useAnnounce();
  const remaining = useSecondsUntil(revealed?.deadline ?? null);

  useEffect(() => {
    if (revealed && remaining !== null && remaining <= 0) {
      setRevealed(null);
      announce(
        revealed.purpose === 'callback'
          ? 'The reveal period has ended. Bank details and the numbers on file are masked again.'
          : 'The reveal period has ended. Bank details are masked again.',
      );
    }
  }, [revealed, remaining, announce]);

  // A different invoice never inherits another invoice's revealed values.
  useEffect(() => {
    setRevealed(null);
  }, [invoiceId]);

  const reveal = useCallback(
    async (purpose: RevealPurpose) => {
      const response = await api.reveal(invoiceId, { purpose });
      const seconds = revealSeconds(response.expires_in_seconds);
      setRevealed({ response, purpose, seconds, deadline: Date.now() + seconds * 1000 });
      announce(
        `${purpose === 'callback' ? 'Bank details and the numbers on file are' : 'Bank details are'} shown for ${describeDuration(seconds)}. ` +
          'This access is recorded in the audit log.',
      );
    },
    [invoiceId, announce],
  );

  const mask = useCallback(() => {
    setRevealed(null);
    announce('Bank details masked.');
  }, [announce]);

  return { revealed, remaining, reveal, mask };
}

/** Overlay revealed field values onto the (masked) invoice fields, by field name. */
export function mergeRevealedFields(fields: readonly ExtractedFieldView[], revealed: RevealState | null): ExtractedFieldView[] {
  if (!revealed) return [...fields];
  const byName = new Map(revealed.response.fields.map((field) => [field.name, field]));
  return fields.map((field) => byName.get(field.name) ?? field);
}
