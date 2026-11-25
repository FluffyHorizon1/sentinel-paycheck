import { useEffect, useRef, useState } from 'react';
import type { SubmitEvent } from 'react';
import { REVEAL_PURPOSES } from '../../api/types';
import type { RevealPurpose } from '../../api/types';
import { useAnnounce } from '../../components/Announcer';
import { Dialog } from '../../components/Dialog';
import { ErrorAlert } from '../../components/Feedback';
import { ErrorSummary, RadioGroup } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { formatCountdown } from '../../lib/format';
import { REVEAL_PURPOSE_LABELS } from '../../lib/labels';
import type { RevealController } from './useReveal';

/** Asks why the details are needed before calling the audited `/reveal` endpoint. */
export function RevealDialog({ controller, onClose }: { controller: RevealController; onClose: () => void }) {
  const [purpose, setPurpose] = useState<RevealPurpose | null>(null);
  const [error, setError] = useState<string | undefined>(undefined);
  const [failure, setFailure] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    if (!purpose) {
      setError('Choose why you need to see the full bank details');
      return;
    }
    setError(undefined);
    setBusy(true);
    try {
      await controller.reveal(purpose);
      onClose();
    } catch (reason) {
      setFailure(reason);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      title="Reveal bank details for verification"
      onClose={onClose}
      dismissible={!busy}
      description="Full bank details are personal and payment-critical data. Each reveal is logged against your name with the purpose you choose, and the details are masked again automatically after a short time."
    >
      <ErrorSummary errors={error ? [{ fieldId: 'reveal-purpose', message: error }] : []} />
      {failure ? <ErrorAlert error={failure} title="The details could not be revealed" /> : null}
      <form noValidate className="form" onSubmit={(event) => void submit(event)}>
        <RadioGroup<RevealPurpose>
          id="reveal-purpose"
          name="reveal-purpose"
          legend="Why do you need to see them?"
          options={REVEAL_PURPOSES.map((value) => ({ value, label: REVEAL_PURPOSE_LABELS[value] }))}
          value={purpose}
          onChange={setPurpose}
          error={error}
        />
        <div className="button-row">
          <button type="submit" className="button button--primary" disabled={busy}>
            <Icon name="eye" />
            <span>{busy ? 'Revealing…' : 'Reveal and record access'}</span>
          </button>
          <button type="button" className="button button--secondary" onClick={onClose} disabled={busy}>
            Cancel
          </button>
        </div>
      </form>
    </Dialog>
  );
}

const MILESTONES = new Set([60, 30, 10]);

/** Visible countdown while details are unmasked, with an immediate "Mask now". */
export function RevealBanner({ controller }: { controller: RevealController }) {
  const { revealed, remaining, mask } = controller;
  const announce = useAnnounce();
  const announced = useRef<number | null>(null);
  const whole = remaining === null ? null : Math.ceil(remaining);

  useEffect(() => {
    if (whole !== null && MILESTONES.has(whole) && announced.current !== whole) {
      announced.current = whole;
      announce(`Bank details will be masked again in ${whole} seconds.`);
    }
  }, [whole, announce]);

  if (!revealed || whole === null) return null;
  const fraction = revealed.seconds > 0 ? Math.max(0, Math.min(1, (remaining ?? 0) / revealed.seconds)) : 0;
  return (
    <div className="reveal-banner" role="region" aria-label="Revealed bank details">
      <Icon name="eye" className="reveal-banner__icon" />
      <div className="reveal-banner__text">
        <p className="reveal-banner__title">Full bank details are visible</p>
        <p>
          Purpose: {REVEAL_PURPOSE_LABELS[revealed.purpose]}. Masking again in{' '}
          <strong className="countdown__value" data-testid="reveal-countdown">
            {formatCountdown(whole)}
          </strong>
          .
        </p>
        <svg className="reveal-banner__bar" viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true" focusable="false">
          <rect className="reveal-banner__track" x="0" y="0" width="100" height="4" rx="2" />
          <rect className="reveal-banner__fill" x="0" y="0" width={100 * fraction} height="4" rx="2" />
        </svg>
      </div>
      <button type="button" className="button button--secondary" onClick={mask}>
        <Icon name="eye-off" />
        <span>Mask now</span>
      </button>
    </div>
  );
}
