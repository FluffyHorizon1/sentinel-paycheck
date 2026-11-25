/**
 * Text-layer vs rendered-page cross-check results (`ExtractedFieldView.visual_check`).
 *
 * A PDF's text layer and what it displays are independent: a tampered invoice can keep the genuine
 * payee in the (machine-read) text layer while the page a person reads shows the fraudster's details,
 * or the reverse. The server re-reads the money-moving fields from the rendered page; this module makes
 * its verdict impossible to miss - a danger alert naming each contradicted field, and an explicit
 * "check by eye" prompt where the value could not be seen on the page at all.
 */
import type { ExtractedFieldView, VisualCheck } from '../../api/types';
import { FlagBadge } from '../../components/Badges';
import { Alert } from '../../components/Feedback';
import type { IconName } from '../../components/Icon';
import { FIELD_LABELS, lookup, VISUAL_CHECK_DESCRIPTIONS, VISUAL_CHECK_LABELS } from '../../lib/labels';

type BadgeTone = 'danger' | 'warning' | 'info' | 'neutral' | 'success';

const STYLE: Readonly<Record<VisualCheck, { tone: BadgeTone; icon: IconName }>> = {
  verified: { tone: 'success', icon: 'check' },
  override: { tone: 'danger', icon: 'octagon' },
  'hidden-candidate': { tone: 'danger', icon: 'octagon' },
  unconfirmed: { tone: 'warning', icon: 'eye' },
  skipped: { tone: 'neutral', icon: 'minus' },
  'not-applicable': { tone: 'neutral', icon: 'minus' },
};

/** The visible page contradicted the text layer: evidence of manipulation. */
export function contradictsPage(field: Pick<ExtractedFieldView, 'visual_check'>): boolean {
  return field.visual_check === 'override' || field.visual_check === 'hidden-candidate';
}

/** Nothing parseable was visible where the text layer put the value: a person must look. */
export function needsEyesOn(field: Pick<ExtractedFieldView, 'visual_check'>): boolean {
  return field.visual_check === 'unconfirmed';
}

/** Plain-text label, tolerating values newer than this build. */
export function visualCheckLabel(check: string): string {
  return lookup(VISUAL_CHECK_LABELS, check) ?? check;
}

export function visualCheckDescription(check: string): string | null {
  return lookup(VISUAL_CHECK_DESCRIPTIONS, check) ?? null;
}

/** Badge for a field's page check; nothing for fields that are never cross-checked. */
export function VisualCheckBadge({ check }: { check: VisualCheck }) {
  if (check === 'not-applicable') return null;
  const style = lookup(STYLE, check) ?? { tone: 'neutral', icon: 'info' };
  return <FlagBadge icon={style.icon} label={visualCheckLabel(check)} tone={style.tone} />;
}

export function VisualCheckAlerts({ fields }: { fields: readonly ExtractedFieldView[] }) {
  const contradicted = fields.filter(contradictsPage);
  const unseen = fields.filter(needsEyesOn);
  if (contradicted.length === 0 && unseen.length === 0) return null;
  return (
    <>
      {contradicted.length > 0 ? (
        <Alert tone="danger" title="What this PDF displays differs from its hidden text">
          <p>
            The page was read again from its rendered image and it contradicts the text inside the PDF. Accounting software does not
            produce documents like this: treat the invoice as altered and confirm the payee by calling a number on file.
          </p>
          <ul>
            {contradicted.map((field) => (
              <li key={field.name}>
                <strong>{FIELD_LABELS[field.name]}:</strong> {visualCheckDescription(field.visual_check)}
              </li>
            ))}
          </ul>
        </Alert>
      ) : null}
      {unseen.length > 0 ? (
        <Alert tone="warning" title="Check these values against the page yourself">
          <p>
            These values are in the PDF&apos;s text, but nothing matching them could be read where they should appear on the page.
            Compare each one with the page image before you rely on it or sign.
          </p>
          <ul>
            {unseen.map((field) => (
              <li key={field.name}>{FIELD_LABELS[field.name]}</li>
            ))}
          </ul>
        </Alert>
      ) : null}
    </>
  );
}
