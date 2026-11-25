/**
 * Email provenance: SPF/DKIM/DMARC results, lookalike-domain warning, domain age and envelope/reply
 * mismatches. All domains and addresses are attacker-controlled strings, rendered strictly as text;
 * non-ASCII characters are spelled out by code point because homoglyphs look identical on screen.
 */
import { reasonSeverity, reasonTitle } from '../../api/contracts';
import type { EmailAuthView } from '../../api/types';
import { AuthResultBadge, FlagBadge, SeverityBadge } from '../../components/Badges';
import { Alert } from '../../components/Feedback';
import { Icon } from '../../components/Icon';
import { DefinitionList, Section, TableRegion } from '../../components/Misc';
import { nonAsciiCharacters } from '../../lib/confusables';
import { diffChars } from '../../lib/diff';
import { formatPercent, pluralise } from '../../lib/format';
import { BOUNDARY_TRUST_DESCRIPTIONS, BOUNDARY_TRUST_LABELS, DMARC_POLICY_LABELS, lookup } from '../../lib/labels';

const NEW_DOMAIN_DAYS = 90;

/** Shows the lookalike with the characters that differ from the genuine domain marked. */
function DomainComparison({ domain, resembles }: { domain: string; resembles: string }) {
  const segments = diffChars(resembles, domain);
  return (
    <p className="domain-compare">
      <span className="domain-compare__row">
        <span className="domain-compare__label">Sender</span>
        <span className="mono">
          {segments.map((segment, index) =>
            segment.op === 'equal' ? (
              <span key={index}>{segment.incoming}</span>
            ) : segment.incoming ? (
              <ins key={index} className="diff-ins">
                {' '}<span className="visually-hidden">differs: </span>
                {segment.incoming}
              </ins>
            ) : null,
          )}
        </span>
      </span>
      <span className="domain-compare__row">
        <span className="domain-compare__label">Genuine</span>
        <span className="mono">
          {segments.map((segment, index) =>
            segment.op === 'equal' ? (
              <span key={index}>{segment.ledger}</span>
            ) : segment.ledger ? (
              <del key={index} className="diff-del">
                {' '}<span className="visually-hidden">expected: </span>
                {segment.ledger}
              </del>
            ) : null,
          )}
        </span>
      </span>
    </p>
  );
}

function NonAsciiNote({ value }: { value: string | null }) {
  if (!value) return null;
  const chars = nonAsciiCharacters(value);
  if (chars.length === 0) return null;
  return (
    <p className="field__hint">
      <Icon name="warning" /> Contains non-Latin characters:{' '}
      {chars.map((c) => `“${c.char}” (${c.codePoint})`).join(', ')}. These can look identical to ordinary letters.
    </p>
  );
}

/**
 * How far the headers SPF was evaluated from can be trusted (threat T43). An uploaded .eml passes through
 * the uploader's hands, so its Received/Authentication-Results headers could have been edited; only an
 * ARC seal from our own gateway makes them evidence. Unknown (newer) values show their identifier.
 */
function BoundaryTrustNotice({ trust }: { trust: string | null }) {
  if (trust === null) return null;
  const label = lookup(BOUNDARY_TRUST_LABELS, trust) ?? `Boundary header trust: ${trust}`;
  const description = lookup(BOUNDARY_TRUST_DESCRIPTIONS, trust);
  return (
    <Alert tone={trust === 'sealed' ? 'info' : 'warning'} title={label}>
      {description ? <p>{description}</p> : null}
    </Alert>
  );
}

function domainMismatch(a: string | null, b: string | null): boolean {
  return a !== null && b !== null && a.toLowerCase() !== b.toLowerCase();
}

/**
 * An email only vouches for a document that is one of its own attachments. Otherwise (reason
 * DOCUMENT_NOT_IN_EMAIL) the server ignores the email's authentication for this document, and the tab
 * says so first, so that a clean SPF/DKIM/DMARC result below is not mistaken for evidence about the invoice.
 */
function NotAttachedNotice() {
  return (
    <Alert tone="warning" title="The invoice document was not attached to this email">
      <p>
        The uploaded document is not one of this email&apos;s attachments, so the email cannot vouch for it. Its authentication
        results below were ignored when this invoice was scored: treat the document as if it had arrived without an email, and
        rely on the call-back.
      </p>
    </Alert>
  );
}

export function EmailTab({ email, documentNotInEmail = false }: { email: EmailAuthView; documentNotInEmail?: boolean }) {
  if (!email.present) {
    return (
      <Alert tone="info" title="No original email was supplied">
        <p>
          The invoice was uploaded without its email (.eml), so the sender could not be authenticated. If it arrived by email, ask
          the uploader for the original message - forwarded copies lose the evidence.
        </p>
      </Alert>
    );
  }
  const allPass = email.spf === 'pass' && email.dkim === 'pass' && email.dmarc === 'pass';
  const replyMismatch = domainMismatch(email.from_domain, email.reply_to_domain);
  const returnMismatch = domainMismatch(email.from_domain, email.return_path_domain);
  const lookalike = email.lookalike;

  return (
    <div className="email-tab">
      {documentNotInEmail ? <NotAttachedNotice /> : null}
      {lookalike ? (
        <Alert tone="danger" live="none" title="Lookalike sender domain">
          <p className="lookalike__headline">
            <strong className="mono">{lookalike.domain}</strong> resembles <strong className="mono">{lookalike.resembles}</strong>
            {lookalike.techniques.length > 0 ? ` – ${lookalike.techniques.join(', ')}` : ''}
          </p>
          <DomainComparison domain={lookalike.domain} resembles={lookalike.resembles} />
          <p>Similarity {formatPercent(lookalike.score)}. Fraudsters register domains like this to impersonate a real supplier.</p>
          {allPass ? (
            <p>
              <Icon name="info" /> SPF, DKIM and DMARC all passed - but only for <span className="mono">{lookalike.domain}</span>. That
              {email.boundary_trust === 'sealed' ? ' shows' : ' suggests'} the email really came from the lookalike domain, not from
              your supplier.
            </p>
          ) : null}
          <NonAsciiNote value={lookalike.domain} />
        </Alert>
      ) : null}

      <Section title="Sender" id="email-sender">
        <DefinitionList
          items={[
            ['Display name', email.from_display_name ?? <span className="text-muted">None</span>],
            ['From address', email.from_address ? <span className="mono">{email.from_address}</span> : <span className="text-muted">None</span>],
            [
              'From domain',
              email.from_domain ? (
                <>
                  <span className="mono">{email.from_domain}</span>
                  <NonAsciiNote value={email.from_domain} />
                </>
              ) : (
                <span className="text-muted">Unknown</span>
              ),
            ],
            [
              'Reply-To domain',
              email.reply_to_domain ? (
                <span className="inline-flags">
                  <span className="mono">{email.reply_to_domain}</span>
                  {replyMismatch ? <FlagBadge icon="warning" label="Differs from sender – replies go elsewhere" tone="danger" /> : null}
                </span>
              ) : (
                <span className="text-muted">Same as sender</span>
              ),
            ],
            [
              'Return-Path (envelope) domain',
              email.return_path_domain ? (
                <span className="inline-flags">
                  <span className="mono">{email.return_path_domain}</span>
                  {returnMismatch ? <FlagBadge icon="warning" label="Differs from sender" tone="warning" /> : null}
                </span>
              ) : (
                <span className="text-muted">Unknown</span>
              ),
            ],
            [
              'Domain age',
              email.domain_age_days === null ? (
                <span className="text-muted">Unknown</span>
              ) : (
                <span className="inline-flags">
                  <span>Registered {pluralise(email.domain_age_days, 'day')} before this email arrived</span>
                  {email.domain_age_days < NEW_DOMAIN_DAYS ? <FlagBadge icon="clock" label="Recently registered" tone="danger" /> : null}
                </span>
              ),
            ],
          ]}
        />
      </Section>

      <Section title="Authentication results" id="email-auth">
        <BoundaryTrustNotice trust={email.boundary_trust} />
        <TableRegion label="Email authentication results">
          <table className="table table--compact">
            <caption className="table__caption">
              SPF, DKIM and DMARC results for this email{documentNotInEmail ? ' (not applied to the invoice document)' : ''}
            </caption>
            <thead>
              <tr>
                <th scope="col">Check</th>
                <th scope="col">Result</th>
                <th scope="col">What it means</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th scope="row">SPF</th>
                <td>
                  <AuthResultBadge result={email.spf} />
                </td>
                <td>
                  Was the sending server allowed to send for the envelope domain?
                  {email.boundary_trust === 'uploaded' ? ' Evaluated from uploaded headers, which cannot be verified.' : null}
                  {email.boundary_trust === 'sealed' ? ' Evaluated from headers sealed by our mail gateway.' : null}
                </td>
              </tr>
              <tr>
                <th scope="row">DKIM</th>
                <td>
                  <AuthResultBadge result={email.dkim} />
                </td>
                <td>
                  Is the message signed and unaltered?{' '}
                  {email.dkim_domain ? (
                    <>
                      Signed by <span className="mono">{email.dkim_domain}</span>.
                    </>
                  ) : (
                    'No signing domain.'
                  )}
                </td>
              </tr>
              <tr>
                <th scope="row">DMARC</th>
                <td>
                  <AuthResultBadge result={email.dmarc} />
                </td>
                <td>
                  Does SPF or DKIM authenticate the visible From domain?{' '}
                  {email.dmarc_policy ? `Published policy: ${DMARC_POLICY_LABELS[email.dmarc_policy]}.` : 'No DMARC policy published.'}
                </td>
              </tr>
            </tbody>
          </table>
        </TableRegion>
      </Section>

      <Section title="Findings" id="email-findings">
        {email.findings.length === 0 ? (
          <p className="text-muted">No email-related risk indicators.</p>
        ) : (
          <ul className="reason-list">
            {email.findings.map((code) => (
              <li key={code} className="reason">
                <div className="reason__head">
                  <SeverityBadge severity={reasonSeverity(code)} />
                  <h3 className="reason__title">{reasonTitle(code)}</h3>
                </div>
              </li>
            ))}
          </ul>
        )}
      </Section>
    </div>
  );
}
