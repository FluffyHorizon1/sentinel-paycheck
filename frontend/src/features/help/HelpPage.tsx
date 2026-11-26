import { useEffect } from 'react';
import { Link, useLocation } from 'react-router';
import { Icon } from '../../components/Icon';
import { PageHeader, Section } from '../../components/Misc';
import { usePageTitle } from '../../lib/hooks';

export function HelpPage() {
  usePageTitle('Help');
  const location = useLocation();

  // Deep links such as /help#shortcuts move focus to that section's heading.
  useEffect(() => {
    if (!location.hash) return;
    const target = document.getElementById(`${location.hash.slice(1)}-title`);
    if (target) {
      target.setAttribute('tabindex', '-1');
      target.focus();
      target.scrollIntoView({ block: 'start' });
    }
  }, [location.hash]);

  return (
    <>
      <PageHeader title="Help" lede="How PayCheck protects payments, and how to use it with a keyboard or assistive technology." />
      <Section title="The callback rule" id="callback">
        <p>
          <Icon name="phone" /> When bank details change, or an invoice is held, phone the supplier on a number <strong>already on file</strong>{' '}
          in PayCheck. Never use a phone number, email address or link from the invoice or the email, even if it looks genuine:
          fraudsters change those so the call reaches them. Ask the supplier to tell you their details; do not read them out first.
        </p>
        <p>
          A number can be dialled only once it is verified: two finance approvers, neither of whom added it, must each find the same
          number in an independent source and sign their verification. Whoever added or verified a number cannot confirm a call-back made
          to it. If a supplier&apos;s call-back number changed shortly before its bank details did, PayCheck flags the invoice as critical:
          that is the usual sequence of an e-mail compromise.
        </p>
      </Section>
      <Section title="Reading a risk score" id="scores">
        <ul className="plain-list">
          <li>Low (0–29), Medium (30–59), High (60–84) and Critical (85–100). Each band has its own icon and name as well as a colour.</li>
          <li>Rules can set a minimum score (for example, changed bank details) and can require a payment hold whatever the model says.</li>
          <li>The Overview tab explains every reason in plain English, and the analytics page shows which features drove the model.</li>
        </ul>
      </Section>
      <Section title="Dual control" id="dual-control">
        <p>
          Every payment needs two different people: a maker (stage 1) and a checker (stage 2, a finance approver). The checker cannot be
          the uploader or the person who made the callback. Each sign-off asks for your password and a fresh authenticator code and
          creates a digital signature that is checked again before payment.
        </p>
      </Section>
      <Section title="Keyboard shortcuts" id="shortcuts">
        <table className="table table--compact">
          <caption className="table__caption">Shortcuts work only while focus is inside the area named</caption>
          <thead>
            <tr>
              <th scope="col">Where</th>
              <th scope="col">Keys</th>
              <th scope="col">Action</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Approval queue table</td>
              <td>
                <kbd>↓</kbd> / <kbd>↑</kbd>, or <kbd>J</kbd> / <kbd>K</kbd>
              </td>
              <td>Next / previous invoice</td>
            </tr>
            <tr>
              <td>Approval queue table</td>
              <td>
                <kbd>Home</kbd> / <kbd>End</kbd>
              </td>
              <td>First / last invoice on the page</td>
            </tr>
            <tr>
              <td>Approval queue table</td>
              <td>
                <kbd>/</kbd>
              </td>
              <td>Jump to the search box</td>
            </tr>
            <tr>
              <td>Invoice tabs</td>
              <td>
                <kbd>←</kbd> / <kbd>→</kbd>, <kbd>Home</kbd> / <kbd>End</kbd>
              </td>
              <td>Move between tabs</td>
            </tr>
            <tr>
              <td>Cluster explorer plot</td>
              <td>
                Arrow keys, <kbd>Enter</kbd>, <kbd>Esc</kbd>
              </td>
              <td>Move between points, open the invoice, hide the tooltip</td>
            </tr>
            <tr>
              <td>Any dialog</td>
              <td>
                <kbd>Esc</kbd>
              </td>
              <td>Close (except while a signature is being created)</td>
            </tr>
          </tbody>
        </table>
        <p>
          Single-key shortcuts (J, K and /) can be switched off on your <Link to="/account">Account</Link> page.
        </p>
      </Section>
      <Section title="Accessibility" id="accessibility">
        <p>
          PayCheck aims to meet WCAG 2.2 level AA. It works with a keyboard alone, supports screen readers, reflows on narrow screens,
          respects reduced-motion settings, and has a high-contrast theme (use the High contrast button in the header, or choose a theme on
          your Account page). Pasting and password managers work on every sign-in field. When you have been inactive for 13 minutes you
          are warned and can stay signed in with one button. The steps after your password must be finished within a set time (15
          minutes by default): the page shows the deadline and warns you two minutes before it.
        </p>
      </Section>
      <Section title="Getting help" id="contact">
        <p>
          For access or role changes, contact your PayCheck system administrator. If you think a payment may be fraudulent, stop: do not
          approve it, and report it to the security team straight away.
        </p>
        <p>
          Lost your authenticator app? Your administrator can reset it once they have confirmed who you are. They then give you a one-time
          recovery code in person or over the phone - never by e-mail or chat. Sign in with your username and the code as your password
          (capitals and dashes do not matter), choose a new password and set up the app again, all in one go: the code works for one
          sign-in only and expires after a day by default.
        </p>
        <p>
          After each sign-in PayCheck shows your previous sign-in and any change to the security of your account since then, such as a
          reset or a new authenticator. Your Account page lists them for the last 30 days. If you do not recognise one, tell your
          administrator or the security team.
        </p>
      </Section>
    </>
  );
}
