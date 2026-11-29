# PayCheck Web Console – WCAG 2.2 AA conformance notes

Target: **WCAG 2.2 Level AA** for every view of the console (sign-in, password change and two-step
verification included). This file records, criterion by criterion, how the console meets each success
criterion and what evidence backs the claim. It is an engineering self-assessment, not an independent audit.

## How conformance is checked

| Check | What it covers | Where |
|---|---|---|
| axe-core 4.14 (jsdom), gate = 0 serious/critical | 45 tests (46 states): 24 routed views (queue, invoice tabs, page-check alerts, call-back progress with greyed-out actions, a call-back whose signature does not verify, e-mail ignored for an unattached document, extraction review, upload, suppliers, supplier call-back numbers in every state as approver and as clerk, payments, analytics, audit, admin, account, help, "no access"), sign-in (clean and with errors), forced password change (clean and with errors), MFA verify and enrolment, approval/callback/reveal dialogs, the callback dialog with step-up errors and after a separation-of-duties refusal, an invoice whose supplier has no verified number, the verify/add/retire call-back number dialogs, supplier creation with errors, the security audit after a verification with known anomalies and with an integrity problem, the one-time recovery code dialog after an authenticator reset, the security notices after a sign-in (with changes) and the Account page's security events, high-contrast theme | `src/test/a11y.test.tsx` |
| Contrast proof from the shipped tokens | 55 foreground/background pairs × 2 themes: text ≥ 4.5:1, UI and graphics ≥ 3:1 (axe cannot compute contrast without layout) | `tests/design/token-contrast.test.ts` |
| Real Chrome (playwright-core) | reflow at 320 CSS px (sign-in, queue, invoice, password change), visible focus ring, no console errors through the main journeys, production CSP | `tests/e2e/smoke.test.ts` |
| Behavioural tests | focus management, error summaries, live-region announcements, idle warning and extension, paste into code fields, keyboard operation of the scatter plot and queue | `src/**/*.test.tsx` |

**Not yet done (recommended before release):** a manual pass with NVDA + Firefox, JAWS + Chrome and VoiceOver
+ Safari; a text-spacing bookmarklet pass (1.4.12); 200 % browser zoom review on every page; testing with
Windows forced-colours mode on real hardware (CSS support is present but was only checked by inspection).

## Perceivable

| SC | Level | Status | How it is met |
|---|---|---|---|
| 1.1.1 Non-text content | A | Met | Icons are `aria-hidden`; every icon-only meaning also has text. Charts: the score gauge is a labelled `role="img"`; contribution bars and the cluster scatter have text labels and a data table with the same values; each scatter point is a link with a full description. The MFA QR code is an `<img>` with alt text and the set-up key is printed next to it. The invoice page preview has alt text and every value on it is listed as text beside it. |
| 1.2.1–1.2.5 Time-based media | A/AA | N/A | No audio or video. |
| 1.3.1 Info and relationships | A | Met | Landmarks (`header`, `nav`, `main`, `footer`), one `h1` per page and ordered headings, data tables with `<caption>` and `th scope`, `fieldset`/`legend` for radio groups and the acknowledgement list, `<del>`/`<ins>` for mandate differences, `<dl>` for facts. |
| 1.3.2 Meaningful sequence | A | Met | DOM order equals visual order; the split-screen review stacks page-then-values on narrow screens. |
| 1.3.3 Sensory characteristics | A | Met | Instructions refer to labels and names ("the High contrast button"), never to position, shape or colour only. |
| 1.3.4 Orientation | AA | Met | No orientation lock; layouts reflow. |
| 1.3.5 Identify input purpose | AA | Met | `autocomplete="username"`, `current-password`, `new-password`, `one-time-code` on every authentication field. |
| 1.4.1 Use of colour | A | Met | Badges combine icon shape + text + colour; risk bands have distinct icons; mandate changes are marked with `<del>`/`<ins>` plus "Changed – N of M characters differ"; page-image boxes use dashed (low confidence) and broken heavy (page contradicts the PDF text) outlines explained in the caption; contribution bars carry signed values and "raises/lowers risk"; the scatter encodes cluster by shape and anomaly by a ring; call-back and number-verification signatures say "Signature valid", "Signature INVALID" (with "Not counted" or "Cannot be used for call-backs") or "Not signed yet" in text beside the icon, call-back numbers show their status as text ("Verified", "Awaiting verification", "Retired"); audit verification states are worded ("Intact", "Known anomalies", "Integrity problem") with distinct icons, and problem classes read "Structural" / "Authenticity"; each security notice after sign-in has an icon and a sentence, and new ones on the Account page carry the words "New since your previous sign-in"; a sign-in block reads "Sign-in blocked until …"; the page preview says "Redacted preview" / "Unredacted preview" in text; a number awaiting verification says how far it is in words ("1 of 2 verifications recorded - another approver must verify independently", "1 of 2 signed"). |
| 1.4.2 Audio control | A | N/A | No audio. |
| 1.4.3 Contrast (minimum) | AA | Met | Token-pair test (both themes). |
| 1.4.4 Resize text | AA | Met (by design) | `rem`-based type and spacing; no fixed-height text containers; reflow verified at 320 px (equivalent to 400 % at 1280 px). |
| 1.4.5 Images of text | AA | Met | None, except the invoice page preview, which is the evidence itself (essential) and whose values are also given as text. |
| 1.4.10 Reflow | AA | Met | Verified in Chrome at 320 CSS px with no page-level horizontal scrolling. Wide data tables scroll inside a labelled, keyboard-focusable region (two-dimensional content exception). |
| 1.4.11 Non-text contrast | AA | Met | Borders, focus ring, chart marks and status fills are in the token-pair test at ≥ 3:1. Decorative meters (password strength, confidence) repeat their meaning in text. |
| 1.4.12 Text spacing | AA | Met (by design, not tool-tested) | No clipped or fixed-height text boxes; buttons use `min-height`. |
| 1.4.13 Content on hover or focus | AA | Met | The only hover/focus content is the scatter tooltip: it is dismissible with Escape, stays while the pointer moves, and persists until another point is chosen. All its information is also in the point's accessible name and the data table. |

## Operable

| SC | Level | Status | How it is met |
|---|---|---|---|
| 2.1.1 Keyboard | A | Met | Native controls throughout; ARIA tabs with arrow keys; queue rows reachable with Tab (arrows/J/K optional); scatter points with arrows/Home/End/Enter; file upload has a real file input beside the drop zone. |
| 2.1.2 No keyboard trap | A | Met | Modal dialogs use native `<dialog>` + `showModal()` (the rest of the page is inert while open); Escape closes them unless a submission is in progress, and focus returns to the opener. The one exception is the one-time recovery code: Escape is ignored so the code cannot be discarded by accident, and its "Done - hide the code" button is always reachable by keyboard. |
| 2.1.4 Character key shortcuts | A | Met | J, K and / work only while focus is inside the queue table and can be turned off on the Account page (stored as a non-sensitive preference). |
| 2.2.1 Timing adjustable | A | Met | Idle sign-out mirrors the server's 15-minute idle timeout: an `alertdialog` warns 2 minutes ahead with a countdown and a one-step "Stay signed in" that can be repeated without limit. The 8-hour absolute session limit cannot be extended (a security requirement, ASVS 3.3.2 – essential exception) and is announced 10 minutes in advance. The steps after the password (password change, authenticator set-up, code) must finish within the server's pre-MFA limit (15 minutes from login by default), which cannot be extended: each of those pages states the deadline as a clock time, shows a warning with a countdown 2 minutes before (announced then and at 60 and 20 seconds), and when it passes replaces the step with "Signing in timed out" and a "Start again" button (focus moves there; only the credentials have to be re-entered). Deadlines are converted with the server clock measured from the `Date` header, so a wrong device clock cannot shorten or stretch them. Revealed bank details/phone numbers re-mask after the server's window; this is a security control and the reveal can be repeated at any time without loss of work. |
| 2.2.2 Pause, stop, hide | A | Met | Nothing moves or blinks; spinners stop under `prefers-reduced-motion`. The reveal countdown can be stopped with "Mask now"; the idle and sign-in countdowns appear only in the final 2 minutes, as part of the essential time-limit warning (before that the sign-in deadline is a static clock time). |
| 2.3.1 Three flashes | A | Met | No flashing content. |
| 2.4.1 Bypass blocks | A | Met | "Skip to main content" is the first focusable element (focus ring verified in Chrome). |
| 2.4.2 Page titled | A | Met | Every route sets a descriptive `document.title` ("Review extraction – ACM-1047 – PayCheck"). |
| 2.4.3 Focus order | A | Met | Route changes move focus to the page `h1`; dialogs move focus to their title and return it to the control that opened them; error summaries take focus on failed submission; focus returns to the relevant field after a failed step-up or password change; after a call-back number is verified or retired (its button disappears) focus moves to the "Call-back numbers" heading; when a sign-in step times out, focus moves to the "Signing in timed out" heading that replaces it. The recovery-code dialog replaces the reset confirmation (focus on its title) and returns focus to the row's "Reset authenticator" button; dismissing the security notices moves focus to the page heading. The notices sit before the page heading as a labelled region (like a notification banner) and do not take focus. |
| 2.4.4 Link purpose (in context) | A | Met | Link text names its target; repeated actions carry visually-hidden context ("Show on page: Sort code"). External links add "(opens in a new tab)" and an icon, and use `rel="noopener noreferrer"`. |
| 2.4.5 Multiple ways | AA | Met | Role-based primary navigation, queue search and filters, cross-links between invoices, suppliers and audit events, and the Help page. Sign-in, password change and MFA are steps in a process (exempt). |
| 2.4.6 Headings and labels | AA | Met | Descriptive headings per section; every control has a visible label. |
| 2.4.7 Focus visible | AA | Met | `:focus-visible` 3 px outline + contrasting halo, never removed; system `Highlight` in forced-colours mode. |
| 2.4.11 Focus not obscured (minimum) | AA | Met | No sticky page header; `scroll-padding-top` on the page and inside dialogs (whose header is sticky) keeps the focused control clear of it. |
| 2.5.1 Pointer gestures | A | Met | No multipoint or path gestures. |
| 2.5.2 Pointer cancellation | A | Met | Actions fire on click (up event) via native buttons and links. |
| 2.5.3 Label in name | A | Met | Accessible names start with the visible text (e.g. "Correct Total amount"). |
| 2.5.4 Motion actuation | A | N/A | No motion input. |
| 2.5.7 Dragging movements | AA | Met | Drag-and-drop upload has a button-driven file input alternative; nothing else uses dragging. |
| 2.5.8 Target size (minimum) | AA | Met | Buttons and tabs ≥ 44 px (`--target-min: 2.75rem`), link-style buttons ≥ 24 px, inline text links exempt. Scatter points have a 24 px hit area at full size; at narrow widths the equivalent links in the data table below satisfy the criterion. |

## Understandable

| SC | Level | Status | How it is met |
|---|---|---|---|
| 3.1.1 Language of page | A | Met | `<html lang="en-GB">`. |
| 3.1.2 Language of parts | AA | Met | All interface text is English; supplier- or email-provided strings are data, rendered as text. |
| 3.2.1 On focus | A | Met | Focus never changes context. (Focusing "Show on page" highlights that field on the page image – a change of content, not of context.) |
| 3.2.2 On input | A | Met | Choosing an option never submits or navigates; every action has an explicit button. |
| 3.2.3 Consistent navigation | AA | Met | One masthead, navigation and footer for all signed-in pages; the sign-in shell is likewise uniform. |
| 3.2.4 Consistent identification | AA | Met | Shared components give the same name and icon to the same function everywhere ("Reveal for verification", "Mask now", risk badges). |
| 3.2.6 Consistent help | A | Met | The Help link sits in the same place in the masthead on every page (signed in or not) and again in the footer with Accessibility and Keyboard shortcuts links. |
| 3.3.1 Error identification | A | Met | Errors are shown in text next to the field (`aria-invalid`, `aria-describedby`) and in a focused error summary linking to each field. A password the server's policy refuses (for example one on its breached-password list, or one shaped like a recovery code) is reported the same way, on the new-password field, with the policy's own sentence. |
| 3.3.2 Labels or instructions | A | Met | Visible labels and hints, e.g. the password policy hint and the live strength meter on password change; the sign-in password field says that a one-time recovery code goes there (capitals, spaces and dashes do not matter), and the forced password change asks for the "Temporary password or recovery code" with the same hint. |
| 3.3.3 Error suggestion | AA | Met | Messages say how to fix the problem ("Use at least 12 characters", "Tick every risk you acknowledge before approving"); server messages for policy failures are shown as text. |
| 3.3.4 Error prevention (legal, financial, data) | AA | Met | Signing is reviewed in a dialog that explains what the signature means, requires explicit acknowledgement of every flagged risk, the password and a fresh code; recording a call-back (any outcome) and verifying a call-back number are signed the same way, each dialog saying in one sentence what is being signed; retiring a number requires a reason; rejection requires a reason; a "denied" callback warns that it rejects the invoice; stale data is refused (409) and reloaded for review instead of overwriting. Retiring a supplier's last verified call-back number is confirmed in a dialog that first states the consequences in a danger alert (held invoices cannot proceed until two approvers verify a replacement; a security alert is raised) and names the action on the button ("Retire the last verified number"). |
| 3.3.7 Redundant entry | A | Met | After a failed signature attempt (approval, call-back or number verification) the other inputs - decision, acknowledgements, comment, checklist, outcome, source and note - are kept; only the password and code are cleared (security exception). After a 409 the earlier input is no longer valid (exception) and the user is told why. |
| 3.3.8 Accessible authentication (minimum) | AA | Met | Paste and password managers work in every field (correct `autocomplete`, no paste blocking – tested); passwords can be shown; one-time codes can be pasted from an authenticator and spaces are stripped; enrolment offers a QR code, a copyable key and an `otpauth:` link; an administrator's recovery code can be copied and is accepted in any case, with or without dashes or spaces. No CAPTCHA or puzzle. |

## Robust

| SC | Level | Status | How it is met |
|---|---|---|---|
| 4.1.2 Name, role, value | A | Met | Native elements first; ARIA only where needed (tabs, `aria-pressed` toggles, `alertdialog` for the idle warning), checked by axe. An action separation of duties would refuse for this user (call-back by the uploader or a second confirmation by the same person; the stage-2 signature by the stage-1 maker, the uploader or a call-back confirmer) stays in the tab order as an `aria-disabled` button whose reason is printed beside it and linked with `aria-describedby` - also when the server left the action out for that reason; likewise "Verify number" for the person who proposed that number and for every approver who has already verified it (from the view's `verifiers`), and "Record callback" while the supplier has no verified number (the note links to the supplier record). Inside the callback dialog a number the user added or verified carries the same reason in its option hint. |
| 4.1.3 Status messages | AA | Met | A shared announcer (polite and assertive live regions, cleared then set so repeats are spoken) announces saves, reveals, re-masking, password changes, call-backs recorded, call-back numbers added, verified and retired, a new supplier (with the verification it still needs), conflicts, authenticator resets and sign-in blocks lifted, a copied recovery code (never the code itself) and, a moment after the page's own announcement, the security notices after sign-in; loading states use `role="status"` and errors `role="alert"`. The password-strength text is a polite live region that changes only when the level changes. |

## Beyond AA (courtesies)

- High-contrast theme (black on white, heavier borders), switchable in the masthead or following
  `prefers-contrast: more`; all motion disabled under `prefers-reduced-motion`.
- Mandate differences give screen-reader users the complete value plus a positional summary instead of a
  fragmented character diff.
- Non-Latin characters in sender domains are spelled out by code point, because homoglyphs look identical.
