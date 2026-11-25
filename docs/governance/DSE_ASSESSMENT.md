# Display screen equipment (DSE) assessment: development, red-team and finance-operator use

| Item | Value |
|---|---|
| Module mapping | CITY2162 module record, "Health and safety: display screen equipment; repetitive strain injury; musculoskeletal disorders" (proposal §2). Phase 6 of the project plan |
| Legal basis | Health and Safety (Display Screen Equipment) Regulations 1992, enforced by HSE (`LEGAL_OBLIGATIONS_REGISTER.md` §3.8) |
| Version | 1.0, 25 November 2026 |

## 1. Who this covers, and why

| Group | Status under the Regulations | Use of this document |
|---|---|---|
| **Harbourside finance clerks and approvers** using the PayCheck console | Likely "DSE users": workers who use DSE "daily, for continuous periods of an hour or more" (HSE, 2013). The employer **must** assess workstations, reduce risks (including breaks or changes of activity), provide an eye test on request, and provide training and information (HSE, n.d.) | Harbourside completes Part A for each user, and Part C describes how the console itself reduces risk |
| **Team Sentinel** (students) during development and Semester-2 red-team sessions | Students are not employees, so the employer duties do not apply to the team as such. HSE also notes that break and eye-test duties do not extend to the self-employed (HSE, 2013) | Adopted as **team good practice**, alongside the university's own health and safety rules. Long fuzzing and exploit sessions are exactly the sustained, high-concentration screen work the guidance targets |

**Why it matters.** HSE estimates that 477,000 workers in Great Britain had work-related musculoskeletal disorders in 2025/26, with 7.5 million working days lost (HSE, 2026). HSE also notes that some workers "may experience fatigue, eye strain, upper limb problems and backache from overuse or improper use of DSE" (HSE, 2013).

## 2. Part A: Workstation assessment checklist

Use one form per person and workstation. The official HSE workstation checklist (CK1, linked from HSE's DSE page; HSE, n.d.) may be used instead. This form follows the same areas and adds the PayCheck-specific items marked ★. HSE asks employers to "assess all the risks", including task demands and changes in activity, and to take account of "any special needs of individual staff" (HSE, 2013).

| # | Area | Check | Yes / No | Action if No |
|---|---|---|---|---|
| 1 | Display | Top of screen at or slightly below eye level; about an arm's length away | | Adjust stand or arm |
| 2 | Display | Brightness and contrast adjustable; no flicker; no glare or reflections from windows or lights | | Reposition; blinds |
| 3 | Display ★ | For invoice review, two screens, or one wide screen, so the page preview and extracted values sit side by side without constant window switching | | Provide a second screen |
| 4 | Display ★ | Text size comfortable at the user's zoom. The console reflows at up to 400 % zoom (§4) | | Show the user browser zoom and the high-contrast theme |
| 5 | Keyboard | Separate from the screen; space in front to rest wrists; tilt adjustable; keys legible | | Supply an external keyboard |
| 6 | Mouse / pointer | Close to the keyboard; suitable for the user's hand; wrist straight | | Supply an alternative device |
| 7 | Laptop | Not used alone for long sessions. Riser plus external keyboard and mouse used for any session over an hour | | Supply a docking set |
| 8 | Chair | Height, back rest and lumbar support adjustable; feet flat or on a footrest | | Adjust or supply |
| 9 | Desk | Enough space for screens, documents and the phone used for **call-backs** ★ | | Re-arrange |
| 10 | Environment | Adequate lighting, comfortable temperature, low noise. A quiet space is available for call-backs ★ | | Re-locate |
| 11 | Software ★ | The user has been shown the keyboard shortcuts, the high-contrast theme, how to turn off single-key shortcuts, and that the idle sign-out warning can be extended | | Brief the user |
| 12 | Work routine | Screen work is broken up by short, frequent breaks or changes of activity. "Short, frequent breaks are better than longer, infrequent ones" (HSE, 2013) | | Plan the routine (Part B) |
| 13 | Eyes | The user knows they can request an eye test. Where glasses are needed specifically for DSE work, the employer pays for basic frames and lenses (HSE, 2013) | | Arrange a test |
| 14 | Health | No discomfort reported (neck, shoulders, back, wrists, eyes, headaches) | | Review the workstation; refer to occupational health |
| 15 | Training | The user has had DSE information and training, and knows how to report problems | | Provide |
| 16 | Home / hybrid | The same checks are done for home workstations (HSE, n.d.) | | Complete a home assessment |

| Assessed person | Assessor | Signature | Date | Review due |
|---|---|---|---|---|
| ______________________ | ______________________ | ______________________ | __________ | __________ |

**Review.** Reassess when major changes occur, when the user moves workstation, or when "the nature of work tasks change considerably" (HSE, 2013). Examples are the introduction of PayCheck itself, or a change in the month-end payment process.

## 3. Part B: Session protocol for development and red-team sessions (team good practice)

| Practice | Rationale |
|---|---|
| A short break or change of activity at least once an hour during coding, fuzzing or exploitation sessions (stand, look into the distance, switch to note-taking or discussion) | HSE's principle that short, frequent breaks beat long, infrequent ones (HSE, 2013) |
| Tester rotation in red-team windows (`RULES_OF_ENGAGEMENT.md` §5): no single tester drives for a whole window | Reduces sustained static posture and fatigue-related mistakes. Fatigue is also a **security** risk during exploitation (stop condition 5 in the RoE) |
| No solo late-night windows; default hours 09:00–18:00 | Fatigue and personal safety; a second person is reachable for stop conditions |
| Every member completes Part A for their usual workstation, including at home or in the lab, before Semester 2 | Equal treatment within the team |
| Long-running tasks (fuzz campaigns, model training, corpus generation) run unattended rather than watched | Removes passive screen watching; the 2-CPU shared host is already throttled |

## 4. Part C: Ergonomic and low-fatigue measures built into the PayCheck console

The proposal requires "high-contrast, low-fatigue UI design for finance staff reviewing invoices all day" (proposal §2). The measures below are implemented and evidenced in `frontend/ACCESSIBILITY.md`, which targets WCAG 2.2 AA. They also support Harbourside's Equality Act duty (`LEGAL_OBLIGATIONS_REGISTER.md` §3.7).

| DSE risk | Console measure | WCAG / evidence |
|---|---|---|
| Eye strain from low contrast | Design tokens proven at ≥ 4.5:1 for text and ≥ 3:1 for UI elements, for 51 colour pairs in both themes. A high-contrast theme that follows `prefers-contrast: more` or can be switched in the masthead | SC 1.4.3, 1.4.11; `frontend/tests/design/token-contrast.test.ts` |
| Eye strain and posture from small text | `rem`-based type and spacing. Reflow verified at 320 CSS px, equivalent to 400 % zoom at 1280 px, so users can enlarge text instead of leaning in | SC 1.4.4, 1.4.10; `frontend/tests/e2e/smoke.test.ts` |
| Visual search fatigue when comparing bank details | The mandate diff marks changes with `<del>`/`<ins>` plus a summary ("Changed – N of M characters differ"). Values are masked by default, so long digit strings are not read unnecessarily | SC 1.3.1, 1.4.1; `frontend/src/features/invoice/mandate.test.tsx` |
| Back-and-forth between document and data | Split-screen review. Choosing "Show on page" highlights the field on the preview | `frontend/ACCESSIBILITY.md` (SC 3.2.1 note); `frontend/src/features/invoice/pages.test.tsx` |
| Repetitive pointing (upper-limb strain) | Keyboard-first queue (Tab, plus optional J/K and /). Single-key shortcuts can be turned off. Buttons at least 44 px. No drag-only actions | SC 2.1.1, 2.1.4, 2.5.7, 2.5.8; `frontend/src/features/queue/queue.test.tsx` |
| Re-typing (repetitive strain) | Paste and password managers work in every field. Entered decisions are kept after a failed signature attempt | SC 3.3.7, 3.3.8; `frontend/src/features/invoice/approval.test.tsx` |
| Time pressure and stress | No timed tasks. The idle sign-out warns 2 minutes ahead and can be extended without limit. The 8-hour absolute limit is announced 10 minutes ahead | SC 2.2.1; `frontend/src/auth/idle.test.tsx` |
| Visual fatigue from motion | Nothing moves or flashes. Spinners stop under `prefers-reduced-motion` | SC 2.2.2, 2.3.1 |
| Cognitive load and errors | Risk-sorted queue, so attention goes to the riskiest invoices first. Consistent layout and help. Error summaries with a focused first error. A signing dialog that explains what the signature means | SC 3.2.3, 3.2.6, 3.3.1, 3.3.4; `frontend/src/test/a11y.test.tsx` |

**Not yet done** (from `frontend/ACCESSIBILITY.md`): a manual screen-reader pass; a text-spacing pass with a tool; a 200 % zoom review of every page; testing in Windows forced-colours mode on real hardware. The first is a go-live condition for any user who relies on a screen reader (`LEGAL_OBLIGATIONS_REGISTER.md` §3.7).

## 5. Recommendations for Harbourside (month-end peaks)

1. Spread verification work over the month. Holds are raised at upload, so call-backs can be done when invoices arrive rather than on payment day.
2. Rotate tasks (upload and triage, call-backs, approval) so that no one person does hours of uninterrupted review.
3. Include DSE in the PayCheck onboarding training (Part A, item 11).
4. Record and act on discomfort reports. Review Part A after the first month-end with PayCheck.

## References

Accessed 25 November 2026.

- HSE (2013) *Working with display screen equipment (DSE): a brief guide*, INDG36 (rev4). Available at: https://www.hse.gov.uk/pubns/indg36.pdf
- HSE (2026) *Health and safety at work: summary statistics for Great Britain 2026*. Available at: https://www.hse.gov.uk/STATISTICS/assets/docs/hssh2526.pdf
- HSE (n.d.) *Display screen equipment (DSE) workstation*, including the DSE workstation checklist. Available at: https://www.hse.gov.uk/msd/dse/
