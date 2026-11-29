/**
 * Wording for refusals that mean something specific on the upload page (a plain module, so the contract
 * tests can import it without the page).
 */
import { isApiError } from '../../api/client';

const FILE_TYPE_MESSAGE = 'This file type is not supported. Upload a PDF, PNG or JPEG document and, optionally, the original .eml email.';
const UPLOAD_IN_PROGRESS_MESSAGE =
  'Another upload of yours is still in progress - wait for it to finish, then upload this invoice again. Nothing from this attempt was saved.';

/**
 * Wording for refusals that mean something specific on this page. The server accepts one upload per user at a
 * time and refuses a second before reading it (`429`, "Another upload of yours is still in progress ...") -
 * for example one started in another tab. Recognised by its message, because the edge proxy's own rate limits
 * answer 429 too; anything else keeps the general "too many requests" wording with its Retry-After. A `415`
 * here is always about the file. (Without the upload permission the server answers 403 before the body; the
 * page is only offered to clerks, and the general wording covers it.)
 */
export function uploadErrors(failure: unknown): Readonly<Record<string, string>> {
  const overrides: Record<string, string> = { UNSUPPORTED_MEDIA_TYPE: FILE_TYPE_MESSAGE };
  if (isApiError(failure) && failure.status === 429 && /upload of yours is still in progress/i.test(failure.message)) {
    overrides['RATE_LIMITED'] = UPLOAD_IN_PROGRESS_MESSAGE;
  }
  return overrides;
}
