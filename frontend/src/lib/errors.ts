import { isApiError } from '../api/client';

export const CONFLICT_MESSAGE =
  'This invoice changed while you were working on it - someone else may have acted on it, or it was re-scored. ' +
  'The latest version has been loaded. Please review it before trying again.';

/** Exported for the contract test that checks every server error code has a message here. */
export const FRIENDLY_MESSAGES: Readonly<Record<string, string>> = {
  UNAUTHENTICATED: 'Your session has ended. Please sign in again.',
  INVALID_CREDENTIALS: 'The password or one-time code was not accepted. Each code can be used only once - wait for a new one.',
  MFA_REQUIRED: 'Two-step verification must be completed first.',
  PASSWORD_CHANGE_REQUIRED: 'You must choose a new password before continuing.',
  FORBIDDEN: 'You do not have permission to do this.',
  SEPARATION_OF_DUTIES:
    'Separation of duties prevents you from doing this, because you already acted on this item (for example as uploader, ' +
    'maker, callback verifier or proposer). A colleague must complete this step.',
  CSRF_FAILED: 'Your request could not be verified. Reload the page and try again.',
  NOT_FOUND: 'This item was not found, or you do not have access to it.',
  // 405 means the console and the server disagree about an endpoint (for example after a partial
  // upgrade); retrying will not help, so the user is pointed at a reload.
  METHOD_NOT_ALLOWED: 'This action is not available in this version of PayCheck. Reload the page; if it persists, contact support.',
  STATE_CONFLICT: CONFLICT_MESSAGE,
  PAYLOAD_TOO_LARGE: 'The file is too large. Documents can be up to 10 MiB and emails up to 2 MiB.',
  UNSUPPORTED_MEDIA_TYPE: 'This file type is not supported. Upload a PDF, PNG or JPEG document and, optionally, the original .eml email.',
  DOCUMENT_ANALYSIS_FAILED: 'The document could not be analysed safely in the sandbox. It has been kept in quarantine.',
  ACCOUNT_LOCKED: 'This account is temporarily locked after repeated failed attempts. Try again later or contact your administrator.',
  INTEGRITY_FAILURE:
    'An integrity check failed (a signature, MAC or hash chain did not verify) and the operation was stopped. ' +
    'This has been logged - contact the security team.',
  INTERNAL_ERROR: 'Something went wrong on the server. Please try again.',
  CONFIGURATION_ERROR: 'The service is not configured correctly. Contact support and quote the reference below.',
  INVALID_RESPONSE: 'The server sent an unexpected response. Please try again.',
};

/** User-facing message for any thrown value. Server messages are only used where they add detail. */
export function errorMessage(error: unknown, overrides: Readonly<Record<string, string>> = {}): string {
  if (isApiError(error)) {
    const override = overrides[error.code];
    if (override) return override;
    if (error.code === 'RATE_LIMITED') {
      return error.retryAfterSeconds
        ? `Too many requests. Please wait ${error.retryAfterSeconds} seconds and try again.`
        : 'Too many requests. Please wait a moment and try again.';
    }
    if (error.code === 'VALIDATION_ERROR' || error.code === 'NETWORK_ERROR') return error.message;
    return FRIENDLY_MESSAGES[error.code] ?? error.message;
  }
  return 'Something went wrong. Please try again.';
}

export function errorReference(error: unknown): string | null {
  return isApiError(error) ? error.requestId : null;
}

export function isConflict(error: unknown): boolean {
  return isApiError(error) && error.code === 'STATE_CONFLICT';
}

export function errorCode(error: unknown): string | null {
  return isApiError(error) ? error.code : null;
}
