import { afterEach, describe, expect, it } from 'vitest';
import { ApiError, browserTransport, requestJson, setTransport } from '../api/client';
import type { Transport } from '../api/client';
import { FRIENDLY_MESSAGES, errorMessage, errorReference } from './errors';

const FRIENDLY =
  'This feature is not available on this PayCheck installation. The rest of PayCheck is unaffected.';

const SERVER_TEXT = 'Clustering unavailable: optional dependency not installed.';

afterEach(() => {
  setTransport(browserTransport);
});

describe('FEATURE_UNAVAILABLE', () => {
  it('maps the code to the friendly message and does not show the server text', () => {
    const error = new ApiError(503, 'FEATURE_UNAVAILABLE', SERVER_TEXT, 'r-feat');
    expect(FRIENDLY_MESSAGES['FEATURE_UNAVAILABLE']).toBe(FRIENDLY);
    expect(errorMessage(error)).toBe(FRIENDLY);
    expect(errorMessage(error)).not.toBe(SERVER_TEXT);
    expect(errorMessage(error)).not.toMatch(/sklearn|scikit-learn|optional dependency|busy|Traceback/i);
    expect(errorReference(error)).toBe('r-feat');
  });

  it('keeps that mapping when the API client parses a 503 FEATURE_UNAVAILABLE body', async () => {
    const transport: Transport = {
      fetch: () =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              error: { code: 'FEATURE_UNAVAILABLE', message: SERVER_TEXT, request_id: 'r-503' },
            }),
            { status: 503, headers: { 'Content-Type': 'application/json' } },
          ),
        ),
      upload: () => Promise.reject(new Error('unused')),
      resourceUrl: (path) => path,
    };
    setTransport(transport);
    const failure = (await requestJson('GET', '/api/analytics/clusters').catch((e: unknown) => e)) as ApiError;
    expect(failure).toBeInstanceOf(ApiError);
    expect(failure.status).toBe(503);
    expect(failure.code).toBe('FEATURE_UNAVAILABLE');
    expect(failure.retryAfterSeconds).toBeNull();
    expect(errorMessage(failure)).toBe(FRIENDLY);
    // A 503 is not automatically "the server is busy": that wording is only for SERVICE_BUSY.
    expect(errorMessage(new ApiError(503, 'SERVICE_BUSY', 'busy', null, 7))).not.toBe(FRIENDLY);
  });
});
