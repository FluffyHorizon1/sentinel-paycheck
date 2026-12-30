import { describe, expect, it } from 'vitest';

import { sameIgnoringCase } from './util';

describe('sameIgnoringCase', () => {
  it('matches equal values regardless of case', () => {
    expect(sameIgnoringCase('gb29nwbk60161331926819', 'GB29NWBK60161331926819')).toBe(true);
  });

  it('does not match different values', () => {
    expect(sameIgnoringCase('12345678', '87654321')).toBe(false);
  });

  it('never treats two missing values as equal', () => {
    expect(sameIgnoringCase(null, null)).toBe(false);
  });

  it('does not match a missing value against a present one', () => {
    expect(sameIgnoringCase(null, 'ACME LTD')).toBe(false);
    expect(sameIgnoringCase('ACME LTD', null)).toBe(false);
  });
});
