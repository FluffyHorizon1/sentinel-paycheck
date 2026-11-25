import '@testing-library/jest-dom/vitest';
import { cleanup, configure } from '@testing-library/react';
import { afterEach, beforeEach } from 'vitest';
import { setCsrfToken } from '../api/client';

// The suite runs on two shared CPUs; testing-library's default 1 s wait for findBy*/waitFor is too
// tight under load and caused intermittent failures. Assertions still fail fast when the UI is wrong.
configure({ asyncUtilTimeout: 5000 });

// --- jsdom gaps (test environment only) -------------------------------------------------------

// jsdom has <dialog> but not showModal()/close(); emulate the open attribute and the close event.
if (typeof HTMLDialogElement !== 'undefined' && typeof HTMLDialogElement.prototype.showModal !== 'function') {
  HTMLDialogElement.prototype.showModal = function showModal(this: HTMLDialogElement) {
    this.setAttribute('open', '');
  };
  HTMLDialogElement.prototype.close = function close(this: HTMLDialogElement) {
    this.removeAttribute('open');
    this.dispatchEvent(new Event('close'));
  };
}

if (typeof Element.prototype.scrollIntoView !== 'function') {
  Element.prototype.scrollIntoView = () => undefined;
}

if (typeof URL.createObjectURL !== 'function') {
  URL.createObjectURL = () => 'blob:mock';
  URL.revokeObjectURL = () => undefined;
}

if (typeof window.matchMedia !== 'function') {
  window.matchMedia = (query: string) =>
    ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
      dispatchEvent: () => false,
    }) as unknown as MediaQueryList;
}

// Node's BroadcastChannel is process-wide, so parallel test renders would talk to each other.
// Cross-tab behaviour is tested explicitly with a fake channel instead.
Reflect.deleteProperty(globalThis, 'BroadcastChannel');

// Mirror index.html, which the test document does not load.
document.documentElement.lang = 'en-GB';

beforeEach(() => {
  setCsrfToken(null);
  window.localStorage.clear();
  window.sessionStorage.clear();
  document.documentElement.dataset['theme'] = 'standard';
});

afterEach(() => {
  cleanup();
});
