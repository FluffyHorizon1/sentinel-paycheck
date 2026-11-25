import { StrictMode } from 'react';
import type { ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router';
import { AppProviders, AppRoutes } from './app/App';
import './styles/tokens.css';
import './styles/base.css';
import './styles/layout.css';
import './styles/components.css';

async function bootstrap(): Promise<void> {
  let banner: ReactNode = null;
  // `__PAYCHECK_MOCKS__` is a compile-time constant that is `false` for every production build (see
  // vite.config.ts), so this branch and the dynamic import below are removed from dist/ entirely.
  if (__PAYCHECK_MOCKS__ && import.meta.env.DEV) {
    const mocks = await import('./mocks/install');
    banner = mocks.installMockApi();
  }
  const container = document.getElementById('root');
  if (!container) throw new Error('#root is missing from index.html');
  createRoot(container).render(
    <StrictMode>
      <AppProviders>
        <BrowserRouter>
          <AppRoutes banner={banner} />
        </BrowserRouter>
      </AppProviders>
    </StrictMode>,
  );
}

void bootstrap();
