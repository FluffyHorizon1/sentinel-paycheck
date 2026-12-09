import { act, fireEvent, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { createMockServer } from '../../mocks/server';
import { renderApp } from '../../test/render';

describe('fraud analytics', () => {
  it('cluster explorer: one tab stop, arrow keys between points, accessible names, equivalent table', async () => {
    const { user } = renderApp('/analytics', { as: 'auditor.sam' });
    const plot = await screen.findByRole('group', { name: /principal components/ });
    const points = Array.from(plot.querySelectorAll<SVGAElement>('a.scatter__point'));
    expect(points.length).toBeGreaterThan(20);
    // Roving tabindex: exactly one point is in the tab order.
    expect(points.filter((p) => p.getAttribute('tabindex') === '0')).toHaveLength(1);
    for (const point of points) expect(point.getAttribute('aria-label')).toMatch(/^Invoice [0-9a-f]{8}, cluster \d/);

    const first = points.find((p) => p.getAttribute('tabindex') === '0');
    act(() => {
      first?.focus();
    });
    expect(plot.querySelector('.scatter__tooltip')).not.toBeNull();
    fireEvent.keyDown(first as Element, { key: 'ArrowRight' });
    expect(points[1]).toHaveFocus();
    expect(points[1]).toHaveAttribute('tabindex', '0');
    fireEvent.keyDown(points[1] as Element, { key: 'Escape' });
    expect(plot.querySelector('.scatter__tooltip')).toBeNull();

    // Identity is shape + legend; anomaly is colour + ring + text.
    expect(screen.getByRole('button', { name: /Cluster 0/ })).toHaveAttribute('aria-pressed', 'false');
    expect(screen.getByText(/Anomaly \(red, ringed\)/)).toBeInTheDocument();

    await user.click(screen.getByText(/Show the plotted data as a table/));
    const table = screen.getByRole('table', { name: 'Invoices by cluster, anomalies first' });
    expect(within(table).getAllByRole('row')).toHaveLength(points.length + 1);
  });

  it('per-invoice contributions show direction in words and signs, not colour alone', async () => {
    renderApp('/analytics', { as: 'approver.ben' });
    const chart = await screen.findByRole('figure', { name: /Feature contributions for invoice ACM-1047/ }, { timeout: 5000 });
    expect(within(chart).getAllByText(/raises risk/).length).toBeGreaterThan(0);
    expect(within(chart).getAllByText(/lowers risk/).length).toBeGreaterThan(0);
    expect(within(chart).getByText(/\+1\.820/)).toBeInTheDocument();
  });

  it('clerks see the summary but not the model card or clusters', async () => {
    renderApp('/analytics', { as: 'clerk.amy' });
    expect(await screen.findByRole('figure', { name: 'Invoices by state' }, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Cluster explorer' })).not.toBeInTheDocument();
    expect(screen.getByText(/available to finance approvers and security auditors/)).toBeInTheDocument();
  });

  it('a server without the optional clustering dependency (503 FEATURE_UNAVAILABLE): notice, rest of the page renders', async () => {
    const server = createMockServer();
    const real = server.transport;
    const transport = {
      ...real,
      fetch: (url: string, init: RequestInit) =>
        url.endsWith('/api/analytics/clusters')
          ? Promise.resolve(
              new Response(
                JSON.stringify({
                  error: { code: 'FEATURE_UNAVAILABLE', message: 'Clustering unavailable: optional dependency not installed.', request_id: 'r-503' },
                }),
                { status: 503, headers: { 'Content-Type': 'application/json' } },
              ),
            )
          : real.fetch(url, init),
    };
    renderApp('/analytics', { as: 'auditor.sam', server: { ...server, transport } as typeof server });
    expect(await screen.findByText('The cluster explorer is not available on this server')).toBeInTheDocument();
    expect(screen.queryByText('The cluster explorer could not be loaded')).not.toBeInTheDocument();
    expect(await screen.findByRole('figure', { name: 'Invoices by state' }, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Model card' })).toBeInTheDocument();
  });
});
