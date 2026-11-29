import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ApiError } from '../../api/client';
import { errorMessage } from '../../lib/errors';
import { createMockServer } from '../../mocks/server';
import { IDS, renderApp } from '../../test/render';
import { sniffDocument, validateFiles } from './UploadPage';
import { uploadErrors } from './uploadErrors';

const pdfBytes = () => new File(['%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF'], 'acme-invoice.pdf', { type: 'application/pdf' });

describe('upload', () => {
  it('uploads through the real file input, reports progress and opens the split-screen review', async () => {
    const { user } = renderApp('/upload', { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Upload an invoice' });

    const input = screen.getByLabelText('Invoice document');
    expect(input).toHaveAttribute('type', 'file');
    await user.upload(input, pdfBytes());
    expect(screen.getByText('acme-invoice.pdf')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Upload and analyse' }));

    await waitFor(() => {
      expect(screen.getByTestId('announcer-polite').textContent).toMatch(/Upload|Analys/);
    });
    expect(await screen.findByRole('heading', { level: 1, name: 'Review the extracted fields' })).toBeInTheDocument();
    expect(screen.getByText('Upload complete – the document was analysed in the sandbox')).toBeInTheDocument();

    // Left: the sandbox-rendered page image with an overlay; right: values with confidence.
    const image = screen.getByRole('img', { name: /as rendered by the analysis sandbox/ });
    expect(image.getAttribute('src')).toMatch(/^data:image\/svg\+xml/);
    expect(document.querySelectorAll('.page-viewer__overlay rect.bbox').length).toBeGreaterThan(5);
    // Bank-detail regions are covered until revealed.
    expect(document.querySelectorAll('.page-viewer__overlay rect.redaction').length).toBeGreaterThan(0);
    expect(screen.getAllByText(/^Confidence \d+%/).length).toBeGreaterThan(5);
  });

  it('rejects the wrong file type before uploading', async () => {
    const { user } = renderApp('/upload', { as: 'clerk.amy' });
    await screen.findByRole('heading', { level: 1, name: 'Upload an invoice' });
    // Bypass the accept filter, as a user could with "All files" in the picker.
    fireEvent.change(screen.getByLabelText('Invoice document'), { target: { files: [new File(['MZ...'], 'invoice.exe', { type: 'application/octet-stream' })] } });
    await user.click(screen.getByRole('button', { name: 'Upload and analyse' }));
    const summary = await screen.findByRole('alert');
    expect(within(summary).getByText('The invoice must be a PDF, PNG or JPEG file')).toBeInTheDocument();
    expect(screen.getByLabelText('Invoice document')).toHaveAttribute('aria-invalid', 'true');
  });

  it('checks magic bytes, sizes and the .eml extension', async () => {
    expect(await sniffDocument(pdfBytes())).toBe('pdf');
    expect(await sniffDocument(new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0])], 'a.png'))).toBe('png');
    expect(await sniffDocument(new File(['<html>'], 'fake.pdf'))).toBeNull();
    const errors = await validateFiles(new File(['<html>'], 'fake.pdf'), new File(['x'], 'mail.msg'));
    expect(errors.document).toMatch(/does not look like a real PDF/);
    expect(errors.email).toMatch(/\.eml/);
    expect((await validateFiles(null, null)).document).toMatch(/Choose the invoice document/);
  });

  it('a second upload while another of yours is still in flight is refused with a plain explanation (429)', async () => {
    const server = createMockServer();
    server.setUploadInFlight('clerk.amy'); // e.g. an upload started in another tab
    const { user } = renderApp('/upload', { as: 'clerk.amy', server });
    await user.upload(await screen.findByLabelText('Invoice document'), pdfBytes());
    await user.click(screen.getByRole('button', { name: 'Upload and analyse' }));
    const alert = (await screen.findByText('The invoice was not uploaded')).closest('.alert');
    expect(alert).toHaveTextContent(
      'Another upload of yours is still in progress - wait for it to finish, then upload this invoice again. Nothing from this attempt was saved.',
    );
    // Still on the upload page, with the chosen file kept, so the user can simply try again.
    expect(screen.getByText('acme-invoice.pdf')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Upload and analyse' })).toBeEnabled();

    server.setUploadInFlight(null);
    await user.click(screen.getByRole('button', { name: 'Upload and analyse' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Review the extracted fields' })).toBeInTheDocument();
  });

  it('words the other refusals of an upload: rate limits, the file type, no permission', () => {
    // An edge rate limit is not "another upload": it keeps the general wording, with the wait.
    const edge = new ApiError(429, 'RATE_LIMITED', 'Too many requests. Please wait and try again.', null, 20);
    expect(errorMessage(edge, uploadErrors(edge))).toBe('Too many requests. Please wait 20 seconds and try again.');
    const type = new ApiError(415, 'UNSUPPORTED_MEDIA_TYPE', 'The uploaded file type is not supported.', null);
    expect(errorMessage(type, uploadErrors(type))).toMatch(/^This file type is not supported\. Upload a PDF, PNG or JPEG document/);
    // Without the upload permission the server answers 403 before reading the body.
    const forbidden = new ApiError(403, 'FORBIDDEN', 'You do not have permission to perform this action.', null);
    expect(errorMessage(forbidden, uploadErrors(forbidden))).toBe('You do not have permission to do this.');
    // A 415 anywhere else (multipart on a route that takes none) is worded generically, never as a file problem.
    expect(errorMessage(new ApiError(415, 'UNSUPPORTED_MEDIA_TYPE', 'The content type is not supported.', null))).toMatch(
      /^PayCheck does not accept this kind of content here, so nothing was saved\./,
    );
  });

  it('only clerks can upload', async () => {
    renderApp('/upload', { as: 'approver.ben' });
    expect(await screen.findByRole('heading', { level: 1, name: "You don't have access to this page" })).toBeInTheDocument();
  });
});

describe('extraction review', () => {
  it('marks low-confidence OCR fields with icon and text, and highlights easily-confused characters', async () => {
    renderApp(`/invoices/${IDS.invoices.ocr}/review`, { as: 'clerk.dan' });
    await screen.findByRole('heading', { level: 1, name: 'Review the extracted fields' });
    expect(screen.getByText(/3 fields need a careful check/)).toBeInTheDocument();
    expect(screen.getAllByText('Low confidence – check by eye')).toHaveLength(3);
    expect(document.querySelectorAll('mark.confusable').length).toBeGreaterThan(0);
    expect(screen.getByText('Confidence 58% – low')).toBeInTheDocument();
    expect(document.querySelectorAll('.page-viewer__overlay rect.bbox--low')).toHaveLength(3);
  });

  it('selecting a field highlights it on the page', async () => {
    const { user } = renderApp(`/invoices/${IDS.invoices.ocr}/review`, { as: 'clerk.dan' });
    await screen.findByRole('heading', { level: 1, name: 'Review the extracted fields' });
    const button = screen.getByRole('button', { name: 'Show on page: Total amount' });
    await user.click(button);
    expect(button).toHaveAttribute('aria-pressed', 'true');
    expect(document.querySelectorAll('.page-viewer__overlay rect.bbox--selected')).toHaveLength(1);
  });

  it('a correction needs a reason, is normalised and re-scores the invoice', async () => {
    const { user, server } = renderApp(`/invoices/${IDS.invoices.ocr}/review`, { as: 'clerk.dan' });
    await screen.findByRole('heading', { level: 1, name: 'Review the extracted fields' });
    await user.click(screen.getByRole('button', { name: 'Correct Total amount' }));
    const form = screen.getByRole('form', { name: 'Correct Total amount' });
    await user.type(within(form).getByLabelText('Correct total amount'), '£845.20');
    await user.click(within(form).getByRole('button', { name: 'Save correction' }));
    expect(within(form).getByText('Give a reason for the correction (3 to 500 characters)', { selector: 'a' })).toBeInTheDocument();

    await user.type(within(form).getByLabelText('Reason for the correction'), 'OCR read 5 as S; checked against the page image');
    await user.click(within(form).getByRole('button', { name: 'Save correction' }));
    await waitFor(() => {
      expect(screen.queryByRole('form', { name: 'Correct Total amount' })).not.toBeInTheDocument();
    });
    const field = server.db.invoices.find((inv) => inv.id === IDS.invoices.ocr)?.fields.find((f) => f.name === 'total_amount');
    expect(field?.value).toBe('84520');
    expect(field?.source).toBe('operator');
    expect(screen.getByText('2 fields need a careful check.', { exact: false })).toBeInTheDocument();
  });
});
