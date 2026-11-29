/**
 * Invoice upload.
 *
 * Two real, labelled file inputs are the primary path (keyboard and screen-reader friendly); the drop
 * zone is a convenience for pointer users. The type, size and magic-byte checks here exist only to give
 * fast feedback - the server sniffs content itself and never trusts the client's MIME type or filename.
 */
import { useRef, useState } from 'react';
import type { DragEvent, SubmitEvent } from 'react';
import { useNavigate } from 'react-router';
import { isAbortError } from '../../api/client';
import { api } from '../../api/endpoints';
import { useAnnounce } from '../../components/Announcer';
import { ErrorAlert } from '../../components/Feedback';
import { ErrorSummary } from '../../components/Form';
import type { FormErrorItem } from '../../components/Form';
import { Icon } from '../../components/Icon';
import { PageHeader } from '../../components/Misc';
import { formatBytes } from '../../lib/format';
import { usePageTitle } from '../../lib/hooks';
import { uploadErrors } from './uploadErrors';

export const MAX_DOCUMENT_BYTES = 10 * 1024 * 1024;
export const MAX_EMAIL_BYTES = 2 * 1024 * 1024;
const DOCUMENT_EXTENSIONS = ['.pdf', '.png', '.jpg', '.jpeg'];

type Phase = 'idle' | 'uploading' | 'analysing' | 'done';

async function headBytes(file: Blob, count: number): Promise<Uint8Array> {
  const slice = file.slice(0, count);
  if (typeof slice.arrayBuffer === 'function') return new Uint8Array(await slice.arrayBuffer());
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      resolve(new Uint8Array(reader.result as ArrayBuffer));
    };
    reader.onerror = () => {
      reject(new Error('read failed'));
    };
    reader.readAsArrayBuffer(slice);
  });
}

function startsWith(bytes: Uint8Array, signature: readonly number[]): boolean {
  return signature.every((byte, index) => bytes[index] === byte);
}

/** Detects the real type from the first bytes (what the server will also do). */
export async function sniffDocument(file: File): Promise<'pdf' | 'png' | 'jpeg' | null> {
  const bytes = await headBytes(file, 8);
  if (startsWith(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d])) return 'pdf';
  if (startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'png';
  if (startsWith(bytes, [0xff, 0xd8, 0xff])) return 'jpeg';
  return null;
}

function extension(name: string): string {
  const index = name.lastIndexOf('.');
  return index < 0 ? '' : name.slice(index).toLowerCase();
}

export async function validateFiles(document: File | null, email: File | null): Promise<{ document?: string; email?: string }> {
  const errors: { document?: string; email?: string } = {};
  if (!document) {
    errors.document = 'Choose the invoice document (PDF, PNG or JPEG)';
  } else if (!DOCUMENT_EXTENSIONS.includes(extension(document.name))) {
    errors.document = 'The invoice must be a PDF, PNG or JPEG file';
  } else if (document.size === 0) {
    errors.document = 'The invoice file is empty';
  } else if (document.size > MAX_DOCUMENT_BYTES) {
    errors.document = `The invoice must be 10 MiB or smaller (this file is ${formatBytes(document.size)})`;
  } else if ((await sniffDocument(document)) === null) {
    errors.document = 'This file does not look like a real PDF, PNG or JPEG. It may be corrupted or mislabelled';
  }
  if (email) {
    if (extension(email.name) !== '.eml') errors.email = 'The email must be an .eml file saved from your mail client';
    else if (email.size === 0) errors.email = 'The email file is empty';
    else if (email.size > MAX_EMAIL_BYTES) errors.email = `The email must be 2 MiB or smaller (this file is ${formatBytes(email.size)})`;
  }
  return errors;
}

function FileSummary({ file, onRemove, what }: { file: File; onRemove: () => void; what: string }) {
  return (
    <p className="file-summary">
      <Icon name={what === 'email' ? 'mail' : 'file'} />
      <span className="file-summary__name">{file.name}</span>
      <span className="text-muted">{formatBytes(file.size)}</span>
      <button type="button" className="button button--ghost" onClick={onRemove}>
        Remove{' '}<span className="visually-hidden">{what} {file.name}</span>
      </button>
    </p>
  );
}

export function UploadPage() {
  usePageTitle('Upload invoice');
  const navigate = useNavigate();
  const announce = useAnnounce();
  const [documentFile, setDocumentFile] = useState<File | null>(null);
  const [emailFile, setEmailFile] = useState<File | null>(null);
  const [errors, setErrors] = useState<{ document?: string; email?: string }>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [phase, setPhase] = useState<Phase>('idle');
  const [progress, setProgress] = useState(0);
  const [dragging, setDragging] = useState(false);
  const documentInput = useRef<HTMLInputElement>(null);
  const emailInput = useRef<HTMLInputElement>(null);
  const controller = useRef<AbortController | null>(null);
  const lastMilestone = useRef(0);
  const busy = phase === 'uploading' || phase === 'analysing';

  const acceptDropped = (files: FileList) => {
    for (const file of Array.from(files).slice(0, 2)) {
      if (extension(file.name) === '.eml') setEmailFile(file);
      else setDocumentFile(file);
    }
    announce(`${files.length === 1 ? 'File' : 'Files'} added. Check the selection, then upload.`);
  };

  const onDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    if (!busy && event.dataTransfer.files.length > 0) acceptDropped(event.dataTransfer.files);
  };

  const submit = async (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFailure(null);
    const next = await validateFiles(documentFile, emailFile);
    setErrors(next);
    if (Object.keys(next).length > 0 || !documentFile) return;
    controller.current = new AbortController();
    lastMilestone.current = 0;
    setProgress(0);
    setPhase('uploading');
    announce('Uploading the invoice.');
    try {
      const response = await api.uploadInvoice(documentFile, emailFile, {
        signal: controller.current.signal,
        onProgress: (loaded, total) => {
          const pct = total > 0 ? Math.round((loaded / total) * 100) : 0;
          setProgress(pct);
          const milestone = Math.floor(pct / 25) * 25;
          if (milestone > lastMilestone.current && milestone < 100) {
            lastMilestone.current = milestone;
            announce(`Upload ${milestone}% complete.`);
          }
          if (pct >= 100) {
            setPhase('analysing');
            announce('Upload complete. Analysing the document in the sandbox.');
          }
        },
      });
      setPhase('done');
      announce('Analysis complete. Review the extracted fields.');
      void navigate(`/invoices/${response.invoice.id}/review`, {
        state: { uploaded: true, duplicateOf: response.duplicate_of },
      });
    } catch (reason) {
      setPhase('idle');
      if (isAbortError(reason)) {
        announce('Upload cancelled.');
        return;
      }
      setFailure(reason);
    } finally {
      controller.current = null;
    }
  };

  const summary: FormErrorItem[] = [];
  if (errors.document) summary.push({ fieldId: 'upload-document', message: errors.document });
  if (errors.email) summary.push({ fieldId: 'upload-email', message: errors.email });

  return (
    <>
      <PageHeader
        title="Upload an invoice"
        lede="The document is stored in quarantine and analysed in an isolated sandbox. Include the original email if the invoice arrived by email - it is the best evidence of who really sent it."
      />
      <ErrorSummary errors={summary} />
      {failure ? <ErrorAlert error={failure} title="The invoice was not uploaded" overrides={uploadErrors(failure)} /> : null}
      <form noValidate className="form upload-form" onSubmit={(event) => void submit(event)}>
        {/* Drag-and-drop is a pointer convenience only; the labelled file inputs below are the
            keyboard and assistive-technology path (WCAG 2.1.1), so the zone needs no role. */}
        {/* eslint-disable-next-line jsx-a11y/no-static-element-interactions */}
        <div
          className={`dropzone${dragging ? ' dropzone--active' : ''}`}
          onDragEnter={(event) => {
            event.preventDefault();
            setDragging(true);
          }}
          onDragOver={(event) => {
            event.preventDefault();
          }}
          onDragLeave={() => {
            setDragging(false);
          }}
          onDrop={onDrop}
        >
          <Icon name="upload" className="dropzone__icon" />
          <p className="dropzone__title">Drag the invoice (and its .eml email) here</p>
          <p className="text-muted">or choose the files below.</p>
        </div>

        <div className={`field${errors.document ? ' field--error' : ''}`}>
          <label className="field__label" htmlFor="upload-document">
            Invoice document
          </label>
          <p className="field__hint" id="upload-document-hint">
            PDF, PNG or JPEG, up to 10 MiB.
          </p>
          {errors.document ? (
            <p className="field__error" id="upload-document-error">
              <Icon name="warning" />
              <span>
                <span className="visually-hidden">Error: </span>
                {errors.document}
              </span>
            </p>
          ) : null}
          <input
            ref={documentInput}
            id="upload-document"
            className="file-input"
            type="file"
            accept=".pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg"
            required
            disabled={busy}
            aria-invalid={errors.document ? true : undefined}
            aria-describedby={`upload-document-hint${errors.document ? ' upload-document-error' : ''}`}
            onChange={(event) => {
              setDocumentFile(event.target.files?.[0] ?? null);
            }}
          />
          {documentFile ? (
            <FileSummary
              file={documentFile}
              what="document"
              onRemove={() => {
                setDocumentFile(null);
                if (documentInput.current) documentInput.current.value = '';
                documentInput.current?.focus();
              }}
            />
          ) : null}
        </div>

        <div className={`field${errors.email ? ' field--error' : ''}`}>
          <label className="field__label" htmlFor="upload-email">
            Original email <span className="field__optional">(optional)</span>
          </label>
          <p className="field__hint" id="upload-email-hint">
            The .eml file saved from your mail client (up to 2 MiB), not a forwarded copy. It is used to check SPF, DKIM, DMARC and
            lookalike domains.
          </p>
          {errors.email ? (
            <p className="field__error" id="upload-email-error">
              <Icon name="warning" />
              <span>
                <span className="visually-hidden">Error: </span>
                {errors.email}
              </span>
            </p>
          ) : null}
          <input
            ref={emailInput}
            id="upload-email"
            className="file-input"
            type="file"
            accept=".eml,message/rfc822"
            disabled={busy}
            aria-invalid={errors.email ? true : undefined}
            aria-describedby={`upload-email-hint${errors.email ? ' upload-email-error' : ''}`}
            onChange={(event) => {
              setEmailFile(event.target.files?.[0] ?? null);
            }}
          />
          {emailFile ? (
            <FileSummary
              file={emailFile}
              what="email"
              onRemove={() => {
                setEmailFile(null);
                if (emailInput.current) emailInput.current.value = '';
                emailInput.current?.focus();
              }}
            />
          ) : null}
        </div>

        <div className="upload-status" role="status" aria-live="polite">
          {phase === 'uploading' ? (
            <>
              <label htmlFor="upload-progress">Uploading… {progress}%</label>
              <progress id="upload-progress" max={100} value={progress}>
                {progress}%
              </progress>
            </>
          ) : null}
          {phase === 'analysing' ? (
            <p className="loading">
              <span className="spinner" aria-hidden="true" />
              <span>Analysing in the sandbox: extracting fields, checking the email and scoring the risk…</span>
            </p>
          ) : null}
          {phase === 'done' ? <p>Analysis complete.</p> : null}
        </div>

        <div className="button-row">
          <button type="submit" className="button button--primary" disabled={busy}>
            <Icon name="upload" />
            <span>{busy ? 'Working…' : 'Upload and analyse'}</span>
          </button>
          {phase === 'uploading' ? (
            <button
              type="button"
              className="button button--secondary"
              onClick={() => {
                controller.current?.abort();
              }}
            >
              Cancel upload
            </button>
          ) : null}
        </div>
      </form>
    </>
  );
}
