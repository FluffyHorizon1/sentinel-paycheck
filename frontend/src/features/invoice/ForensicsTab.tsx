import type { DocumentView } from '../../api/types';
import { FlagBadge } from '../../components/Badges';
import { Alert } from '../../components/Feedback';
import { DefinitionList, Hash, Section } from '../../components/Misc';
import { formatBytes, pluralise } from '../../lib/format';

const MEDIA_LABELS: Readonly<Record<string, string>> = {
  'application/pdf': 'PDF document',
  'image/png': 'PNG image (scan or photo)',
  'image/jpeg': 'JPEG image (scan or photo)',
};

export function ForensicsTab({ document }: { document: DocumentView | null }) {
  if (!document) {
    return (
      <Alert tone="warning" title="No document analysis is available">
        <p>The sandbox did not return a document report for this invoice.</p>
      </Alert>
    );
  }
  const pdf = document.media_type === 'application/pdf';
  return (
    <div className="forensics">
      {document.active_content ? (
        <Alert tone="danger" title="This PDF contains active content">
          <p>
            JavaScript, launch actions or embedded files were found. Legitimate invoices almost never need them. The file was
            only ever opened inside the analysis sandbox and is never served to your browser.
          </p>
        </Alert>
      ) : null}
      {document.incremental_updates > 0 ? (
        <Alert tone="warning" title="The PDF was edited after it was created">
          <p>
            It contains {pluralise(document.incremental_updates, 'incremental update')}. Editing an issued invoice is how bank
            details are typically altered - compare the bank details against the mandate on file.
          </p>
        </Alert>
      ) : null}
      <Section title="Document facts" id="forensics-facts">
        <DefinitionList
          items={[
            ['Type', MEDIA_LABELS[document.media_type] ?? document.media_type],
            ['Size', formatBytes(document.size_bytes)],
            ['Pages', String(document.page_count)],
            ['Text source', document.ocr_used ? <FlagBadge icon="eye" label="Optical character recognition (OCR) – check values by eye" tone="warning" /> : 'Embedded text layer'],
            ['Producer software', document.producer ?? <span className="text-muted">{pdf ? 'Not recorded' : 'Not applicable'}</span>],
            ['Incremental updates', pdf ? String(document.incremental_updates) : 'Not applicable'],
            ['Active content', document.active_content ? <FlagBadge icon="octagon" label="Present" tone="danger" /> : 'None found'],
            ['SHA-256', <Hash key="sha" value={document.sha256} keep={16} />],
          ]}
        />
      </Section>
      <Section title="Sandbox risk flags" id="forensics-flags">
        {document.risk_flags.length === 0 ? (
          <p className="text-muted">The sandbox raised no structural flags.</p>
        ) : (
          <ul className="tag-list">
            {document.risk_flags.map((flag) => (
              <li key={flag}>
                <code>{flag}</code>
              </li>
            ))}
          </ul>
        )}
      </Section>
    </div>
  );
}
