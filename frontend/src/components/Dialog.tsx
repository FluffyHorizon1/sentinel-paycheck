/**
 * Modal dialog built on the native <dialog> element opened with showModal(): the browser makes the rest
 * of the page inert (a real focus trap, no hand-rolled key handling) and Escape fires `cancel`. Focus
 * moves to the dialog heading on open and returns to the triggering control on close (WCAG 2.4.3).
 */
import { useEffect, useId, useRef } from 'react';
import type { ReactNode } from 'react';
import { Icon } from './Icon';

export interface DialogProps {
  title: string;
  onClose: () => void;
  children: ReactNode;
  /** Optional sentence under the title, wired as the dialog's accessible description. */
  description?: string;
  size?: 'small' | 'medium' | 'large';
  /** When false (e.g. while a signed request is in flight) Escape and the close button do nothing. */
  dismissible?: boolean;
  /** For alert-style dialogs (idle timeout) that must be announced as soon as they open. */
  role?: 'dialog' | 'alertdialog';
}

export function Dialog({ title, onClose, children, description, size = 'medium', dismissible = true, role = 'dialog' }: DialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const titleId = useId();
  const descriptionId = useId();
  const dismissibleRef = useRef(dismissible);
  const onCloseRef = useRef(onClose);

  useEffect(() => {
    dismissibleRef.current = dismissible;
    onCloseRef.current = onClose;
  }, [dismissible, onClose]);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return undefined;
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (typeof dialog.showModal === 'function') {
      if (!dialog.open) dialog.showModal();
    } else {
      dialog.setAttribute('open', '');
    }
    headingRef.current?.focus();

    const onCancel = (event: Event) => {
      // Keep React in control of open/closed state; Escape maps to onClose when allowed.
      event.preventDefault();
      if (dismissibleRef.current) onCloseRef.current();
    };
    dialog.addEventListener('cancel', onCancel);
    return () => {
      dialog.removeEventListener('cancel', onCancel);
      if (typeof dialog.close === 'function' && dialog.open) dialog.close();
      if (opener?.isConnected) opener.focus();
    };
  }, []);

  return (
    <dialog
      ref={ref}
      className={`dialog dialog--${size}`}
      aria-labelledby={titleId}
      aria-describedby={description ? descriptionId : undefined}
      aria-modal="true"
      role={role === 'alertdialog' ? 'alertdialog' : undefined}
    >
      <div className="dialog__header">
        <h2 id={titleId} ref={headingRef} tabIndex={-1} className="dialog__title">
          {title}
        </h2>
        {dismissible ? (
          <button type="button" className="button button--icon" onClick={onClose}>
            <Icon name="cross" />
            <span className="visually-hidden">Close dialog</span>
          </button>
        ) : null}
      </div>
      {description ? (
        <p id={descriptionId} className="dialog__description">
          {description}
        </p>
      ) : null}
      <div className="dialog__body">{children}</div>
    </dialog>
  );
}
