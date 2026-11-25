/**
 * Form primitives with WCAG 3.3.1/3.3.2 wiring built in: every control has a visible <label>, hints and
 * errors are linked with aria-describedby, invalid controls carry aria-invalid, and an error summary
 * lists every problem with links that move focus to the field.
 *
 * Accessible authentication (3.3.8): password and one-time-code inputs never block paste, carry the
 * correct `autocomplete` tokens for password managers, and the password can be shown to check it.
 */
import { forwardRef, useEffect, useId, useRef, useState } from 'react';
import type { InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes } from 'react';
import { Icon } from './Icon';

function describedBy(...ids: (string | false | null | undefined)[]): string | undefined {
  const value = ids.filter(Boolean).join(' ');
  return value === '' ? undefined : value;
}

interface FieldChrome {
  label: ReactNode;
  hint?: ReactNode;
  error?: string | undefined;
  /** Shows "(optional)" after the label; fields are treated as required unless marked optional. */
  optional?: boolean;
  className?: string;
}

function FieldFrame({
  id,
  label,
  hint,
  error,
  optional,
  className,
  children,
}: FieldChrome & { id: string; children: ReactNode }) {
  return (
    <div className={`field${error ? ' field--error' : ''}${className ? ` ${className}` : ''}`}>
      <label className="field__label" htmlFor={id}>
        {label}
        {optional ? <span className="field__optional"> (optional)</span> : null}
      </label>
      {hint ? (
        <div className="field__hint" id={`${id}-hint`}>
          {hint}
        </div>
      ) : null}
      {error ? (
        <p className="field__error" id={`${id}-error`}>
          <Icon name="warning" />
          <span>
            <span className="visually-hidden">Error: </span>
            {error}
          </span>
        </p>
      ) : null}
      {children}
    </div>
  );
}

export type TextFieldProps = FieldChrome &
  Omit<InputHTMLAttributes<HTMLInputElement>, 'id' | 'className'> & { id?: string; inputClassName?: string };

export const TextField = forwardRef<HTMLInputElement, TextFieldProps>(function TextField(
  { label, hint, error, optional, className, id: givenId, inputClassName, ...input },
  ref,
) {
  const generated = useId();
  const id = givenId ?? generated;
  return (
    <FieldFrame id={id} label={label} hint={hint} error={error} optional={optional ?? false} {...(className ? { className } : {})}>
      <input
        ref={ref}
        id={id}
        className={`input${inputClassName ? ` ${inputClassName}` : ''}`}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy(hint !== undefined && `${id}-hint`, error && `${id}-error`)}
        required={!optional}
        {...input}
      />
    </FieldFrame>
  );
});

export type TextAreaProps = FieldChrome & Omit<TextareaHTMLAttributes<HTMLTextAreaElement>, 'id' | 'className'> & { id?: string };

export function TextArea({ label, hint, error, optional, className, id: givenId, ...textarea }: TextAreaProps) {
  const generated = useId();
  const id = givenId ?? generated;
  return (
    <FieldFrame id={id} label={label} hint={hint} error={error} optional={optional ?? false} {...(className ? { className } : {})}>
      <textarea
        id={id}
        className="input input--textarea"
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy(hint !== undefined && `${id}-hint`, error && `${id}-error`)}
        required={!optional}
        {...textarea}
      />
    </FieldFrame>
  );
}

export type SelectFieldProps = FieldChrome & Omit<SelectHTMLAttributes<HTMLSelectElement>, 'id' | 'className'> & { id?: string };

export function SelectField({ label, hint, error, optional, className, id: givenId, children, ...select }: SelectFieldProps) {
  const generated = useId();
  const id = givenId ?? generated;
  return (
    <FieldFrame id={id} label={label} hint={hint} error={error} optional={optional ?? false} {...(className ? { className } : {})}>
      <select
        id={id}
        className="input input--select"
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy(hint !== undefined && `${id}-hint`, error && `${id}-error`)}
        {...select}
      >
        {children}
      </select>
    </FieldFrame>
  );
}

export type PasswordFieldProps = Omit<TextFieldProps, 'type'> & {
  autoComplete: 'current-password' | 'new-password';
};

/** Password input with a show/hide toggle (helps users check what they typed - WCAG 3.3.8). */
export const PasswordField = forwardRef<HTMLInputElement, PasswordFieldProps>(function PasswordField(
  { label, hint, error, optional, className, id: givenId, autoComplete, ...input },
  ref,
) {
  const generated = useId();
  const id = givenId ?? generated;
  const [visible, setVisible] = useState(false);
  return (
    <FieldFrame id={id} label={label} hint={hint} error={error} optional={optional ?? false} {...(className ? { className } : {})}>
      <div className="input-group">
        <input
          ref={ref}
          id={id}
          className="input"
          type={visible ? 'text' : 'password'}
          autoComplete={autoComplete}
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy(hint !== undefined && `${id}-hint`, error && `${id}-error`)}
          required={!optional}
          {...input}
        />
        <button
          type="button"
          className="button button--secondary input-group__button"
          aria-pressed={visible}
          aria-controls={id}
          onClick={() => {
            setVisible((value) => !value);
          }}
        >
          <Icon name={visible ? 'eye-off' : 'eye'} />
          <span>{visible ? 'Hide' : 'Show'}</span>
          {' '}<span className="visually-hidden">password</span>
        </button>
      </div>
    </FieldFrame>
  );
});

export type TotpFieldProps = Omit<TextFieldProps, 'type' | 'onChange' | 'value'> & {
  value: string;
  onValueChange: (value: string) => void;
};

/**
 * Six-digit one-time code. Paste is allowed (authenticator apps and password managers copy codes) and
 * spaces or dashes in a pasted "123 456" are removed rather than rejected.
 */
export const TotpField = forwardRef<HTMLInputElement, TotpFieldProps>(function TotpField(
  { value, onValueChange, hint, ...rest },
  ref,
) {
  return (
    <TextField
      ref={ref}
      {...rest}
      hint={hint ?? 'The 6-digit code from your authenticator app. Each code can be used once.'}
      type="text"
      inputMode="numeric"
      autoComplete="one-time-code"
      pattern="[0-9]{6}"
      spellCheck={false}
      value={value}
      inputClassName="input--code"
      onChange={(event) => {
        onValueChange(event.target.value.replace(/[\s-]/g, '').slice(0, 12));
      }}
    />
  );
});

export interface CheckboxProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'type' | 'id'> {
  label: ReactNode;
  hint?: ReactNode;
  error?: string | undefined;
  id?: string;
}

export function Checkbox({ label, hint, error, id: givenId, className, ...input }: CheckboxProps) {
  const generated = useId();
  const id = givenId ?? generated;
  return (
    <div className={`choice${error ? ' choice--error' : ''}${className ? ` ${className}` : ''}`}>
      <input
        id={id}
        type="checkbox"
        className="choice__input"
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy(hint !== undefined && `${id}-hint`, error && `${id}-error`)}
        {...input}
      />
      <div className="choice__text">
        <label htmlFor={id} className="choice__label">
          {label}
        </label>
        {hint ? (
          <div className="choice__hint" id={`${id}-hint`}>
            {hint}
          </div>
        ) : null}
        {error ? (
          <p className="field__error" id={`${id}-error`}>
            <Icon name="warning" />
            <span>
              <span className="visually-hidden">Error: </span>
              {error}
            </span>
          </p>
        ) : null}
      </div>
    </div>
  );
}

export interface RadioOption<V extends string> {
  value: V;
  label: ReactNode;
  hint?: ReactNode;
  disabled?: boolean;
}

export interface RadioGroupProps<V extends string> {
  legend: ReactNode;
  name: string;
  options: readonly RadioOption<V>[];
  value: V | null;
  onChange: (value: V) => void;
  hint?: ReactNode;
  error?: string | undefined;
  /** Id given to the first radio so an error-summary link can focus the group. */
  id?: string;
  className?: string;
}

export function RadioGroup<V extends string>({ legend, name, options, value, onChange, hint, error, id: givenId, className }: RadioGroupProps<V>) {
  const generated = useId();
  const id = givenId ?? generated;
  return (
    <fieldset
      className={`fieldset${error ? ' fieldset--error' : ''}${className ? ` ${className}` : ''}`}
      aria-describedby={describedBy(hint !== undefined && `${id}-hint`, error && `${id}-error`)}
    >
      <legend className="fieldset__legend">{legend}</legend>
      {hint ? (
        <div className="field__hint" id={`${id}-hint`}>
          {hint}
        </div>
      ) : null}
      {error ? (
        <p className="field__error" id={`${id}-error`}>
          <Icon name="warning" />
          <span>
            <span className="visually-hidden">Error: </span>
            {error}
          </span>
        </p>
      ) : null}
      <div className="choices">
        {options.map((option, index) => {
          const optionId = index === 0 ? id : `${id}-${index}`;
          return (
            <div className="choice" key={option.value}>
              <input
                id={optionId}
                type="radio"
                className="choice__input"
                name={name}
                value={option.value}
                checked={value === option.value}
                disabled={option.disabled}
                aria-describedby={option.hint ? `${optionId}-hint` : undefined}
                onChange={() => {
                  onChange(option.value);
                }}
              />
              <div className="choice__text">
                <label htmlFor={optionId} className="choice__label">
                  {option.label}
                </label>
                {option.hint ? (
                  <div className="choice__hint" id={`${optionId}-hint`}>
                    {option.hint}
                  </div>
                ) : null}
              </div>
            </div>
          );
        })}
      </div>
    </fieldset>
  );
}

export interface FormErrorItem {
  /** Id of the control to focus. */
  fieldId: string;
  message: string;
}

/**
 * "There is a problem" summary. Focused when it appears so keyboard and screen-reader users learn about
 * every error at once; each entry moves focus to its control.
 */
export function ErrorSummary({ errors, title = 'There is a problem' }: { errors: readonly FormErrorItem[]; title?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const signature = errors.map((e) => `${e.fieldId}:${e.message}`).join('|');
  useEffect(() => {
    if (signature !== '') ref.current?.focus();
  }, [signature]);
  if (errors.length === 0) return null;
  return (
    <div className="error-summary" ref={ref} tabIndex={-1} role="alert" aria-labelledby={`${errors[0]?.fieldId ?? 'form'}-summary-title`}>
      <h2 className="error-summary__title" id={`${errors[0]?.fieldId ?? 'form'}-summary-title`}>
        <Icon name="warning" />
        <span>{title}</span>
      </h2>
      <ul className="error-summary__list">
        {errors.map((item) => (
          <li key={`${item.fieldId}-${item.message}`}>
            <a
              href={`#${item.fieldId}`}
              onClick={(event) => {
                event.preventDefault();
                const target = document.getElementById(item.fieldId);
                target?.focus();
                target?.scrollIntoView({ block: 'center' });
              }}
            >
              {item.message}
            </a>
          </li>
        ))}
      </ul>
    </div>
  );
}
