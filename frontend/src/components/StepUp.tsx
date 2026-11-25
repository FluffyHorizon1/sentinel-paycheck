/**
 * Step-up re-authentication fields (password + fresh TOTP) for approvals, mandate activation and payment
 * batches. The parent owns the values and MUST clear them after every submit, successful or not, so a
 * secret never lingers in component state or the DOM longer than one attempt.
 */
import type { Ref } from 'react';
import { PasswordField, TotpField } from './Form';

export interface StepUpValues {
  password: string;
  totp: string;
}

export const EMPTY_STEP_UP: Readonly<StepUpValues> = { password: '', totp: '' };

export interface StepUpErrors {
  password?: string | undefined;
  totp?: string | undefined;
}

export function validateStepUp(values: StepUpValues): StepUpErrors {
  const errors: StepUpErrors = {};
  if (values.password === '') errors.password = 'Enter your password';
  if (!/^\d{6}$/.test(values.totp)) errors.totp = 'Enter the 6-digit code from your authenticator app';
  return errors;
}

export function StepUpFields({
  idPrefix,
  values,
  onChange,
  errors,
  passwordRef,
  disabled,
}: {
  idPrefix: string;
  values: StepUpValues;
  onChange: (values: StepUpValues) => void;
  errors: StepUpErrors;
  passwordRef?: Ref<HTMLInputElement>;
  disabled?: boolean;
}) {
  return (
    <fieldset className="fieldset fieldset--step-up">
      <legend className="fieldset__legend">Confirm it is you</legend>
      <p className="field__hint">
        This action needs your password and a new code from your authenticator app, even though you are signed in.
      </p>
      <PasswordField
        ref={passwordRef}
        id={`${idPrefix}-password`}
        label="Password"
        autoComplete="current-password"
        value={values.password}
        error={errors.password}
        disabled={disabled}
        onChange={(event) => {
          onChange({ ...values, password: event.target.value });
        }}
      />
      <TotpField
        id={`${idPrefix}-totp`}
        label="Authenticator code"
        value={values.totp}
        error={errors.totp}
        disabled={disabled}
        onValueChange={(totp) => {
          onChange({ ...values, totp });
        }}
      />
    </fieldset>
  );
}
