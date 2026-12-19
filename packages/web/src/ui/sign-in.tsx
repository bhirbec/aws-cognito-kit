import { useState } from 'react';

import { describeError, looksLikeEmail } from '../core/index.js';
import { useSignIn } from '../react/index.js';
import { withLabels, type Labels } from './labels.js';
import { Alert, Field, FormShell, SubmitButton, useFields, type FormProps } from './parts.js';
import { ProviderButtons, type Provider } from './providers.js';

export interface SignInFormProps extends FormProps {
  /** "Continue with …" buttons above the password form, shown when the client federates a provider. */
  providers?: Provider[];
  /** A path on this site the provider's sign-in comes back to. */
  returnTo?: string;
  defaultEmail?: string;
  labels?: Partial<Labels>;
  /** The user is signed in. Navigate to wherever they were going. */
  onSuccess?: () => void;
  /** The account exists but was never confirmed. Without this, the form says so. */
  onConfirmSignUpRequired?: (email: string) => void;
  /** An administrator reset the password. Without this, the form says so. */
  onResetPasswordRequired?: (email: string) => void;
}

export function SignInForm(props: SignInFormProps) {
  const labels = withLabels(props.labels);
  const action = useSignIn();
  const [notice, setNotice] = useState<string | null>(null);
  const fields = useFields({ email: props.defaultEmail ?? '', password: '' }, (v) => ({
    email: !v.email.trim() ? labels.emailRequired : !looksLikeEmail(v.email) ? labels.emailInvalid : undefined,
    password: !v.password ? labels.passwordRequired : undefined,
  }));

  const submit = async (): Promise<void> => {
    setNotice(null);
    if (!fields.check()) return;
    const email = fields.values.email.trim();
    const outcome = await action.submit({ username: email, password: fields.values.password });
    if (!outcome.ok) return;
    const result = outcome.data;
    if (result.status === 'signedIn') props.onSuccess?.();
    else if (result.status === 'confirmSignUp' && props.onConfirmSignUpRequired) props.onConfirmSignUpRequired(email);
    else if (result.status === 'resetPassword' && props.onResetPasswordRequired) props.onResetPasswordRequired(email);
    else if (result.status === 'confirmSignUp') setNotice(labels.signInConfirmFirst);
    else if (result.status === 'resetPassword') setNotice(labels.signInResetFirst);
    else setNotice(labels.signInUnsupported);
  };

  return (
    <FormShell {...props} name="sign-in" title={labels.signInTitle} state={notice ? 'error' : action.status} onSubmit={() => void submit()}>
      {action.error ? (
        <Alert kind="error" classNames={props.classNames}>{describeError(action.error, props.errorMessages)}</Alert>
      ) : notice ? (
        <Alert kind="error" classNames={props.classNames}>{notice}</Alert>
      ) : null}
      {props.providers ? (
        <ProviderButtons providers={props.providers} returnTo={props.returnTo} labels={props.labels} classNames={props.classNames} errorMessages={props.errorMessages} />
      ) : null}
      <Field
        {...fields.bind('email')}
        label={labels.email}
        type="email"
        autoComplete="username"
        inputMode="email"
        autoCapitalize="none"
        required
        readOnly={action.isSubmitting}
        classNames={props.classNames}
      />
      <Field
        {...fields.bind('password')}
        label={labels.password}
        type="password"
        autoComplete="current-password"
        required
        readOnly={action.isSubmitting}
        toggle={{ show: labels.showPassword, hide: labels.hidePassword }}
        classNames={props.classNames}
      />
      <SubmitButton busy={action.isSubmitting} label={labels.signInSubmit} busyLabel={labels.signInSubmitting} classNames={props.classNames} />
    </FormShell>
  );
}
