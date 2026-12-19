import { describeError, looksLikeEmail, passwordProblems, type SignUpResult } from '../core/index.js';
import { useAuthClient, useSignUp } from '../react/index.js';
import { withLabels, type Labels } from './labels.js';
import { PasswordRules } from './password-rules.js';
import { Alert, Field, FormShell, SubmitButton, useFields, type FormProps } from './parts.js';
import { ProviderButtons, type Provider } from './providers.js';

export interface SignUpFormProps extends FormProps {
  /** "Continue with …" buttons above the password form, shown when the client federates a provider. */
  providers?: Provider[];
  /** A path on this site the provider's sign-in comes back to. */
  returnTo?: string;
  labels?: Partial<Labels>;
  /** The account exists and, unless `result.status` is `done`, waits for its email confirmation. */
  onSuccess?: (result: SignUpResult, email: string) => void;
}

export function SignUpForm(props: SignUpFormProps) {
  const labels = withLabels(props.labels);
  const { passwordPolicy } = useAuthClient();
  const action = useSignUp();
  const fields = useFields({ email: '', password: '', confirmPassword: '' }, (v) => ({
    email: !v.email.trim() ? labels.emailRequired : !looksLikeEmail(v.email) ? labels.emailInvalid : undefined,
    password: passwordProblems(v.password, passwordPolicy).length ? labels.passwordInvalid : undefined,
    confirmPassword: !v.confirmPassword
      ? labels.confirmPasswordRequired
      : v.confirmPassword !== v.password
        ? labels.passwordMismatch
        : undefined,
  }));

  const submit = async (): Promise<void> => {
    if (!fields.check()) return;
    const email = fields.values.email.trim();
    const outcome = await action.submit({ username: email, password: fields.values.password, attributes: { email } });
    if (outcome.ok) props.onSuccess?.(outcome.data, email);
  };

  if (action.status === 'success') {
    return (
      <FormShell {...props} name="sign-up" title={labels.signUpTitle} state="success" onSubmit={() => undefined}>
        <Alert kind="success" classNames={props.classNames}>{labels.signUpDone}</Alert>
      </FormShell>
    );
  }

  return (
    <FormShell {...props} name="sign-up" title={labels.signUpTitle} state={action.status} onSubmit={() => void submit()}>
      {action.error ? (
        <Alert kind="error" classNames={props.classNames}>{describeError(action.error, props.errorMessages)}</Alert>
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
        autoComplete="new-password"
        required
        readOnly={action.isSubmitting}
        toggle={{ show: labels.showPassword, hide: labels.hidePassword }}
        hint={<PasswordRules password={fields.values.password} policy={passwordPolicy} labels={labels} classNames={props.classNames} />}
        classNames={props.classNames}
      />
      <Field
        {...fields.bind('confirmPassword')}
        label={labels.confirmPassword}
        type="password"
        autoComplete="new-password"
        required
        readOnly={action.isSubmitting}
        classNames={props.classNames}
      />
      <SubmitButton busy={action.isSubmitting} label={labels.signUpSubmit} busyLabel={labels.signUpSubmitting} classNames={props.classNames} />
    </FormShell>
  );
}
