import { describeError, looksLikeEmail, passwordProblems } from '../core/index.js';
import { useAuthClient, useConfirmResetPassword } from '../react/index.js';
import { withLabels, type Labels } from './labels.js';
import { PasswordRules } from './password-rules.js';
import { Alert, Field, FormShell, SubmitButton, useFields, type FormProps } from './parts.js';

export interface ResetPasswordFormProps extends FormProps {
  /** The account whose password is reset. Given, the form does not ask for it. */
  email?: string;
  defaultCode?: string;
  labels?: Partial<Labels>;
  /** The password is changed. Send the user to sign in. */
  onSuccess?: () => void;
}

export function ResetPasswordForm(props: ResetPasswordFormProps) {
  const labels = withLabels(props.labels);
  const { passwordPolicy } = useAuthClient();
  const action = useConfirmResetPassword();
  const fields = useFields(
    { email: props.email ?? '', code: props.defaultCode ?? '', password: '', confirmPassword: '' },
    (v) => ({
      email: !v.email.trim() ? labels.emailRequired : !looksLikeEmail(v.email) ? labels.emailInvalid : undefined,
      code: !v.code.trim() ? labels.codeRequired : undefined,
      password: passwordProblems(v.password, passwordPolicy).length ? labels.passwordInvalid : undefined,
      confirmPassword: !v.confirmPassword
        ? labels.confirmPasswordRequired
        : v.confirmPassword !== v.password
          ? labels.passwordMismatch
          : undefined,
    }),
  );

  const submit = async (): Promise<void> => {
    if (!fields.check()) return;
    const outcome = await action.submit({
      username: fields.values.email.trim(),
      code: fields.values.code.trim(),
      newPassword: fields.values.password,
    });
    if (outcome.ok) props.onSuccess?.();
  };

  if (action.status === 'success') {
    return (
      <FormShell {...props} name="reset-password" title={labels.resetTitle} state="success" onSubmit={() => undefined}>
        <Alert kind="success" classNames={props.classNames}>{labels.resetDone}</Alert>
      </FormShell>
    );
  }

  return (
    <FormShell {...props} name="reset-password" title={labels.resetTitle} state={action.status} onSubmit={() => void submit()}>
      {action.error ? (
        <Alert kind="error" classNames={props.classNames}>{describeError(action.error, props.errorMessages)}</Alert>
      ) : null}
      {props.email ? null : (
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
      )}
      <Field
        {...fields.bind('code')}
        label={labels.code}
        type="text"
        autoComplete="one-time-code"
        inputMode="numeric"
        required
        readOnly={action.isSubmitting}
        classNames={props.classNames}
      />
      <Field
        {...fields.bind('password')}
        label={labels.newPassword}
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
      <SubmitButton busy={action.isSubmitting} label={labels.resetSubmit} busyLabel={labels.resetSubmitting} classNames={props.classNames} />
    </FormShell>
  );
}
