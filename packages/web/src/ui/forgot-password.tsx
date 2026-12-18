import { describeError, looksLikeEmail, type CodeDelivery } from '../core/index.js';
import { useResetPassword } from '../react/index.js';
import { fill, withLabels, type Labels } from './labels.js';
import { Alert, Field, FormShell, SubmitButton, useFields, type FormProps } from './parts.js';

export interface ForgotPasswordFormProps extends FormProps {
  defaultEmail?: string;
  labels?: Partial<Labels>;
  /** A code is on its way, if the account exists. Show the form that spends it. */
  onSuccess?: (email: string, delivery: CodeDelivery) => void;
}

export function ForgotPasswordForm(props: ForgotPasswordFormProps) {
  const labels = withLabels(props.labels);
  const action = useResetPassword();
  const fields = useFields({ email: props.defaultEmail ?? '' }, (v) => ({
    email: !v.email.trim() ? labels.emailRequired : !looksLikeEmail(v.email) ? labels.emailInvalid : undefined,
  }));

  const submit = async (): Promise<void> => {
    if (!fields.check()) return;
    const email = fields.values.email.trim();
    const outcome = await action.submit({ username: email });
    if (outcome.ok) props.onSuccess?.(email, outcome.data);
  };

  if (action.status === 'success') {
    return (
      <FormShell {...props} name="forgot-password" title={labels.forgotTitle} state="success" onSubmit={() => undefined}>
        <Alert kind="success" classNames={props.classNames}>
          {fill(labels.forgotDone, { email: fields.values.email.trim() })}
        </Alert>
      </FormShell>
    );
  }

  return (
    <FormShell
      {...props}
      name="forgot-password"
      title={labels.forgotTitle}
      description={labels.forgotDescription}
      state={action.status}
      onSubmit={() => void submit()}
    >
      {action.error ? (
        <Alert kind="error" classNames={props.classNames}>{describeError(action.error, props.errorMessages)}</Alert>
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
      <SubmitButton busy={action.isSubmitting} label={labels.forgotSubmit} busyLabel={labels.forgotSubmitting} classNames={props.classNames} />
    </FormShell>
  );
}
