import { describeError, looksLikeEmail } from '../core/index.js';
import { useConfirmSignUp, useResendSignUpCode } from '../react/index.js';
import { withLabels, type Labels } from './labels.js';
import { Alert, cx, Field, FormShell, SubmitButton, useFields, type FormProps } from './parts.js';

export interface ConfirmSignUpFormProps extends FormProps {
  /** The account being confirmed. Given, the form asks for the code only. */
  email?: string;
  defaultCode?: string;
  labels?: Partial<Labels>;
  onSuccess?: () => void;
}

export function ConfirmSignUpForm(props: ConfirmSignUpFormProps) {
  const labels = withLabels(props.labels);
  const confirm = useConfirmSignUp();
  const resend = useResendSignUpCode();
  const fields = useFields({ email: props.email ?? '', code: props.defaultCode ?? '' }, (v) => ({
    email: !v.email.trim() ? labels.emailRequired : !looksLikeEmail(v.email) ? labels.emailInvalid : undefined,
    code: !v.code.trim() ? labels.codeRequired : undefined,
  }));
  const busy = confirm.isSubmitting || resend.isSubmitting;
  const error = confirm.error ?? resend.error;

  const submit = async (): Promise<void> => {
    resend.reset();
    if (!fields.check()) return;
    const outcome = await confirm.submit({ username: fields.values.email.trim(), code: fields.values.code.trim() });
    if (outcome.ok) props.onSuccess?.();
  };

  const sendAgain = (): void => {
    confirm.reset();
    const email = fields.values.email.trim();
    if (looksLikeEmail(email)) void resend.submit({ username: email });
    else fields.check();
  };

  if (confirm.status === 'success') {
    return (
      <FormShell {...props} name="confirm-sign-up" title={labels.confirmTitle} state="success" onSubmit={() => undefined}>
        <Alert kind="success" classNames={props.classNames}>{labels.confirmDone}</Alert>
      </FormShell>
    );
  }

  return (
    <FormShell
      {...props}
      name="confirm-sign-up"
      title={labels.confirmTitle}
      description={labels.confirmDescription}
      state={error ? 'error' : confirm.status}
      onSubmit={() => void submit()}
    >
      {error ? (
        <Alert kind="error" classNames={props.classNames}>{describeError(error, props.errorMessages)}</Alert>
      ) : resend.status === 'success' ? (
        <Alert kind="info" classNames={props.classNames}>{labels.resent}</Alert>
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
          readOnly={busy}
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
        readOnly={busy}
        classNames={props.classNames}
      />
      <SubmitButton busy={confirm.isSubmitting} label={labels.confirmSubmit} busyLabel={labels.confirmSubmitting} classNames={props.classNames} />
      <button
        type="button"
        className={cx('ack-secondary-button', props.classNames?.secondaryButton)}
        aria-disabled={busy || undefined}
        onClick={() => (busy ? undefined : sendAgain())}
      >
        {resend.isSubmitting ? labels.resending : labels.resend}
      </button>
    </FormShell>
  );
}
