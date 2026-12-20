import {
  useId,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
  type InputHTMLAttributes,
  type ReactNode,
} from 'react';

/** The parts of a form that take a class name. Each also carries a stable `ack-<slot>` class. */
export type Slot =
  | 'root'
  | 'header'
  | 'title'
  | 'description'
  | 'alert'
  | 'field'
  | 'label'
  | 'input'
  | 'toggle'
  | 'hint'
  | 'error'
  | 'rules'
  | 'rule'
  | 'button'
  | 'secondaryButton'
  | 'provider'
  | 'footer';

export type ClassNames = Partial<Record<Slot, string>>;

/** What every form of the kit accepts. */
export interface FormProps {
  /** Added to the form element, after its own classes. The place to set `--ack-*` variables. */
  className?: string;
  /** A class per part, for what the variables do not cover. */
  classNames?: ClassNames;
  /** `light` or `dark` forces that palette, `system` follows the device. Left out, the form follows the page's `color-scheme`. */
  theme?: 'light' | 'dark' | 'system';
  /** The heading's level. Default 2. */
  headingLevel?: 1 | 2 | 3 | 4 | 5 | 6;
  /** Rendered under the button: the app's own links to its other auth pages. */
  footer?: ReactNode;
  /** Replaces the sentence shown for a Cognito error code, such as `NotAuthorizedException`. */
  errorMessages?: Record<string, string>;
}

export const cx = (...names: (string | false | null | undefined)[]): string => names.filter(Boolean).join(' ');

/* Field values, and their problems once the user has tried to submit: checking earlier scolds
   people for a field they have not finished typing. A failed check moves focus to the first
   field with a problem, which is also how a screen reader user learns what went wrong. */
export function useFields<K extends string>(
  initial: Record<K, string>,
  validate: (values: Record<K, string>) => Partial<Record<K, string>>,
) {
  const [values, setValues] = useState(initial);
  const [attempted, setAttempted] = useState(false);
  const inputs = useRef<Partial<Record<K, HTMLInputElement | null>>>({});
  const errors: Partial<Record<K, string>> = attempted ? validate(values) : {};

  return {
    values,
    errors,
    set: (name: K, value: string): void => setValues((v) => ({ ...v, [name]: value })),
    bind: (name: K) => ({
      name,
      value: values[name],
      error: errors[name],
      inputRef: (element: HTMLInputElement | null): void => {
        inputs.current[name] = element;
      },
      onChange: (event: ChangeEvent<HTMLInputElement>): void =>
        setValues((v) => ({ ...v, [name]: event.target.value })),
    }),
    /** True when every field is acceptable; otherwise shows the problems and focuses the first. */
    check: (): boolean => {
      setAttempted(true);
      const found = validate(values);
      const first = (Object.keys(initial) as K[]).find((name) => found[name]);
      if (first) inputs.current[first]?.focus();
      return !first;
    },
  };
}

interface ShellProps extends FormProps {
  name: string;
  title: string;
  description?: ReactNode;
  state: 'idle' | 'submitting' | 'success' | 'error';
  onSubmit: () => void;
  children: ReactNode;
}

export function FormShell(props: ShellProps) {
  const { classNames = {}, headingLevel = 2 } = props;
  const titleId = useId();
  const Heading = `h${headingLevel}` as 'h2';
  const submit = (event: FormEvent): void => {
    event.preventDefault();
    if (props.state !== 'submitting') props.onSubmit();
  };
  return (
    <form
      className={cx('ack-root', 'ack-form', props.className, classNames.root)}
      data-ack-form={props.name}
      data-ack-theme={props.theme}
      data-ack-state={props.state}
      aria-labelledby={titleId}
      aria-busy={props.state === 'submitting'}
      noValidate
      onSubmit={submit}
    >
      <div className={cx('ack-header', classNames.header)}>
        <Heading id={titleId} className={cx('ack-title', classNames.title)}>
          {props.title}
        </Heading>
        {props.description ? (
          <p className={cx('ack-description', classNames.description)}>{props.description}</p>
        ) : null}
      </div>
      {props.children}
      {props.footer ? <div className={cx('ack-footer', classNames.footer)}>{props.footer}</div> : null}
    </form>
  );
}

interface FieldProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'className'> {
  label: string;
  error?: string;
  hint?: ReactNode;
  inputRef?: (element: HTMLInputElement | null) => void;
  classNames?: ClassNames;
  /** Password fields only: the accessible names of the show and hide button. */
  toggle?: { show: string; hide: string };
}

export function Field({ label, error, hint, inputRef, classNames = {}, toggle, type, ...input }: FieldProps) {
  const id = useId();
  const [revealed, setRevealed] = useState(false);
  const described = cx(hint ? `${id}-hint` : null, error ? `${id}-error` : null) || undefined;
  const control = (
    <input
      {...input}
      id={id}
      ref={inputRef}
      type={toggle && revealed ? 'text' : type}
      className={cx('ack-input', classNames.input)}
      aria-invalid={error ? true : undefined}
      aria-describedby={described}
    />
  );
  return (
    <div className={cx('ack-field', classNames.field)} data-invalid={error ? '' : undefined}>
      <label htmlFor={id} className={cx('ack-label', classNames.label)}>
        {label}
      </label>
      {toggle ? (
        <div className="ack-input-group">
          {control}
          <button
            type="button"
            className={cx('ack-toggle', classNames.toggle)}
            aria-pressed={revealed}
            aria-controls={id}
            onClick={() => setRevealed((r) => !r)}
          >
            {revealed ? toggle.hide : toggle.show}
          </button>
        </div>
      ) : (
        control
      )}
      {hint ? (
        <div id={`${id}-hint`} className={cx('ack-hint', classNames.hint)}>
          {hint}
        </div>
      ) : null}
      {error ? (
        <p id={`${id}-error`} className={cx('ack-error', classNames.error)}>
          {error}
        </p>
      ) : null}
    </div>
  );
}

/** A message for the whole form. A failure interrupts a screen reader, anything else waits its turn. */
export function Alert({ kind, children, classNames = {} }: { kind: 'error' | 'success' | 'info'; children: ReactNode; classNames?: ClassNames }) {
  return (
    <div
      className={cx('ack-alert', classNames.alert)}
      data-kind={kind}
      role={kind === 'error' ? 'alert' : 'status'}
    >
      {children}
    </div>
  );
}

interface ButtonProps {
  busy: boolean;
  label: string;
  busyLabel: string;
  classNames?: ClassNames;
}

/* Kept focusable while busy: a natively disabled button drops keyboard focus to the page, and
   the form already ignores a second submit. */
export function SubmitButton({ busy, label, busyLabel, classNames = {} }: ButtonProps) {
  return (
    <button
      type="submit"
      className={cx('ack-button', classNames.button)}
      aria-disabled={busy || undefined}
      data-loading={busy ? '' : undefined}
    >
      {busy ? <span className="ack-spinner" aria-hidden="true" /> : null}
      {busy ? busyLabel : label}
    </button>
  );
}
