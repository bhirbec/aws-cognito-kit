import { useEffect } from 'react';

import { describeError } from '../core/index.js';
import { useAuthClient, useSignInWithRedirect } from '../react/index.js';
import { fill, withLabels, type Labels } from './labels.js';
import { Alert, cx, type ClassNames } from './parts.js';

/** An identity provider the pool federates: `id` is its name in the pool (`Google`), `label` what the button calls it. */
export interface Provider {
  id: string;
  label?: string;
}

export interface ProviderButtonsProps {
  providers: Provider[];
  /** A path on this site to come back to after the provider's sign-in. */
  returnTo?: string;
  labels?: Partial<Labels>;
  classNames?: ClassNames;
  errorMessages?: Record<string, string>;
}

/**
 * "Continue with …" for each provider, then a divider before the password form. Renders nothing
 * unless the client federates a provider (`oauth` in its config), so a form can always pass them.
 */
export function ProviderButtons({ providers, returnTo, labels: overrides, classNames = {}, errorMessages }: ProviderButtonsProps) {
  const labels = withLabels(overrides);
  const { redirectSignIn } = useAuthClient();
  const action = useSignInWithRedirect();
  const { reset } = action;
  const leaving = action.isSubmitting || action.status === 'success';

  // Back from the provider's page, a browser may show this page as it was left: busy, going nowhere.
  useEffect(() => {
    const onShow = (event: PageTransitionEvent): void => {
      if (event.persisted) reset();
    };
    window.addEventListener('pageshow', onShow);
    return () => window.removeEventListener('pageshow', onShow);
  }, [reset]);

  if (!redirectSignIn || !providers.length) return null;
  return (
    <div className="ack-providers">
      {action.error ? (
        <Alert kind="error" classNames={classNames}>{describeError(action.error, errorMessages)}</Alert>
      ) : null}
      {providers.map(({ id, label = id }) => (
        <button
          key={id}
          type="button"
          className={cx('ack-provider', classNames.provider)}
          data-provider={id.toLowerCase()}
          aria-disabled={leaving || undefined}
          data-loading={leaving ? '' : undefined}
          onClick={() => {
            if (!leaving) void action.submit({ provider: id, returnTo });
          }}
        >
          {leaving ? <span className="ack-spinner" aria-hidden="true" /> : id === 'Google' ? <GoogleMark /> : null}
          <span>{fill(leaving ? labels.providerLeaving : labels.continueWith, { provider: label })}</span>
        </button>
      ))}
      <p className="ack-divider" role="presentation">
        <span>{labels.or}</span>
      </p>
    </div>
  );
}

/* Google's "G", as its sign-in branding guidelines ask a "Continue with Google" button to show it. */
function GoogleMark() {
  return (
    <svg className="ack-provider-mark" viewBox="0 0 48 48" aria-hidden="true" focusable="false">
      <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
      <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
      <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
      <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
    </svg>
  );
}
