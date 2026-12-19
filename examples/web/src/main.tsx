import { createAuthClient } from 'aws-cognito-kit';
import { AuthProvider, useAuth } from 'aws-cognito-kit/react';
import { createFakeBackend } from 'aws-cognito-kit/testing';
import {
  ConfirmSignUpForm,
  ForgotPasswordForm,
  ResetPasswordForm,
  SignInForm,
  SignUpForm,
} from 'aws-cognito-kit/ui';
import kitStyles from 'aws-cognito-kit/styles.css?url';
import { createRoot } from 'react-dom/client';

import './page.css';
import themes from './themes.css?url';

/* The kit's forms, twice: the default look and a second theme made of variables alone. Sign-in
   goes to an in-memory service (aws-cognito-kit/testing), so nothing here reaches AWS and the
   tokens it mints are not real.

   The query string drives it, for people and for the browser tests:
     ?theme=arcade      the second theme            ?scheme=dark|light   the page's colour scheme
     ?hostile=1         a page that styles bare elements
     ?kit=0             leave the kit's stylesheet out */
const params = new URLSearchParams(location.search);
const theme = params.get('theme') === 'arcade' ? 'theme-arcade' : undefined;
const scheme = params.get('scheme') ?? undefined;

const link = (href: string): void => {
  const element = document.createElement('link');
  element.rel = 'stylesheet';
  element.href = href;
  document.head.append(element);
};
if (params.get('kit') !== '0') link(kitStyles);
link(themes); // after the kit's, as an app's own stylesheet would be

// A page that styles bare elements, as many do. The kit's forms must not care.
if (params.get('hostile')) {
  const style = document.createElement('style');
  style.textContent = `input, button, label, form, h2, p, ul, li, a, div {
    margin: 13px; padding: 7px; border: 5px dashed red; border-radius: 0; background: yellow; color: fuchsia;
    font: italic 30px 'Times New Roman', serif; letter-spacing: 3px; text-transform: uppercase;
    text-decoration: line-through; box-sizing: content-box; list-style: square; box-shadow: 0 0 9px red;
  }`;
  document.head.append(style);
}

const DEMO = { email: 'demo@example.com', password: 'Demo-pass-1' };
const client = createAuthClient({ backend: createFakeBackend({ users: [DEMO], providers: ['Google'] }) });
// The in-memory service records where "Continue with Google" would go and stays on the page.
const GOOGLE = [{ id: 'Google' }];

const State = () => {
  const { status, user } = useAuth();
  return (
    <p className="demo-banner">
      Demo on an in-memory sign-in service: no AWS, no real account. Sign in as {DEMO.email} / {DEMO.password}.{' '}
      State: <strong data-testid="state">{status}{user ? ` (${user.email})` : ''}</strong>{' '}
      {user ? <button type="button" onClick={() => void client.signOut()}>Sign out</button> : null}
    </p>
  );
};

createRoot(document.getElementById('root')!).render(
  <AuthProvider client={client}>
    <div className="demo" data-scheme={scheme}>
      <State />
      <div className="demo-grid">
        <SignInForm className={theme} providers={GOOGLE} footer={<><a href="#forgot">Forgot your password?</a><a href="#signup">Create an account</a></>} />
        <SignUpForm className={theme} providers={GOOGLE} />
        <ConfirmSignUpForm className={theme} email="new@example.com" />
        <ForgotPasswordForm className={theme} classNames={{ button: 'pill-button' }} />
        <ResetPasswordForm className={theme} email={DEMO.email} />
        <div data-ack-theme="dark" data-testid="dark-island">
          <SignInForm className={theme} providers={GOOGLE} labels={{ signInTitle: 'Always dark' }} />
        </div>
        <div style={{ ['--ack-color-primary' as string]: 'light-dark(#b45309, #fbbf24)', ['--ack-color-on-primary' as string]: 'light-dark(#ffffff, #1c1300)' }} data-testid="tinted">
          <SignInForm className={theme} labels={{ signInTitle: 'Tinted by an ancestor' }} />
        </div>
      </div>
      <div className="demo-native">
        The page's own controls, which the kit must not touch:{' '}
        <button id="native-button" type="button">A button</button> <input id="native-input" defaultValue="An input" />{' '}
        <a id="native-link" href="#x">A link</a>
      </div>
    </div>
  </AuthProvider>,
);
