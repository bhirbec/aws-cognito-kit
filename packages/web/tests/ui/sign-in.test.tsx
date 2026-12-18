import { screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { SignInForm } from '../../src/ui/index.js';
import { ADA, descriptionOf, field, mount } from './helpers.js';

describe('SignInForm', () => {
  it('is a form named by its heading, with a labelled field for each value', () => {
    mount(<SignInForm />);
    expect(screen.getByRole('form', { name: 'Sign in' })).toBeDefined();
    expect(screen.getByRole('heading', { level: 2, name: 'Sign in' })).toBeDefined();
    expect(field('Email')).toMatchObject({ type: 'email', autocomplete: 'username', required: true });
    expect(field('Password')).toMatchObject({ type: 'password', autocomplete: 'current-password', required: true });
  });

  it('signs in and calls onSuccess once the app is authenticated', async () => {
    const onSuccess = vi.fn();
    const { user, client, backend } = mount(<SignInForm onSuccess={() => onSuccess(client.getState().status)} />);
    await user.type(field('Email'), `  ${ADA.email} `);
    await user.type(field('Password'), ADA.password);
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(onSuccess).toHaveBeenCalledExactlyOnceWith('authenticated'));
    expect(backend.calls.signIn).toBe(1);
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('an empty submit explains each field, focuses the first, and asks the backend nothing', async () => {
    const { user, backend } = mount(<SignInForm />);
    await user.click(screen.getByRole('button', { name: 'Sign in' }));

    const email = field('Email');
    expect(email.getAttribute('aria-invalid')).toBe('true');
    expect(descriptionOf(email)).toBe('Enter your email.');
    expect(descriptionOf(field('Password'))).toBe('Enter your password.');
    expect(document.activeElement).toBe(email);
    expect(backend.calls.signIn).toBe(0);

    // Problems clear as they are fixed, without another submit.
    await user.type(email, 'not-an-email');
    expect(descriptionOf(email)).toBe('Enter a valid email address.');
    await user.type(email, '@example.com');
    expect(email.hasAttribute('aria-invalid')).toBe(false);
    expect(email.hasAttribute('aria-describedby')).toBe(false);
  });

  it('a field is not scolded before the first submit', async () => {
    const { user } = mount(<SignInForm />);
    await user.type(field('Email'), 'half-typed');
    await user.tab();
    expect(field('Email').hasAttribute('aria-invalid')).toBe(false);
  });

  it('a wrong password is announced, keeps what was typed, and does not say whether the account exists', async () => {
    const { user } = mount(<SignInForm />);
    await user.type(field('Email'), ADA.email);
    await user.type(field('Password'), 'wrong-password');
    await user.keyboard('{Enter}');
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toBe('Incorrect email or password.');
    expect(screen.getByRole('form').getAttribute('data-ack-state')).toBe('error');
    expect(field('Email').value).toBe(ADA.email);
    expect(field('Password').value).toBe('wrong-password');

    await user.clear(field('Email'));
    await user.type(field('Email'), 'nobody@example.com');
    await user.keyboard('{Enter}');
    await waitFor(() => expect(screen.getByRole('alert').textContent).toBe('Incorrect email or password.'));
  });

  it('while submitting it is busy, read-only and deaf to a second submit', async () => {
    const { user, backend } = mount(<SignInForm />);
    await user.type(field('Email'), ADA.email);
    await user.type(field('Password'), ADA.password);
    const release = backend.hold('signIn');
    await user.keyboard('{Enter}');

    const form = screen.getByRole('form');
    const button = screen.getByRole('button', { name: 'Signing in…' });
    expect(form.getAttribute('aria-busy')).toBe('true');
    expect(form.getAttribute('data-ack-state')).toBe('submitting');
    expect(button.getAttribute('aria-disabled')).toBe('true');
    expect((button as HTMLButtonElement).disabled).toBe(false); // still focusable
    expect(field('Email').readOnly).toBe(true);

    await user.click(button);
    await user.keyboard('{Enter}');
    release();
    await waitFor(() => expect(form.getAttribute('aria-busy')).toBe('false'));
    expect(backend.calls.signIn).toBe(1);
  });

  it('works from the keyboard alone, in reading order', async () => {
    const onSuccess = vi.fn();
    const { user } = mount(<SignInForm onSuccess={onSuccess} footer={<a href="/signup">Create an account</a>} />);
    await user.tab();
    expect(document.activeElement).toBe(field('Email'));
    await user.keyboard(ADA.email);
    await user.tab();
    expect(document.activeElement).toBe(field('Password'));
    await user.keyboard(ADA.password);
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Show' }));
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Sign in' }));
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('link', { name: 'Create an account' }));
    await user.tab({ shift: true });
    await user.keyboard('{Enter}');
    await waitFor(() => expect(onSuccess).toHaveBeenCalledOnce());
  });

  it('the password can be shown and hidden, and the button says which', async () => {
    const { user } = mount(<SignInForm />);
    const toggle = screen.getByRole('button', { name: 'Show' });
    expect(toggle.getAttribute('aria-pressed')).toBe('false');
    expect(toggle.getAttribute('aria-controls')).toBe(field('Password').id);
    expect((toggle as HTMLButtonElement).type).toBe('button');
    await user.click(toggle);
    expect(field('Password').type).toBe('text');
    expect(screen.getByRole('button', { name: 'Hide' }).getAttribute('aria-pressed')).toBe('true');
  });

  it('says so when the sign-in service cannot be reached, and can be retried', async () => {
    const onSuccess = vi.fn();
    const { user, backend } = mount(<SignInForm onSuccess={onSuccess} />);
    await user.type(field('Email'), ADA.email);
    await user.type(field('Password'), ADA.password);
    backend.setOffline(true);
    await user.keyboard('{Enter}');
    expect((await screen.findByRole('alert')).textContent).toMatch(/Can't reach the sign-in service/);

    backend.setOffline(false);
    await user.keyboard('{Enter}');
    await waitFor(() => expect(onSuccess).toHaveBeenCalledOnce());
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('an unconfirmed account goes to the app\'s handler, or is explained when there is none', async () => {
    const users = [{ ...ADA, confirmed: false }];
    const onConfirm = vi.fn();
    const first = mount(<SignInForm onConfirmSignUpRequired={onConfirm} />, { users });
    await first.user.type(field('Email'), ADA.email);
    await first.user.type(field('Password'), ADA.password);
    await first.user.keyboard('{Enter}');
    await waitFor(() => expect(onConfirm).toHaveBeenCalledExactlyOnceWith(ADA.email));
    first.view.unmount();

    const second = mount(<SignInForm />, { users });
    await second.user.type(field('Email'), ADA.email);
    await second.user.type(field('Password'), ADA.password);
    await second.user.keyboard('{Enter}');
    expect((await screen.findByRole('alert')).textContent).toMatch(/Confirm your account first/);
  });

  it('a sign-in step the kit has no flow for is named as such, not left hanging', async () => {
    const { user, backend } = mount(<SignInForm />);
    backend.signIn = async () => ({ status: 'unsupported', step: 'CONFIRM_SIGN_IN_WITH_TOTP_CODE' });
    await user.type(field('Email'), ADA.email);
    await user.type(field('Password'), ADA.password);
    await user.keyboard('{Enter}');
    expect((await screen.findByRole('alert')).textContent).toMatch(/does not support yet/);
    expect(screen.getByRole('form').getAttribute('aria-busy')).toBe('false');
  });
});
