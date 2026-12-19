import { screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { ConfirmSignUpForm, ForgotPasswordForm, ResetPasswordForm } from '../../src/ui/index.js';
import { ADA, descriptionOf, field, mount } from './helpers.js';

const NEW = { email: 'new@example.com', password: 'Brand-New-Pw-1', confirmed: false };

describe('ConfirmSignUpForm', () => {
  it('confirms the account with the emailed code', async () => {
    const onSuccess = vi.fn();
    const { user, backend } = mount(<ConfirmSignUpForm email={NEW.email} onSuccess={onSuccess} />, { users: [NEW] });
    await backend.resendSignUpCode({ username: NEW.email });
    expect(screen.queryByLabelText('Email')).toBeNull(); // known already: only the code is asked
    expect(field('Code')).toMatchObject({ autocomplete: 'one-time-code', inputMode: 'numeric' });

    await user.type(field('Code'), ` ${backend.sentCodes.at(-1)!.code} `);
    await user.click(screen.getByRole('button', { name: 'Confirm' }));
    expect((await screen.findByRole('status')).textContent).toMatch(/confirmed/);
    expect(onSuccess).toHaveBeenCalledOnce();
    expect(backend.users[0]!.confirmed).toBe(true);
  });

  it('a missing or wrong code is explained and can be corrected', async () => {
    const { user, backend } = mount(<ConfirmSignUpForm email={NEW.email} />, { users: [NEW] });
    await backend.resendSignUpCode({ username: NEW.email });
    await user.click(screen.getByRole('button', { name: 'Confirm' }));
    expect(descriptionOf(field('Code'))).toBe('Enter the code from the email.');
    expect(backend.calls.confirmSignUp).toBe(0);

    await user.type(field('Code'), '000000');
    await user.keyboard('{Enter}');
    expect((await screen.findByRole('alert')).textContent).toBe('That code is not right. Check it and try again.');

    await user.clear(field('Code'));
    await user.type(field('Code'), backend.sentCodes.at(-1)!.code);
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('status')).toBeDefined();
  });

  it('sends a new code on request and says so without shouting', async () => {
    const { user, backend } = mount(<ConfirmSignUpForm email={NEW.email} />, { users: [NEW] });
    await user.click(screen.getByRole('button', { name: 'Send a new code' }));
    const status = await screen.findByRole('status');
    expect(status.textContent).toBe('We sent a new code.');
    expect(screen.queryByRole('alert')).toBeNull();
    expect(backend.sentCodes).toHaveLength(1);
  });

  it('asks for the email when it was not given, and will not resend without one', async () => {
    const { user, backend } = mount(<ConfirmSignUpForm />, { users: [NEW] });
    await user.click(screen.getByRole('button', { name: 'Send a new code' }));
    expect(descriptionOf(field('Email'))).toBe('Enter your email.');
    expect(backend.calls.resendSignUpCode).toBe(0);

    await user.type(field('Email'), NEW.email);
    await user.click(screen.getByRole('button', { name: 'Send a new code' }));
    await waitFor(() => expect(backend.calls.resendSignUpCode).toBe(1));
  });

  it('a throttled resend is reported as an error', async () => {
    const { user, backend } = mount(<ConfirmSignUpForm email={NEW.email} />, { users: [NEW] });
    backend.failNext('resendSignUpCode', 'LimitExceededException');
    await user.click(screen.getByRole('button', { name: 'Send a new code' }));
    expect((await screen.findByRole('alert')).textContent).toMatch(/Too many attempts/);
  });
});

describe('ForgotPasswordForm', () => {
  it('sends a reset code and hands the email to the app', async () => {
    const onSuccess = vi.fn();
    const { user, backend } = mount(<ForgotPasswordForm onSuccess={onSuccess} />);
    await user.type(field('Email'), ADA.email);
    await user.click(screen.getByRole('button', { name: 'Send code' }));
    expect((await screen.findByRole('status')).textContent).toBe(`If an account exists for ${ADA.email}, a reset code is on its way.`);
    expect(onSuccess).toHaveBeenCalledExactlyOnceWith(ADA.email, expect.objectContaining({ medium: 'EMAIL' }));
    expect(backend.sentCodes.at(-1)).toMatchObject({ username: ADA.email, kind: 'resetPassword' });
  });

  it('answers the same for an address with no account', async () => {
    const { user, backend } = mount(<ForgotPasswordForm />);
    await user.type(field('Email'), 'nobody@example.com');
    await user.keyboard('{Enter}');
    expect((await screen.findByRole('status')).textContent).toBe('If an account exists for nobody@example.com, a reset code is on its way.');
    expect(backend.sentCodes).toHaveLength(0);
  });

  it('validates the address and reports a failure to send', async () => {
    const { user, backend } = mount(<ForgotPasswordForm defaultEmail="typo" />);
    await user.click(screen.getByRole('button', { name: 'Send code' }));
    expect(descriptionOf(field('Email'))).toBe('Enter a valid email address.');
    expect(backend.calls.resetPassword).toBe(0);

    backend.failNext('resetPassword', 'LimitExceededException');
    await user.clear(field('Email'));
    await user.type(field('Email'), ADA.email);
    await user.keyboard('{Enter}');
    expect((await screen.findByRole('alert')).textContent).toMatch(/Too many attempts/);
  });
});

describe('ResetPasswordForm', () => {
  it('sets a new password with the code, after which the old one no longer works', async () => {
    const onSuccess = vi.fn();
    const { user, backend, client } = mount(<ResetPasswordForm email={ADA.email} onSuccess={onSuccess} />);
    await client.resetPassword({ username: ADA.email });
    await user.type(field('Code'), backend.sentCodes.at(-1)!.code);
    await user.type(field('New password'), 'Changed-Pw-22');
    await user.type(field('Confirm password'), 'Changed-Pw-22');
    await user.click(screen.getByRole('button', { name: 'Set new password' }));
    expect((await screen.findByRole('status')).textContent).toMatch(/password is changed/);
    expect(onSuccess).toHaveBeenCalledOnce();

    await expect(client.signIn({ username: ADA.email, password: ADA.password })).rejects.toMatchObject({ code: 'NotAuthorizedException' });
    expect(await client.signIn({ username: ADA.email, password: 'Changed-Pw-22' })).toEqual({ status: 'signedIn' });
  });

  it('holds the new password to the pool\'s rules and to its confirmation', async () => {
    const { user, backend } = mount(<ResetPasswordForm email={ADA.email} defaultCode="123456" />);
    await user.type(field('New password'), 'short');
    await user.type(field('Confirm password'), 'different');
    await user.keyboard('{Enter}');
    expect(descriptionOf(field('New password'))).toContain('Choose a password that meets every rule.');
    expect(descriptionOf(field('Confirm password'))).toBe('The two passwords do not match.');
    expect(backend.calls.confirmResetPassword).toBe(0);
  });

  it('an expired or wrong code is explained, and the form stays filled in', async () => {
    const { user, backend } = mount(<ResetPasswordForm />);
    await user.type(field('Email'), ADA.email);
    await user.type(field('Code'), '000000');
    await user.type(field('New password'), 'Changed-Pw-22');
    await user.type(field('Confirm password'), 'Changed-Pw-22');
    await user.keyboard('{Enter}');
    expect((await screen.findByRole('alert')).textContent).toBe('That code is not right. Check it and try again.');
    expect(field('New password').value).toBe('Changed-Pw-22');

    backend.failNext('confirmResetPassword', 'ExpiredCodeException');
    await user.keyboard('{Enter}');
    await waitFor(() => expect(screen.getByRole('alert').textContent).toBe('That code has expired. Request a new one.'));
  });
});
