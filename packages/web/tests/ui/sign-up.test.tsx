import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { createAuthClient } from '../../src/core/index.js';
import { AuthProvider } from '../../src/react/index.js';
import { createFakeBackend } from '../../src/testing/index.js';
import { SignUpForm } from '../../src/ui/index.js';
import { ADA, descriptionOf, field, mount } from './helpers.js';
import { render } from '@testing-library/react';
import { userEvent } from '@testing-library/user-event';

const rules = (): Record<string, string | null> =>
  Object.fromEntries(
    within(screen.getByRole('list')).getAllByRole('listitem').map((li) => [li.textContent!, li.getAttribute('data-met')]),
  );

describe('SignUpForm', () => {
  it('creates the account, says to check email, and hands the result to the app', async () => {
    const onSuccess = vi.fn();
    const { user, backend } = mount(<SignUpForm onSuccess={onSuccess} />);
    await user.type(field('Email'), 'new@example.com');
    await user.type(field('Password'), 'Brand-New-Pw-1');
    await user.type(field('Confirm password'), 'Brand-New-Pw-1');
    await user.click(screen.getByRole('button', { name: 'Sign up' }));

    expect((await screen.findByRole('status')).textContent).toMatch(/Check your email to confirm your account/);
    expect(onSuccess).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ status: 'confirmSignUp' }), 'new@example.com');
    expect(backend.users.at(-1)).toMatchObject({ email: 'new@example.com', confirmed: false });
    expect(screen.queryByLabelText('Password')).toBeNull(); // done: nothing left to fill
  });

  it('lists the pool\'s password rules and marks each as it is met, for sighted and screen-reader users alike', async () => {
    const { user } = mount(<SignUpForm />);
    expect(rules()).toEqual({
      'Not met: At least 8 characters': 'false',
      'Not met: A lowercase letter': 'false',
      'Not met: An uppercase letter': 'false',
      'Not met: A number': 'false',
      'Not met: A special character': 'false',
    });
    await user.type(field('Password'), 'abc');
    expect(rules()['Met: A lowercase letter']).toBe('true');
    await user.type(field('Password'), 'DEF-1234');
    expect(Object.values(rules())).toEqual(['true', 'true', 'true', 'true', 'true']);
    // The rules are part of what the password field is described by.
    expect(descriptionOf(field('Password'))).toContain('Met: A special character');
  });

  it('refuses a weak password and mismatched passwords before asking Cognito', async () => {
    const { user, backend } = mount(<SignUpForm />);
    await user.type(field('Email'), 'new@example.com');
    await user.type(field('Password'), 'weak');
    await user.type(field('Confirm password'), 'weaker');
    await user.keyboard('{Enter}');

    expect(descriptionOf(field('Password'))).toContain('Choose a password that meets every rule.');
    expect(descriptionOf(field('Confirm password'))).toBe('The two passwords do not match.');
    expect(document.activeElement).toBe(field('Password'));
    expect(backend.calls.signUp).toBe(0);

    await user.clear(field('Confirm password'));
    expect(descriptionOf(field('Confirm password'))).toBe('Enter the password again.');
  });

  it('an address that already has an account is said plainly', async () => {
    const { user } = mount(<SignUpForm />);
    await user.type(field('Email'), ADA.email);
    await user.type(field('Password'), 'Brand-New-Pw-1');
    await user.type(field('Confirm password'), 'Brand-New-Pw-1');
    await user.keyboard('{Enter}');
    expect((await screen.findByRole('alert')).textContent).toBe('An account with this email already exists.');
    expect(field('Email').value).toBe(ADA.email);
  });

  it('shows Cognito\'s own sentence when it rejects a password the form accepted', async () => {
    const { user, backend } = mount(<SignUpForm />);
    backend.failNext('signUp', 'InvalidPasswordException', 'Password has previously been used');
    await user.type(field('Email'), 'new@example.com');
    await user.type(field('Password'), 'Brand-New-Pw-1');
    await user.type(field('Confirm password'), 'Brand-New-Pw-1');
    await user.keyboard('{Enter}');
    expect((await screen.findByRole('alert')).textContent).toBe('Password has previously been used');
  });

  it('checks against the policy the client was given, not a hardcoded one', async () => {
    const client = createAuthClient({
      backend: createFakeBackend(),
      passwordPolicy: { minLength: 12, requireSymbols: false, requireUppercase: false },
    });
    render(<AuthProvider client={client}><SignUpForm /></AuthProvider>);
    const user = userEvent.setup();
    expect(Object.keys(rules())).toEqual(['Not met: At least 12 characters', 'Not met: A lowercase letter', 'Not met: A number']);
    await user.type(field('Email'), 'new@example.com');
    await user.type(field('Password'), 'longenough123');
    await user.type(field('Confirm password'), 'longenough123');
    await user.keyboard('{Enter}');
    await waitFor(() => expect(screen.getByRole('status')).toBeDefined());
  });
});
