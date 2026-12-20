import { screen, waitFor } from '@testing-library/react';
import axe from 'axe-core';
import { describe, expect, it } from 'vitest';

import { ProviderButtons, SignInForm, SignUpForm } from '../../src/ui/index.js';
import { field, mount } from './helpers.js';

/* The forms over the in-memory backend with Google federated: no Cognito, no Google. */

const GOOGLE = [{ id: 'Google' }];
const google = () => screen.getByRole('button', { name: 'Continue with Google' });

describe('Continue with Google', () => {
  it.each([
    ['SignUpForm', SignUpForm],
    ['SignInForm', SignInForm],
  ])('%s offers it above the password form, which stays usable', async (_name, Form) => {
    const { user, backend } = mount(<Form providers={GOOGLE} returnTo="/worlds/moon/" />, { providers: ['Google'] });
    expect(google().compareDocumentPosition(field('Email')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByText('or')).toBeTruthy();
    await user.click(google());
    expect(backend.redirects).toEqual([{ provider: 'Google', returnTo: '/worlds/moon/' }]);
    await user.type(field('Email'), 'ada@example.com');
    expect(field('Email').value).toBe('ada@example.com');
  });

  it('says it is leaving and ignores a second click, keeping keyboard focus', async () => {
    const { user, backend } = mount(<SignInForm providers={GOOGLE} />, { providers: ['Google'] });
    const release = backend.hold('signInWithRedirect');
    google().focus();
    await user.keyboard('{Enter}');
    const busy = await screen.findByRole('button', { name: 'Opening Google…' });
    expect(busy.getAttribute('aria-disabled')).toBe('true');
    expect(document.activeElement).toBe(busy);
    await user.click(busy);
    release();
    await waitFor(() => expect(backend.calls.signInWithRedirect).toBe(1));
  });

  it('shows why it could not start, and can be tried again', async () => {
    const { user, backend } = mount(<SignUpForm providers={GOOGLE} />, { providers: ['Google'] });
    backend.failNext('signInWithRedirect', 'NetworkError');
    await user.click(google());
    expect((await screen.findByRole('alert')).textContent).toMatch(/Can't reach the sign-in service/);
    await user.click(google());
    expect(backend.redirects).toHaveLength(1);
  });

  it('comes back usable when the browser restores the page from its cache', async () => {
    const { user } = mount(<SignInForm providers={GOOGLE} />, { providers: ['Google'] });
    await user.click(google());
    expect(screen.getByRole('button', { name: 'Opening Google…' })).toBeTruthy();
    window.dispatchEvent(Object.assign(new Event('pageshow'), { persisted: true }));
    expect(await screen.findByRole('button', { name: 'Continue with Google' })).toBeTruthy();
  });

  it('is not shown when the client federates no provider', () => {
    mount(<SignUpForm providers={GOOGLE} />);
    expect(screen.queryByRole('button', { name: /Google/ })).toBeNull();
    expect(screen.queryByText('or')).toBeNull();
  });

  it('takes the app\'s labels and a provider\'s display name', () => {
    mount(<ProviderButtons providers={[{ id: 'Google', label: 'Google' }]} labels={{ continueWith: 'Sign up with {provider}', or: 'or use email' }} />, { providers: ['Google'] });
    expect(screen.getByRole('button', { name: 'Sign up with Google' })).toBeTruthy();
    expect(screen.getByText('or use email')).toBeTruthy();
  });

  it('has no axe violations, and its mark is hidden from assistive technology', async () => {
    mount(<SignUpForm providers={GOOGLE} />, { providers: ['Google'] });
    const results = await axe.run(document.body, { rules: { 'color-contrast': { enabled: false }, region: { enabled: false } } });
    expect(results.violations.map((v) => v.id)).toEqual([]);
    expect(google().querySelector('svg')?.getAttribute('aria-hidden')).toBe('true');
  });
});
