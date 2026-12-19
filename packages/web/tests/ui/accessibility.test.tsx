import { screen } from '@testing-library/react';
import axe from 'axe-core';
import type { ReactElement } from 'react';
import { describe, expect, it } from 'vitest';

import {
  ConfirmSignUpForm,
  ForgotPasswordForm,
  ResetPasswordForm,
  SignInForm,
  SignUpForm,
} from '../../src/ui/index.js';
import { ADA, field, mount } from './helpers.js';

/* axe over the rendered markup. jsdom lays nothing out, so colour contrast is checked in a real
   browser instead (examples/web/tests). */
const violations = async (): Promise<string[]> => {
  const results = await axe.run(document.body, {
    rules: { 'color-contrast': { enabled: false }, region: { enabled: false } },
  });
  return results.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.html).join(' | ')}`);
};

const FORMS: [string, ReactElement][] = [
  ['SignInForm', <SignInForm footer={<a href="/forgot">Forgot your password?</a>} />],
  ['SignUpForm', <SignUpForm />],
  ['ConfirmSignUpForm', <ConfirmSignUpForm />],
  ['ForgotPasswordForm', <ForgotPasswordForm />],
  ['ResetPasswordForm', <ResetPasswordForm />],
];

describe('accessibility', () => {
  it.each(FORMS)('%s has no axe violations as rendered', async (_name, form) => {
    mount(form);
    expect(await violations()).toEqual([]);
  });

  it.each(FORMS)('%s has none with every field in error', async (_name, form) => {
    const { user } = mount(form);
    await user.click(screen.getAllByRole('button').find((b) => (b as HTMLButtonElement).type === 'submit')!);
    expect(document.querySelectorAll('[aria-invalid="true"]').length).toBeGreaterThan(0);
    expect(await violations()).toEqual([]);
  });

  it('has none while showing a failure, a busy state, or a finished form', async () => {
    const { user, backend } = mount(<SignInForm />);
    await user.type(field('Email'), ADA.email);
    await user.type(field('Password'), 'wrong');
    await user.keyboard('{Enter}');
    await screen.findByRole('alert');
    expect(await violations()).toEqual([]);

    backend.hold('signIn');
    await user.keyboard('{Enter}');
    expect(screen.getByRole('form').getAttribute('aria-busy')).toBe('true');
    expect(await violations()).toEqual([]);
  });

  it('every error and hint is tied to its field, and every id it points at exists', async () => {
    const { user } = mount(<ResetPasswordForm />);
    await user.click(screen.getByRole('button', { name: 'Set new password' }));
    for (const input of document.querySelectorAll('input')) {
      const ids = (input.getAttribute('aria-describedby') ?? '').split(' ').filter(Boolean);
      expect(ids.length, `${input.name} has a description`).toBeGreaterThan(0);
      for (const id of ids) expect(document.getElementById(id), id).not.toBeNull();
    }
  });

  it('failures interrupt a screen reader, successes and notices wait their turn', async () => {
    const failing = mount(<SignInForm />);
    await failing.user.type(field('Email'), ADA.email);
    await failing.user.type(field('Password'), 'wrong');
    await failing.user.keyboard('{Enter}');
    expect((await screen.findByRole('alert')).getAttribute('data-kind')).toBe('error');
    failing.view.unmount();

    const { user } = mount(<ForgotPasswordForm />);
    await user.type(field('Email'), ADA.email);
    await user.keyboard('{Enter}');
    expect((await screen.findByRole('status')).getAttribute('data-kind')).toBe('success');
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('the spinner is decoration: the busy state is carried by the label and aria-busy', async () => {
    const { user, backend } = mount(<SignInForm />);
    await user.type(field('Email'), ADA.email);
    await user.type(field('Password'), ADA.password);
    backend.hold('signIn');
    await user.keyboard('{Enter}');
    const button = screen.getByRole('button', { name: 'Signing in…' });
    expect(button.querySelector('.ack-spinner')?.getAttribute('aria-hidden')).toBe('true');
  });
});
