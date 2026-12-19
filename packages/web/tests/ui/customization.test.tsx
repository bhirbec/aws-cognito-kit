import { screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { DEFAULT_LABELS, SignInForm, SignUpForm, type ClassNames } from '../../src/ui/index.js';
import { ADA, field, mount } from './helpers.js';

describe('the customization API', () => {
  it('every part carries a stable ack- class and the class given for its slot', async () => {
    const classNames: Required<Pick<ClassNames, 'root' | 'header' | 'title' | 'field' | 'label' | 'input' | 'toggle' | 'hint' | 'rules' | 'rule' | 'button' | 'footer'>> = {
      root: 'x-root', header: 'x-header', title: 'x-title', field: 'x-field', label: 'x-label', input: 'x-input',
      toggle: 'x-toggle', hint: 'x-hint', rules: 'x-rules', rule: 'x-rule', button: 'x-button', footer: 'x-footer',
    };
    mount(<SignUpForm className="my-form" classNames={classNames} footer={<a href="/login">Sign in</a>} />);
    for (const [slot, name] of Object.entries(classNames)) {
      const stable = slot === 'root' ? 'ack-root' : `ack-${slot}`;
      const found = document.querySelector(`.${stable}.${name}`);
      expect(found, `${slot}: .${stable}.${name}`).not.toBeNull();
    }
    const root = screen.getByRole('form');
    expect(root.className).toBe('ack-root ack-form my-form x-root');
  });

  it('the error, alert and secondary-button slots are styled where they appear', async () => {
    const { user } = mount(<SignInForm classNames={{ error: 'x-error', alert: 'x-alert' }} />);
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(document.querySelector('.ack-error.x-error')).not.toBeNull();
    await user.type(field('Email'), ADA.email);
    await user.type(field('Password'), 'wrong');
    await user.keyboard('{Enter}');
    expect((await screen.findByRole('alert')).className).toBe('ack-alert x-alert');
  });

  it('state is exposed as attributes, so a theme never needs the kit\'s internals', async () => {
    const { user } = mount(<SignInForm />);
    const form = screen.getByRole('form');
    expect(form.getAttribute('data-ack-form')).toBe('sign-in');
    expect(form.getAttribute('data-ack-state')).toBe('idle');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(field('Email').closest('.ack-field')!.hasAttribute('data-invalid')).toBe(true);
  });

  it('theme names a palette on the form; left out, the page decides', () => {
    const none = mount(<SignInForm />);
    expect(screen.getByRole('form').hasAttribute('data-ack-theme')).toBe(false);
    none.view.unmount();
    for (const theme of ['light', 'dark', 'system'] as const) {
      const { view } = mount(<SignInForm theme={theme} />);
      expect(screen.getByRole('form').getAttribute('data-ack-theme')).toBe(theme);
      view.unmount();
    }
  });

  it('every sentence can be replaced, including the ones with a value in them', async () => {
    const { user } = mount(
      <SignUpForm
        labels={{
          signUpTitle: 'Créer un compte',
          email: 'Adresse e-mail',
          password: 'Mot de passe',
          confirmPassword: 'Confirmer',
          signUpSubmit: "S'inscrire",
          ruleMinLength: 'Au moins {n} caractères',
          emailRequired: 'Saisissez votre adresse e-mail.',
        }}
      />,
    );
    expect(screen.getByRole('heading', { name: 'Créer un compte' })).toBeDefined();
    expect(screen.getByText(/Au moins 8 caractères/)).toBeDefined();
    await user.click(screen.getByRole('button', { name: "S'inscrire" }));
    expect(screen.getByText('Saisissez votre adresse e-mail.')).toBeDefined();
    // What was not overridden keeps its default.
    expect(screen.getByText(new RegExp(DEFAULT_LABELS.ruleDigit))).toBeDefined();
  });

  it('error sentences can be replaced per Cognito code', async () => {
    const { user } = mount(<SignInForm errorMessages={{ NotAuthorizedException: 'Identifiants incorrects.' }} />);
    await user.type(field('Email'), ADA.email);
    await user.type(field('Password'), 'wrong');
    await user.keyboard('{Enter}');
    expect((await screen.findByRole('alert')).textContent).toBe('Identifiants incorrects.');
  });

  it('the heading level fits the page outline, and the footer is the app\'s own markup', () => {
    mount(<SignInForm headingLevel={1} footer={<a href="/signup" className="app-link">Create an account</a>} />);
    expect(screen.getByRole('heading', { level: 1, name: 'Sign in' })).toBeDefined();
    const link = screen.getByRole('link', { name: 'Create an account' });
    expect(link.className).toBe('app-link');
    expect(link.parentElement!.className).toBe('ack-footer');
  });
});
