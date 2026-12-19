import { render, screen } from '@testing-library/react';
import { userEvent } from '@testing-library/user-event';
import type { ReactElement } from 'react';

import { AuthProvider } from '../../src/react/index.js';
import { world, type World } from '../react/helpers.js';

export { ADA, world } from '../react/helpers.js';

/** Renders a form inside a provider over a fake pool, with a user to drive it. */
export const mount = (ui: ReactElement, options: Parameters<typeof world>[0] = {}) => {
  const w: World = world(options);
  const view = render(<AuthProvider client={w.client}>{ui}</AuthProvider>);
  return { ...w, view, user: userEvent.setup() };
};

export const field = (label: string | RegExp): HTMLInputElement => screen.getByLabelText<HTMLInputElement>(label);

/** The text an input is described by: its hint and its error. */
export const descriptionOf = (input: HTMLElement): string =>
  (input.getAttribute('aria-describedby') ?? '')
    .split(' ')
    .filter(Boolean)
    .map((id) => document.getElementById(id)?.textContent ?? '')
    .join(' ');
