import { act, render, renderHook, screen, waitFor } from '@testing-library/react';
import { StrictMode, useEffect, type ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';

import type { AuthClient } from '../../src/core/index.js';
import {
  AuthProvider,
  useConfirmResetPassword,
  useConfirmSignUp,
  useResendSignUpCode,
  useResetPassword,
  useSignIn,
  useSignOut,
  useSignUp,
} from '../../src/react/index.js';
import { ADA, world } from './helpers.js';

const wrap = (client: AuthClient) =>
  ({ children }: { children: ReactNode }) => <AuthProvider client={client}>{children}</AuthProvider>;

describe('the flow hooks', () => {
  it('useSignIn goes idle → submitting → success and the app is authenticated when it resolves', async () => {
    const { backend, client } = world();
    const { result } = renderHook(() => useSignIn(), { wrapper: wrap(client) });
    expect(result.current).toMatchObject({ status: 'idle', isSubmitting: false, error: null, data: null });

    const release = backend.hold('signIn');
    let outcome!: ReturnType<typeof result.current.submit>;
    act(() => void (outcome = result.current.submit({ username: ADA.email, password: ADA.password })));
    expect(result.current).toMatchObject({ status: 'submitting', isSubmitting: true });

    release();
    expect(await act(() => outcome)).toEqual({ ok: true, data: { status: 'signedIn' } });
    expect(result.current).toMatchObject({ status: 'success', data: { status: 'signedIn' }, error: null });
    expect(client.getState().status).toBe('authenticated');
  });

  it('a failure resolves, never rejects, and is kept as the error', async () => {
    const { client } = world();
    const { result } = renderHook(() => useSignIn(), { wrapper: wrap(client) });
    const outcome = await act(() => result.current.submit({ username: ADA.email, password: 'wrong' }));
    expect(outcome).toMatchObject({ ok: false, error: { code: 'NotAuthorizedException' } });
    expect(result.current).toMatchObject({ status: 'error', error: { code: 'NotAuthorizedException' }, data: null });

    // A retry clears the old error while it runs.
    const again = await act(() => result.current.submit({ username: ADA.email, password: ADA.password }));
    expect(again.ok).toBe(true);
    expect(result.current.error).toBeNull();
  });

  it('a double submit sends one request', async () => {
    const { backend, client } = world();
    const { result } = renderHook(() => useSignIn(), { wrapper: wrap(client) });
    const release = backend.hold('signIn');
    let first!: Promise<unknown>;
    let second!: Promise<unknown>;
    act(() => {
      first = result.current.submit({ username: ADA.email, password: ADA.password });
      second = result.current.submit({ username: ADA.email, password: ADA.password });
    });
    expect(second).toBe(first);
    release();
    await act(() => first);
    expect(backend.calls.signIn).toBe(1);
  });

  it('an answer that arrives after unmount sets no state and warns about nothing', async () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const { backend, client } = world();
    const { result, unmount } = renderHook(() => useSignIn(), { wrapper: wrap(client) });
    const release = backend.hold('signIn');
    let outcome!: Promise<unknown>;
    act(() => void (outcome = result.current.submit({ username: ADA.email, password: ADA.password })));
    unmount();
    release();
    await expect(outcome).resolves.toMatchObject({ ok: true });
    expect(errors).not.toHaveBeenCalled();
  });

  it('a call started from an effect lands under StrictMode, with one request', async () => {
    const { backend, client } = world();
    const email = 'new@example.com';
    await client.signUp({ username: email, password: 'Pw-123456' });
    const code = backend.sentCodes.at(-1)!.code;

    // What a confirmation page does: confirm on load, from the link's parameters.
    const Confirm = () => {
      const confirm = useConfirmSignUp();
      const { submit } = confirm;
      useEffect(() => void submit({ username: email, code }), [submit]);
      return <p>{confirm.status}</p>;
    };
    render(<StrictMode><AuthProvider client={client}><Confirm /></AuthProvider></StrictMode>);
    await waitFor(() => expect(screen.getByRole('paragraph').textContent).toBe('success'));
    expect(backend.calls.confirmSignUp).toBe(1);
  });

  it('reset forgets the outcome, including one still on its way', async () => {
    const { backend, client } = world();
    const { result } = renderHook(() => useSignIn(), { wrapper: wrap(client) });
    await act(() => result.current.submit({ username: ADA.email, password: 'wrong' }));
    act(() => result.current.reset());
    expect(result.current).toMatchObject({ status: 'idle', error: null });

    const release = backend.hold('signIn');
    let pending!: Promise<unknown>;
    act(() => void (pending = result.current.submit({ username: ADA.email, password: 'wrong' })));
    act(() => result.current.reset());
    release();
    await act(() => pending);
    expect(result.current.status).toBe('idle');
  });

  it('sign-up, confirmation, resend, recovery and sign-out each wrap their client call', async () => {
    const { backend, client } = world();
    const wrapper = wrap(client);
    const email = 'new@example.com';

    const signUp = renderHook(() => useSignUp(), { wrapper }).result;
    const created = await act(() => signUp.current.submit({ username: email, password: 'Pw-123456', attributes: { email } }));
    expect(created).toMatchObject({ ok: true, data: { status: 'confirmSignUp', delivery: { medium: 'EMAIL' } } });

    const resend = renderHook(() => useResendSignUpCode(), { wrapper }).result;
    expect(await act(() => resend.current.submit({ username: email }))).toMatchObject({ ok: true });
    expect(backend.sentCodes).toHaveLength(2);

    const confirm = renderHook(() => useConfirmSignUp(), { wrapper }).result;
    expect(await act(() => confirm.current.submit({ username: email, code: 'nope' }))).toMatchObject({
      ok: false, error: { code: 'CodeMismatchException' },
    });
    expect(await act(() => confirm.current.submit({ username: email, code: backend.sentCodes.at(-1)!.code }))).toEqual({ ok: true, data: undefined });

    const forgot = renderHook(() => useResetPassword(), { wrapper }).result;
    await act(() => forgot.current.submit({ username: email }));
    const reset = renderHook(() => useConfirmResetPassword(), { wrapper }).result;
    const done = await act(() => reset.current.submit({ username: email, code: backend.sentCodes.at(-1)!.code, newPassword: 'Changed-Pw-1' }));
    expect(done.ok).toBe(true);

    await act(() => client.signIn({ username: email, password: 'Changed-Pw-1' }));
    const signOut = renderHook(() => useSignOut(), { wrapper }).result;
    await act(() => signOut.current.submit());
    await waitFor(() => expect(client.getState().status).toBe('anonymous'));
  });
});
