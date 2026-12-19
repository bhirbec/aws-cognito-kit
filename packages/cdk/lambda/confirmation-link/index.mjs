/* Cognito CustomMessage trigger: the sign-up email carries a link to the app's confirmation page
   instead of a bare code. Configured by environment variables, so it holds no app's branding.
   Every other message (password reset, attribute verification) is left as Cognito wrote it. */

const LINK_SOURCES = new Set(['CustomMessage_SignUp', 'CustomMessage_ResendCode']);

const escapeHtml = (text) =>
  text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export const handler = async (event) => {
  if (!LINK_SOURCES.has(event.triggerSource)) return event;

  const { CONFIRM_URL, EMAIL_SUBJECT, EMAIL_HTML, CODE_PARAMETER, USERNAME_PARAMETER } = process.env;
  // codeParameter is the placeholder Cognito swaps for the real code after this returns, so it
  // goes in as it is: encoding it would stop Cognito finding it.
  const query = `${CODE_PARAMETER}=${event.request.codeParameter}&${USERNAME_PARAMETER}=${encodeURIComponent(event.userName)}`;
  const link = `${CONFIRM_URL}${CONFIRM_URL.includes('?') ? '&' : '?'}${query}`;

  event.response.emailSubject = EMAIL_SUBJECT;
  event.response.emailMessage = EMAIL_HTML.replaceAll('{{link}}', escapeHtml(link));
  return event;
};
