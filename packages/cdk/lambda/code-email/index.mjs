/* Cognito CustomMessage trigger: the app's own subject and HTML for the emails that carry a code
   (sign-up, a new sign-up code, a forgotten password). The templates sit beside this file in
   templates.json, written by the construct at synth time, so no app's branding is in the kit. */

import { readFileSync } from 'node:fs';

const templates = JSON.parse(readFileSync(new URL('./templates.json', import.meta.url), 'utf8'));

export const handler = async (event) => {
  const template = templates[event.triggerSource];
  if (!template) return event;
  event.response.emailSubject = template.subject;
  // codeParameter is the placeholder Cognito swaps for the real code after this returns.
  event.response.emailMessage = template.html.replaceAll('{{code}}', event.request.codeParameter);
  return event;
};
