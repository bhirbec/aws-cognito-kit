import { App, RemovalPolicy, Stack } from 'aws-cdk-lib';
import { Template } from 'aws-cdk-lib/assertions';
import { expect, it } from 'vitest';

import { CognitoAuth } from '../src';

// The README's two examples, so they cannot rot.
it('the README examples synthesize', () => {
  const app = new App();

  const stack = new Stack(app, 'auth', { env: { account: '111111111111', region: 'us-east-1' } });
  const auth = new CognitoAuth(stack, 'Auth', {
    email: { fromEmail: 'noreply@example.com', fromName: 'Example', sesVerifiedDomain: 'example.com' },
    confirmationLinkEmail: {
      confirmUrl: 'https://app.example.com/confirm',
      subject: 'Confirm your Example account',
    },
  });
  const preview = new Stack(app, 'auth-preview', { env: { account: '111111111111', region: 'us-east-1' } });
  new CognitoAuth(preview, 'Auth', { removalPolicy: RemovalPolicy.DESTROY });

  expect(stack.resolve(auth.userPool.userPoolId)).toHaveProperty('Ref');
  Template.fromStack(stack).hasResource('AWS::Cognito::UserPool', { DeletionPolicy: 'Retain' });
  Template.fromStack(preview).hasResource('AWS::Cognito::UserPool', { DeletionPolicy: 'Delete' });
});
