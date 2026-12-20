import { App, AssetStaging, RemovalPolicy, SecretValue, Stack } from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as fs from 'node:fs';
import * as path from 'node:path';

import { describe, expect, it } from 'vitest';

import { CognitoAuth, type CognitoAuthProps } from '../src';

// Placeholders throughout: no real account, domain or pool appears in this repository.
const ENV = { account: '111111111111', region: 'us-east-1' };

const synth = (props?: CognitoAuthProps) => {
  const stack = new Stack(new App(), 'auth', { env: ENV });
  const auth = new CognitoAuth(stack, 'Auth', props);
  return { stack, auth, template: Template.fromStack(stack) };
};

const LINK = { confirmUrl: 'https://app.example.com/confirm', subject: 'Confirm your account' };

const only = (template: Template, type: string): { id: string; resource: Record<string, any> } => {
  const found = Object.entries(template.findResources(type));
  expect(found, type).toHaveLength(1);
  return { id: found[0][0], resource: found[0][1] };
};

describe('the pool, by default', () => {
  it('signs users in by email with a password policy, self sign-up and email recovery', () => {
    const { template } = synth();
    template.hasResourceProperties('AWS::Cognito::UserPool', {
      UsernameAttributes: ['email'],
      AutoVerifiedAttributes: ['email'],
      AdminCreateUserConfig: { AllowAdminCreateUserOnly: false },
      AccountRecoverySetting: { RecoveryMechanisms: [{ Name: 'verified_email', Priority: 1 }] },
      Schema: [{ Name: 'email', Required: true, Mutable: true }],
      Policies: {
        PasswordPolicy: {
          MinimumLength: 8, RequireLowercase: true, RequireUppercase: true, RequireNumbers: true, RequireSymbols: true,
        },
      },
    });
  });

  it('is retained, with its app client, and protected against deletion', () => {
    const { template } = synth();
    for (const type of ['AWS::Cognito::UserPool', 'AWS::Cognito::UserPoolClient']) {
      template.hasResource(type, { DeletionPolicy: 'Retain', UpdateReplacePolicy: 'Retain' });
    }
    template.hasResourceProperties('AWS::Cognito::UserPool', { DeletionProtection: 'ACTIVE' });
  });

  it('creates a pool and a client and nothing else', () => {
    const { template } = synth();
    const types = Object.values(template.toJSON().Resources as Record<string, { Type: string }>).map((r) => r.Type);
    expect(types.sort()).toEqual(['AWS::Cognito::UserPool', 'AWS::Cognito::UserPoolClient']);
  });
});

describe('removalPolicy', () => {
  it('DESTROY, asked for explicitly, makes both deletable and lifts deletion protection', () => {
    const { template } = synth({ removalPolicy: RemovalPolicy.DESTROY });
    for (const type of ['AWS::Cognito::UserPool', 'AWS::Cognito::UserPoolClient']) {
      template.hasResource(type, { DeletionPolicy: 'Delete', UpdateReplacePolicy: 'Delete' });
    }
    template.hasResourceProperties('AWS::Cognito::UserPool', { DeletionProtection: 'INACTIVE' });
  });

  it('RETAIN_ON_UPDATE_OR_DELETE and SNAPSHOT-free policies still count as retained', () => {
    const { template } = synth({ removalPolicy: RemovalPolicy.RETAIN_ON_UPDATE_OR_DELETE });
    template.hasResource('AWS::Cognito::UserPool', { DeletionPolicy: 'RetainExceptOnCreate', UpdateReplacePolicy: 'Retain' });
    template.hasResourceProperties('AWS::Cognito::UserPool', { DeletionProtection: 'ACTIVE' });
  });
});

describe('the app client', () => {
  it('is public, SRP-only, with OAuth off and user-existence errors hidden', () => {
    const { template } = synth();
    const { resource } = only(template, 'AWS::Cognito::UserPoolClient');
    expect(resource.Properties).toMatchObject({
      ExplicitAuthFlows: ['ALLOW_USER_SRP_AUTH', 'ALLOW_REFRESH_TOKEN_AUTH'],
      AllowedOAuthFlowsUserPoolClient: false,
      PreventUserExistenceErrors: 'ENABLED',
      SupportedIdentityProviders: ['COGNITO'],
    });
    for (const absent of ['GenerateSecret', 'AllowedOAuthFlows', 'AllowedOAuthScopes', 'CallbackURLs']) {
      expect(resource.Properties, absent).not.toHaveProperty(absent);
    }
  });

  it('takes other auth flows only when asked', () => {
    const { template } = synth({ authFlows: { userSrp: true, userPassword: true } });
    template.hasResourceProperties('AWS::Cognito::UserPoolClient', {
      ExplicitAuthFlows: ['ALLOW_USER_PASSWORD_AUTH', 'ALLOW_USER_SRP_AUTH', 'ALLOW_REFRESH_TOKEN_AUTH'],
    });
  });
});

describe('email', () => {
  it('sends through the caller\'s SES identity and creates no SES, DNS or IAM resource of its own', () => {
    const { template } = synth({
      email: { fromEmail: 'noreply@example.com', fromName: 'Example', replyTo: 'help@example.com', sesVerifiedDomain: 'example.com' },
    });
    template.hasResourceProperties('AWS::Cognito::UserPool', {
      EmailConfiguration: {
        EmailSendingAccount: 'DEVELOPER',
        From: 'Example <noreply@example.com>',
        ReplyToEmailAddress: 'help@example.com',
        SourceArn: { 'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, ':ses:us-east-1:111111111111:identity/example.com']] },
      },
    });
    const types = Object.values(template.toJSON().Resources as Record<string, { Type: string }>).map((r) => r.Type);
    expect(types.filter((t) => /^AWS::(SES|Route53|IAM|CertificateManager)::/.test(t))).toEqual([]);
  });

  it('can name an identity in another Region and a configuration set', () => {
    const { template } = synth({
      email: { fromEmail: 'noreply@example.com', sesRegion: 'eu-west-1', configurationSetName: 'transactional' },
    });
    template.hasResourceProperties('AWS::Cognito::UserPool', {
      EmailConfiguration: {
        ConfigurationSet: 'transactional',
        SourceArn: { 'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, ':ses:eu-west-1:111111111111:identity/noreply@example.com']] },
      },
    });
  });

  it('left out, leaves Cognito\'s built-in sender in place', () => {
    const { template } = synth();
    expect(only(template, 'AWS::Cognito::UserPool').resource.Properties).not.toHaveProperty('EmailConfiguration');
  });
});

describe('the confirmation-link email', () => {
  it('adds a CustomMessage trigger on a current runtime, configured by environment', () => {
    const { template } = synth({ confirmationLinkEmail: { ...LINK, html: '<a href="{{link}}">Go</a>' } });
    const fn = only(template, 'AWS::Lambda::Function');
    expect(fn.resource.Properties).toMatchObject({
      Runtime: 'nodejs24.x',
      Handler: 'index.handler',
      MemorySize: 128,
      Timeout: 10,
      Environment: {
        Variables: {
          CONFIRM_URL: 'https://app.example.com/confirm',
          EMAIL_SUBJECT: 'Confirm your account',
          EMAIL_HTML: '<a href="{{link}}">Go</a>',
          CODE_PARAMETER: 'confirmation_code',
          USERNAME_PARAMETER: 'user_name',
        },
      },
    });
    template.hasResourceProperties('AWS::Cognito::UserPool', {
      LambdaConfig: { CustomMessage: { 'Fn::GetAtt': [fn.id, 'Arn'] } },
    });
  });

  it('gives the trigger a role that can write logs and nothing more', () => {
    const { template } = synth({ confirmationLinkEmail: LINK });
    const { resource } = only(template, 'AWS::IAM::Role');
    expect(resource.Properties.ManagedPolicyArns).toEqual([
      { 'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, ':iam::aws:policy/service-role/AWSLambdaBasicExecutionRole']] },
    ]);
    expect(resource.Properties).not.toHaveProperty('Policies');
    template.resourceCountIs('AWS::IAM::Policy', 0);
    template.resourceCountIs('AWS::IAM::ManagedPolicy', 0);
    expect(JSON.stringify(template.toJSON())).not.toContain('cognito-idp:');
  });

  it('lets only Cognito, and only this pool, invoke it', () => {
    const { template } = synth({ confirmationLinkEmail: LINK });
    const pool = only(template, 'AWS::Cognito::UserPool');
    const permission = only(template, 'AWS::Lambda::Permission');
    expect(permission.resource.Properties).toMatchObject({
      Action: 'lambda:InvokeFunction',
      Principal: 'cognito-idp.amazonaws.com',
      SourceArn: { 'Fn::GetAtt': [pool.id, 'Arn'] },
    });
  });

  it('takes a runtime, parameter names and physical names when given', () => {
    const { template } = synth({
      confirmationLinkEmail: {
        ...LINK, runtime: lambda.Runtime.NODEJS_22_X, codeParameterName: 'code', usernameParameterName: 'user',
        functionName: 'confirm-email', roleName: 'confirm-email-role',
      },
    });
    template.hasResourceProperties('AWS::Lambda::Function', {
      Runtime: 'nodejs22.x',
      FunctionName: 'confirm-email',
      Environment: { Variables: Match.objectLike({ CODE_PARAMETER: 'code', USERNAME_PARAMETER: 'user' }) },
    });
    template.hasResourceProperties('AWS::IAM::Role', { RoleName: 'confirm-email-role' });
  });

  it('refuses a body that could not confirm anyone, or that Lambda could not hold', () => {
    expect(() => synth({ confirmationLinkEmail: { ...LINK, html: '<p>Welcome!</p>' } })).toThrow(/must contain \{\{link\}\}/);
    expect(() => synth({ confirmationLinkEmail: { ...LINK, html: `{{link}}${'x'.repeat(4000)}` } })).toThrow(/Lambda environment holds 4 KB/);
  });

  it('is absent unless asked for', () => {
    const { template, auth } = synth();
    template.resourceCountIs('AWS::Lambda::Function', 0);
    expect(auth.confirmationEmailFunction).toBeUndefined();
  });
});

describe('code emails', () => {
  const EMAIL = { fromEmail: 'noreply@example.com', sesVerifiedDomain: 'example.com' };
  const SIGN_UP = { subject: 'Confirm your account', html: '<p>Your code: <b>{{code}}</b></p>' };
  const RESET = { subject: 'Reset your password', html: '<p>Reset code: {{code}}</p>' };
  /** The templates.json the trigger's code asset was staged from. */
  const templatesOf = (auth: CognitoAuth): Record<string, { subject: string; html: string }> => {
    const staging = auth.codeEmailFunction!.node.findAll().find((c): c is AssetStaging => c instanceof AssetStaging)!;
    return JSON.parse(fs.readFileSync(path.join(staging.sourcePath, 'templates.json'), 'utf8'));
  };

  it('adds one CustomMessage trigger on a current runtime, with a role that writes logs and nothing more', () => {
    const { template, auth } = synth({ email: EMAIL, codeEmails: { signUp: SIGN_UP, forgotPassword: RESET } });
    const fn = only(template, 'AWS::Lambda::Function');
    expect(fn.resource.Properties).toMatchObject({ Runtime: 'nodejs24.x', Handler: 'index.handler', MemorySize: 128, Timeout: 10 });
    expect(fn.resource.Properties).not.toHaveProperty('Environment');
    template.hasResourceProperties('AWS::Cognito::UserPool', { LambdaConfig: { CustomMessage: { 'Fn::GetAtt': [fn.id, 'Arn'] } } });
    const { resource } = only(template, 'AWS::IAM::Role');
    expect(resource.Properties.ManagedPolicyArns).toEqual([
      { 'Fn::Join': ['', ['arn:', { Ref: 'AWS::Partition' }, ':iam::aws:policy/service-role/AWSLambdaBasicExecutionRole']] },
    ]);
    template.resourceCountIs('AWS::IAM::Policy', 0);
    expect(auth.codeEmailFunction).toBeDefined();
    expect(auth.confirmationEmailFunction).toBeUndefined();
  });

  it('bundles the templates by trigger source, the resend email defaulting to the sign-up one', () => {
    const { auth } = synth({ email: EMAIL, codeEmails: { signUp: SIGN_UP, forgotPassword: RESET } });
    expect(templatesOf(auth)).toEqual({
      CustomMessage_SignUp: SIGN_UP,
      CustomMessage_ResendCode: SIGN_UP,
      CustomMessage_ForgotPassword: RESET,
    });
    const own = { subject: 'A new code', html: '{{code}}' };
    expect(templatesOf(synth({ email: EMAIL, codeEmails: { signUp: SIGN_UP, resendCode: own } }).auth)).toEqual({
      CustomMessage_SignUp: SIGN_UP,
      CustomMessage_ResendCode: own,
    });
  });

  it('gives the same asset for the same templates, and another for others', () => {
    const asset = (emails: CognitoAuthProps['codeEmails']) => only(synth({ email: EMAIL, codeEmails: emails }).template, 'AWS::Lambda::Function').resource.Properties.Code.S3Key;
    expect(asset({ signUp: SIGN_UP })).toBe(asset({ signUp: SIGN_UP }));
    expect(asset({ signUp: SIGN_UP })).not.toBe(asset({ signUp: { ...SIGN_UP, subject: 'Other' } }));
  });

  it('refuses an email with no code, a code in the subject, no subject, an empty set, a body Cognito would drop, both triggers, or no SES', () => {
    expect(() => synth({ email: EMAIL, codeEmails: { signUp: { subject: 'Hi', html: '<p>Welcome</p>' } } })).toThrow(/must contain \{\{code\}\}/);
    expect(() => synth({ email: EMAIL, codeEmails: { forgotPassword: { subject: 'Code {{code}}', html: '{{code}}' } } })).toThrow(/not the subject/);
    expect(() => synth({ email: EMAIL, codeEmails: { signUp: { subject: ' ', html: '{{code}}' } } })).toThrow(/needs a subject/);
    expect(() => synth({ email: EMAIL, codeEmails: {} })).toThrow(/names no email/);
    expect(() => synth({ email: EMAIL, codeEmails: { signUp: { subject: 'Hi', html: `{{code}}${'x'.repeat(20_000)}` } } })).toThrow(/20000 characters/);
    expect(() => synth({ email: EMAIL, confirmationLinkEmail: LINK, codeEmails: { signUp: SIGN_UP } })).toThrow(/choose one/);
    expect(() => synth({ codeEmails: { signUp: SIGN_UP } })).toThrow(/needs email/);
  });
});

describe('taking over resources a stack already deployed', () => {
  const ids = {
    userPool: 'legacypool11DD6EA1',
    userPoolClient: 'legacyclientD23717C1',
    confirmationEmailFunction: 'legacyfunction1E78502B',
    confirmationEmailRole: 'legacyrole5B449F26',
    confirmationEmailPermission: 'legacypoolCustomMessageCognito1DDF6A08',
  };

  it('keeps the logical IDs it is given, so CloudFormation updates in place instead of replacing', () => {
    const { template } = synth({ confirmationLinkEmail: LINK, logicalIds: ids });
    expect(only(template, 'AWS::Cognito::UserPool').id).toBe(ids.userPool);
    expect(only(template, 'AWS::Cognito::UserPoolClient').id).toBe(ids.userPoolClient);
    expect(only(template, 'AWS::Lambda::Function').id).toBe(ids.confirmationEmailFunction);
    expect(only(template, 'AWS::IAM::Role').id).toBe(ids.confirmationEmailRole);
    expect(only(template, 'AWS::Lambda::Permission').id).toBe(ids.confirmationEmailPermission);
    // References follow the pinned ids.
    template.hasResourceProperties('AWS::Cognito::UserPoolClient', { UserPoolId: { Ref: ids.userPool } });
    template.hasResourceProperties('AWS::Lambda::Function', { Role: { 'Fn::GetAtt': [ids.confirmationEmailRole, 'Arn'] } });
  });

  it('pins only what it is given', () => {
    const { template } = synth({ logicalIds: { userPool: ids.userPool } });
    expect(only(template, 'AWS::Cognito::UserPool').id).toBe(ids.userPool);
    expect(only(template, 'AWS::Cognito::UserPoolClient').id).toMatch(/^AuthClient/);
  });

  it('an override set to undefined removes the kit\'s default, leaving the live property untouched', () => {
    const { template } = synth({
      userPool: { deletionProtection: undefined },
      client: { preventUserExistenceErrors: undefined },
    });
    expect(only(template, 'AWS::Cognito::UserPool').resource.Properties).not.toHaveProperty('DeletionProtection');
    expect(only(template, 'AWS::Cognito::UserPoolClient').resource.Properties).not.toHaveProperty('PreventUserExistenceErrors');
  });

  it('passes any other pool or client setting through', () => {
    const { template } = synth({
      userPool: { mfa: cognito.Mfa.OPTIONAL, mfaSecondFactor: { otp: true, sms: false } },
      client: { enableTokenRevocation: true },
    });
    template.hasResourceProperties('AWS::Cognito::UserPool', { MfaConfiguration: 'OPTIONAL', EnabledMfas: ['SOFTWARE_TOKEN_MFA'] });
    template.hasResourceProperties('AWS::Cognito::UserPoolClient', { EnableTokenRevocation: true });
  });
});

describe('the config output', () => {
  it('publishes the ids, issuer, JWKS address and password policy as one JSON value', () => {
    const { template, stack } = synth({ passwordPolicy: { minLength: 12, requireSymbols: false } });
    const pool = only(template, 'AWS::Cognito::UserPool').id;
    const client = only(template, 'AWS::Cognito::UserPoolClient').id;
    const outputs = Object.values(template.toJSON().Outputs as Record<string, { Value: unknown }>);
    expect(outputs).toHaveLength(1);

    // What CloudFormation would hand back once the Refs are real ids.
    const resolved = JSON.parse(
      (stack.resolve(outputs[0].Value) as { 'Fn::Join': [string, unknown[]] })['Fn::Join'][1]
        .map((part) => (typeof part === 'string' ? part : (part as { Ref: string }).Ref === pool ? 'us-east-1_EXAMPLE' : 'exampleclientid'))
        .join(''),
    );
    expect(resolved).toEqual({
      region: 'us-east-1',
      userPoolId: 'us-east-1_EXAMPLE',
      userPoolClientId: 'exampleclientid',
      issuer: 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE',
      jwksUri: 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json',
      passwordPolicy: { minLength: 12, requireLowercase: true, requireUppercase: true, requireDigits: true, requireSymbols: false },
    });
    expect(client).toBeTruthy();
  });

  it('can be turned off, and the same values are on the construct for other stacks', () => {
    const { template, auth, stack } = synth({ configOutput: false });
    expect(template.toJSON().Outputs).toBeUndefined();
    expect(stack.resolve(auth.config.userPoolId)).toEqual({ Ref: only(template, 'AWS::Cognito::UserPool').id });
    expect(auth.config.region).toBe('us-east-1');
  });
});

describe('what never appears in the template', () => {
  it('no secret, no parameter, and nothing but ids and public addresses in the outputs', () => {
    const { template } = synth({
      email: { fromEmail: 'noreply@example.com', sesVerifiedDomain: 'example.com' },
      confirmationLinkEmail: LINK,
    });
    const json = template.toJSON();
    const text = JSON.stringify(json);
    expect(Object.keys(json.Parameters ?? {}).filter((p) => p !== 'BootstrapVersion')).toEqual([]);
    expect(text).not.toMatch(/AWS::SecretsManager|GenerateSecret|ClientSecret|NoEcho|"Password"|AKIA[0-9A-Z]{16}/);
    for (const resource of Object.values(json.Resources as Record<string, { Type: string }>)) {
      expect(resource.Type).toMatch(/^AWS::(Cognito::UserPool|Cognito::UserPoolClient|Lambda::Function|Lambda::Permission|IAM::Role)$/);
    }
  });
});

describe('hostedSignIn: Google through the pool\'s Cognito domain', () => {
  const HOSTED = {
    domainPrefix: 'example-app-111111111111',
    callbackUrls: ['https://app.example.com/auth/callback/', 'http://localhost:4174/auth/callback/'],
    logoutUrls: ['https://app.example.com/'],
    google: {
      clientId: '000000000000-example.apps.googleusercontent.com',
      clientSecret: SecretValue.secretsManager('example/google-oauth', { jsonField: 'client_secret' }),
    },
  };
  const ids = (template: Template) => Object.keys(template.toJSON().Resources as object).sort();

  it('leaves a pool without it exactly as before: same resources, same logical IDs, OAuth off', () => {
    const before = synth({ confirmationLinkEmail: LINK }).template;
    expect(before.toJSON()).toEqual(synth({ confirmationLinkEmail: LINK, hostedSignIn: undefined }).template.toJSON());
    expectNoOAuth(before);
  });

  it('keeps the pool and client logical IDs, so adding it updates them in place', () => {
    const before = synth().template;
    const after = synth({ hostedSignIn: HOSTED }).template;
    const pool = only(before, 'AWS::Cognito::UserPool').id;
    const client = only(before, 'AWS::Cognito::UserPoolClient').id;
    expect(only(after, 'AWS::Cognito::UserPool').id).toBe(pool);
    expect(only(after, 'AWS::Cognito::UserPoolClient').id).toBe(client);
    // The client keeps its pool and stays without a secret: the two properties whose change replaces it.
    expect(only(after, 'AWS::Cognito::UserPoolClient').resource.Properties).toMatchObject({ UserPoolId: { Ref: pool } });
    expect(only(after, 'AWS::Cognito::UserPoolClient').resource.Properties).not.toHaveProperty('GenerateSecret');
    expect(ids(after)).toEqual(expect.arrayContaining(ids(before)));
  });

  it('gives the client the code grant only, the asked scopes and URLs, and Google as its only hosted provider', () => {
    const { template } = synth({ hostedSignIn: HOSTED });
    const { resource } = only(template, 'AWS::Cognito::UserPoolClient');
    expect(resource.Properties).toMatchObject({
      AllowedOAuthFlowsUserPoolClient: true,
      AllowedOAuthFlows: ['code'],
      AllowedOAuthScopes: ['openid', 'email'],
      CallbackURLs: HOSTED.callbackUrls,
      LogoutURLs: HOSTED.logoutUrls,
      SupportedIdentityProviders: ['Google'],
      ExplicitAuthFlows: ['ALLOW_USER_SRP_AUTH', 'ALLOW_REFRESH_TOKEN_AUTH'],
      PreventUserExistenceErrors: 'ENABLED',
    });
    expect(resource.DependsOn).toEqual(expect.arrayContaining([only(template, 'AWS::Cognito::UserPoolIdentityProvider').id]));
  });

  it('registers Google with its secret as a Secrets Manager reference, openid email, and only email and email_verified mapped', () => {
    const { template } = synth({ hostedSignIn: HOSTED });
    template.hasResourceProperties('AWS::Cognito::UserPoolIdentityProvider', {
      ProviderName: 'Google',
      ProviderType: 'Google',
      ProviderDetails: {
        client_id: HOSTED.google.clientId,
        client_secret: '{{resolve:secretsmanager:example/google-oauth:SecretString:client_secret::}}',
        authorize_scopes: 'openid email',
      },
      AttributeMapping: { email: 'email', email_verified: 'email_verified' },
    });
  });

  it('synthesizes in an app with @aws-cdk/core:checkSecretUsage on', () => {
    const stack = new Stack(new App({ context: { '@aws-cdk/core:checkSecretUsage': true } }), 'auth', { env: ENV });
    new CognitoAuth(stack, 'Auth', { hostedSignIn: HOSTED });
    expect(() => Template.fromStack(stack)).not.toThrow();
  });

  it('refuses a literal secret, which would be written into the template', () => {
    expect(() => synth({ hostedSignIn: { ...HOSTED, google: { ...HOSTED.google, clientSecret: SecretValue.unsafePlainText('not-a-secret') } } })).toThrow(/deploy-time reference/);
  });

  it('adds the prefix domain on the classic hosted UI, retained with the pool', () => {
    const { template } = synth({ hostedSignIn: HOSTED });
    template.hasResourceProperties('AWS::Cognito::UserPoolDomain', { Domain: HOSTED.domainPrefix, ManagedLoginVersion: 1 });
    for (const type of ['AWS::Cognito::UserPoolDomain', 'AWS::Cognito::UserPoolIdentityProvider']) {
      template.hasResource(type, { DeletionPolicy: 'Retain', UpdateReplacePolicy: 'Retain' });
    }
  });

  it.each([['http://app.example.com/cb'], ['https://app.example.com/cb#x'], ['not a url']])('refuses the redirect URL %s', (url) => {
    expect(() => synth({ hostedSignIn: { ...HOSTED, callbackUrls: [url] } })).toThrow(/is not an https URL/);
  });

  it('adds a PreSignUp trigger that may list this pool\'s users and nothing else', () => {
    const { template } = synth({ hostedSignIn: HOSTED });
    const fn = only(template, 'AWS::Lambda::Function');
    const pool = only(template, 'AWS::Cognito::UserPool');
    expect(pool.resource.Properties.LambdaConfig).toEqual({ PreSignUp: { 'Fn::GetAtt': [fn.id, 'Arn'] } });
    template.hasResourceProperties('AWS::IAM::Policy', {
      PolicyDocument: { Statement: [{ Action: 'cognito-idp:ListUsers', Effect: 'Allow', Resource: { 'Fn::GetAtt': [pool.id, 'Arn'] } }] },
    });
    template.resourceCountIs('AWS::IAM::Policy', 1);
    expect(fn.resource.Properties).toMatchObject({ Runtime: 'nodejs24.x', Timeout: 5 });
  });

  it('runs beside the confirmation-link trigger, each on its own operation', () => {
    const { template } = synth({ hostedSignIn: HOSTED, confirmationLinkEmail: LINK });
    expect(Object.keys(only(template, 'AWS::Cognito::UserPool').resource.Properties.LambdaConfig).sort()).toEqual(['CustomMessage', 'PreSignUp']);
  });

  it('keeps the branded code emails: CustomMessage and PreSignUp side by side, the code emails\' logical IDs unchanged', () => {
    const email = { fromEmail: 'noreply@example.com', sesVerifiedDomain: 'example.com' };
    const codeEmails = { signUp: { subject: 'Your code', html: '<p>{{code}}</p>' } };
    const without = synth({ email, codeEmails }).template;
    const { template } = synth({ email, codeEmails, hostedSignIn: HOSTED });
    expect(Object.keys(only(template, 'AWS::Cognito::UserPool').resource.Properties.LambdaConfig).sort()).toEqual(['CustomMessage', 'PreSignUp']);
    expect(ids(template)).toEqual(expect.arrayContaining(ids(without)));
  });

  it('duplicateEmail linkWithPassword: a permit table, a link API behind a JWT authorizer for this client, and only the permissions each part needs', () => {
    const before = synth({ hostedSignIn: HOSTED }).template;
    const { template, auth, stack } = synth({ hostedSignIn: { ...HOSTED, duplicateEmail: 'linkWithPassword' } });
    expect(ids(template)).toEqual(expect.arrayContaining(ids(before)));
    const table = only(template, 'AWS::DynamoDB::Table');
    expect(table.resource.Properties).toMatchObject({ BillingMode: 'PAY_PER_REQUEST', TimeToLiveSpecification: { AttributeName: 'expiresAt', Enabled: true } });
    template.hasResourceProperties('AWS::ApiGatewayV2::Authorizer', {
      AuthorizerType: 'JWT',
      JwtConfiguration: { Audience: [{ Ref: only(template, 'AWS::Cognito::UserPoolClient').id }] },
    });
    template.hasResourceProperties('AWS::ApiGatewayV2::Route', { RouteKey: 'POST /link-intent', AuthorizationType: 'JWT' });
    template.hasResourceProperties('AWS::ApiGatewayV2::Api', {
      CorsConfiguration: { AllowOrigins: ['https://app.example.com', 'http://localhost:4174'], AllowMethods: ['POST'], AllowHeaders: ['authorization'] },
    });
    const actions = JSON.stringify(template.findResources('AWS::IAM::Policy'));
    for (const action of ['cognito-idp:ListUsers', 'cognito-idp:AdminLinkProviderForUser', 'dynamodb:DeleteItem', 'dynamodb:PutItem', 'cognito-idp:AdminGetUser']) expect(actions).toContain(action);
    for (const broad of ['dynamodb:*', 'cognito-idp:*', '"Resource":"*"']) expect(actions).not.toContain(broad);
    expect(stack.resolve(auth.config.oauth)).toMatchObject({ linkIntentUrl: expect.anything() });
    template.hasResourceProperties('AWS::Lambda::Function', { Environment: { Variables: { LINK_INTENTS_TABLE: { Ref: table.id } } } });
  });

  it('a custom domain instead of a prefix: the domain on that name with its certificate, and the config naming it', () => {
    const certificate = acm.Certificate.fromCertificateArn(new Stack(), 'c', 'arn:aws:acm:us-east-1:111111111111:certificate/example');
    const { template, auth, stack } = synth({ hostedSignIn: { ...HOSTED, domainPrefix: undefined, customDomain: { domainName: 'auth.example.com', certificate } } });
    template.hasResourceProperties('AWS::Cognito::UserPoolDomain', { Domain: 'auth.example.com', CustomDomainConfig: { CertificateArn: 'arn:aws:acm:us-east-1:111111111111:certificate/example' } });
    expect(stack.resolve(auth.config.oauth).domain).toBe('https://auth.example.com');
    expect(() => synth({ hostedSignIn: { ...HOSTED, customDomain: { domainName: 'auth.example.com', certificate } } })).toThrow(/exactly one/);
    expect(() => synth({ hostedSignIn: { ...HOSTED, domainPrefix: undefined } })).toThrow(/exactly one/);
  });

  it('duplicateEmail allow adds no trigger', () => {
    const { template, auth } = synth({ hostedSignIn: { ...HOSTED, duplicateEmail: 'allow' } });
    template.resourceCountIs('AWS::Lambda::Function', 0);
    expect(auth.signUpCheckFunction).toBeUndefined();
  });

  it('publishes the domain and providers in the config output', () => {
    const { auth, stack } = synth({ hostedSignIn: HOSTED });
    expect(stack.resolve(auth.config.oauth)).toEqual({ domain: 'https://example-app-111111111111.auth.us-east-1.amazoncognito.com', providers: ['Google'] });
    expect(synth().auth.config.oauth).toBeUndefined();
  });

  it('puts no secret value in the template', () => {
    const { template } = synth({ hostedSignIn: HOSTED });
    expect(JSON.stringify(template.toJSON())).not.toMatch(/not-a-secret|client_secret"\s*:\s*"[^{]/);
  });
});

function expectNoOAuth(template: Template) {
  template.resourceCountIs('AWS::Cognito::UserPoolDomain', 0);
  template.resourceCountIs('AWS::Cognito::UserPoolIdentityProvider', 0);
  expect(only(template, 'AWS::Cognito::UserPoolClient').resource.Properties).toMatchObject({ AllowedOAuthFlowsUserPoolClient: false });
}
