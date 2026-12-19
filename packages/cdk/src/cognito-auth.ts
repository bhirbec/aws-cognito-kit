import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { CfnOutput, CfnResource, Duration, RemovalPolicy, type SecretValue, Stack } from 'aws-cdk-lib';
import * as apigw from 'aws-cdk-lib/aws-apigatewayv2';
import { HttpJwtAuthorizer } from 'aws-cdk-lib/aws-apigatewayv2-authorizers';
import { HttpLambdaIntegration } from 'aws-cdk-lib/aws-apigatewayv2-integrations';
import type * as acm from 'aws-cdk-lib/aws-certificatemanager';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import { Construct } from 'constructs';

/** An SES sender that already exists. The kit creates no identity, no DNS record and requests no production access: those stay the caller's. */
export interface SesEmail {
  /** A verified address, or an address at `sesVerifiedDomain`. */
  readonly fromEmail: string;
  readonly fromName?: string;
  readonly replyTo?: string;
  /** The verified SES domain identity to send from. Left out, `fromEmail` must itself be a verified identity. */
  readonly sesVerifiedDomain?: string;
  /** The Region of the SES identity. Defaults to the stack's. */
  readonly sesRegion?: string;
  readonly configurationSetName?: string;
}

/** A sign-up email that links to the app's confirmation page, sent by a CustomMessage trigger the kit owns. */
export interface ConfirmationLinkEmail {
  /** The page that confirms an account. It receives `?confirmation_code=…&user_name=…`. */
  readonly confirmUrl: string;
  readonly subject: string;
  /** The HTML body; `{{link}}` becomes the confirmation URL. Default: two unbranded sentences. */
  readonly html?: string;
  /** Default `confirmation_code`. */
  readonly codeParameterName?: string;
  /** Default `user_name`. */
  readonly usernameParameterName?: string;
  /** Default Node.js 24. */
  readonly runtime?: lambda.Runtime;
  /** Physical names, for a function and role that already exist under them. Default: generated. */
  readonly functionName?: string;
  readonly roleName?: string;
}

/** Google as an identity provider of the pool. */
export interface GoogleSignIn {
  /** The OAuth client id of a Google Cloud "Web application" client. Public: it travels in every authorize URL. */
  readonly clientId: string;
  /** Its client secret, as a reference resolved at deploy time, such as `SecretValue.secretsManager(...)`. Never a literal. */
  readonly clientSecret: SecretValue;
  /** What Cognito asks Google for. Default `openid email`: enough for the email and whether Google verified it. */
  readonly scopes?: string[];
}

/**
 * Sign-in through identity providers the pool federates (Google), by the OAuth 2.0 authorization
 * code grant with PKCE on the pool's Cognito domain. The browser side is
 * `createCognitoAuthClient({ oauth })` in aws-cognito-kit. docs/federated-sign-in.md.
 */
export interface HostedSignIn {
  /** The domain `<prefix>.auth.<region>.amazoncognito.com`. Its `/oauth2/idpresponse` is the redirect URI each provider must allow. Give this or `customDomain`. */
  readonly domainPrefix?: string;
  /**
   * The app's own domain for the pool, such as `auth.example.com`, with an ACM certificate for it in
   * us-east-1. Its DNS record is the caller's: an alias to `domain.cloudFrontEndpoint`, and the
   * parent domain must already resolve (Cognito checks it). Give this or `domainPrefix`.
   */
  readonly customDomain?: { readonly domainName: string; readonly certificate: acm.ICertificate };
  /** Every page Cognito may send a browser back to with a code: exact https URLs (http only for localhost). */
  readonly callbackUrls: string[];
  /** Every page Cognito's `/logout` may send a browser back to. Default none. */
  readonly logoutUrls?: string[];
  /** The scopes the app client may ask Cognito for. Default `openid email`. */
  readonly scopes?: cognito.OAuthScope[];
  readonly google: GoogleSignIn;
  /**
   * What happens when a first federated sign-in, or a password sign-up, would give an email a
   * second account. `refuse` (the default) adds a PreSignUp trigger that refuses it, and refuses a
   * provider's account whose email the provider has not verified. `linkWithPassword` does the same,
   * except that a password account may take the provider identity once its owner has proven both:
   * signed in with the password, then through the provider with the same verified email
   * (docs/federated-sign-in.md, "Linking"). `allow` adds no trigger, and Cognito keeps one user per
   * provider identity.
   */
  readonly duplicateEmail?: 'refuse' | 'linkWithPassword' | 'allow';
  /** Physical names for the PreSignUp trigger's function and role. Default: generated. */
  readonly signUpCheckFunctionName?: string;
  readonly signUpCheckRoleName?: string;
}

/** One email: its subject, and an HTML body in which `{{code}}` stands for the code. */
export interface CodeEmailTemplate {
  readonly subject: string;
  readonly html: string;
}

/**
 * The app's own wording and look for the emails that carry a code, sent by a CustomMessage trigger
 * the kit owns. A message left out stays as Cognito writes it.
 */
export interface CodeEmails {
  /** The first sign-up code. */
  readonly signUp?: CodeEmailTemplate;
  /** A new sign-up code, asked for with "Send a new code". Default: `signUp`. */
  readonly resendCode?: CodeEmailTemplate;
  /** The code that resets a forgotten password. */
  readonly forgotPassword?: CodeEmailTemplate;
  /** Default Node.js 24. */
  readonly runtime?: lambda.Runtime;
  /** Physical names, for a function and role that already exist under them. Default: generated. */
  readonly functionName?: string;
  readonly roleName?: string;
}

/**
 * CloudFormation logical IDs to keep, when this construct takes over resources a stack already
 * deployed. A logical ID that changes makes CloudFormation create a new resource and delete the
 * old one, which for a user pool means every user. docs/adopting-an-existing-pool.md.
 */
export interface CognitoAuthLogicalIds {
  readonly userPool?: string;
  readonly userPoolClient?: string;
  readonly confirmationEmailFunction?: string;
  readonly confirmationEmailRole?: string;
  readonly confirmationEmailPermission?: string;
}

export interface CognitoAuthProps {
  /** Send through the caller's SES. Left out, Cognito's built-in sender is used, which is capped at a few dozen emails a day. */
  readonly email?: SesEmail;
  /** What `cdk destroy`, or removing the construct, does to the pool and its app client. Default RETAIN: they, and every user, survive. Pass DESTROY for disposable environments only. */
  readonly removalPolicy?: RemovalPolicy;
  readonly userPoolName?: string;
  readonly clientName?: string;
  /** Default true. */
  readonly selfSignUpEnabled?: boolean;
  /** Default: 8 characters with a lowercase letter, an uppercase letter, a digit and a symbol. */
  readonly passwordPolicy?: cognito.PasswordPolicy;
  /** Default SRP only, so a password never travels. */
  readonly authFlows?: cognito.AuthFlow;
  readonly confirmationLinkEmail?: ConfirmationLinkEmail;
  /** Federated sign-in (Google). Left out, the app client keeps OAuth off and the pool has no domain. */
  readonly hostedSignIn?: HostedSignIn;
  /** Branded code emails. A pool has one CustomMessage trigger, so this and `confirmationLinkEmail` exclude each other. */
  readonly codeEmails?: CodeEmails;
  /** Anything else about the pool, applied over the kit's choices. A key set to `undefined` removes the kit's default for it. */
  readonly userPool?: Partial<cognito.UserPoolProps>;
  /** Anything else about the app client, applied the same way. */
  readonly client?: Partial<cognito.UserPoolClientOptions>;
  readonly logicalIds?: CognitoAuthLogicalIds;
  /** Emit the `Config` stack output that `aws-cognito-kit-config` reads. Default true. */
  readonly configOutput?: boolean;
}

/** What a browser app and a token verifier need to know about the pool. In a stack these are deploy-time tokens. */
export interface AuthConfig {
  readonly region: string;
  readonly userPoolId: string;
  readonly userPoolClientId: string;
  readonly issuer: string;
  readonly jwksUri: string;
  readonly passwordPolicy: {
    readonly minLength: number;
    readonly requireLowercase: boolean;
    readonly requireUppercase: boolean;
    readonly requireDigits: boolean;
    readonly requireSymbols: boolean;
  };
  /** With `hostedSignIn`: the pool's domain, `https://<prefix>.auth.<region>.amazoncognito.com`, and the identity providers its client offers. */
  readonly oauth?: { readonly domain: string; readonly providers: string[] };
}

const DEFAULT_HTML =
  '<p>Thanks for signing up. Open this link to confirm your account:</p>' +
  '<p><a href="{{link}}">Confirm my account</a></p>';

// Lambda caps a function's environment at 4 KB in total.
const MAX_ENVIRONMENT_BYTES = 3500;

/**
 * A user pool for email-and-password sign-in, one public app client, and optionally a sign-up
 * email that links back to the app. A construct, not a stack, so it drops into a stack you
 * already have.
 */
export class CognitoAuth extends Construct {
  readonly userPool: cognito.UserPool;
  readonly client: cognito.UserPoolClient;
  /** The CustomMessage trigger, when `confirmationLinkEmail` is set. */
  readonly confirmationEmailFunction?: lambda.Function;
  /** With `hostedSignIn`: the pool's domain and Google as its provider. */
  readonly domain?: cognito.UserPoolDomain;
  readonly google?: cognito.UserPoolIdentityProviderGoogle;
  /** The PreSignUp trigger that keeps one account per email, unless `hostedSignIn.duplicateEmail` is `allow`. */
  readonly signUpCheckFunction?: lambda.Function;
  /** With `duplicateEmail: 'linkWithPassword'`: the API a signed-in password user calls to allow a link, and where its short-lived permits are kept. */
  readonly linkApi?: apigw.HttpApi;
  readonly linkIntents?: dynamodb.Table;
  /** The CustomMessage trigger, when `codeEmails` is set. */
  readonly codeEmailFunction?: lambda.Function;
  readonly config: AuthConfig;

  constructor(scope: Construct, id: string, props: CognitoAuthProps = {}) {
    super(scope, id);
    const removalPolicy = props.removalPolicy ?? RemovalPolicy.RETAIN;
    const retained = removalPolicy !== RemovalPolicy.DESTROY;
    const passwordPolicy = {
      minLength: 8,
      requireLowercase: true,
      requireUppercase: true,
      requireDigits: true,
      requireSymbols: true,
      ...props.passwordPolicy,
    };

    this.userPool = new cognito.UserPool(this, 'UserPool', {
      userPoolName: props.userPoolName,
      selfSignUpEnabled: props.selfSignUpEnabled ?? true,
      signInAliases: { email: true },
      autoVerify: { email: true },
      standardAttributes: { email: { required: true, mutable: true } },
      passwordPolicy,
      accountRecovery: cognito.AccountRecovery.EMAIL_ONLY,
      // A retained pool is also guarded against a console click; a disposable one must stay deletable.
      deletionProtection: retained,
      email: props.email ? cognito.UserPoolEmail.withSES(props.email) : undefined,
      ...props.userPool,
    });

    const hosted = props.hostedSignIn;
    if (hosted) {
      if (!hosted.domainPrefix === !hosted.customDomain) throw new Error('CognitoAuth: hostedSignIn needs exactly one of domainPrefix and customDomain.');
      this.google = this.googleProvider(hosted.google);
      this.domain = this.userPool.addDomain('Domain', {
        ...(hosted.domainPrefix ? { cognitoDomain: { domainPrefix: hosted.domainPrefix } } : { customDomain: hosted.customDomain }),
        // Said rather than left to Cognito's default: managed login needs the Essentials plan.
        managedLoginVersion: cognito.ManagedLoginVersion.CLASSIC_HOSTED_UI,
      });
    }

    this.client = new cognito.UserPoolClient(this, 'Client', {
      userPool: this.userPool,
      userPoolClientName: props.clientName,
      authFlows: props.authFlows ?? { userSrp: true },
      /* Password sign-in is against the app's own forms, not hosted pages. This has to be said:
         with the OAuth settings merely left out, CDK enables the implicit and code grants with an
         https://example.com callback. */
      ...(hosted ? this.oauthClientSettings(hosted) : { disableOAuth: true }),
      preventUserExistenceErrors: true,
      ...props.client,
    });
    // The client names Google by name, which exists only once the provider resource does.
    if (this.google) this.client.node.addDependency(this.google);

    for (const resource of [this.userPool, this.client, this.domain, this.google]) resource?.applyRemovalPolicy(removalPolicy);
    const duplicates = hosted?.duplicateEmail ?? 'refuse';
    if (hosted && duplicates === 'linkWithPassword') {
      this.linkIntents = new dynamodb.Table(this, 'LinkIntents', {
        partitionKey: { name: 'username', type: dynamodb.AttributeType.STRING },
        billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
        timeToLiveAttribute: 'expiresAt',
        // Permits live ten minutes: nothing in it is worth keeping past the stack.
        removalPolicy: RemovalPolicy.DESTROY,
      });
    }
    if (hosted && duplicates !== 'allow') this.signUpCheckFunction = this.signUpCheck(hosted, this.linkIntents);
    if (hosted && this.linkIntents) this.linkApi = this.linkIntentApi(hosted, this.linkIntents);

    if (props.confirmationLinkEmail && props.codeEmails) {
      throw new Error('CognitoAuth: confirmationLinkEmail and codeEmails both need the pool\'s one CustomMessage trigger: choose one.');
    }
    if (props.confirmationLinkEmail) {
      this.confirmationEmailFunction = this.confirmationLink(props.confirmationLinkEmail, props.logicalIds);
    }
    if (props.codeEmails && !props.email) {
      // Cognito applies a custom message only when SES sends it (EmailSendingAccount DEVELOPER).
      throw new Error('CognitoAuth: codeEmails needs email: Cognito\'s own sender ignores custom messages.');
    }
    if (props.codeEmails) this.codeEmailFunction = this.codeEmails(props.codeEmails);

    pin(this.userPool, props.logicalIds?.userPool);
    pin(this.client, props.logicalIds?.userPoolClient);

    const { region } = Stack.of(this);
    const issuer = `https://cognito-idp.${region}.amazonaws.com/${this.userPool.userPoolId}`;
    this.config = {
      region,
      userPoolId: this.userPool.userPoolId,
      userPoolClientId: this.client.userPoolClientId,
      issuer,
      jwksUri: `${issuer}/.well-known/jwks.json`,
      passwordPolicy: {
        minLength: passwordPolicy.minLength,
        requireLowercase: passwordPolicy.requireLowercase,
        requireUppercase: passwordPolicy.requireUppercase,
        requireDigits: passwordPolicy.requireDigits,
        requireSymbols: passwordPolicy.requireSymbols,
      },
      ...(hosted && {
        oauth: {
          domain: hosted.customDomain ? `https://${hosted.customDomain.domainName}` : `https://${hosted.domainPrefix}.auth.${region}.amazoncognito.com`,
          providers: [GOOGLE],
          ...(this.linkApi && { linkIntentUrl: `${this.linkApi.apiEndpoint}/link-intent` }),
        },
      }),
    };

    if (props.configOutput ?? true) {
      new CfnOutput(this, 'Config', {
        description: 'aws-cognito-kit auth config: read it with aws-cognito-kit-config',
        value: Stack.of(this).toJsonString(this.config),
      });
    }
  }

  private googleProvider(google: GoogleSignIn): cognito.UserPoolIdentityProviderGoogle {
    /* A literal resolves to itself, and would sit in the template and in cdk.out for anyone to read.
       Unwrapped only to look at, here: resolving the SecretValue itself trips checkSecretUsage. */
    const resolved: unknown = Stack.of(this).resolve(google.clientSecret.unsafeUnwrap());
    if (typeof resolved === 'string' && !resolved.startsWith('{{resolve:')) {
      throw new Error('CognitoAuth: hostedSignIn.google.clientSecret must be a deploy-time reference such as SecretValue.secretsManager, not a literal.');
    }
    return new cognito.UserPoolIdentityProviderGoogle(this, 'Google', {
      userPool: this.userPool,
      clientId: google.clientId,
      clientSecretValue: google.clientSecret,
      scopes: google.scopes ?? ['openid', 'email'],
      // The two attributes a sign-in needs; nothing of the Google profile is copied.
      attributeMapping: {
        email: cognito.ProviderAttribute.GOOGLE_EMAIL,
        emailVerified: cognito.ProviderAttribute.GOOGLE_EMAIL_VERIFIED,
      },
    });
  }

  private oauthClientSettings(hosted: HostedSignIn): Partial<cognito.UserPoolClientOptions> {
    const urls = [...hosted.callbackUrls, ...(hosted.logoutUrls ?? [])];
    if (!hosted.callbackUrls.length) throw new Error('CognitoAuth: hostedSignIn.callbackUrls is empty.');
    for (const url of urls) {
      if (!isRedirectUrl(url)) throw new Error(`CognitoAuth: ${url} is not an https URL (or http on localhost) without a fragment.`);
    }
    return {
      oAuth: {
        // The code grant only: no implicit grant, and no client credentials, for a public client.
        flows: { authorizationCodeGrant: true },
        scopes: hosted.scopes ?? [cognito.OAuthScope.OPENID, cognito.OAuthScope.EMAIL],
        callbackUrls: hosted.callbackUrls,
        logoutUrls: hosted.logoutUrls,
      },
      // Password sign-in goes through the API with SRP, which this list does not govern; leaving
      // COGNITO out keeps the hosted pages from offering a second, unbranded password form.
      supportedIdentityProviders: [cognito.UserPoolClientIdentityProvider.GOOGLE],
    };
  }

  private signUpCheck(hosted: HostedSignIn, linkIntents?: dynamodb.Table): lambda.Function {
    const role = new iam.Role(this, 'SignUpCheckRole', {
      roleName: hosted.signUpCheckRoleName,
      assumedBy: new iam.ServicePrincipal('lambda.amazonaws.com'),
      managedPolicies: [iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWSLambdaBasicExecutionRole')],
    });
    const fn = new lambda.Function(this, 'SignUpCheck', {
      functionName: hosted.signUpCheckFunctionName,
      runtime: lambda.Runtime.NODEJS_24_X,
      handler: 'index.handler',
      code: lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'sign-up-check')),
      memorySize: 128,
      timeout: Duration.seconds(5),
      role,
      ...(linkIntents && { environment: { LINK_INTENTS_TABLE: linkIntents.tableName } }),
    });
    this.userPool.addTrigger(cognito.UserPoolOperation.PRE_SIGN_UP, fn);
    /* Reading users by email on this pool, and with linking, spending a permit and linking: all it
       may do. A policy of its own rather than one on the role: the pool names the function, so the
       role cannot also name the pool. */
    new iam.Policy(this, 'SignUpCheckPolicy', {
      roles: [role],
      statements: [
        new iam.PolicyStatement({
          actions: linkIntents ? ['cognito-idp:ListUsers', 'cognito-idp:AdminLinkProviderForUser'] : ['cognito-idp:ListUsers'],
          resources: [this.userPool.userPoolArn],
        }),
        ...(linkIntents ? [new iam.PolicyStatement({ actions: ['dynamodb:DeleteItem'], resources: [linkIntents.tableArn] })] : []),
      ],
    });
    return fn;
  }

  /** POST /link-intent, behind API Gateway's own check of the pool's access token for this client. */
  private linkIntentApi(hosted: HostedSignIn, linkIntents: dynamodb.Table): apigw.HttpApi {
    const fn = new lambda.Function(this, 'LinkIntent', {
      runtime: lambda.Runtime.NODEJS_24_X,
      handler: 'index.handler',
      code: lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'link-intent')),
      memorySize: 128,
      timeout: Duration.seconds(5),
      environment: { LINK_INTENTS_TABLE: linkIntents.tableName, USER_POOL_ID: this.userPool.userPoolId },
    });
    linkIntents.grant(fn, 'dynamodb:PutItem');
    fn.addToRolePolicy(new iam.PolicyStatement({ actions: ['cognito-idp:AdminGetUser'], resources: [this.userPool.userPoolArn] }));
    const origins = [...new Set(hosted.callbackUrls.map((url) => new URL(url).origin))];
    const api = new apigw.HttpApi(this, 'LinkApi', {
      corsPreflight: { allowOrigins: origins, allowMethods: [apigw.CorsHttpMethod.POST], allowHeaders: ['authorization'], maxAge: Duration.hours(1) },
      createDefaultStage: true,
    });
    const issuer = `https://cognito-idp.${Stack.of(this).region}.amazonaws.com/${this.userPool.userPoolId}`;
    api.addRoutes({
      path: '/link-intent',
      methods: [apigw.HttpMethod.POST],
      // Checks signature, expiry, issuer and that client_id is this app client's.
      authorizer: new HttpJwtAuthorizer('LinkAuthorizer', issuer, { jwtAudience: [this.client.userPoolClientId] }),
      integration: new HttpLambdaIntegration('LinkIntentIntegration', fn),
    });
    return api;
  }

  private codeEmails(emails: CodeEmails): lambda.Function {
    const bySource: Record<string, CodeEmailTemplate | undefined> = {
      CustomMessage_SignUp: emails.signUp,
      CustomMessage_ResendCode: emails.resendCode ?? emails.signUp,
      CustomMessage_ForgotPassword: emails.forgotPassword,
    };
    const templates: Record<string, CodeEmailTemplate> = {};
    for (const [source, template] of Object.entries(bySource)) {
      if (!template) continue;
      const where = `CognitoAuth: codeEmails for ${source.replace('CustomMessage_', '')}`;
      if (!template.subject.trim()) throw new Error(`${where} needs a subject.`);
      if (template.subject.includes('{{code}}')) throw new Error(`${where}: the code goes in the body, not the subject.`);
      if (!template.html.includes('{{code}}')) throw new Error(`${where}: the html must contain {{code}}, or the email carries no code.`);
      if (template.html.replaceAll('{{code}}', '{####}').length > MAX_EMAIL_MESSAGE) {
        throw new Error(`${where}: the html is over Cognito's ${MAX_EMAIL_MESSAGE} characters.`);
      }
      templates[source] = { subject: template.subject, html: template.html };
    }
    if (!Object.keys(templates).length) throw new Error('CognitoAuth: codeEmails names no email.');

    // Like the confirmation-link trigger, it only rewrites the event it is handed: logs, nothing else.
    const role = new iam.Role(this, 'CodeEmailRole', {
      roleName: emails.roleName,
      assumedBy: new iam.ServicePrincipal('lambda.amazonaws.com'),
      managedPolicies: [iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWSLambdaBasicExecutionRole')],
    });
    const fn = new lambda.Function(this, 'CodeEmail', {
      functionName: emails.functionName,
      runtime: emails.runtime ?? lambda.Runtime.NODEJS_24_X,
      handler: 'index.handler',
      code: lambda.Code.fromAsset(codeEmailAsset(templates)),
      memorySize: 128,
      timeout: Duration.seconds(10),
      role,
    });
    this.userPool.addTrigger(cognito.UserPoolOperation.CUSTOM_MESSAGE, fn);
    return fn;
  }

  private confirmationLink(email: ConfirmationLinkEmail, logicalIds: CognitoAuthLogicalIds = {}): lambda.Function {
    const environment = {
      CONFIRM_URL: email.confirmUrl,
      EMAIL_SUBJECT: email.subject,
      EMAIL_HTML: email.html ?? DEFAULT_HTML,
      CODE_PARAMETER: email.codeParameterName ?? 'confirmation_code',
      USERNAME_PARAMETER: email.usernameParameterName ?? 'user_name',
    };
    if (!environment.EMAIL_HTML.includes('{{link}}')) {
      throw new Error('CognitoAuth: confirmationLinkEmail.html must contain {{link}}, or the email cannot confirm anyone.');
    }
    const size = Object.entries(environment).reduce((n, [k, v]) => n + Buffer.byteLength(k) + Buffer.byteLength(v), 0);
    if (size > MAX_ENVIRONMENT_BYTES) {
      throw new Error(
        `CognitoAuth: confirmationLinkEmail is ${size} bytes and a Lambda environment holds 4 KB. ` +
          'Shorten the HTML, or attach your own trigger with userPool.lambdaTriggers.',
      );
    }

    /* The trigger only rewrites the event it is handed, so its role can write logs and nothing
       else: it needs no Cognito permission at all. */
    const role = new iam.Role(this, 'ConfirmationEmailRole', {
      roleName: email.roleName,
      assumedBy: new iam.ServicePrincipal('lambda.amazonaws.com'),
      managedPolicies: [iam.ManagedPolicy.fromAwsManagedPolicyName('service-role/AWSLambdaBasicExecutionRole')],
    });
    const fn = new lambda.Function(this, 'ConfirmationEmail', {
      functionName: email.functionName,
      runtime: email.runtime ?? lambda.Runtime.NODEJS_24_X,
      handler: 'index.handler',
      code: lambda.Code.fromAsset(path.join(__dirname, '..', 'lambda', 'confirmation-link')),
      environment,
      memorySize: 128,
      timeout: Duration.seconds(10),
      role,
    });
    this.userPool.addTrigger(cognito.UserPoolOperation.CUSTOM_MESSAGE, fn);

    pin(role, logicalIds.confirmationEmailRole);
    pin(fn, logicalIds.confirmationEmailFunction);
    // addTrigger grants Cognito the invoke permission, as a child of the pool.
    pin(this.userPool.node.tryFindChild('CustomMessageCognito'), logicalIds.confirmationEmailPermission);
    return fn;
  }
}

const GOOGLE = 'Google';

const isRedirectUrl = (url: string): boolean => {
  try {
    const parsed = new URL(url);
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
    return !parsed.hash && (parsed.protocol === 'https:' || (parsed.protocol === 'http:' && local));
  } catch {
    return false;
  }
};

// Cognito's limit on a custom email message.
const MAX_EMAIL_MESSAGE = 20_000;

/** The trigger's code with its templates beside it, in a directory named by their hash, so a synth gives the same asset every time. */
function codeEmailAsset(templates: Record<string, CodeEmailTemplate>): string {
  const handler = fs.readFileSync(path.join(__dirname, '..', 'lambda', 'code-email', 'index.mjs'));
  const json = JSON.stringify(templates);
  const hash = createHash('sha256').update(handler).update(json).digest('hex').slice(0, 16);
  const dir = path.join(os.tmpdir(), `aws-cognito-kit-code-email-${hash}`);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'index.mjs'), handler);
  fs.writeFileSync(path.join(dir, 'templates.json'), json);
  return dir;
}

const pin = (construct: Construct | undefined, logicalId: string | undefined): void => {
  if (!logicalId) return;
  const resource = construct && (CfnResource.isCfnResource(construct) ? construct : construct.node.defaultChild);
  if (!resource || !CfnResource.isCfnResource(resource)) {
    throw new Error(`CognitoAuth: nothing to give the logical ID ${logicalId} to.`);
  }
  resource.overrideLogicalId(logicalId);
};
