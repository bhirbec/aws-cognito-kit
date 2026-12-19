import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { CfnOutput, CfnResource, Duration, RemovalPolicy, Stack } from 'aws-cdk-lib';
import * as cognito from 'aws-cdk-lib/aws-cognito';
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

    this.client = new cognito.UserPoolClient(this, 'Client', {
      userPool: this.userPool,
      userPoolClientName: props.clientName,
      authFlows: props.authFlows ?? { userSrp: true },
      /* Sign-in is against the app's own forms, not hosted pages. This has to be said: with the
         OAuth settings merely left out, CDK enables the implicit and code grants with an
         https://example.com callback. */
      disableOAuth: true,
      preventUserExistenceErrors: true,
      ...props.client,
    });

    this.userPool.applyRemovalPolicy(removalPolicy);
    this.client.applyRemovalPolicy(removalPolicy);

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
    };

    if (props.configOutput ?? true) {
      new CfnOutput(this, 'Config', {
        description: 'aws-cognito-kit auth config: read it with aws-cognito-kit-config',
        value: Stack.of(this).toJsonString(this.config),
      });
    }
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
