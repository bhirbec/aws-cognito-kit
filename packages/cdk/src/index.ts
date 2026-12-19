export {
  CognitoAuth,
  type AuthConfig,
  type CognitoAuthLogicalIds,
  type CognitoAuthProps,
  type CodeEmails,
  type CodeEmailTemplate,
  type ConfirmationLinkEmail,
  type GoogleSignIn,
  type HostedSignIn,
  type SesEmail,
} from './cognito-auth';
export { findAuthConfig, mergeEnv, readOutputs, renderEnv, type StackOutputs } from './config';
