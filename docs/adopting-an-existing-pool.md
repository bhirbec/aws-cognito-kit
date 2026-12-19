# Moving a live pool onto the construct

A user pool cannot be recreated: a new pool has no users. CloudFormation replaces a resource,
which means creating a new one and deleting the old, when its **logical ID** changes or when an
immutable property does. Moving existing `cognito.UserPool` code inside `CognitoAuth` changes the
construct path, and with it every logical ID. So the move has to pin them.

## 1. Read the logical IDs that are deployed

```sh
aws cloudformation describe-stack-resources --stack-name <stack> \
  --query 'StackResources[].[LogicalResourceId,ResourceType]' --output table
```

## 2. Pin them, and leave the live settings alone

```ts
new CognitoAuth(this, 'Auth', {
  userPoolName: 'my-pool',                       // every name and setting as deployed today
  clientName: 'my-client',
  logicalIds: {
    userPool: 'mypool11DD6EA1',
    userPoolClient: 'myclientD23717C1',
    // if the stack already has a CustomMessage trigger:
    confirmationEmailFunction: 'myfunction1E78502B',
    confirmationEmailRole: 'myrole5B449F26',
    confirmationEmailPermission: 'mypoolCustomMessageCognito1DDF6A08',
  },
  // The construct's defaults that your live pool does not have. `undefined` leaves each as it is.
  userPool: { deletionProtection: undefined },
  client: { preventUserExistenceErrors: undefined },
});
```

A function or role deployed under an explicit name keeps it with
`confirmationLinkEmail.functionName` and `roleName`: those names are immutable too.

## 3. Prove it before deploying

Three checks, in increasing cost. None of them changes anything.

1. **A test in your repository.** Save the template as it is today
   (`cdk synth <stack> > before.json`) and assert that the new template has the same logical IDs
   and, for the pool and the client, the same `Properties`.
2. **`cdk diff <stack> --no-change-set`** compares your code with the template CloudFormation
   holds, reading only. Expect, for the pool and the client, a `DeletionPolicy` change and
   nothing under `Properties`; no `[+]` resource of a type you already have; no "replace".
3. **A change set**, which is CloudFormation's own answer on replacement:
   `cdk deploy <stack> --no-execute`, then read it in the console or with
   `aws cloudformation describe-change-set`. Every `Replacement` must be `False`. Delete the
   change set or execute it.

## 4. Deploy, then tighten separately

The first deploy should change nothing about how users sign in. The construct's defaults for new
pools (deletion protection, hidden user-existence errors, SRP only) are worth having, but each is
a change to a live pool: turn them on one at a time, afterwards, by removing the override.

One caution, unverified here: Cognito's `UpdateUserPool` API resets settings it is not given, and
CloudFormation's handler is trusted to send them all. Before the first update that touches a
pool's `Properties`, compare `aws cognito-idp describe-user-pool` before and after in a
non-production pool, the feature plan (`UserPoolTier`) in particular.
