# Realm template (design WP 1.2, decisions 44-46). Input: the realm values file
# (see values.example.json). Variables: $secrets, an object {"<client id>": "<secret>",
# "idp:<alias>": "<secret>"} built by render.sh.
# Everything that is the same in every realm is written here; the values file only
# names things (applications, callers, identity providers, locale, branding).

def audience($aud): {
  name: ("audience " + $aud), protocol: "openid-connect",
  protocolMapper: "oidc-audience-mapper", consentRequired: false,
  config: { "included.custom.audience": $aud, "access.token.claim": "true",
            "id.token.claim": "false", "introspection.token.claim": "true" } };

# Decision 44: a refreshed ID token keeps the nonce oauth2-proxy requires.
def nonce_mapper: {
  name: "nonce kept on refresh", protocol: "openid-connect",
  protocolMapper: "oidc-nonce-backwards-compatible-mapper", consentRequired: false, config: {} };

def confidential($id; $name): {
  clientId: $id, name: $name, protocol: "openid-connect", enabled: true,
  publicClient: false, clientAuthenticatorType: "client-secret",
  secret: $secrets[$id],
  implicitFlowEnabled: false, directAccessGrantsEnabled: false };

# Native apps with a platform sign-in (design section 5.8, decision 54): the
# identity providers whose ID tokens a native client of some application sends
# to the JWT Authorization Grant.
def native_idps: [ .applications[] | select(.native) | (.native.identityProviders // ["google"])[] ] | unique;

# Decision 55: the allowlist. Only users holding this realm role may sign in.
# Absent (null): every user the identity providers create may sign in.
def allowlist_role: .allowlist.role // null;
def allowlist_gate: "allowlist gate";

.realm as $realm
| native_idps as $native_idps
| allowlist_role as $allow
| {
  realm: $realm,
  displayName: (.displayName // $realm),
  loginTheme: (.loginTheme // "arcanum"),
  internationalizationEnabled: true,
  supportedLocales: (.supportedLocales // ["it", "en"]),
  defaultLocale: (.defaultLocale // "it"),
  enabled: true,
  sslRequired: "external",
  registrationAllowed: false,
  loginWithEmailAllowed: true,
  duplicateEmailsAllowed: false,
  # Decision 47 and WP 1.10: 5-minute access tokens.
  accessTokenLifespan: 300,
  ssoSessionIdleTimeout: (.ssoSessionIdleTimeout // 1800),
  ssoSessionMaxLifespan: (.ssoSessionMaxLifespan // 36000),
  # Long sessions (offline_access), only for the applications with "offlineSessions": true: 30 days without
  # use, 90 days at most from the sign-in. Also the bound of every other offline token of the realm (a CLI's).
  offlineSessionIdleTimeout: (.offlineSessionIdleTimeout // 2592000),
  offlineSessionMaxLifespanEnabled: true,
  offlineSessionMaxLifespan: (.offlineSessionMaxLifespan // 7776000),
  # Keycloak's default, stated here because oauth2-proxy's CSRF cookie (cookie_csrf_expire, ops/proxy) must last as long.
  accessCodeLifespanLogin: 1800,

  # Penetration test round 1 (F-02): the realm refuses unlimited guesses and keeps a trail. Users sign in through
  # identity providers and have no password, but the form and the grants exist for any credential added later.
  bruteForceProtected: true, permanentLockout: false, failureFactor: 5, maxFailureWaitSeconds: 900,
  minimumQuickLoginWaitSeconds: 60, waitIncrementSeconds: 60, quickLoginCheckMilliSeconds: 1000, maxDeltaTimeSeconds: 43200,
  eventsEnabled: true, eventsExpiration: 7776000, adminEventsEnabled: true, adminEventsDetailsEnabled: false,
  # A refresh token works once: a stolen copy used after the owner's refresh revokes the session.
  revokeRefreshToken: true, refreshTokenMaxReuse: 0,

  clients: (
    # One browser client per application, behind oauth2-proxy, with its audience.
    [ .applications[] | confidential(.id; (.name // ("Application " + .id + ", browser sessions through oauth2-proxy")))
      + { standardFlowEnabled: true, serviceAccountsEnabled: false,
          redirectUris: .redirectUris, webOrigins: [],
          # offline_access only for an application that keeps sessions for weeks (its oauth2-proxy has OFFLINE_ACCESS=true).
          # Keycloak drops its built-in default scopes from a client that lists either kind, so both are listed:
          # the default ones are Keycloak 26's realm defaults.
          defaultClientScopes: ["basic", "web-origins", "acr", "profile", "roles", "email"],
          optionalClientScopes: (if .offlineSessions == true then ["offline_access"] else [] end),
          attributes: { "pkce.code.challenge.method": "S256",
                        "post.logout.redirect.uris": (.postLogoutRedirectUris | join("##")) },
          protocolMappers: [ audience(.audience), nonce_mapper ] } ]
    # One service-account client per caller: same client id in every realm, audience arcanum.
    + [ .callers[] | confidential(.id; (.name // ("Caller: " + .id)))
      + { standardFlowEnabled: false, serviceAccountsEnabled: true, fullScopeAllowed: false,
          protocolMappers: [ audience("arcanum") ] } ]
    # The Arcanum sync client (section 4.3a): view-users only, client scope kc-admin-api.
    + [ confidential("arcanum-sync"; "Arcanum user-state sync (view-users only, section 4.3a)")
      + { standardFlowEnabled: false, serviceAccountsEnabled: true, fullScopeAllowed: false,
          defaultClientScopes: ["basic", "kc-admin-api"], optionalClientScopes: [],
          protocolMappers: [] } ]
    # Section 5.8: per application with a native client, <app>-login for the JWT
    # Authorization Grant (no flow of its own, no roles), and <app>-user-state,
    # the backend's view-users client for the check at every native refresh.
    + [ .applications[] | select(.native) | confidential(.id + "-login"; ("Application " + .id + ", native sign-in through the JWT Authorization Grant (section 5.8)"))
      + { standardFlowEnabled: false, serviceAccountsEnabled: false, fullScopeAllowed: false,
          attributes: { "oauth2.jwt.authorization.grant.enabled": "true",
                        "oauth2.jwt.authorization.grant.idp": ((.native.identityProviders // ["google"]) | join("##")) },
          protocolMappers: [] } ]
    + [ .applications[] | select(.native.userState) | confidential(.id + "-user-state"; ("Application " + .id + ", user state of native sessions (view-users only, section 5.8)"))
      + { standardFlowEnabled: false, serviceAccountsEnabled: true, fullScopeAllowed: false,
          defaultClientScopes: ["basic", "kc-admin-api"], optionalClientScopes: [],
          protocolMappers: [] } ]
    + (.extraClients // [])
    # F-02, F-04: Keycloak's built-in clients that this deployment does not use. admin-cli would accept password guesses
    # (direct grant) and the account console lets a user add a password or a passkey that bypasses the allowlist gate.
    + [ { clientId: "admin-cli", enabled: true, publicClient: true, directAccessGrantsEnabled: false, standardFlowEnabled: false,
          implicitFlowEnabled: false, serviceAccountsEnabled: false },
        { clientId: "account", enabled: false },
        { clientId: "account-console", enabled: false } ]
  ),

  users: ( [ ("arcanum-sync", (.applications[] | select(.native.userState) | .id + "-user-state"))
             | { username: ("service-account-" + .), enabled: true, serviceAccountClientId: .,
                 clientRoles: { "realm-management": ["view-users"] } } ]
           + (.users // []) ),
  clientScopeMappings: { "realm-management": [ ("arcanum-sync", (.applications[] | select(.native.userState) | .id + "-user-state"))
                                               | { client: ., roles: ["view-users"] } ] },

  # Decision 46: passkeys through the whole passwordless WebAuthn policy, per-realm RP name.
  webAuthnPolicyPasswordlessRpEntityName: (.rpEntityName // ("Arcanum " + $realm)),
  webAuthnPolicyPasswordlessSignatureAlgorithms: ["ES256", "RS256"],
  webAuthnPolicyPasswordlessRpId: "",
  webAuthnPolicyPasswordlessAttestationConveyancePreference: "not specified",
  webAuthnPolicyPasswordlessAuthenticatorAttachment: "not specified",
  webAuthnPolicyPasswordlessResidentKey: "required",
  webAuthnPolicyPasswordlessUserVerificationRequirement: "required",
  webAuthnPolicyPasswordlessCreateTimeout: 0,
  webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister: false,
  webAuthnPolicyPasswordlessAcceptableAaguids: [],
  webAuthnPolicyPasswordlessExtraOrigins: [],
  webAuthnPolicyPasswordlessPasskeysEnabled: true,

  # Decision 45: only "Create User If Unique", no linking by e-mail.
  firstBrokerLoginFlow: "first broker login, no e-mail linking",
  authenticationFlows: ([ {
    alias: "first broker login, no e-mail linking",
    description: "First federated login creates the user; it fails when the e-mail or username already exists. No account linking on e-mail (section 7.2)",
    providerId: "basic-flow", topLevel: true, builtIn: false,
    authenticationExecutions: [ { authenticator: "idp-create-user-if-unique",
      authenticatorFlow: false, requirement: "REQUIRED", priority: 10, userSetupAllowed: false } ] } ]
    # Decision 55: the post-login flow of every identity provider. It runs after
    # each federated login, the first one included (the user then exists but
    # gets no session), and denies a user without the allowlist role.
    + (if $allow then [
      { alias: allowlist_gate,
        description: "After every federated login: deny the user without the allowlist role (decision 55)",
        providerId: "basic-flow", topLevel: true, builtIn: false,
        # "Allow access" after the check: a flow whose only step is a skipped
        # conditional sub-flow ends as a failed login ("invalid username or
        # password", prototype, Keycloak 26.8.2).
        authenticationExecutions: [
          { flowAlias: (allowlist_gate + ", check"), authenticatorFlow: true,
            requirement: "CONDITIONAL", priority: 10, userSetupAllowed: false },
          { authenticator: "allow-access-authenticator",
            authenticatorFlow: false, requirement: "REQUIRED", priority: 20, userSetupAllowed: false } ] },
      { alias: (allowlist_gate + ", check"),
        description: "Runs when the user lacks the allowlist role",
        providerId: "basic-flow", topLevel: false, builtIn: false,
        authenticationExecutions: [
          { authenticator: "conditional-user-role", authenticatorConfig: "allowlist: role missing",
            authenticatorFlow: false, requirement: "REQUIRED", priority: 10, userSetupAllowed: false },
          { authenticator: "deny-access-authenticator",
            authenticatorFlow: false, requirement: "REQUIRED", priority: 20, userSetupAllowed: false } ] } ]
       else [] end)),

  identityProviders: [ .identityProviders[] | {
    alias, displayName, providerId,
    enabled: (.enabled // true),
    trustEmail: true, storeToken: false, linkOnly: false,
    firstBrokerLoginFlowAlias: "first broker login, no e-mail linking",
    config: ( { defaultScope: "openid email profile", pkceEnabled: "true", pkceMethod: "S256", syncMode: "IMPORT" }
              + (if (.alias | IN($native_idps[])) then
                   # Section 5.8: assertions at most 300 s after iat (type google
                   # defaults to 3600); reuse allowed, since Google ID tokens have
                   # no jti (type google forces it); the audience is this
                   # provider's own client id, never a custom one.
                   { jwtAuthorizationGrantEnabled: "true", jwtAuthorizationGrantMaxAllowedAssertionExpiration: "300",
                     jwtAuthorizationGrantAssertionReuseAllowed: "true", allowClientIdAsAudience: "true", useJwksUrl: "true" }
                 else {} end)
              + (.config // {})
              + (if $secrets["idp:" + .alias] then { clientSecret: $secrets["idp:" + .alias] } else {} end) ) }
    + (if $allow then { postBrokerLoginFlowAlias: allowlist_gate } else {} end) ]
}
# Decision 55: the allowlist role, the condition of the gate, and the role in the
# access tokens of the JWT Authorization Grant (realm_access.roles), so that the
# backend of a native app can check it at sign-in: the grant runs no flow.
+ (if $allow then {
    roles: { realm: [ { name: $allow, description: "Allowlist: may sign in (decision 55)" } ] },
    authenticatorConfig: [ { alias: "allowlist: role missing", config: { condUserRole: $allow, negate: "true" } } ],
    scopeMappings: [ .applications[] | select(.native) | { client: (.id + "-login"), roles: [$allow] } ] }
   else {} end)
