# Keycloak lifecycle qualification

Use this suite on a dedicated four-node RustFS test deployment and disposable
Keycloak 26 realms. The native `oidc-keycloak` suite in the
[README](../README.md) covers the initial browser login, concurrent logins
of separate users, proxy distribution and the basic STS exchange. The
lifecycle worker runs additional checks against the same prepared deployment.
Each run creates new users, scoped policies and separate S3, Iceberg and vector
fixtures through `protocol.cross_node`.

## Deployment

Install `protocol/requirements-data.txt` with Python 3.12. Supply the
same S3 credentials, region, `S3CHAOS_TABLE_WAREHOUSE` and
`S3CHAOS_VECTOR_BUCKET` as the cross-node worker. Use empty test-only
buckets with the appropriate service enabled. The fixture administrator
needs permission to manage policies and revoke the generated OpenID users'
STS sessions.

Set the following client variables with prefix `RUSTFS_PROTOCOL_OIDC_`.

| Suffix | Value |
| --- | --- |
| ISSUER | Full issuer URL ending in `/realms/<realm>` |
| REALM | Dedicated test realm, distinct from the admin realm |
| ADMIN_URL | Base Keycloak URL, before `/admin` and `/realms` |
| ADMIN_USERNAME, ADMIN_PASSWORD | Test administrator with user and session management permission |
| ADMIN_REALM | Realm for admin-cli, default `master` |
| CLIENT_ID, CLIENT_SECRET | Confidential test client |
| POLICY_CLAIM | User attribute and ID-token claim, default `policy` |
| BACKENDS | Four expected proxy backend names, for example `n1,n2,n3,n4` |

Enable Standard Flow and Direct Access Grants for this client. Configure
the standard Keycloak login form, a public subject identifier, RS256 signing
and an ID-token mapper from the user attribute to the policy claim. The
realm user profile must allow the administrator to set and read the
attribute. Register these exact URLs with the test client, replacing
`$PUBLIC` with the shared RustFS Console and management origin.

* The callback is `$PUBLIC/rustfs/admin/v3/oidc/callback/default`.
* The post-logout redirect URI is `$PUBLIC/rustfs/console/auth/login`.

On every node configure the corresponding `RUSTFS_IDENTITY_OPENID_`
settings from the README. Set `RUSTFS_BROWSER_REDIRECT_URL` to the public
origin, `RUSTFS_IDENTITY_OPENID_REDIRECT_URI` to the callback and
`RUSTFS_CONSOLE_OIDC_SESSION_DURATION=120`. Allow the dedicated Keycloak
origin in the server's outbound policy. Use `--console-prefix` and
`--session-seconds` to match a different deployment configuration.

Keep browser authorization, callback and logout on the same backend for
normal logins. Make the proxy overwrite `X-S3Chaos-Backend` on every
response, including errors. The optional switch case requires a test-only
proxy rule selecting the backend named by `X-S3Chaos-Route`. Restrict
this rule to the isolated qualification client and the four named backends.
The worker checks access directly through four different node origins.

## Execution

```sh
python -m unittest protocol.oidc.test_lifecycle

python -m protocol.oidc.lifecycle \
  --public-url "$PUBLIC" --work-dir "$NEW_PRIVATE_DIR" \
  --endpoint "$N1" --endpoint "$N2" --endpoint "$N3" --endpoint "$N4" \
  --admin-endpoint "$A1" --admin-endpoint "$A2" --admin-endpoint "$A3" --admin-endpoint "$A4" \
  --case sessions --case refresh --case services --case policy --case expiry
```

Pass four direct S3 origins in node order for data access and STS. Supply the four corresponding trusted RustFS management origins in the same order for provider inventory, authorization probes, policy changes and revocation. The worker uses the configured public origin for browser login, callback and logout. For older deployments serving both APIs on one origin per node, omit all four `--admin-endpoint` flags and leave `S3CHAOS_ADMIN_NODES` unset. A failed management request never switches to S3.

The qualification catalog and the distributed workflow accept `S3CHAOS_ADMIN_ENDPOINT` for the public Console origin (defaults to `S3CHAOS_ENDPOINT`) and `S3CHAOS_ADMIN_NODES` for the four direct management origins separated by commas. Configure both as environment secrets for the workflow. Explicit `--admin-endpoint` flags take precedence over the list. `RUSTFS_PROTOCOL_OIDC_ADMIN_URL` still identifies Keycloak.

Use a new directory for each invocation. Omit `--case` to run all configured
cases. An explicitly selected case fails if its required options are missing.
Use the same base command with the following options to exercise the
additional cases.

| Case and option | Expected observation |
| --- | --- |
| `--case switch --switch-nodes n1 n2` | n1 issues login state. RustFS keeps this state in the authorizing process. n2 returns HTTP 403 for missing state. A fresh login on one backend succeeds. |
| `--case providers --secondary-provider secondary` | A different issuer creates an independent user with its own resources. Logging out there preserves the primary session. |
| `--case rotation --rotate-keys` | A temporary Keycloak signing provider becomes active with the prior public key still available. Credentials before and after rotation work across all nodes. Cleanup restores the prior active key and JWKS inventory. |
| `--case recovery --control /absolute/path/to/control` | Discovery and browser login become unavailable while STS access continues. Node four restarts during the outage. Fresh login and direct STS exchange through the rejoined node succeed after service restoration. |

For the second provider configure the matching RustFS settings with suffix
`_secondary`, register its callback ending in `/secondary`, and supply
`RUSTFS_PROTOCOL_OIDC_SECONDARY_ISSUER`, `_SECONDARY_REALM`,
`_SECONDARY_CLIENT_ID` and `_SECONDARY_CLIENT_SECRET`. Its admin variables
default to the primary admin settings. Rotation requires permission to
manage components in the dedicated test realm. Only the component created
by that run is removed.

The control executable receives one argument, `stop-keycloak`,
`restart-node-4` or `start-keycloak`. It must wait for the requested
state and exit zero, within `--control-timeout` seconds per call (default
300). The worker passes PATH, HOME and SSH_AUTH_SOCK only. Put any required
deployment configuration in the controller. Service restoration runs in
a finally block, including when the outage assertions fail.

The recovery check treats the public provider list as a configuration
inventory. RustFS retains visible, enabled providers when network discovery
fails. Node four must show the same inventory after restart. The runner sends
direct `GET /rustfs/admin/v3/oidc/authorize/default` requests to that node
without following redirects. Before the outage it requires HTTP 302 with
the expected Keycloak endpoint, client, callback, PKCE S256 and matching
state cookie. During the outage the restarted node must return HTTP 400
InvalidRequest for the undiscovered default provider, without a redirect
or state cookie. After Keycloak returns, only this exact rejection permits
another observation, every two seconds for up to 90 seconds. A valid HTTP 302
with the original callback, fresh Console login and a new STS exchange on
node four are required. Review `startup_discovery` for recovery time and
attempt count and `discovery_authorize` events for each direct observation.

## Evidence and cleanup

The `sessions` case observes the Keycloak user session list before and after
each logout. `refresh` uses a standard client refresh grant and a new
AssumeRoleWithWebIdentity exchange. `expiry` waits until the actual issued
deadline and checks HTTP 400 ExpiredToken on each node. `policy` observes
fresh logins before and after changing the generated user's policy attribute
and the referenced policy. `services` compares S3 versions, table identity
and snapshot, authorized metadata updates, Parquet bytes, vector bucket and
index identity and vector values. It verifies the reader and writer through
both Console and STS, with denied access to the other fixture. On every
node the fixture owner checks the exact version history against the seed
and each acknowledged write. Duplicate, missing or unexpected versions
and delete markers fail the case. The report stores `version_ids` in
creation order and `current_version` for each check.

The work directory holds `report.json`, `reader.json` and `writer.json`.
Use the per-case status, recorded backend or direct origin, HTTP status
and cleanup result. The worker excludes passwords, tokens, signing
material, redirect URLs and raw error bodies from these artifacts.
Normal teardown revokes the test subjects' temporary sessions, deletes
their Keycloak accounts and RustFS policies and cleans owned test resources.
If interrupted, validate the generated fixture IDs, bucket names and
endpoints before using `python -m protocol.cross_node cleanup --state FILE`
on either fixture file. Check the generated test usernames, policy names
and temporary provider in the dedicated realm and restore services if
execution was forcibly terminated.

The relevant protocol references are the
[Keycloak Admin REST API](https://www.keycloak.org/docs-api/latest/rest-api/index.html),
[Keycloak OIDC endpoints](https://www.keycloak.org/securing-apps/oidc-layers)
and [OpenID Connect RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html).
