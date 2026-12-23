# Assign access and connect an application to Nexyom Access

Enter your application's actual UI and backend addresses in the Nexyom **Applications** screen. No application port is fixed by RBAC: each application's saved URLs determine the links shown in its **Application integration** panel. Entering those URLs registers connection metadata, but does not automatically wire up authentication or protect the application's routes.

## Application Configuration: six-tab integration workflow

The **Application Configuration** page now separates **General**, **Authentication**, **Authorization**, **Credentials**, **Integration Kit**, and **Validation**. Complete them in order: save the app and test backend reachability; select an existing IdP and configure the connected app's OIDC client/JWT contract; set the RBAC API URL reachable from the connected backend and a trusted scope source; configure backend/service credentials; generate and download the framework-specific kit; deploy it to the connected application; run real SSO and allow/deny/scope/revocation tests; then activate enforcement. Saving settings or passing a health check is not proof of deployment or authentication.

The Authentication tab stores only application client metadata and, for confidential clients, an encrypted client secret. It references existing identity-provider records; it does **not** duplicate AD bind credentials. Public browser clients must use authorization code with PKCE. The kit contains a secret-free `.env` template, Docker Compose environment wiring, instructions and a FastAPI or Express middleware example where supported. `RBAC_API_URL` must resolve from the **connected backend's** network. `localhost` inside one Compose project does not automatically address another project's API container.

For AD users, prefer **AD federation in Keycloak → application OIDC sign-in → Nexyom authorization**. Map AD `objectGUID` and groups into verified Keycloak token claims, including `ad_object_guid` and `groups`. The token must also have the expected issuer, audience, authorized client, and the registered `application_id`. Nexyom correlates `(issuer, sub)` and the verified AD GUID within the application's tenant database; it never merges users merely because emails match. First-time provisioning reads verified JWT claims, applies an active rule, and locks the resulting role/scope assignment. If no rule matches, access is denied. Revocation and deactivation override an immutable assignment.

The **Validation** tab reports each check independently. Backend, IdP, OIDC metadata and OIDC client checks can be run from Nexyom. A real application-user token can be checked with `POST /api/v1/application/validation/token`; admin-run read-only GET probes against a deployed protected endpoint can validate allow, deny, cross-scope and revocation behavior without storing that token. Browser SSO login remains **Pending** until a deployed application proves its callback flow; no health check or saved configuration marks it successful. A new transition to `Enforced` is blocked while mandatory checks are Pending or Failed. Existing Enforced applications remain Enforced when their configuration changes.

**Connected application dependency:** Nexyom cannot make an application's separate email/password form authenticate AD users by changing only RBAC configuration or DNS. The connected app must deploy SSO callback handling and authorization middleware/SDK (or trust a fully integrated gateway). This repository does not modify the connected application's source.

## 1. Register the application

In the Nexyom console, open **Applications → Register application** and enter:

| Field | What to enter |
| --- | --- |
| Application URL | Your application's UI origin, including its actual scheme, host, and port if needed |
| Environment | `Development`, `Staging`, or `Production` |
| Backend Base URL | Your application's API origin, including its actual scheme, host, and port if needed |
| Backend Framework | Your actual backend framework |
| Integration Method | `Middleware`, `SDK`, or `Gateway`, matching where your application will enforce decisions |
| Health Check Endpoint | The relative path exposed by your application backend, if it has one |

Save the generated **application ID** (`appId`). Select that application workspace before managing its users, resources, permissions, or roles. Its tenant database is separate from other applications. Open the application detail to review the saved URLs and open the assembled health endpoint; use **Edit configuration** to change them later. The optional *External client reference* is **not** the generated `appId` and does not configure Keycloak by itself. See [application configuration](./backend/app/api/schemas.py) and [application registration](./backend/app/services/catalog.py).


## 2. Create a permission and assign a role

All administration calls require a **platform-admin Keycloak access token**. In the selected application workspace:

1. In **Resources & Actions**, create an **Active** resource, for example `orders`, with available actions `read, update`. Action names must be lowercase letters/digits/`_`/`-` and start with a letter. This creates resource-action links and permissions such as `orders:read` and `orders:update`.
2. In **Roles**, create an **Active**, **Custom** role such as `OrderReader`. Check `orders → read` in its permission matrix. A role name alone grants nothing; it needs the permission grant.
3. In **Users**, ensure the user is **Active** and belongs to this same application. Edit the user and choose `OrderReader` in **Role assignment**. Alternatively, use the assignment API below. An administrator cannot assign a role to their own user account through this endpoint.
4. If access comes through a group, import the Keycloak group and its members into this application, then map that group to `OrderReader`. Creating a local group without user membership will not grant anyone access.

**Important identity check:** the tenant user's `subject` must match the Keycloak token's `sub` for the person whose access is evaluated. Merely adding a display name or email does not establish that mapping reliably. Directory import/sync populates subjects from Keycloak. For a manually created user, supply the real Keycloak subject as `config.subject` in `POST /api/v1/records/users`; the current UI form does not expose a subject field. Confirm the user and role are in the *same* `appId`. The decision evaluator also accepts a matching email/name, but using the immutable Keycloak `sub` is the reliable path. See [directory sync](./backend/app/api/directory.py), [user creation](./backend/app/services/catalog.py), and [decision evaluation](./backend/app/services/decisions.py).

For API-based assignment, first list IDs with `GET /api/v1/records/users?appId=<APP_ID>`, `GET /api/v1/records/roles?appId=<APP_ID>`, and `GET /api/v1/records/permissions?appId=<APP_ID>`. Then use an admin token:

```http
POST /api/v1/apps/<APP_ID>/role-permissions
Authorization: Bearer <PLATFORM_ADMIN_ACCESS_TOKEN>
Content-Type: application/json

{"role_id":"<ROLE_ID>","permission_id":"<ORDERS_READ_PERMISSION_ID>"}
```

```http
POST /api/v1/apps/<APP_ID>/assignments
Authorization: Bearer <PLATFORM_ADMIN_ACCESS_TOKEN>
Content-Type: application/json

{"user_id":"<USER_ID>","role_id":"<ROLE_ID>"}
```

The role's UI permission matrix and the first API call are two ways to grant the same permission; do not submit a duplicate grant. For a scoped assignment, include `scope_instance_id` in the second body. See [assignment and grant routes](./backend/app/api/access.py).

## 3. Connect your application backend

The recommended path is **your UI → your application backend → the RBAC API**. The application backend validates its user's login and calls the RBAC decision endpoint before a protected operation. It must reject the operation unless the decision is `ALLOW`; do not treat a timeout, `401`, `403`, or `503` as allow.

Configure your application backend (not this repository's `.env`) with the RBAC API base URL reachable **from that backend's network** and the generated application ID:

| Where your application backend runs | RBAC API base URL to use |
| --- | --- |
| Same host as RBAC | The RBAC API's configured host and published port, followed by `/api/v1` |
| Same container network as RBAC | The RBAC API's service DNS name and internal port, followed by `/api/v1` |
| Different host or network | A reachable RBAC API DNS name or gateway URL, followed by `/api/v1` |

The decision call is:

```http
POST /api/v1/decisions
Authorization: Bearer <KEYCLOAK_ACCESS_TOKEN>
Content-Type: application/json

{"appId":"<APP_ID>","principal":"<KEYCLOAK_USER_SUB>","resource":"orders","action":"read","scope":"","context":{}}
```

The response has `decision` (`ALLOW` or `DENY`), `reason`, `matchedPolicy`, and `trace`. The bearer token must be a valid Keycloak token for the configured realm and audience, not an unrelated application-issued JWT. A non-admin caller's token needs `application_id` equal to `<APP_ID>`. To evaluate *another* user's subject, the caller must be a platform admin or have `service_account=true`; use a confidential service credential **only on the backend**, never in the browser. The user identified by `principal` still needs an active tenant record and a role grant. See [token validation](./backend/app/core/security.py) and [decision route](./backend/app/api/access.py).

If your application uses its own login token, that token cannot be passed directly to Nexyom Access unless it is actually a Keycloak-issued token with the required issuer and audience. Integrate its login with Keycloak or have the trusted application backend obtain a suitable Keycloak service token and map its local user to the matching Keycloak `sub`. Registering the application's URL alone does not perform this mapping.

You can import the application's OpenAPI JSON into **API Discovery** and map protected routes to resource/actions, but that mapping is catalog metadata. The application backend still needs middleware/code that calls `/decisions` and enforces the result. Authentication endpoints should not be mapped as RBAC-protected routes. See [endpoint discovery](./backend/app/api/discovery.py).

## 4. Verify and troubleshoot the connection

In **Applications**, open the application's detail panel. The **Application integration** section displays the saved frontend and backend URLs and builds the health link from the saved backend URL and health path. Click **Check connection** to have the RBAC server request that saved health endpoint. The result appears below the button as **Connection successful** or a failure reason (missing settings, unreachable backend, or an HTTP error). If it fails, edit the application's URLs/path and confirm that its backend is listening at the configured address. If RBAC runs in a container, `localhost` in a saved backend URL refers to that container, not your host machine; choose an address reachable from the RBAC server. You can also open the link to inspect the endpoint in your browser. A successful check proves health-endpoint reachability only; it does not test whether RBAC middleware is installed.

Server-to-server calls from your application backend to RBAC do **not** need browser CORS. If you deliberately call RBAC directly from an application browser, its UI origin must be allowed by RBAC `CORS_ORIGINS` and the browser must have a suitable Keycloak user token. `CORS_ORIGINS` is deployment configuration in `backend/.env`, not the per-application registration field; changing an application URL in the UI does not update CORS or Keycloak redirect settings. Never expose a service-account credential in the browser.

For an unexpected decision, check the response `reason` and `trace`, then confirm: correct `appId`; Keycloak `sub` matches an active user; resource, action, and permission are active; the role is active and granted to that user or their synced group; scope matches; and no active deny policy applies. Use `POST /api/v1/simulate` with a platform-admin token to evaluate without writing a decision/audit record.

The Integration panel reads saved configuration; it does not provision or modify your external application. Confirm the actual authorization result with a valid token and a decision request for the intended user.
