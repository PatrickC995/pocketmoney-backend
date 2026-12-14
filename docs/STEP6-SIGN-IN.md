# Step 6: sign in and issue tokens

Implemented against `setting-up-login-system`, base commit `47ee6f1`.
No V1 changes, database migration, or new Maven dependency are needed.

## What changed

- `auth/dto/SignInRequest.java`: email/password validation and redacted logging.
- `auth/dto/SignInResponse.java`: access token, token type, lifetime, safe user DTO.
- `auth/SignInService.java`: generic credential verification with a dummy hash for
  unknown accounts; transactional session and refresh-hash creation.
- `auth/AuthTokenService.java`: 32-byte SecureRandom secrets, SHA-256 refresh
  hashes, HS256 access JWT issuance. SHA-256 is only for high-entropy refresh
  secrets; account passwords continue to use Argon2id.
- `config/JwtConfig.java`: signing key loading; explicit HS256, issuer, audience,
  timestamps, and UUID subject/session claim validation. No provider discovery.
- `auth/FailedSignInLimiter.java`: five failed attempts per direct client IP in
  fifteen minutes; also reserves in-flight attempts to bound concurrent work.
  Returns 429 and Retry-After when blocked. Successful attempts do not reset
  failures. It is bounded in memory and expires entries.
- `auth/AuthController.java`: POST sign-in, no-store response, host-only
  refresh_token cookie. The raw refresh secret is never included in JSON.
- `auth/AuthExceptionHandler.java`: generic 401 and rate-limit 429 responses.
- `config/SecurityConfig.java`: permits sign-in; enables JWT bearer validation.
- `application-local.properties`: permits the refresh cookie on local HTTP.
- Unit, MVC/security, JWT, limiter, and opt-in PostgreSQL tests.

All Java paths above are relative to:
`src/main/java/com/chorechallenge/pocketmoney_backend/`.

## Apply the patch on Windows

Download `step6-sign-in.patch`. In PowerShell, from your backend folder:

```powershell
Set-Location "$env:USERPROFILE\Documents\Pocketmoney\pocketmoney-backend"
git switch setting-up-login-system
git status --short
git apply --check "$env:USERPROFILE\Downloads\step6-sign-in.patch"
git apply "$env:USERPROFILE\Downloads\step6-sign-in.patch"
```

The patch targets the reviewed branch revision. If --check reports a conflict,
stop and keep your local changes; do not reset or force the patch. After applying,
reload Maven in IntelliJ. The patch has not been pushed to GitHub.

## Generate the signing secret

Run this once in Windows PowerShell:

```powershell
$jwtKeyBytes = New-Object byte[] 32
$jwtKeyGenerator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$jwtKeyGenerator.GetBytes($jwtKeyBytes)
$jwtKeyGenerator.Dispose()
$env:JWT_SECRET_BASE64 = [Convert]::ToBase64String($jwtKeyBytes)
$env:JWT_SECRET_BASE64
```

The last command displays your secret locally so you can copy it into IntelliJ.
Keep it private. Do not put it in Git, screenshots, chat, or committed properties.
Reuse the same key between ordinary restarts; a new key invalidates old JWTs.

In IntelliJ's application run configuration add:

- `JWT_SECRET_BASE64`: the generated Base64 value
- `SPRING_PROFILES_ACTIVE`: `local`
- Keep the existing DB_URL, DB_USERNAME, and DB_PASSWORD values.

Add JWT_SECRET_BASE64 to Maven Runner's environment variables too, because the
existing contextLoads test starts the whole application. The local profile is
only needed when testing HTTP cookies, not for database tests.

For terminal startup, set your existing DB_* variables in the same PowerShell
session, then:

```powershell
$env:SPRING_PROFILES_ACTIVE = "local"
.\mvnw.cmd spring-boot:run
```

Without the local profile the refresh cookie has Secure=true and needs HTTPS.
No secret fallback is committed: missing, malformed, or short keys fail startup.

## Postman: obtain CSRF token first

1. Start PostgreSQL and the backend.
2. Send GET `http://localhost:8080/api/auth/csrf`, with No Auth.
3. Copy `token` from the JSON response. Retain Postman's JSESSIONID cookie.
4. Send POST `http://localhost:8080/api/auth/sign-in`, with No Auth.
5. Add Content-Type: application/json and X-CSRF-TOKEN: the copied token.
6. Use the email and password of an account you actually registered:

```json
{
  "email": "patrick@example.com",
  "password": "a sufficiently long test passphrase"
}
```

Expected 200 response:

```json
{
  "accessToken": "eyJ...",
  "tokenType": "Bearer",
  "expiresIn": 600,
  "user": {
    "userId": "a-uuid",
    "familyId": "a-uuid",
    "name": "Patrick",
    "email": "patrick@example.com"
  }
}
```

The response includes Cache-Control: no-store and a Set-Cookie header with:

- refresh_token=<opaque random value>
- HttpOnly
- Path=/api/auth
- SameSite=Strict
- No Domain attribute (host-only)
- Max-Age no greater than the remaining seven-day session lifetime
- Secure in the default configuration; omitted in the local HTTP profile

The CSRF JSESSIONID cookie is separate from the authentication session stored in
PostgreSQL. Signup does not authenticate you. JWT bearer authentication does not
save a login into that HTTP session.

JWT payloads contain sub, sid, iss, aud, iat, exp. No passwords, refresh secrets,
email, or family permissions are included. To call future protected routes send
Authorization: Bearer <accessToken>. There is not yet a /me endpoint; receiving a
404 for a nonexistent route is not a token-validation test.

## Check PostgreSQL in DBeaver

```sql
SELECT s.id, s.user_id, s.created_at, s.expires_at, s.revoked_at,
       r.token_hash, r.expires_at AS refresh_expires_at
FROM auth_sessions s
JOIN refresh_tokens r ON r.session_id = s.id
ORDER BY s.created_at DESC;
```

Expect one new session and one refresh row for each successful sign-in, matching
expiry times, and a 64-character hexadecimal token_hash different from the raw
cookie. Multiple successful sign-ins intentionally create separate sessions.

Record the session count for your test user. A wrong password, an unknown valid
email, or an inactive account must produce the same 401 message:
`Email or password is incorrect`, with no new session and no new refresh cookie.
An old cookie already in Postman's jar is not evidence a failed response set one.
Check response headers specifically.

For an inactive-account test, change only your test account's is_active to false,
attempt sign-in, then restore it to true. Do not alter unrelated records.

After five failed attempts from the same IP, the next attempt returns 429 with
Retry-After. This includes correct credentials while the IP is blocked. Wait for
the fifteen-minute window (a local process restart also clears this in-memory
limiter). Missing CSRF returns 403 before the sign-in service. Invalid JSON or
invalid request fields return 400.

## Run tests

With Java 25, PostgreSQL, DB_* and JWT_SECRET_BASE64 configured:

```powershell
.\mvnw.cmd clean test
```

To include the PostgreSQL transaction tests:

```powershell
$env:RUN_AUTH_DB_TESTS = "true"
.\mvnw.cmd test
Remove-Item Env:RUN_AUTH_DB_TESTS
```

The opt-in tests create uniquely named test accounts and delete only their own
records afterwards. Prefer a separate development/test database. They test real
session/hash persistence, no session for rejected credentials, and rollback of
both inserts if JWT signing fails. The existing contextLoads test also requires
your database connection. Unit and MVC tests use a clearly labelled test-only key.

## Verification in the authoring environment

Full Maven verification was blocked by DNS resolution of repo.maven.apache.org.
The authoring environment also has a Java 21 runtime, no javac, and no Docker; your project targets
Java 25. The POM and Java target were not changed. The added test suite must be run
on your configured machine; it is not claimed to have passed here.

## Before a public deployment and next steps

This process-local IP limiter is suitable for this single-instance learning step.
For public hosting put failed-attempt counters in a shared store or enforce a
shared edge policy. Otherwise restarts reset the limit and instances have separate
budgets. Configure trusted proxy/client-IP handling at deployment time; the
application deliberately ignores arbitrary forwarded client headers. Behind a
proxy, getRemoteAddr may identify the proxy and group users until this is set up.
Add rate protection for signup as well before public exposure.

Refresh rotation, sign-out, per-request current user/session revocation checks,
/me, React/CORS integration, and deployment settings remain for later steps.
Current resource-server validation checks JWT signatures and claims only. It does
not yet consult the session table on every request, so changing a session's
revoked_at will not yet invalidate a JWT before its ten-minute expiry.
