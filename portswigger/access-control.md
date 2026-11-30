# Broken Access Control — Twelve Labs, One Class of Bug

**Platform:** PortSwigger Web Security Academy · **Date:** November 2026
**Author:** [Jbali Aloui](https://github.com/aloui-sec)

> Broken Access Control is the #1 entry in the OWASP Top 10 and the most frequently
> accepted class in bug bounty programs. It is also the one that requires the least
> tooling and the most attention. These twelve labs cover vertical escalation,
> exposure in the frontend, client-controlled state, mass assignment, both predictable
> and unpredictable forms of horizontal escalation (IDOR), and three ways a correctly
> placed access-control check is still circumvented.

---

## 1. The one question that finds these bugs

Every access control test reduces to a single question asked at every request:

> **"Does the server verify that *this* user may perform *this* action on *this*
> object?"**

There are three ways to answer "no", and they map exactly onto the lab categories:

| Failure | Meaning | Example |
|---|---|---|
| **Vertical** | A lower-privileged user reaches higher-privileged functionality | normal user opens the admin panel |
| **Client-controlled** | The privilege level arrives from the client | cookie says `Admin=false` |
| **Horizontal (IDOR)** | A user reaches another user's object at the same privilege level | `?id=wiener` changed to `?id=carlos` |

---

## 2. Lab 1 — Unprotected admin functionality

**Path:** `/robots.txt`

```
User-agent: *
Disallow: /administrator-panel
```

`/administrator-panel` loaded the full admin interface **with no authentication**.
Deleting a user required one click.

**Two findings in one request.** The admin panel is unauthenticated — that is the
critical issue. But the discovery method is also worth reporting: `robots.txt` is
public by definition, and its purpose is to tell crawlers which paths exist. Listing
sensitive paths there converts a hidden feature into a documented one.

**Lesson:** `robots.txt` is not access control. It is a map for anyone who reads it
first.

---

## 3. Lab 2 — Unpredictable URL is not protection

`robots.txt` was absent. The admin path (`/admin-hrrgox`) appeared in the page's
JavaScript:

```javascript
var isAdmin = false;
if (isAdmin) {
    adminPanelTag.setAttribute('href', '/admin-hrrgox');
    adminPanelTag.innerText = 'Admin panel';
}
```

Two layers of false protection:

1. **The path is in the client.** Anything shipped to the browser is public —
   JavaScript, HTML comments, hidden form fields, source maps.
2. **The server never checks the role.** It serves `/admin-hrrgox` to anyone who
   knows the string.

The `if (isAdmin)` block only hides a link from the screen. It controls **rendering**,
not **authorisation**. An attacker bypasses it by typing the URL.

**Lesson:** a secret path is obfuscation. Security lives where the response is
generated, not where it is displayed.

---

## 4. Lab 3 — Privilege level controlled by the client

After logging in as `wiener`, the login response contained:

```
Set-Cookie: Admin=false; Secure; HttpOnly
```

The application asks the **browser** whether the user is an administrator. The browser
is under the attacker's control, so the answer is whatever the attacker wants.

### Exploitation

Modify the cookie on an authenticated request and change the path:

```
GET /admin HTTP/2
Cookie: session=<session>; Admin=true
```

`200` — full administrative interface. The same request against
`/admin/delete?username=carlos` removes a user.

### Tooling note

Burp's *Match and replace* rule with type `Request header` and a literal match of
`Admin=false` did not fire, because that type matches a complete header line — and the
target string is a fragment of the `Cookie:` header. The working rule is a regex:

| Field | Value |
|---|---|
| Type | `Request header` |
| Match | `Cookie: (.*)Admin=false` |
| Replace | `Cookie: $1Admin=true` |
| Regex match | enabled |

`(.*)` captures the session identifier so it does not need to be hard-coded; `$1`
replays it. Repeater achieves the same result deterministically and is the better tool
while learning — Match and replace is for bulk, automated testing later.

**Lesson:** `HttpOnly` and `Secure` do not make a cookie trustworthy. They stop
JavaScript from reading it and stop plaintext transport; they do not stop the client
from editing it. Any privilege decision that depends on client-supplied state is a
vulnerability, whether it arrives as a cookie, a hidden field, or a JWT claim.

---

## 5. Lab 4 — IDOR: the object identifier decides whose data you see

```
GET /my-account?id=wiener      -> my account
GET /my-account?id=carlos      -> carlos's account, including his API key
```

The application authenticates the session correctly and then fetches the object using
a **user-supplied identifier**, without checking that the object belongs to the
session's user. The response served `carlos`'s API key to `wiener`'s session.

This is the horizontal failure, and it is the one that pays:

- `?id=1234` → `?id=1235` (adjacent user)
- `?invoice=1001` → `?invoice=1002` (someone else's invoice — often with their address)
- `?file=report.pdf` → `?file=other-company-report.pdf`
- numeric IDs are enumerable even when they are long

**Lesson:** authentication answers *"who are you"*. Authorisation answers *"may you
touch this object"*. The second question is the one applications forget, and it must be
asked **for every object, on every request**.

---

## 6. Lab 5 — Mass assignment: the role arrives in the JSON body

The profile update is a JSON POST:

```http
POST /my-account/change-email
{"email":"7ama@normal-user.net"}
```

The response hands back the whole user object — including the field the UI never
shows:

```json
{
  "username": "wiener",
  "email": "7ama@normal-user.net",
  "apikey": "...",
  "roleid": 1
}
```

`roleid` appears in the response but not in the form. That is the invitation. Adding it
to the request:

```json
{"email":"test2@normal-user.net","roleid":2}
```

The account is now an administrator. `/admin` opens and the delete action works.

Two mistakes on the way, both instructive:

- Resubmitting **the same email** returned `500`. The application rejects a duplicate
  address regardless of the role field. Changing one variable at a time (email first,
  then the payload field) separates the two causes.
- A JSON object with a **duplicate key** also produced inconsistent behaviour. Clean
  payloads, one field at a time.

**Why it works:** the server almost certainly does
`for k, v in body.items(): user[k] = v`, or binds the JSON straight onto the model. Any
field the developer did not think about becomes settable by the client.

**Fix:** accept an explicit allowlist of fields. `roleid` must never be assignable
through a user-facing endpoint, whatever the payload contains.

---

## 7. Labs 6–8 — IDOR with identifiers that are not enumerable

Three variations show that unguessable identifiers do not fix IDOR — they only change
where the identifier comes from.

### 7.1 Unpredictable user IDs

`/my-account?id=` now takes a GUID, so it cannot be guessed. It can be **found**:

```
https://<lab>/blogs?userId=3f7a9b2c-1d4e-...
```

Every blog post links to its author through a `userId` parameter. That identifier is
the same identifier the account endpoint accepts. Reading a post written by `carlos`
discloses his GUID, and `/my-account?id=<carlos-guid>` returns his account and API key.

**Lesson:** a GUID is only as secret as its least careful use. Any place the application
exposes an object identifier — links, comments, APIs, emails, JSON — is a source of
identifiers for every *other* endpoint.

### 7.2 Data leakage in a redirect

Changing `id=carlos` returned `302 Found` to the login page. The browser showed a login
form. The response body, however, contained the full account page:

```
HTTP/1.1 302 Found
Location: /login
...
Your API Key is: Qcqnfkwo9ArYexIxbVeu1HO9zWhJ8mvr
```

The server built the page, decided the requester was not authorised, and then
*redirected* — without discarding the body it had already generated. In Burp the
response is visible in full.

**Lesson:** a status code is not a boundary. `302`, `403` and `404` responses can all
carry data. Always read the body, not just the status line.

### 7.3 Password disclosure in the HTML

Opening `/my-account?id=administrator` as `wiener` rendered the administrator's account
page, including the change-password form with the current password pre-filled:

```html
<input required type="password" name=password value='2z4373qmgqdtfimvblp5' />
```

That value authenticated the administrator account. (A browser password manager
autofilled a stale saved password on the first attempt and returned *Invalid username
or password* — the credential was correct; the browser was wrong. Manual entry, or a
Repeater request, is the deterministic route.)

**Lesson:** anything placed in HTML reaches the client. Sensitive values must never be
rendered into a form field "for convenience".

---

## 8. Lab 9 — Classic IDOR on a numeric filename

```
/download-transcript/2.txt     <- my chat transcript
/download-transcript/1.txt     <- someone else's
```

A live-chat feature exposes each transcript as a numbered file. Incrementing the
number returned `carlos`'s transcript, which contained his password in plain text. That
password authenticated his account.

No GUID, no encoding, no obfuscation — a sequential integer and a missing ownership
check. This is the shape most IDOR bounties take: invoices, receipts, support tickets,
exported reports.

**Lesson:** any number in a URL is a prompt to try its neighbours. `0`, `1`, `±1` costs
nothing and regularly pays.

---

## 9. Labs 10–12 — the check exists, and it is bypassed

The first nine labs are missing checks. These three have the check — in the wrong
place, or in the wrong layer. They are harder to spot in code review and far more
common in production.

### 9.1 Path-based controls can be circumvented with a header

`/admin` returned `403 Forbidden` from the front end. Sending:

```http
GET / HTTP/2
X-Original-URL: /admin
```

returned `200` with the full admin interface. The front-end proxy authorises based on
the request path it sees; the application framework honours `X-Original-URL` and
internally rewrites the path to `/admin`. Two layers, two different ideas of "the
path".

Deleting a user required the query string on the visible URL, because the front end
blocks a query on a protected path:

```http
GET /?username=carlos HTTP/2
X-Original-URL: /admin/delete
```

**Fix:** strip routing headers (`X-Original-URL`, `X-Rewrite-URL`,
`X-Forwarded-Prefix`) at the edge, and enforce authorisation in the application, not
only at the proxy.

### 9.2 Method-based controls can be circumvented

`POST /admin-roles` was protected. `GET /admin-roles?username=wiener&action=upgrade`
was not — it answered:

```
Missing parameter 'username'
```

That response is the giveaway: the endpoint executed and simply wanted more input. The
authorisation check was attached to the `POST` handler only, and the router accepted the
same route under `GET`.

**Fix:** authorise at the route/controller level, not inside one HTTP method's handler.
Then test every method against every protected route — Burp's *Change request method*
does it in one click.

### 9.3 Multi-step workflows with one unprotected step

Upgrading a user is two requests:

```http
POST /admin-roles      username=carlos&action=upgrade              -> confirmation page
POST /admin-roles      username=carlos&action=upgrade&confirmed=true   -> executes
```

Only the first step checked authorisation. The second executes the change — and it can
be called directly, skipping step one entirely. Replayed with `username=wiener` from a
non-admin session, it promotes the attacker.

(A practical note: after logging out of the admin account, the replayed request
returned `401` because the session it carried had been invalidated on logout. Sessions
are per-login state; a saved request is dead the moment the session ends. Always capture
a fresh request after switching accounts.)

**Fix:** authorise every step of a workflow independently. The server must not assume a
request is legitimate because it looks like step 2 — steps can be called out of order,
twice, or not at all.

---

## 10. Findings

| # | Finding | Severity |
|---|---------|----------|
| 1 | Admin panel reachable without authentication | Critical |
| 2 | Sensitive administrative path disclosed in `robots.txt` | Medium |
| 3 | Administrative path disclosed in client-side JavaScript | Medium |
| 4 | Administrator role read from a client-controlled cookie — privilege escalation to admin | Critical |
| 5 | IDOR on `/my-account?id=` — any user can read another user's account data and API key | Critical |
| 6 | Authorisation enforced only in the UI, never server-side (labs 2 and 3) | Critical |
| 7 | Mass assignment on `POST /my-account/change-email` — `roleid` accepted from the client, privilege escalation to admin | Critical |
| 8 | Unpredictable user IDs are disclosed through the `userId` parameter of blog author links | Medium |
| 9 | IDOR response body leaked in a `302 Found` — API key disclosed despite the redirect | High |
| 10 | IDOR on `/my-account?id=` discloses another user's **plaintext password** in the HTML | Critical |
| 11 | IDOR on `/download-transcript/<n>.txt` — sequential identifiers expose other users' chat transcripts and credentials | Critical |
| 12 | Path-based access control bypassed with `X-Original-URL` — proxy and application disagree on the effective path | Critical |
| 13 | Method-based access control bypassed — `POST` protected, `GET` on the same route unprotected | Critical |
| 14 | Multi-step workflow with one unprotected step — the executing request can be replayed directly | High |

---

## 11. Remediation

1. **Deny by default.** Every endpoint, controller and API route requires an explicit
   authorisation check; absence of a check must fail closed.
2. **Enforce authorisation server-side, on every request.** Hiding a link in
   JavaScript is a UX decision, never a security control.
3. **Never derive privilege from client input.** Roles belong in the server-side
   session store or a signed token validated on the server. A cookie value, a hidden
   field or an unsigned JWT claim is attacker-controlled.
4. **Scope every object lookup to the session user.** The query itself should carry
   the constraint:
   ```sql
   SELECT * FROM accounts WHERE id = ? AND owner_id = ?
   ```
   not "fetch by id, then check later".
5. **Avoid predictable identifiers where possible** (UUIDv4 or ULID). This is defence
   in depth, not a fix — authorisation is the fix.
6. **Use unguessable admin paths for nothing.** Treat the admin interface as
   authenticated infrastructure, not as a secret URL.
7. **Log and alert on authorisation failures.** A single session generating many
   `403`s is an enumeration signal; a session requesting IDs it does not own is an
   active attack.

---

## 12. A repeatable access-control checklist

For each request that touches an object or a privileged function:

```
[ ] Is the request authenticated at all?          (strip the cookie -> 401?)
[ ] Does it check role server-side?               (change method/path -> still 403?)
[ ] Is the object scoped to my user?              (swap id -> someone else's data?)
[ ] Can I reach it with a lower-privileged user?  (vertical escalation)
[ ] Is a privileged path/client state exposed?    (robots.txt, JS, cookies, hidden fields)
[ ] Does the API enforce the same rules as the UI? (UI blocks, API does not)
```

That last line is where most real-world bounties come from: the web interface hides a
button, the underlying API accepts the request anyway.

---

## 13. Lessons

1. **Access control is the cheapest class of bug to find and the most expensive to
   miss.** No tools required — only the habit of asking "whose object is this?".
2. **`robots.txt` and JavaScript are disclosure, not protection.** Both are served to
   everyone.
3. **Client-side state is attacker-controlled state.** Cookies, hidden fields and
   tokens are inputs, not facts.
4. **`HttpOnly` protects against XSS, not against tampering.**
5. **IDOR is a missing `WHERE` clause.** The fix is in the query, not in the UI.
6. **Always test the API behind the UI.** The interface is a client too, and often the
   only place where the restriction was implemented.
7. **Read Burp's match rules carefully.** A literal match on a header fragment fails
   silently; a regex on the full line works. Silent tooling failures look like
   application behaviour.
8. **Mass assignment is a request-shape bug.** If the response object shows a field
   the form does not, try sending that field back.
9. **A GUID is not a secret — it is an identifier.** Wherever it appears, it can be
   reused against a different endpoint.
10. **`302`, `403` and `404` can all carry data.** Read the body, never the status line
    alone.
11. **Browsers lie in both directions.** Autofill submits stale credentials, and the
    address bar hides the response body. Burp is the source of truth.
12. **Try the neighbours.** `±1` on any numeric identifier is the cheapest test in this
    entire class of bugs.
13. **Try every HTTP method on every protected route.** `GET`, `POST`, `PUT`, `PATCH`,
    `DELETE`, `HEAD`, `OPTIONS` — the check is often bound to one of them.
14. **Look for routing headers.** If the proxy and the app disagree about which path
    they are handling, the proxy is not in the request path you think it is.
15. **Attack the workflow, not just the endpoint.** The step that performs the action
    can be called directly, twice, or out of order.
16. **A saved request dies with its session.** Re-capture after every login change —
    `401` on a replay usually means stale state, not a broken exploit.

---

## 14. References

- PortSwigger — [Access control vulnerabilities](https://portswigger.net/web-security/access-control)
- OWASP Top 10 (2021) — A01: Broken Access Control
- OWASP — Authorization Cheat Sheet

---

<sub>Published as part of a public learning log. All labs were performed on
PortSwigger's intentionally vulnerable training environments. Lab instance
identifiers and data are disposable.</sub>
