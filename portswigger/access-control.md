# Broken Access Control — Four Labs, One Class of Bug

**Platform:** PortSwigger Web Security Academy · **Date:** November 2026
**Author:** [Jbali Aloui](https://github.com/aloui-sec)

> Broken Access Control is the #1 entry in the OWASP Top 10 and the most frequently
> accepted class in bug bounty programs. It is also the one that requires the least
> tooling and the most attention. These four labs cover vertical escalation, exposure
> in the frontend, client-controlled state, and horizontal escalation (IDOR).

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

## 6. Findings

| # | Finding | Severity |
|---|---------|----------|
| 1 | Admin panel reachable without authentication | Critical |
| 2 | Sensitive administrative path disclosed in `robots.txt` | Medium |
| 3 | Administrative path disclosed in client-side JavaScript | Medium |
| 4 | Administrator role read from a client-controlled cookie — privilege escalation to admin | Critical |
| 5 | IDOR on `/my-account?id=` — any user can read another user's account data and API key | Critical |
| 6 | Authorisation enforced only in the UI, never server-side (labs 2 and 3) | Critical |

---

## 7. Remediation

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

## 8. A repeatable access-control checklist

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

## 9. Lessons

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

---

## 10. References

- PortSwigger — [Access control vulnerabilities](https://portswigger.net/web-security/access-control)
- OWASP Top 10 (2021) — A01: Broken Access Control
- OWASP — Authorization Cheat Sheet

---

<sub>Published as part of a public learning log. All labs were performed on
PortSwigger's intentionally vulnerable training environments. Lab instance
identifiers and data are disposable.</sub>
