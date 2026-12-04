# Business Logic — Four Labs, One Wrong Assumption

Business logic bugs are not memory errors. Nothing crashes, no payload is malformed, no scanner flags anything. Every request is *valid*. The application simply believes something that is not true — about the **client**, about the **order of events**, about the **state of a session**, or about **who the user is**.

All four labs below were solved on PortSwigger Web Security Academy, Practitioner level, in a single session.

---

## 1. The one question

For every state-changing feature, ask:

> **Which is the source of truth here — the client's version of reality, or the server's?**

A business logic bug appears wherever the answer is "the client's", or wherever the server trusts that a sequence of events happened simply because it usually does.

---

## 2. Lab — Excessive trust in client-side controls

**Goal:** buy a $1337.00 jacket with $100 of store credit.

### Observation

Adding an item to the cart sends:

```http
POST /cart HTTP/2
Content-Type: application/x-www-form-urlencoded

productId=1&redir=PRODUCT&quantity=1&price=133700
```

The product page advertises `$1337.00`. The request carries `price=133700` — the same number, in cents, **submitted by the browser**.

The price is not looked up server-side. It is taken from the form.

### Exploit

Change exactly one value, keeping everything else byte-identical:

```http
price=1
```

The cart then shows:

```
Lightweight "l33t" Leather Jacket   $0.01   Qty: 2
Total:                              $0.02
```

### Proof that it worked

The order confirmation contradicts itself:

```
Price    $1337.00    Qty 2
Total    $0.02
Store credit: $99.98
```

The catalogue says $1337.00, the total says $0.02, and the credit moved by exactly $0.02. **Two different prices for the same line item in one page** — the server never resolved which one was real.

### Root cause

Two sources of truth for the same value: the product catalogue and the request body. The server uses the one it was given.

### Fix

Never accept a price, total, discount or currency from the client. Accept an **identifier**, and resolve every monetary value server-side from the catalogue at the moment of the transaction.

---

## 3. Lab — Insufficient workflow validation

**Goal:** buy the same jacket.

### Observation

Placing an order produces two requests, not one:

```http
POST /cart/checkout                                    → 303 See Other
      Location: /cart/order-confirmation?order-confirmed=true

GET  /cart/order-confirmation?order-confirmed=true     → 200 OK
```

The first request checks the balance — with an empty wallet it returns:

```http
HTTP/2 302 See Other
Location: /cart?err=INSUFFICIENT_FUNDS
```

So the check exists. The question is **which request actually creates the order**.

The answer: the second one. `order-confirmation` creates the order and does not re-check payment, because it was written on the assumption that only a successful checkout can reach it.

### Exploit

1. Buy any affordable item, and capture the `GET /cart/order-confirmation?order-confirmed=true` request.
2. Put the unaffordable jacket in the cart.
3. Send the captured confirmation request **unchanged**.

The order completes; the credit is not touched.

### Proof

```
Store credit after the affordable purchase : $94.85
Store credit after the jacket "purchase"   : $94.85   ← unchanged
Jacket held                               : yes
```

### Root cause

The authorisation decision and the state transition live in **different requests**. The first one is protected; the second one trusts that the first one happened.

### Fix

Every state transition must validate its own preconditions. The confirmation endpoint should verify that a paid, pending order exists for this session — not assume that reaching the endpoint implies payment.

---

## 4. Lab — Authentication bypass via flawed state machine

**Goal:** reach the admin panel and delete `carlos`.

### Observation

After `POST /login`, the application redirects to a role-selection page:

```http
GET /role-selector    → 200 OK
```

Navigating to `/admin` from that page fails:

```
Admin interface only available if logged in as an administrator
```

### The detail that matters

Changing the URL is not enough. The `GET /role-selector` request still executes — and **that request is what writes the role into the session**.

The role is not assigned at login. It is downgraded when the selector is served.

### Exploit

With interception on:

1. `POST /login` → **Forward**
2. `GET /role-selector` → **Drop**
3. Turn interception off and browse to the home page or `/admin`

The role was never written down, so the session keeps its default: **administrator**.

### Proof

The admin panel renders with the full user list, and `carlos` is deleted:

```
User deleted successfully!
Admin panel | My account
```

### Root cause

The application grants the highest privilege by default and relies on a later request to reduce it. Any path that avoids that request leaves the account privileged.

### Fix

Deny by default. Assign the least privilege at session creation, and require an explicit, validated action to elevate it.

---

## 5. Lab — Weak isolation on dual-use endpoint

**Goal:** take over the `administrator` account and delete `carlos`.

### Observation

The "change password" form sends:

```http
POST /my-account/change-password HTTP/2
Content-Type: application/x-www-form-urlencoded

csrf=7HXUW…&username=wiener&current-password=peter&new-password-1=peter2&new-password-2=peter2
```

Three distinct jobs in one request:

| Parameter | Job |
|---|---|
| `username` | **which** account is being changed |
| `current-password` | **proof** that the caller owns that account |
| `new-password-1/2` | the new value |

This is a **dual-use endpoint**: the same handler serves a normal user changing their own password and an administrator changing anyone's. The server is written to trust the `username` in the body rather than the identity in the session.

### Exploit

1. Send the request to Repeater.
2. Remove the `current-password` parameter **and its trailing `&`**, so the body stays well-formed:

```
csrf=7HXUW…&username=wiener&new-password-1=peter2&new-password-2=peter2
```

3. The response is `200` with no error — but `200` is not evidence. **Verify by logging in.**
4. Change one more value: `username=administrator`, with a password of my choosing.
5. Log out and log in as `administrator`.

### Proof

The login succeeds with the password I set, the admin panel is reachable, and `carlos` is deleted:

```
User deleted successfully!
Admin panel | My account
```

### Root cause

Two failures stacked:

1. **The proof of ownership is optional.** Removing `current-password` does not abort the change; the handler simply skips the verification it was supposed to perform.
2. **The target account comes from the request body, not the session.** Once the proof is gone, the only thing left deciding *whose* password changes is a value the attacker types.

### Fix

- Derive the target account from the authenticated session. Never accept a username in a body for an action that modifies an account.
- Validate required parameters by **allow-list**: if `current-password` is absent, reject the request — do not skip the check.
- Keep administrative and self-service operations in separate handlers with separate authorisation middleware.

---

## 6. The four assumptions

| Lab | What the application assumed | Why it was false |
|---|---|---|
| Client-side controls | the client sends the price it displayed | the client sends whatever it wants |
| Workflow validation | only a paid checkout can reach confirmation | any request can reach confirmation |
| Flawed state machine | every user completes role selection | a user can drop one request |
| Dual-use endpoint | a user only names their own account | a user names any account it likes |

All four are the same mistake in different clothing: **the server trusting a narrative instead of verifying a fact.**

---

## 7. Findings table

| # | Lab | Class | Impact | Severity |
|---|---|---|---|---|
| 1 | Excessive trust in client-side controls | Business logic — price tampering | purchase at arbitrary price | High |
| 2 | Insufficient workflow validation | Business logic — missing step validation | goods obtained without payment | High |
| 3 | Flawed state machine | Auth bypass — privilege by default | full admin access, user deletion | Critical |
| 4 | Weak isolation on dual-use endpoint | Broken authentication — IDOR | account takeover of any user, including admin | Critical |

---

## 8. Remediation

1. **Resolve money server-side.** The client sends an identifier; the server resolves price, discount, tax and total from its own catalogue, inside the transaction.
2. **Validate every step's preconditions on the step itself.** "The user reached this endpoint" is not evidence that anything before it happened.
3. **Deny by default.** New sessions start with the least privilege. Elevation is an explicit, logged action.
4. **Make state transitions atomic.** If two requests are needed to complete one business event, the second must be able to prove the first happened — an order id with a verified payment state, not a redirect.
5. **Derive identity from the session, never from the body.** Any parameter that names an account is an authorisation decision, and authorisation decisions are not made by the caller.
6. **Reject missing security parameters; do not skip them.** An absent `current-password` is an error, not a shortcut.
7. **Log and alert on impossible transitions** — a confirmation with no preceding payment is not a user mistake, it is an attack.

---

## 9. Testing checklist

- [ ] Does any request carry a price, total, discount, quantity or currency? Change it.
- [ ] Does the flow have numbered steps? Jump from step 1 to step 3.
- [ ] Is there a "confirmation" or "finalise" endpoint? Call it without the step that precedes it.
- [ ] Does any request set a role, permission or flag? Drop it and see what state remains.
- [ ] Does the application grant first and downgrade later? Try to avoid the downgrade.
- [ ] Does any request name a user or account? Replace the name with someone else's.
- [ ] Does any request contain a "proof" field (current password, OTP, old value)? Remove it entirely and watch the response.
- [ ] Can an action be repeated? Replay it.
- [ ] Can the order of two actions be swapped? Swap them.
- [ ] Does the UI hide something the API still accepts? Request it directly.

---

## 10. Lessons

1. **A silent UI is evidence.** Pressing a button and seeing no request in the proxy proves the calculation is client-side — that is a finding about architecture, before any exploit.
2. **Numbers that contradict each other are proof.** $1337.00 and $0.02 in the same confirmation is worth more than any written claim.
3. **The check can exist and still be in the wrong place.** Lab 3 had a balance check; it was simply in the request before the one that mattered.
4. **`200 OK` is not success.** In lab 5 the request returned `200` with no error either way. The only proof was logging in as the administrator afterwards. Screenshot the **state change**, not the status code.
5. **"Valid request" is not "authorised request."** Every request in these four labs was well-formed. None of them was legitimate.
6. **Remove a parameter, do not just change it.** Deleting `current-password` revealed that the check was optional; changing it to a wrong value would have shown only that the check works.
7. **Identity belongs to the session.** The moment a request accepts a username in the body, the attacker controls authorisation.
8. **Change one value at a time.** `price=1` while `productId=1` and `quantity=1` stayed fixed is what made the result unambiguous.
