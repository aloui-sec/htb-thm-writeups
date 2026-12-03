# Business Logic — Three Labs, One Wrong Assumption

Business logic bugs are not memory errors. Nothing crashes, no payload is malformed, no scanner flags anything. Every request is *valid*. The application simply believes something that is not true — about the **client**, about the **order of events**, or about the **state of a session**.

All three labs below were solved on PortSwigger Web Security Academy, Practitioner level, in a single session.

---

## 1. The one question

For every state-changing feature, ask:

> **Which of these two is the source of truth — the client's version of reality, or the server's?**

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

## 5. The three assumptions

| Lab | What the application assumed | Why it was false |
|---|---|---|
| Client-side controls | the client sends the price it displayed | the client sends whatever it wants |
| Workflow validation | only a paid checkout can reach confirmation | any request can reach confirmation |
| Flawed state machine | every user completes role selection | a user can drop one request |

All three are the same mistake in different clothing: **the server trusting a narrative instead of verifying a fact.**

---

## 6. Findings table

| # | Lab | Class | Impact | Severity |
|---|---|---|---|---|
| 1 | Excessive trust in client-side controls | Business logic — price tampering | purchase at arbitrary price | High |
| 2 | Insufficient workflow validation | Business logic — missing step validation | goods obtained without payment | High |
| 3 | Flawed state machine | Auth bypass — privilege by default | full admin access, user deletion | Critical |

---

## 7. Remediation

1. **Resolve money server-side.** The client sends an identifier; the server resolves price, discount, tax and total from its own catalogue, inside the transaction.
2. **Validate every step's preconditions on the step itself.** "The user reached this endpoint" is not evidence that anything before it happened.
3. **Deny by default.** New sessions start with the least privilege. Elevation is an explicit, logged action.
4. **Make state transitions atomic.** If two requests are needed to complete one business event, the second must be able to prove the first happened — an order id with a verified payment state, not a redirect.
5. **Log and alert on impossible transitions** — a confirmation with no preceding payment is not a user mistake, it is an attack.

---

## 8. Testing checklist

- [ ] Does any request carry a price, total, discount, quantity or currency? Change it.
- [ ] Does the flow have numbered steps? Jump from step 1 to step 3.
- [ ] Is there a "confirmation" or "finalise" endpoint? Call it without the step that precedes it.
- [ ] Does any request set a role, permission or flag? Drop it and see what state remains.
- [ ] Does the application grant first and downgrade later? Try to avoid the downgrade.
- [ ] Can an action be repeated? Replay it.
- [ ] Can the order of two actions be swapped? Swap them.
- [ ] Does the UI hide something the API still accepts? Request it directly.

---

## 9. Lessons

1. **A silent UI is evidence.** Pressing a button and seeing no request in the proxy proves the calculation is client-side — that is a finding about architecture, before any exploit.
2. **Numbers that contradict each other on one page are proof.** $1337.00 and $0.02 in the same confirmation is worth more than any written claim.
3. **The check can exist and still be in the wrong place.** Lab 3 had a balance check; it was simply in the request before the one that mattered.
4. **"Valid request" is not "authorised request."** Every request in these three labs was well-formed. None of them was legitimate.
5. **Change one value.** `price=1` while `productId=1` and `quantity=1` stayed fixed is what made the result unambiguous.
6. **Default-deny is the fix for the third lab and the fix for most of the first two.** Granted-then-reduced is always exploitable; refused-then-granted is not.
