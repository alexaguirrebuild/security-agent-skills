---
name: stripe-paywall-check
description: Check whether paid content and plans in an authorized app are enforced on the server or only in the UI. Use when the user asks "can someone get my course without paying", to audit a membership area, a checkout flow or a Stripe webhook.
---

# Stripe paywall check

Scope and written authorization first. Use Stripe **test mode** and test cards only; never complete a real payment.

## 1. Gate in the UI only
1. With a free account, find the URLs, API calls and file links that serve paid content (lessons, videos, private group invites, downloads).
2. Request them directly, without going through the checkout.
3. Finding: content served to an account whose payment status is not `paid` on the server.

## 2. Price and plan from the client
1. Intercept the call that creates the Checkout Session.
2. Change `price`, `amount`, `quantity`, `plan` or a coupon in the body.
3. Finding: the session is created with the client's values instead of a price id fixed on the server.

## 3. Webhook trust
1. Find the webhook route (often `/api/stripe/webhook` or `/api/billing/webhook`).
2. Without valid credentials, send a request shaped like `checkout.session.completed` **only to a test environment** or read the handler code if you have it.
3. Finding: the handler grants access without verifying the `Stripe-Signature` header with the endpoint secret.

## 4. Access after cancel or refund
Check that a cancelled or refunded subscription loses access on the server, not only in the UI.

## Fix to propose
Grant access only from a server-side record written by a **signed** webhook, read on every request to paid content; prices fixed by id on the server.

Every candidate goes to `finding-verifier`.
