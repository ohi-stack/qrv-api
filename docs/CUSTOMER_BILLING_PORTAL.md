# Customer billing portal pilot

Disabled by default on both nodes. This is a single-issuer integration, not a multi-tenant customer account system.

## API configuration (server only)
- QRV_CUSTOMER_PORTAL_ENABLED=true
- QRV_CUSTOMER_PORTAL_API_KEY: independently generated 32+ character credential, matching platform; distinct from registry, operator and admin read credentials.
- QRV_STRIPE_PORTAL_KEY: separate restricted live Stripe key with portal configuration read and portal session creation permissions.
- QRV_STRIPE_PORTAL_CONFIGURATION: approved live bpc_ configuration.
- QRV_STRIPE_PORTAL_CUSTOMER_ID: operator-verified cus_ dedicated exclusively to this QR-V issuer and QR-V billing (Stripe portal can show all invoices and subscriptions for the customer).
- Existing QRV_PLATFORM_ISSUER_ID and QRV_PLATFORM_ISSUER_NAME must match the approved entitlement and registry.

The existing billing migration must have run. The portal returns a session only when the database customer binding matches the configured customer. No user-supplied customer, configuration or return URL. Do not share the service credential or session URL, or log session response bodies.

## Platform configuration
- QRV_CUSTOMER_PORTAL_ENABLED=true
- QRV_CUSTOMER_PORTAL_API_KEY: same dedicated service credential
- QRV_BILLING_ACCESS_CODE: independently generated 24+ character secret distinct from issuer login and API credentials.
- Trusted HTTPS reverse proxy; restrict direct origin access and enforce upstream MFA. A separate access code is not native MFA.

## Stripe configuration
Enable invoice history, payment method updates, and cancellation at period end without proration. Disable plan/quantity changes, customer details updates and public login page. The API checks configuration before every session. This pilot does not create or change configuration in Stripe.

## Acceptance
Before enablement, run validate:prod on both nodes, verify real account binding and permissions, validate Stripe API response shape for pinned version 2024-06-20, test cross-account denial, expired/suspended issuer billing access, invoice display, payment method update, cancellation and return URL using a dedicated test environment and approved account. No live cancellation or charge is part of the code deployment. Confirm cancellation/failed payment affects issuance via entitlement reconciliation, and never blocks public verification of existing credentials solely for billing reasons. Keep disabled until reviewed.
