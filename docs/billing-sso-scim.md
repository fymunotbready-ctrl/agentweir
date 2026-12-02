# Billing, SSO and SCIM (external setup required)

agentweir ships **scaffolding only**. Real billing, SSO and SCIM require
external services and cannot be provided by this codebase alone.

## Billing

- Provider: Stripe (recommended) or Paddle.
- Env vars needed: `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_ID`.
- Work: webhook endpoint to update `Organization.plan`, customer portal link,
  usage metering for event counts.
- Status endpoint: `GET /api/v1/billing/{org_id}/status` returns `billing_configured: false`
  until wired.

## SSO

- Use an OIDC/SAML IdP (Okta, Azure AD, Google Workspace).
- The current auth is GitHub OAuth only. Adding SSO means a second auth path in
  `app/auth.py` and an `sso_provider` column on `User`/`Organization`.
- Redirect URIs must be registered per environment (preview + production).

## SCIM

- Provisioning/deprovisioning users into orgs. Implement a SCIM 2.0 endpoint
  or use the IdP's directory sync.
- Requires `OrgMember` lifecycle hooks and audit logging.

## Checklist before public launch

- [ ] Pick billing provider and create products/prices.
- [ ] Implement webhook + plan gating on `Organization.plan`.
- [ ] Decide SSO scope (enterprise-only vs all plans).
- [ ] Document SCIM support level (manual vs automated).