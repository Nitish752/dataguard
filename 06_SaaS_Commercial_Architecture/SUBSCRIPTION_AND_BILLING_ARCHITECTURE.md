# Subscription & Billing Architecture (Stripe)

**Document ID:** COM-003

- **Stripe Checkout & Customer Portal**: Handles card collection, invoices, tax, upgrades, and cancellations (PCI scope offloaded to Stripe).
- **Webhook Sync (`POST /api/v1/billing/webhooks/stripe`)**: Verifies `Stripe-Signature`, handles `checkout.session.completed`, `customer.subscription.updated`, `customer.subscription.deleted`, and `invoice.payment_failed` idempotently using `stripe_event_id` deduplication.
