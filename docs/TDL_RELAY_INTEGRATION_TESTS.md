# LAGRANGE TDL Relay Integration Tests

The integration test module exercises the FastAPI relay boundary with synthetic HMAC credentials and mocked downstream HTTP. It covers valid signed forwarding to the configured PULSAR ingress, nonce replay rejection, unregistered destination rejection without forwarding, invalid signature rejection, and downstream outage propagation.

No production key, service endpoint, Redis instance, or physical system is used. The shared replay protection implementation remains dependent on a configured Redis store in production; in-memory replay tracking is only a development/test fallback.

The stacked integration branch now includes a CI workflow. CI must pass before the PR is considered verified. These tests do not constitute a live NEXUS-to-LAGRANGE-to-PULSAR staging round trip.
