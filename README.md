# UNG-LAGRANGE

Internal authenticated transport and service-relay layer for the UNG systems portfolio.

## Recovered production contract

This repository was reconstructed from the surviving Railway production configuration and deployment history. The existing production service is intentionally not modified by this recovery commit.

Responsibilities:
- authenticated inter-service relay
- service registration/discovery
- destination lookup
- delivery correlation
- persistent relay/audit state
- universal transport adapter boundary

Production evidence identifies `/health` and `/v1/relay` as live endpoints. NEXUS is a known relay client.

## Separation of responsibilities

LAGRANGE handles internal UNG service transport. GOVBRIDGE handles interoperability, schema/protocol translation, and controlled legacy/external integration.

## Security

Relay credentials are supplied only through deployment environment variables. Never commit service secrets.

## PULSAR destination authorization

For the NEXUS → LAGRANGE → PULSAR path, configure a JANUS-issued service bearer
token in LAGRANGE's deployment secret manager:

```text
LAGRANGE_DESTINATION_TOKENS_JSON={"UNG-PULSAR":"<JANUS-issued-PULSAR-ingress-token>"}
```

The value must be issued by JANUS to a service identity authorized for
`nexus.messages.write` (or an explicitly approved service-level equivalent).
LAGRANGE fails closed with HTTP 503 when the PULSAR destination token is absent;
it never forwards an unauthenticated request to PULSAR. Do not commit the token.
