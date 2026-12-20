# Optional on-prem Cloudflare Tunnel

This overlay composes the normal on-prem stack with one `cloudflared` connector. The normal overlay remains private. Create a remotely-managed tunnel and configure its hostname route to `http://frontend.boutique.svc.cluster.local:80` before enabling this overlay. Apply a Cloudflare Access application and allow policy to the hostname; a tunnel by itself does not authenticate visitors.

The connector uses QUIC with `--post-quantum`, so it fails to connect rather than falling back to classical key agreement. It has no inbound Service. Its egress is limited to DNS and UDP/7844 to Cloudflare's two global tunnel endpoint address sets. Refresh those addresses from the [Cloudflare firewall documentation](https://developers.cloudflare.com/tunnel/configuration/) when they change. Optional HTTPS features and US-only/FedRAMP endpoint sets are not enabled.

Last checked against Cloudflare's global firewall list on 2026-12-09: both global endpoint sets still contain the 20 IPv4 addresses pinned in the on-prem and AWS allowlists. Cloudflare's optional US-region and FedRAMP addresses remain excluded.

The image is pinned to the multi-architecture index for `cloudflare/cloudflared:2026.12.0`. The token is a Kubernetes Secret created from a protected local file and must never be committed. The Cloudflare-to-connector tunnel hop is post-quantum; this does not by itself prove PQC on the visitor-to-Cloudflare or connector-to-origin hops.
