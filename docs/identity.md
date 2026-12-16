# Identity

vm-manager knows the caller, not the host user. It is an OAuth 2.1 resource server
([mcp-oauth](https://github.com/giantswarm/mcp-oauth)) in front of the MCP endpoint, the REST
API and `/metrics`, always: `serve` does not start without an identity provider, and no
flag, variable or chart value turns the guard off. Providers `dex` (with `--dex-ca-file` for a Dex with a private certificate; a Dex on a
private address and an egress proxy through `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` need
no flag) and `google`. Nobody logs in to vm-manager
itself: muster forwards the session's IdP id_token byte-identical and the portal sends the
signed-in user's, both validated against the IdP's JWKS because their audience is in
`--oauth-trusted-audiences`, also when the issuer host's JWKS endpoint is private (a
`jwks_uri` on another host that resolves privately goes in `--sso-allow-private-ip-jwks-hosts`);
a token for none of the trusted audiences is refused with `401`. Tokens from this server's
own OAuth flow work too; clients identify themselves by a client ID metadata document
([OAuth client registration](oauth-client-registration.md)), and dynamic registration
refuses every request: no initial access token is configured. The caller (`internal/identity`: subject, email, groups, source `sso|oauth`) is on
the request context and in the debug log of every authenticated request; VM records do not
carry it yet.

`/healthz` and `/readyz`, which answer `ok` and nothing else, and the OAuth endpoints
(metadata, authorize, token, callback) stay outside the guard. A lab or a test runs the same
way, against its own identity provider: the e2e suite and the release pipeline's golden
script use `hack/testidp`, a test OpenID provider whose id_tokens the server validates like
Dex's ([development](development.md#local-loop)).
