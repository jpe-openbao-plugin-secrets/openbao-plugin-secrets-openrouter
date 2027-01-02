# openbao-plugin-secrets-openrouter

OpenBao secrets engine that issues short-lived OpenRouter API keys.

[![CI][ci-badge]][ci]
[![License](https://img.shields.io/badge/license-MPL--2.0-blue)](LICENSE)

## Installation

Each release holds the plugin for Linux, macOS and Windows, a list of SHA-256 checksums signed by the release workflow, and an SBOM per file. Check the
signature and then the file:

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-openrouter/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

Or build it. Either way, copy it into the plugin directory of OpenBao:

```sh
CGO_ENABLED=0 go build -trimpath -o openbao-plugin-secrets-openrouter ./secrets/openrouter/cmd
```

Register it by its SHA-256 and mount it:

```sh
bao plugin register -sha256="$(sha256sum openbao-plugin-secrets-openrouter | cut -d' ' -f1)" \
  secret openbao-plugin-secrets-openrouter
bao secrets enable -path=openrouter -max-lease-ttl=24h openbao-plugin-secrets-openrouter
```

### Upgrade

Read the release notes, and check the signature and the file as for an installation. Then give the new program its own file name
in the plugin directory, register it with its version, and point the mount at that version:

```sh
version="v<version>"
install -m 0755 openbao-plugin-secrets-openrouter "<plugin directory>/openbao-plugin-secrets-openrouter-$version"
bao plugin register -sha256="$(sha256sum openbao-plugin-secrets-openrouter | cut -d' ' -f1)" \
  -command="openbao-plugin-secrets-openrouter-$version" -version="$version" secret openbao-plugin-secrets-openrouter
bao secrets tune -plugin-version="$version" openrouter
bao plugin reload -plugin openbao-plugin-secrets-openrouter
bao secrets list -detailed
```

`-version` has to be the version that the program reports, or OpenBao refuses the registration. The mount changes to the new
program with the reload, and the list then shows the same version twice. The configuration, the roles and the leases stay.

With several OpenBao nodes, copy the program to the plugin directory of every node before you register it, and run the reload on
every node. See the OpenBao guide [Upgrading plugins](https://openbao.org/docs/guides/upgrade/plugins/).

## Usage

```sh
bao write openrouter/config management_key=-
bao write openrouter/roles/agent limit_usd=2 ttl=8h
bao read openrouter/creds/agent
```

| Path | Operations | Result |
| --- | --- | --- |
| `config` | read, write, delete | The management key, and optionally `address` and `ca_cert`; reading shows only a short fingerprint of the key |
| `roles` | list | Names of the roles |
| `roles/<name>` | read, write, delete | `limit_usd`: what one key may spend; `ttl`: its life, 1 hour by default, at most 24 hours |
| `creds/<name>` | read | A new API key as a lease that cannot be renewed; the end of the lease deletes the key |

When a lease ends, the engine deletes the key, though OpenRouter says it may still work for up to 300 seconds while
deletion propagates ([API documentation](https://openrouter.ai/docs/api/api-reference/api-keys/delete-an-api-key)).
OpenRouter gets an expiry with every key, so a key ends there even when OpenBao cannot delete it. The maximum lease time
of the mount shortens it when that is less than the `ttl` of the role.

A role that is written without `ttl` keeps the one it has. A field with an unknown name is refused.

End all leases before `config` moves to another account or workspace, because the engine deletes keys with the management key
in `config`. Every key ends within a day anyway.

### Policy of a caller

A caller needs `read` on the one role it uses, and nothing else of this engine:

```hcl
path "openrouter/creds/agent" {
  capabilities = ["read"]
}
```

Give the right to write `config` and `roles/*` to administrators only.

### Limit the total spending

`limit_usd` applies per key. Set a separate [workspace budget](https://openrouter.ai/docs/guides/features/workspaces/workspace-budgets)
to limit the total spending of all keys.

The smallest documented grant for the management key is organization scope with API keys → Read & Write
and Billing → Read Only. See [provider permissions](docs/permissions.md) for the note on workspace validation.

### Renew the management key

OpenRouter makes and deletes management keys only on its website, so the engine has no `config/rotate-root` and keeps no record
of a renewal. Make the new key there, write it to `config`, then delete the
old key there. The engine asks OpenRouter about the new key before it stores it. If that fails, the old key stays in use.

## Contributing

Run `go vet ./...`, `golangci-lint run ./...` and `go test -race ./...`. The default tests use a local stand-in for
OpenRouter and need no account. `nix develop` gives Go, the linter and `bao`; with `BAO_TEST_BINARY=bao` the tests also
run the engine on three OpenBao nodes.
The optional acceptance test runs against OpenRouter when `BAO_ACC=1` and `OPENROUTER_MANAGEMENT_KEY` is set.

## License

[Mozilla Public License 2.0](LICENSE).

Engine documentation: [API](docs/api.md) and [provider permissions](docs/permissions.md).

More documentation: <https://docs.jacobpevans.com>

[ci]: https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-openrouter/actions/workflows/ci-gate.yml
[ci-badge]: https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-openrouter/actions/workflows/ci-gate.yml/badge.svg
