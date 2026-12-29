# OpenRouter permissions

The engine needs a management key for three provider calls:

- GET /api/v1/key to check a key before storing it.
- POST /api/v1/keys to issue a key.
- DELETE /api/v1/keys/{hash} to revoke a key.

The provider's [fine-grained management key documentation](https://www.openrouter.ai/docs/guides/overview/auth/fine-grained-management-keys)
lists API keys as supporting Read & Write at organization, workspace, or personal scope.
That grant allows creating, updating, and deleting API keys. The same page lists
GET /api/v1/key as key metadata under Billing → Read Only, with organization or personal scope.

The smallest documented custom key that covers all three calls is organization scope
with API keys → Read & Write and Billing → Read Only. No other resource grants are
needed according to the provider's route and grant tables. This documented scope applies
across the organization.

The provider documentation does not say whether a workspace-scoped custom key can call
GET /api/v1/key. Workspace scope for that validation call is not verified.

See also the provider's [Management API Keys guide](https://www.openrouter.ai/docs/guides/overview/auth/management-api-keys) for key scope and API key routes.
