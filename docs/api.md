# API

These paths are relative to the engine mount. Example answers use made-up values.

## config

Methods: GET, PUT or POST, DELETE.

Fields: management_key is required for writes. Address is optional and defaults to `https://openrouter.ai/api/v1`;
it is an `https://` URL without user, query, fragment, percent sign or dot segment, and a slash at its end is dropped. Ca_cert is
optional: PEM certificates, and nothing else, to trust for the address instead of the system's. Every write replaces
all three. Reads return address, ca_cert and fingerprint, never the key.

Example command:

~~~sh
bao write openrouter/config management_key=example-management-key
~~~

Example answer:

~~~json
{"address":"https://openrouter.ai/api/v1","ca_cert":"","fingerprint":"0123456789ab"}
~~~

## roles

Method: LIST.

Fields: after is the name after which the list starts. Limit is the maximum number of names.
All names are returned when limit is not set or is not positive. The response field keys
contains the page of role names.

Example command:

~~~sh
bao list openrouter/roles
~~~

Example answer:

~~~json
{"keys":["agent","batch"]}
~~~

## `roles/<name>`

Methods: GET, PUT or POST, DELETE.

Fields: name is the role path value; limit_usd is required on writes; ttl is an optional
key lifetime in seconds. New roles default to one hour. Writes without ttl keep the stored
lifetime; reads return ttl and limit_usd.

Example command:

~~~sh
bao write openrouter/roles/agent limit_usd=0.01 ttl=600
~~~

Example answer:

~~~json
{"ttl":600,"limit_usd":0.01}
~~~

## `creds/<name>`

Method: GET. This creates a provider key and a lease. The lease is not renewable;
revocation deletes the provider key.

Fields: name is the stored role to issue from. The response contains the issued key.

Example command:

~~~sh
bao read openrouter/creds/agent
~~~

Example answer:

~~~json
{"key":"example-issued-key"}
~~~
