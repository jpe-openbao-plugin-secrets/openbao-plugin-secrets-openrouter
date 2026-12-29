# API

These paths are relative to the engine mount. Example answers use made-up values.

## config

Methods: GET, PUT or POST, DELETE.

Fields: management_key is required for writes. Reads return only fingerprint.

Example command:

~~~sh
bao write openrouter/config management_key=example-management-key
~~~

Example answer:

~~~json
{"fingerprint":"0123456789ab"}
~~~

## roles

Method: LIST.

Fields: after is the name after which the list starts; limit is the maximum number of names, with all names returned when it is not set or is not positive. The response field keys contains the page of role names.

Example command:

~~~sh
bao list openrouter/roles
~~~

Example answer:

~~~json
{"keys":["agent","batch"]}
~~~

## roles/<name>

Methods: GET, PUT or POST, DELETE.

Fields: name is the role path value; limit_usd is required on writes; ttl is an optional key lifetime in seconds and defaults to one hour for a new role. A write without ttl keeps the stored lifetime. Reads return ttl and limit_usd.

Example command:

~~~sh
bao write openrouter/roles/agent limit_usd=0.01 ttl=600
~~~

Example answer:

~~~json
{"ttl":600,"limit_usd":0.01}
~~~

## creds/<name>

Method: GET. This creates a new provider key and a lease; the lease is not renewable, and revocation deletes the provider key.

Fields: name is the stored role to issue from. The response contains the issued key.

Example command:

~~~sh
bao read openrouter/creds/agent
~~~

Example answer:

~~~json
{"key":"example-issued-key"}
~~~
