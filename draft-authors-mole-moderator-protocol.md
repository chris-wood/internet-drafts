---
title: "The MOLE Moderator Protocol"
abbrev: "The MOLE Moderator Protocol"
category: info

docname: draft-authors-mole-moderator-protocol-latest
submissiontype: IETF
number:
date:
consensus: true
v: 1
keyword:
 - moderation
 - endorsement
 - unlinkability
 - privacy
venue:
  github: "Moderation-of-unLinkable-Endorsements/internet-drafts"
  latest: "https://moderation-of-unlinkable-endorsements.github.io/internet-drafts/draft-authors-mole-moderator-protocol.html"

author:
 -
    fullname: Erica Kovac
    organization: Google LLC
    email: ekovac-ietf@binaryden.net
 -
    fullname: Dennis Jackson
    organization: Mozilla
    email: ietf@dennis-jackson.uk
 -
    fullname: Thibault Meunier
    organization: Cloudflare
    email: ot-ietf@thibault.uk
 -
    fullname: Benjamin VanderSloot
    organization: Mozilla
    email: ietf@benvds.com
 -
    fullname: Christopher A. Wood
    organization: Cloudflare
    email: caw@heapingbits.net

normative:
  ARCHITECTURE: I-D.draft-jms-mole-architecture
  CDDL: RFC8610
  ENDORSEMENT:
    title: "The MOLE Endorsement Protocol"
    target: https://moderation-of-unlinkable-endorsements.github.io/internet-drafts/draft-authors-mole-anchor-protocol.html
  HTTP: RFC9110
  HTTP-CACHING: RFC9111
  I2OSP: RFC8017
  ORIGIN: RFC6454
  SHS: RFC6234

informative:
  BASE64: RFC4648

...

--- abstract

This document defines an HTTP transport for the MOLE moderation protocol. It
describes how Clients, Moderators, and Relying Parties coordinate the issuance,
presentation, and update of MOLE Credentials over HTTP. The document also
discusses privacy and security considerations specific to the HTTP binding.

--- middle

# Introduction {#introduction}

MOLE enables privacy-preserving access control in which a Moderator issues
Credentials to Clients, allowing them to demonstrate spend capacity without
revealing long-term identifiers. A Client bootstraps a relationship with a
Moderator, managed through a Credential, by redeeming an Endorsement obtained
from an Anchor, and then uses its Credential to prove that it can cover a
request.

This document specifies how those interactions are carried over HTTP. A Relying
Party solicits a spend operation from a Client, the Client interacts with the
Moderator to issue or present a Credential, and the Client subsequently proves
completion of the spend to the Relying Party. Moderator configuration, spend
challenges, receipts, and Credential updates are all expressed as HTTP
resources, fields, and media types.

The remainder of this document describes Moderator configuration, the moderation
protocol overview and spend challenge, credential issuance and presentation, and
the credential update flows, followed by privacy, security, and IANA
considerations.

# Conventions and Definitions {#conventions-and-definitions}

{::boilerplate bcp14-tagged}

The roles Client, Anchor, and Moderator, as well as the terms Endorsement and
Credential, are defined in {{ARCHITECTURE}}.

This document defines the following additional term:

Relying Party:
: An HTTP origin or service hosting a protected resource that solicits MOLE
  spend operations from Clients and verifies the resulting spend proofs with a
  Moderator.

# Moderator Configuration {#moderator-configuration}

Moderators publish a configuration describing their service. This configuration
consists of details and key material used for interacting with the service. This
section describes how that resource is structured and served to clients for such
interactions.

## Configuration Resource {#moderator-configuration-resource}

Each Moderator publishes its configuration at a designated URI of their
choosing. The resource is retrieved via HTTP `GET` over HTTPS and MUST be
returned with a `200 OK` response and the
`application/mole-moderator-configuration+json` media type (see
{{iana-media-type}}).

Because Moderators are identified by origin, an operator hosting multiple
independent Moderator configurations MUST serve each on a distinct origin (for
example, using distinct subdomains). The configuration resource MUST NOT require
ambient credentials (such as cookies or HTTP authentication). The endpoints
referenced in the configuration (`issue_url`, `present_url`, and `finalize_url`)
SHOULD share the same origin as the configuration resource.

Moderators SHOULD include HTTP caching directives ({{HTTP-CACHING}}), such as
`Cache-Control: max-age=86400`, aligned with their key rotation cadence.
Consumers (such as consistency mirrors, distribution services, or Clients in
deployments that fetch configurations locally) SHOULD follow standard HTTP
caching semantics ({{HTTP-CACHING}}) while enforcing minimum update cadences as
described in {{moderator-configuration-retrieval}}.

## Configuration Format {#moderator-configuration-format}

A Moderator configuration is a JSON object described in CDDL {{CDDL}}:

~~~ cddl
moderator-configuration = {
  "issue_url": tstr,
  "present_url": tstr,
  "finalize_url": tstr,
  "credential_keys": [+ credential-key],
  "endorsements": [+ endorsement-policy],
  * tstr => any
}

credential-key = {
  "credential_type": uint .size 2, ; MOLE Credential Type (e.g., 1 for EC-ACT)
  "ciphersuite": tstr,             ; e.g., "P256-SHA256"
  "public_key": tstr,              ; unpadded base64url serialized public key
  "credential_context": tstr,      ; unpadded base64url opaque bytes
  "balance_width": 1..64,          ; L
  "initial_balance": uint,         ; balance issued to a new Client
  "issuance": bool,                ; true for the key used for new Issuance
  * tstr => any
}

endorsement-policy = {
  "type": uint .size 2,          ; registered issuer-hiding token type
  "issuance_context": tstr,      ; unpadded base64url opaque bytes
  "presentation_limit": 1..65535,
  "anchors": [+ anchor-entry],   ; ordered Anchor Set
  * tstr => any
}

anchor-entry = {
  "public_key": tstr,            ; unpadded base64url Anchor public key
  "grant_url": tstr,             ; Anchor's Endorsement grant endpoint
  * tstr => any
}
~~~

Moderator configuration SHOULD be retrieved by the client at any point before the Issuance or Presentation steps.

[[OPEN ISSUE: we need a registry for the credential types]]

* `issue_url`, `present_url`, and `finalize_url`: MUST be HTTPS
  URLs without userinfo, query strings, or fragments.
* `endorsements`: MUST be a non-empty array of accepted Endorsement policies.
  Each policy's `type` is a Privacy Pass token type registered with
  `Issuer-Hiding: Y` ({{ENDORSEMENT}}). Clients MUST ignore policies of
  unsupported types.
  `issuance_context` is the Endorsement issuance context encoded as unpadded
  base64url and MUST satisfy the selected Endorsement type's requirements.
  `presentation_limit` is the maximum number of shows of one Endorsement per
  Moderator context and MUST satisfy the selected type's show-count bounds.
  `anchors` is the non-empty, ordered Anchor Set for the policy. Its
  `public_key` values are unpadded base64url encodings of distinct keys of
  the specified type, and each `grant_url` is the HTTPS Endorsement grant
  endpoint for that key, without userinfo, query, or fragment
  ({{ENDORSEMENT}}). Clients and Moderators MUST preserve this order when
  constructing the Anchor Set. A Client MUST reject a supported policy with
  duplicate or malformed keys or invalid fields. Moderators SHOULD keep
  Anchor Sets stable across Clients, and Clients SHOULD limit the number of
  entries they will process, to prevent privacy partitioning and resource
  exhaustion.
* `credential_keys`: MUST be a non-empty array of active credential key entries.
  Each entry contains:
  * `credential_type`: Two-byte unsigned integer identifying the MOLE Credential Type.
  * `ciphersuite`: String identifying the cryptographic parameter set and key
    format, scoped to `credential_type`, and defined by the corresponding
    credential specification.
  * `public_key`: The Moderator's serialized public key for the specified
    `credential_type` and `ciphersuite`, encoded using unpadded base64url
    ({{Section 5 of BASE64}}, without padding).
  * `credential_context`: Opaque byte string identifying the epoch or policy for
    Credentials under the key, encoded using unpadded base64url
    ({{Section 5 of BASE64}}, without padding). Clients MUST reject entries whose decoded
    `credential_context` exceeds the maximum length allowed by the credential
    specification.
   * `balance_width`: Integer `L` in `1..64`, fixed for the lifetime of the key
     and credential context.
   * `initial_balance`: Nonnegative integer number of credits issued with each
     new Credential under this key. For EC-ACT, it MUST be less than `2^L`,
     where `L` is `balance_width`. The Moderator MUST use this published value
     for every issuance under the entry, and Clients MUST reject an issuance
     response with a different initial balance.
   * `issuance`: Boolean indicating whether the entry is used for new Issuance.
* A Moderator MUST NOT publish more than one entry with `"issuance": true` (an
  issuance key) for the same `(credential_type, ciphersuite)` pair, and Clients
  MUST reject configurations that violate this. Moderators SHOULD normally
  publish a single issuance key overall and publish multiple issuance keys only
  during a bounded protocol or ciphersuite migration. When initiating a new
  Issuance flow ({{issuance}}), Clients MUST use an issuance key for a
  supported `(credential_type, ciphersuite)` (selecting by client preference if
  multiple supported issuance keys are present). Entries with `"issuance":
  false` are retiring keys that remain active for Presentation and updates of
  existing Credentials and MUST NOT be used for new Issuance.
* Clients MUST ignore unknown members in the configuration object and in
  `credential_keys` entries, and skip `credential_keys` entries with an
  unsupported `credential_type` or `ciphersuite`, for forward compatibility.
* Clients MUST reject configurations that violate protocol-specific key
  invariants for a supported `(credential_type, ciphersuite)`.
* To rotate keys or credential contexts without immediately invalidating
  in-flight or stored Credentials during configuration rollout, a Moderator MAY
  publish both the retiring entry (`"issuance": false`) and the new issuance
  entry (`"issuance": true`) in `credential_keys` during a transition period and
  remove the old entry once the transition completes. Moderators SHOULD keep the
  number of active entries small (typically one in steady state and two during
  rotation), and Clients SHOULD enforce a small upper bound on the number of
  entries in `credential_keys` and reject configurations that exceed it, to
  avoid splitting the client anonymity set (see {{privacy-considerations}}).

For example (non-normative):

~~~ http
GET /mole-moderator-configuration HTTP/1.1
Host: moderator.example
~~~

~~~ http
HTTP/1.1 200 OK
Content-Type: application/mole-moderator-configuration+json
Cache-Control: max-age=86400

{
  "issue_url": "https://moderator.example/issue",
  "present_url": "https://moderator.example/present",
  "finalize_url": "https://moderator.example/finalize",
  "endorsements": [
    {
      "type": <registered issuer-hiding token type>,
      "issuance_context": "ZXBvY2ggMjAyNi0xMC0wNg",
      "presentation_limit": 1,
      "anchors": [
        {
          "public_key": "<base64url Anchor key>",
          "grant_url": "https://anchor.example/request"
        }
      ]
    }
  ],
  "credential_keys": [
    {
      "credential_type": 1,
      "ciphersuite": "P256-SHA256",
      "public_key": "AjRx...",
      "credential_context": "bW9kZXJhdG9yLXYx",
      "balance_width": 16,
      "initial_balance": 100,
      "issuance": true
    }
  ]
}
~~~

## Configuration Retrieval and Consistency {#moderator-configuration-retrieval}

Clients SHOULD obtain or verify Moderator configurations through a mechanism
that provides configuration consistency across Clients (see the "Configuration
Consistency and Partitioning Attacks" section of {{ARCHITECTURE}}) and SHOULD
NOT fetch configurations directly from the Moderator on demand during a
challenge. Avoiding on-demand fetches during a challenge also eliminates an
extra synchronous round trip before completing a spend, in addition to the
privacy protections in {{privacy-considerations}}.

A configuration distribution or consistency mechanism (such as a consistency
mirror, transparency log, or vendor-distributed bundle) that retrieves
configurations from a Moderator for delivery to Clients MUST:

* Fetch the Moderator configuration over HTTPS with strict TLS certificate
  validation.
* Validate the configuration schema and bounds, including requiring HTTPS
  endpoint URLs, enforcing a small upper bound on `credential_keys`, and
  verifying protocol-specific invariants.
* Enforce a minimum update or caching cadence (rate-limiting how frequently
  updates from a Moderator are accepted and published) so a Moderator cannot
  rapidly churn keys or contexts to partition Clients.
* Distribute a single globally consistent snapshot to Clients (for example, via
  a consistency mirror, transparency log such as Key Transparency or SCITT, or a
  signed out-of-band bundle; see {{ARCHITECTURE}}).

# Moderation Protocol Overview

The moderation protocol is an interaction between Client, Moderator, and Relying
Party for the purposes of issuing and managing credential state to prove that
the Client's credential has enough spend to cover a request.

The moderator protocol begins with a spend challenge. This identifies the
parameters of the spend request, such as how much capacity is required for a
given challenge.

There are then three flows that follow from a spend challenge. The first,
credential issuance, is an interaction used to exchange an
Anchor endorsement (see {{ARCHITECTURE}}) for a Moderator credential. This flow is
shown below.

~~~ aasvg
+--------+                             +-----------+
| Client |                             | Moderator |
+---+----+                             +-----+-----+
    |                                        |
    +--- Token + IssuanceRequest ----------->|
    |<---------- IssuanceResponse -----------+
Finalize                                     |
~~~
{: #fig-issuance-flow title="Issuance flow"}

The second, credential presentation, is used to prove spend capacity in response
to a spend challenge. This flow runs after the client has obtained a Moderator
credential. The flow is shown below (the spend challenge is omitted).

~~~ aasvg
+--------+                             +-----------+
| Client |                             | Moderator |
+---+----+                             +-----+-----+
    |                                        |
    +--- POST /<present_url> --------------->|
    |<------ Receipt ------------------------+
~~~
{: #fig-presentation-flow title="Presentation flow"}

The third, credential update, is used to update the credential state based on a
preceding receipt.

~~~ aasvg
+--------+                             +-----------+
| Client |                             | Moderator |
+---+----+                             +-----+-----+
    |                                        |
    +--- POST /<finalize_url> -------------->|
    |<------- Update ------------------------+
Finalize                                     |
~~~
{: #fig-update-flow title="Update flow"}

The client uses its receipt subsequently to demonstrate that it has proven
spend capacity.

The following sections detail each of the steps in the moderation protocol,
starting with the spend challenge in {{spend-challenge}}, the issuance and
presentation flows in {{issuance}} and {{presentation}}, respectively, and
post-spend state management in {{update}}.

# Spend Challenge

The presentation flow uses as input a spend challenge. A spend challenge is an
HTTP header which contains information about the presentation request, e.g., how
much capacity the Client needs to prove, as well information needed to
authenticate the spend challenge, called the spend context. The challenge is
represented in a `Mole-Spend-Challenge` header, which is a structured field
{{!RFC9651}} dictionary with the following key-value pairs:

- `moderator_url`: A URL pointing to the Moderator configuration from
  {{moderator-configuration}}, a string.
- `response_url`: A URL on the Relying Party pointing to the location used for
  establishing a session after spend completion, a string. It MUST share the
  same origin as the Relying Party that issued the spend challenge.
- `spend`: The spend amount, an integer.
- `max_top_up`: The max_top_up amount, an integer.
- `spend_context`: The context used to authenticate the spend challenge
  information, a byte string.

The spend context is an implementation and deployment specific field that is
used to authenticate the spend challenge parameters; see {{spend-context}} for
more information.

Clients obtain a spend challenge through normal interactions with the relying
party. For example, the client may request some protected content like so:

~~~
GET /protected-content HTTP/1.1
Host: origin.example
~~~

In response, the relying party returns a response with the status code and
content corresponding to the requested operation as defined in {{HTTP}}, along
with a `Mole-Spend-Challenge` header.

~~~
HTTP/1.1 200
Mole-Spend-Challenge:
  moderator_url="https://moderator.example/mole-moderator-configuration",
  response_url="https://origin.example/challenge-response",
  spend=2,
  max_top_up=1,
  spend_context=:YWJj...:

<bytes of /protected-content resource>
~~~

A relying party might also want to challenge the client for a spend proof and
have them retry a request after one is completed. In this case, they would use
the normal 401 (Unauthorized) and WWW-Authenticate header with a `Mole` type to
do this, like so:

~~~
HTTP/1.1 401
WWW-Authenticate: Mole 0
Mole-Spend-Challenge:
  moderator_url="https://moderator.example/mole-moderator-configuration",
  response_url="https://origin.example/challenge-response",
  spend=2,
  max_top_up=1,
  spend_context=:YWJj...:

<bytes of fallback content>
~~~

[[TODO: check that "empty" WWW-authenticate is acceptable per the RFC]]

If the Relying Party opts to return a 401 in this manner, it SHOULD include
content in the body of the response that directs the client to an alternative
means by which the client can access the underlying resource. Upon receipt of a
`WWW-Authenticate: Mole 0` and `Mole-Spend-Challenge`-bearing response, a client
SHOULD defer use of the content until the operation has been retried after
completing the presentation flow.

Clients use the spend challenge to determine next steps. The first possible
branch depends on whether the client has a suitable credential for the spend
challenge at all. In this context, a suitable credential is defined as a
credential with the following properties:

 * Not currently "in use" by another spend transaction.
 * The issuer matches the `moderator_url`'s origin.
 * Its `credential_type`, `ciphersuite`, key, and `credential_context` match an
   active entry in the Moderator's `credential_keys` configuration (whether its
   `issuance` flag is `true` or `false`).
 * The current balance equals or exceeds `spend`.
 * The current balance has sufficient headroom to accommodate `max_top_up`.

Client implementations may have additional criteria in place to mitigate privacy
risks. A Client MUST NOT proceed with a Credential which does not conform to
these properties.

If the Client does not have access to a suitable Credential, the Client begins the
issuance flow in {{issuance}} to obtain one. Otherwise, the client
probabilistically begins the presentation flow in {{presentation}} to satisfy
the spend challenge. Probabilistically here means that, with some probability,
the client SHOULD ignore the spend challenge and proceed as though it does not
have a suitable credential. This is discussed in {{holdbacks}}.

<!-- A Client's initial request to a Relying Party MUST NOT carry any
MOLE-specific headers. -->

[[OPEN ISSUE: having RPs set spend context opens a channel between RP and
moderator; we can possibly avoid this by having the client opportunistically
offer a handle for spend to be relayed between parties, rather than having the
server choose it.]]

## Spend Context {#spend-context}

The spend context is a deployment-specific value that is used by the Relying
Party and Moderator to authenticate the spend challenge parameters. Without such
a mechanism, Clients could tamper with the spend parameters and cause the Relying
Party to accept receipt for a different amount.

The spend context MUST authenticate the spend parameters, including the
`moderator_url`, `spend`, and `max_top_up`, the origin of the Relying Party
that issued the spend challenge, and a fresh value that is unique to this
challenge, such as a random nonce. Without the fresh value, every challenge
with the same parameters has the same spend context, and one receipt can be
used to establish any number of Relying Party sessions. Without the origin,
Relying Parties that share a key with the Moderator accept each other's
receipts. The spend context MUST also meet the separation requirement in
{{value-separation}}. This specification imposes no other constraints on its
construction.

In the case where the Moderator and Relying Party are co-located, i.e., operated
on the same host or same platform, one way to construct it is by producing a
MAC that covers the spend parameters. For example:

~~~
nonce = random(32)
input = "MOLE-Spend-Context-v1" || 0x00 ||
        I2OSP(spend, 4) || I2OSP(max_top_up, 4) ||
        I2OSP(len(moderator_url), 2) || moderator_url ||
        I2OSP(len(origin), 2) || origin || nonce
spend_context = nonce || HMAC(k, input)
~~~

Here `origin` is the ASCII serialization of the Relying Party's origin
({{ORIGIN}}). The label at the start of the input keeps this MAC apart from the
receipt and refund context MACs under the same key ({{value-separation}}). The Moderator, having the same shared key, can verify this spend
context as needed before processing more information, using the `origin` from
the presentation request. The Relying Party keeps each nonce it issues until
the challenge is answered or expires.

If the Moderator and Relying Party are not co-located, they could replace the
MAC with a suitable digital signature. Alternatively, if key management is
an issue, it is also possible for Moderator and Relying Party to use an
out-of-band mechanism to verify the spend parameters. For instance, the Relying
Party could request spend parameters from the Moderator, and the Moderator could
return a UUID for the parameters. The spend context could then be the UUID, which
the Moderator uses to locate and identify the previously committed spend parameters
for verification. These alternatives MUST also meet {{value-separation}}.

# Issuance

Completing the issuance flow requires a suitable endorsement that the moderator
would accept. In this context, a suitable endorsement is defined as an
Endorsement with the following properties:

* Its type, issuance context, and issuing Anchor key match a supported
  Endorsement policy in the Moderator's configuration.
* It has an unused show index below that policy's `presentation_limit` for
  the Moderator's redemption context, and is not already in use for this
  issuance attempt.

Client implementations may have additional criteria in place to mitigate privacy
risks. A Client MUST NOT proceed with an Endorsement which does not conform to
these properties.

If the Client does not have a suitable Endorsement and has deferred handling of
the content, the Client MUST render or return the content as usual.

Let `moderator_origin` be the ASCII serialization of the origin of the
Moderator configuration resource ({{ORIGIN}}). Both the Client and Moderator
MUST obtain this origin from a consistent Moderator configuration, not from a
request header or another value supplied by the peer. The Client and Moderator
derive the 16-octet `redemption_context` for Endorsement presentation as follows:

~~~
redemption_context = SHA-256(
    "MOLE-Endorsement-Redemption-Context-v1" || 0x00 ||
    I2OSP(len(moderator_origin), 2) || moderator_origin)[0:16]
~~~

This construction is called the `DeriveRedemptionContext` procedure.
The Client selects `redemption_context` after the Endorsement has been issued.
The Moderator derives the same context when verifying the Token. Both parties
MUST use the same accepted Endorsement policy, including its ordered Anchor
Set, issuance context, and presentation limit. These policy values MUST NOT
be selected adaptively per Client.

To begin issuance of a new Credential, the Client selects a supported issuance
key (`"issuance": true`) and its `initial_balance` from the Moderator's
`credential_keys` configuration, and a supported policy from `endorsements`
({{moderator-configuration}}). No preliminary request to the Moderator is
needed. The Client creates an encoded Credential `IssuanceRequest` using the
selected credential type before presenting a matching Endorsement as a Token.
Let `issuance_request` be the exact encoded `IssuanceRequest` bytes, before
base64url encoding into the issuance POST. Both parties compute the 32-octet
`challenge_digest` from `redemption_context` and those bytes, as shown below.

~~~
challenge_digest = SHA-256(
    "MOLE-Redemption-Issuance-v1" || 0x00 ||
    redemption_context ||
    I2OSP(len(issuance_request), 4) || issuance_request)
~~~

This construction is called the `DeriveChallengeDigest` procedure.
The quoted labels are fixed ASCII bytes; `0x00` is one zero octet, and
`I2OSP` ({{I2OSP}}) encodes lengths in network byte order. The Client MUST
reject lengths that cannot be encoded at the indicated widths. SHA-256 is
defined in {{SHS}}. Both parties MUST NOT substitute a reserialized request or
the surrounding JSON for the exact `issuance_request` bytes. The Client MUST
send the same encoded bytes in the POST below.

The Client then creates the Token with the selected Endorsement type using the
derived values (omitting configuration lookup):

~~~
token = PresentEndorsement(
    endorsement, policy, redemption_context, challenge_digest, show_index, rng)
~~~

`PresentEndorsement` is an abstract operation dispatched to the Endorsement
type, not a cryptographic API. The type specifies how it consumes the common
`redemption_context` and `challenge_digest` and encodes the resulting Token
({{ENDORSEMENT}}). It MUST bind both values into its proof, so a Token for a
different Moderator or issuance request cannot verify.

If the Client is unable to produce a Token and IssuanceRequest, it aborts
and drops the corresponding spend challenge that led to this issuance flow.
Otherwise, it provides these to the moderator in the issuance request, like so:

~~~
POST /issue HTTP/1.1
Host: moderator.example
Content-Type: application/json

{
  "token": <base64url-encoded Token>,
  "issuance_request": <base64url-encoded of IssuanceRequest>
}
~~~

The Moderator decodes both fields and identifies an accepted Endorsement
policy for the Token's type. It MUST reject unknown or unsupported types, or a
Token that fails verification under every accepted policy of its type. The
Endorsement type defines the Token encoding, proof verification, and nullifier
computation ({{ENDORSEMENT}}). The Moderator MUST derive the same
`redemption_context` and recompute `challenge_digest` from its configured
origin and the decoded `issuance_request`. It MUST reject a Token whose
binding does not verify under those values. The same decoded request bytes
MUST be used for Credential issuance. Conceptually, its processing is:

~~~
policies = AcceptedPoliciesForTokenType(token, configuration.endorsements)
if policies is empty: reject

redemption_context = DeriveRedemptionContext(moderator_origin)
challenge_digest = DeriveChallengeDigest(redemption_context, issuance_request)

nullifier, replay_scope = VerifyEndorsement(
    token, policies, redemption_context, challenge_digest)
if verification fails: reject

issuance_key = SelectIssuanceKey(issuance_request, configuration.credential_keys)
if issuance_key is None: reject

issuance_response = IssueCredential(
    issuance_key, issuance_request, issuance_key.initial_balance)
if issuance_response is Error: reject

atomically_record_if_absent(replay_scope, nullifier)

return issuance_response
~~~

These operations dispatch to the selected Endorsement and Credential types;
they do not specify a new cryptographic API. `DeriveRedemptionContext` and
`DeriveChallengeDigest` denote the two MOLE-layer computations above.
`AcceptedPoliciesForTokenType` matches the Token's type against the configured
policies; `VerifyEndorsement` validates the Token and its binding under one of
those policies, and returns the type-defined nullifier and replay scope.
`IssueCredential` uses the selected issuance key and its published
`initial_balance`. The Moderator MUST NOT choose a different balance for an
individual issuance.

The Moderator MUST reject a request if Credential issuance or Endorsement
verification fails, or the nullifier is already recorded in its replay scope.
The nullifier store MUST cover every accepted policy sharing that replay scope,
including policies with different Anchor Sets, and retain each nullifier while
the Endorsement can still be redeemed. The Moderator MUST atomically record a
verified nullifier only when it can issue the Credential, and MUST NOT release
`issuance_response` until the nullifier has been recorded successfully. An
implementation MAY validate a Credential issuance request before verifying an
Endorsement, so that a malformed request does not consume an Endorsement.
Replacing the Credential issuance request without generating a new, valid Token
for it makes Endorsement verification fail.

If verification fails, the Moderator MUST return an HTTP 422 (Unprocessable
Content) error to the Client. Otherwise, if the Moderator is willing to produce
a credential for the Client, it returns the `issuance_response` computed above.

The Moderator generates an HTTP response with status code 200 whose content
consists of IssuanceResponse, with the content type set as
"application/mole-issuance-response".

~~~
HTTP/1.1 200
Cache-Control: no-store
Content-Type: application/mole-issuance-response
Content-Length: <Length of IssuanceResponse>

<bytes of IssuanceResponse>
~~~

If issuance fails, the Client MUST render or return the content of the initial
response from the Relying Party if it had been deferred. Otherwise, the Client
finalizes the `IssuanceResponse` according to the selected Credential type.
If finalization succeeds, the Client MUST check that the resulting Credential's
balance equals the selected issuance key's published `initial_balance`. If it
matches, the Client stores the new Credential and begins the presentation flow
as described in {{presentation}}. If finalization fails or the balance differs,
the Client discards the pending state and the resulting Credential, if any.

# Presentation

Presentation begins by the Client selecting a Credential and atomically marking
it as in-use. The Client then constructs a PresentationAndUpdate from
the selected Credential and spend challenge, as follows.

The spend proof in the presentation is bound to a 32-octet `challenge_digest`,
which covers the spend context and the presentation binding
({{presentation-binding}}):

~~~
challenge_digest = SHA-256(
    "MOLE-Credential-Presentation-v1" || 0x00 ||
    I2OSP(len(spend_context), 2) || spend_context ||
    presentation_binding)
~~~

This construction is called the `DerivePresentationDigest` procedure. Here
`spend_context` is the decoded byte string from the spend challenge, and
`presentation_binding` is always 32 octets. The label is fixed ASCII bytes and
`0x00` is one zero octet. A spend context longer than 65535 octets cannot be
encoded this way and MUST be rejected. The Credential type MUST bind
`challenge_digest` into the spend proof, so that the proof does not verify under
a different value.

[[TODO: PresentationAndUpdate construction]]

The Client then generates an HTTP POST request to send to the Moderator
Presentation URL, with the PresentationAndUpdate as the content. The media type
for this request is "application/mole-presentation-and-update+json".

An example request for the Moderator Presentation URL
"https://moderator.example/present" is shown below.

~~~
POST /present HTTP/1.1
Host: moderator.example
Content-Type: application/mole-presentation-and-update+json

{
  "origin": "https://origin.example",
  "spend": 2,
  "max_top_up": 1,
  "spend_context": "<base64url-encoded spend_context>",
  "presentation_binding": "<base64url-encoded presentation_binding>",
  "presentation": "<base64url-encoded PresentationAndUpdate>"
}
~~~

The `origin` member is the ASCII serialization ({{ORIGIN}}) of the origin of
the Relying Party that issued the spend challenge, which is also the origin of
its `response_url`. The Moderator first verifies the spend parameters, including
`origin`, using the spend context, and MUST reject the request if the spend
context does not cover this origin; see {{spend-context}} for more
information.

The `presentation_binding` member is the presentation binding that the Client
used ({{presentation-binding}}). The Moderator MUST reject the request if the
member is missing or does not decode to 32 octets.

If these checks succeed, the Moderator computes `challenge_digest` from the
`spend_context` and `presentation_binding` that it received, and uses it with
the supplied parameters to verify the Presentation. It MUST reject a spend proof
that does not verify under this `challenge_digest`:

[[TODO: describe how PresentationAndUpdate is verified and processed]]

If verification fails, the Moderator MUST return an HTTP 422 (Unprocessable
Content) error to the Client. If the request content is incomplete or malformed,
the Moderator MUST return an HTTP 422 (Unprocessable Content) error to the
Client.

Otherwise, if the request is valid and the Moderator is willing to accept the
presentation, it creates a Receipt and returns it to the Client. The Receipt
is used by the Relying Party as proof that the presentation corresponding
to the spend challenge was valid. See {{receipts}} for more information.

The Moderator MAY also include an Update for the client to immediately finalize
and update its Credential locally. The content type of this value is
"application/mole-receipt-and-update+json". An example response with this value
is shown below.

~~~
HTTP/1.1 200
Content-Type: application/mole-receipt-and-update+json
Cache-Control: no-store

{
  "update": "<base64url-encoded Update>",
  "receipt": "<base64url-encoded Receipt>"
}
~~~

[[OPEN ISSUE: do we want to keep update here, or move it to purely delayed?]]

If the Client receives a 400-range error response, it MUST remove the presented
Credential. If handling of the content from the initiating Relying Party
response has been deferred, the client MUST render or return it.

If the Client receives an update, it finalizes and updates its Credential
locally like so:

[[TODO: show how to apply the update]]

The Client then atomically unmarks the Credential as in-use.

Otherwise, the Client uses the update flow ({{update}}) to turn this receipt
into a Credential update.

Once the Client has obtained a Receipt, it delivers the Receipt to the Relying
Party by sending an HTTP POST request to the `response_url` specified in the
`Mole-Spend-Challenge` header, carrying the Receipt in the request body with the
media type "application/mole-receipt":

~~~
POST /challenge-response HTTP/1.1
Host: origin.example
Content-Type: application/mole-receipt
Content-Length: <length of Receipt>

<bytes of Receipt>
~~~

The Relying Party verifies the Receipt using an implementation-defined
mechanism; see {{receipts}}. It MUST accept a Receipt only for a spend
challenge that it issued and that has not already been answered, and MUST
mark that challenge as answered when it accepts the Receipt, so that one
Receipt establishes at most one session. If the Receipt verifies successfully,
the Relying Party MUST send a successful (`2xx`) response with `Cache-Control: no-store`,
and MAY establish session state (for example, by setting a cookie) so that
subsequent requests from the Client are authorized without re-presenting the
Receipt:

~~~
HTTP/1.1 200 OK
Cache-Control: no-store
Set-Cookie: session=...; Secure; HttpOnly
~~~

If the initiating Relying Party response was a `401` challenge whose handling
was deferred (see {{spend-challenge}}), the Client MUST retry that request
after completing the `response_url` exchange and handle the response as usual.

If the Moderator did not include an immediate update, the selected Credential
remains marked as in-use until the update flow ({{update}}) completes, and the
Client MUST attach the `Mole-Spend-Receipt` header (a structured field
{{!RFC9651}} dictionary containing a `receipt` byte sequence member) to
subsequent Relying Party interactions until the Credential is updated or
abandoned, like so:

~~~
GET /another-protected-page HTTP/1.1
Host: origin.example
Mole-Spend-Receipt: receipt=:<base64-encoded Receipt>:
~~~

The `Mole-Spend-Receipt` header only tells the Relying Party which update is
outstanding, so that it can respond with `Mole-Update`. The Relying Party MUST NOT treat the presence of this header as a new presentation. The Receipt is sent to the Relying Party's response_url as proof of spend, at which point the Relying Party can install state that stores this fact. The Relying Party MUST NOT establish a new session from a Receipt in the header, and MUST authorize the request from existing session state instead.

## Receipts {#receipts}

Similar to the spend context, a receipt is a deployment-specific value that is
used by the Moderator and Relying Party to demonstrate that the Client's
presentation was accepted for the spend challenge. Its exact construction
is not specified.

The receipt MUST authenticate the spend challenge and presentation, including
the spend context and presentation nullifier, and MUST let the Relying Party
identify the spend challenge it answers. It MUST authenticate the presentation
binding that the Moderator verified ({{presentation-binding}}). It MUST also
meet the separation requirement in {{value-separation}}.

[[TODO: extract nullifier from the presentation]]

In the case where the Moderator and Relying Party are co-located, i.e., operated
on the same host or same platform, one way to construct it is by producing a
MAC that covers the spend parameters. For example:

~~~
fields = I2OSP(len(spend_context), 2) || spend_context ||
         I2OSP(len(nullifier), 2) || nullifier ||
         presentation_binding
receipt = fields || HMAC(k, "MOLE-Receipt-v1" || 0x00 || fields)
~~~

The Relying Party finds the corresponding spend challenge from the nonce in `spend_context`.

The Relying Party, having the same shared key, can verify this receipt as
needed before processing more information. Alternatives such as digital
signatures or an out-of-band mechanism are also possible.

## Presentation Binding {#presentation-binding}

Every presentation carries a presentation binding. This is a 32-octet value that
the Client computes over what the presentation is for, such as a request. The
spend proof covers it through `challenge_digest` ({{presentation}}), so a party
that obtains a presentation or a Receipt cannot use it for something else.

This document defines where the value goes, but not what it covers. That depends
on how MOLE is used, so each use of MOLE defines it in an application profile.
To MOLE, the value is opaque. The Client and the Relying Party MUST use the same
application profile. A Client MUST NOT present if it does not know which one the
Relying Party uses, because the Relying Party would not accept the spend.

A presentation binding is different from the binding to a sender in
{{sender-binding}}. The Client computes a presentation binding, and it says what
the presentation is for. The Relying Party sets a sender binding, and it limits
who can deliver the Receipt. A Relying Party can use a sender binding in
addition to the presentation binding.

### Checking the Value

The Moderator checks that the spend proof covers the presentation binding. It
cannot tell whether the value is the right one, so the Relying Party does that.
The Relying Party:

* MUST compute the value itself, from what it received. It MUST NOT rely on a
  value that the Client or the Moderator sent without comparing it with its own.
* MUST accept the spend only if its own value equals the one that the Moderator
  verified, which the Receipt authenticates ({{receipts}}).

The value is fixed before the Client presents, and the Receipt exists only
afterwards. The value therefore cannot cover the Receipt, or a digest of content
that contains it. It can cover the other parts of the request that delivers the
Receipt.

If the Relying Party establishes a session when it accepts the Receipt, the
presentation binding covers only the exchange that opens the session. It does
not cover later requests in the session.

### Requirements for Application Profiles {#binding-profiles}

An application profile defines the input that the Client and the Relying Party
hash to obtain the presentation binding, and how the Relying Party obtains each
part of that input. The input:

* MUST cover everything that affects whether and how the Relying Party acts on
  the presentation, except the presentation and the Receipt. For a request that
  carries its own presentation, this includes the content of the request.
* MUST start with a label that is specific to the application profile, so that a
  value computed for one use of MOLE is never valid for another. A label names
  one encoding of the input: a profile that changes its encoding MUST use a new
  label.
* MUST be encoded so that two different inputs never have the same encoding.
* MUST include a value of at least 128 bits that the Client chooses at random
  for each presentation and sends to the Relying Party, but not to the
  Moderator.

The hash function MUST be collision resistant and have 32 octets of output, such
as SHA-256.

The random value protects the Client's privacy towards the Moderator. Without
it, the Moderator could guess what the presentation is for, for example by
hashing the requests for well-known pages, and test each guess. It could also
recognize repeated requests. The random value does not help if the Relying Party
and the Moderator are the same party or share what they receive.

### Endorsements {#endorsement-binding}

A Client that presents an Endorsement to obtain a Credential binds it to the
issuance request ({{issuance}}). A Client can also present an Endorsement for
another purpose, for example to show that an accepted Anchor endorsed the sender
of a request. Such a presentation carries a presentation binding, and its
`challenge_digest` is computed as follows:

~~~
challenge_digest = SHA-256(
    "MOLE-Endorsement-Presentation-v1" || 0x00 ||
    redemption_context || presentation_binding)
~~~

The label keeps this value apart from the one used to obtain a Credential. A
Token made for one purpose does not verify for the other.

The presentation binding, and anything else that changes with each request, MUST
NOT be an input to `redemption_context`. The `presentation_limit` of an
Endorsement applies to each redemption context, and the nullifier repeats only
within one redemption context ({{ENDORSEMENT}}). If the redemption context
changed with each request, every presentation would have a new nullifier, and
the limit would have no effect.

[[OPEN ISSUE: Which redemption context do these presentations use, and which
limit? If they use the one that `DeriveRedemptionContext` returns, they count
towards the same limit as obtaining a Credential.]]

### Open Issues

[[OPEN ISSUE: A Client might want to present without having received a spend
challenge, for example with its first request. `DerivePresentationDigest` allows
this with an empty spend context, but this document does not yet say how the
Client learns the spend parameters. Without a spend context, nothing
authenticates `max_top_up` and `origin` to the Moderator either, and
`challenge_digest` does not cover them.]]

[[OPEN ISSUE: If a presentation arrives at the Relying Party with the request
that it is for, the Relying Party has to submit it to the Moderator. This
document only describes how a Client does so.]]

[[OPEN ISSUE: The presentation binding relies on nobody being able to turn a
proof for one `challenge_digest` into a proof for another. The Credential and
Endorsement types need to state this as a security property.]]

## Binding a Spend to the Sender of a Request {#sender-binding}

A Receipt shows that a spend challenge was answered. It does not show who
delivers it: a party that obtains a Receipt can send it to the `response_url`
as part of a request of its own.

This matters when a request also proves, by some means other than MOLE, who
sends it, and the Relying Party takes both proofs to come from the same party.
For example, a platform might sign its requests with HTTP Message Signatures
{{!RFC9421}}, and a Relying Party might count spends against that platform.
Unless the two are bound, another party can deliver the platform's Receipt
under its own signature. If the Relying Party relies on no such proof, or a MOLE
proof is itself what authenticates the request, there is only one proof, and
this section does not apply.

A sender identifier is a value that the Relying Party derives from the
authentication of a request, such as the thumbprint of the key that signed it or
a hash of the client's certificate or of its session cookie. A Relying Party
that also accepts requests without such authentication gives all of them one
reserved sender identifier, which differs from every other one. The rules below
then apply to them as well.

A Relying Party that attributes a spend to the sender of a request:

* MUST accept the Receipt only on a request with the same sender identifier as
  the request that it answered with the spend challenge. In particular, if one
  of the two requests was authenticated and the other was not, it MUST reject the
  Receipt. If the identifier comes from a cookie that the Relying Party sets in
  the response that carries the spend challenge, that is the identifier to use.
* MUST derive the identifier from authentication that it has verified, not from
  the Receipt or from an unverified field of the request.
* MUST use identifiers that differ between senders, and between the ways in
  which it authenticates them. A key identifier that the signer can choose
  freely does not suffice.

The simplest way to do this, and the one that relies on the least, is to store
the sender identifier with the nonce of the spend challenge ({{spend-context}}).
The spend context then holds nothing about the sender, and nothing that the
Moderator does can change which sender the Relying Party expects.

A Relying Party that does not want to store the identifier can instead put a
commitment to it in the spend context, and compute it again from the request
that delivers the Receipt. For example, extending the MAC in {{spend-context}}:

~~~
sender_id = method || 0x00 || value
salt = HMAC-SHA-256(k_rp, "MOLE-Sender-Salt-v1" || 0x00 || nonce)
commitment = HMAC-SHA-256(salt,
                 "MOLE-Sender-Commitment-v1" || 0x00 || sender_id)
spend_context = nonce || commitment || HMAC(k, input || commitment)
~~~

Here:

* `method` is a label for the way in which the Relying Party authenticated the
  request. It consists of ASCII characters and contains no zero octet. `value`
  is the identifier that this way of authenticating yields. For a request
  without authentication, `method` is "none" and `value` is empty. The label
  "none" MUST NOT be used for anything else. Because `method` contains no zero
  octet, and nothing follows `value`, no two senders have the same `sender_id`,
  and `sender_id` needs no length prefix.
* `nonce`, `salt`, and `commitment` are 32 octets each. `input` is the MAC input
  in {{spend-context}}, which ends with `nonce`.
* `k_rp` is a random key of at least 32 octets that only the Relying Party
  knows. It MUST NOT be the key `k` that the Relying Party shares with the
  Moderator.

A Relying Party that uses a commitment MUST follow these rules, whether or not
it uses this example:

* The nonce, the salt, and the commitment MUST each have a fixed length, or be
  preceded by their length wherever they are encoded. Nothing else marks where
  one ends and the next field starts. If the length of the salt could vary, two
  different salts could give the same commitment, because HMAC pads a short key
  with zero octets. If the length of the nonce could vary, the same MAC input
  could stand for two different pairs of nonce and commitment.
* Every spend context that the Relying Party issues MUST contain a commitment,
  including one that answers a request without authentication. If those had no
  commitment, each spend context would tell the Moderator whether the request
  was authenticated.
* When a request delivers a Receipt, the Relying Party MUST compute the
  commitment for the sender of that request, and MUST reject the Receipt if the
  spend context contains a different commitment or none. If it accepted a spend
  context without one, a Moderator that has the key `k` could replace the spend
  context of an authenticated sender with one that anybody can use. It cannot do
  so if a commitment is required and the next rule holds.
* A party that does not know the salt MUST NOT be able to compute the
  commitment for one sender, even after seeing the commitment for another sender
  under the same salt. Hiding the sender and binding to one sender do not give
  this by themselves. In the example above, the salt is the key of HMAC-SHA-256,
  so this holds if HMAC-SHA-256 is a secure MAC. The commitment also reveals
  nothing about the sender if HMAC-SHA-256 is a pseudorandom function, because
  each spend challenge has its own secret salt.

The spend context MUST NOT reveal to the Moderator who the sender is, or whether
the request was authenticated. It MUST NOT contain a sender identifier, or a
value from which the Moderator can test a guess of one, such as a hash without a
secret salt. It MUST NOT contain a value that repeats across the spend
challenges of one sender. Its length and structure MUST NOT depend on the
sender, so a Relying Party MUST NOT store the identifier for some requests and
use a commitment for others.

This does not stop the Moderator from finding out by testing, however it issues
Receipts. It can issue a Receipt for a spend context that it has seen, deliver
it to the Relying Party on a request without authentication, and see whether
the Relying Party accepts it. If it does, the challenge was for a request
without authentication, and the Client's own delivery of the Receipt then fails
because the nonce is used up. If it does not, the challenge was for an
authenticated request, which the test does not identify. The challenge then
stays open, and the Client notices nothing. If the Moderator can also
authenticate as a sender, for example with a key of its own, it can test in the
same way whether a challenge was for that sender. Storing the sender identifier
with the nonce does not prevent any of this. A Relying Party that does not
accept Receipts on requests without authentication leaves the Moderator nothing
to test there.

A Client that authenticates a request, and receives a spend challenge in
response, MUST authenticate the request that delivers the Receipt in the same
way and with the same key, certificate, or token. If that authentication covers
only selected parts of a request, it MUST cover the content if it can. With HTTP
Message Signatures, this means that the Client sends and signs `Content-Digest`
{{!RFC9530}}.

What this achieves depends on how the sender is authenticated:

* A signature that covers the content, or a TLS connection with a client
  certificate: no other party can deliver a Receipt in the sender's name.
* A value exported from the TLS connection: the same, but the Client has to
  deliver the Receipt on the connection on which it received the spend challenge.
* A proof of possession that does not cover the content, such as DPoP
  {{?RFC9449}}: a party that sees such a proof can use it to deliver a different
  Receipt. The Relying Party SHOULD reject a proof that it has seen before.
* A cookie or a bearer token: any party that learns it can deliver a Receipt in
  the sender's name.

A binding does not show who paid. The sender of a request can pass a spend
challenge to any Client that has a suitable Credential and deliver the Receipt
itself. The binding makes the sender answerable for the spend; it does not show
that the Credential belongs to the sender or to one of its users.

[[OPEN ISSUE: Clients cannot tell whether a Relying Party binds a spend, or to
which of several ways of authenticating a request. Is a parameter in
`Mole-Spend-Challenge` needed?]]

# Update

The purpose of the update flow is to turn a receipt into a Credential update.
Either the Relying Party can initiate an update or the Client can initiate an
update. This section describes both, starting with the Relying Party initiated
flow.

## Relying Party Initiated {#rp-initiated-update}

When the Relying Party initiates update, it does so in response to a Client
request with a `Mole-Update` header, which is a structured field {{!RFC9651}}
dictionary with the following key-value entries:

- `receipt`: The receipt to which the update applies, a byte string.
- `refund_context`: Context for the update's refund, a byte string.

The refund context is an implementation and deployment specific field that is
used to convey the update information; see {{refund-context}} for more
information.

An example response that carries this header is as follows.

~~~
HTTP/1.1 200 OK
Mole-Update: receipt=:<base64-encoded Receipt>:, refund_context=:<base64-encoded refund_context>:

<bytes of requested content>
~~~

If the Client receives a response from the Relying Party that contains this
header, the Client completes the update flow by constructing and sending a POST
request to the Moderator Finalize URL, with the update parameters and refund
context as request content. The media type for this request is
"application/mole-finalize+json".

An example request for the Moderator Finalize URL
"https://moderator.example/finalize" is shown below.

~~~
POST /finalize HTTP/1.1
Host: moderator.example
Content-Type: application/mole-finalize+json
Content-Length: <length of content>

{
  "receipt": "<base64url-encoded Receipt>",
  "refund_context": "<base64url-encoded refund_context from server>"
}
~~~

If the `receipt` and `refund_context` are valid, the moderator responds with an
update. The content type of this value is "application/mole-update". An example
response with this value is shown below.

~~~
HTTP/1.1 200 OK
Cache-Control: no-store
Content-Type: application/mole-update
Content-Length: <length of update>

<bytes of update>
~~~

[[OPEN ISSUE: content type for updates]]

<!-- TODO(ekovac): Expand this out a bit, probably these all have to be Bad
Request with some optional debugging behavior. If the `receipt` or
`refund_context` are not valid, the moderator MUST respond with a 400-series
code. -->

On success, the Client finalizes the update into a new Credential, replaces the
presented Credential in storage, and unmarks the Credential as in-use. On an
error, the Client MUST discard the presented Credential.

## Client Initiated

If the Client is finished with its task, it can request an early update of the
presented Credential by making a request to the Moderator Finalize URL as
described in {{rp-initiated-update}}, except that it omits the refund context.

<!-- In this case, they hit the finalize API directly, and the moderator, and
the moderator will know if the credential has been closed with a determined
refund. It can then reply with the default refund value, or it can ask the
origin for the refund using some arrangement-specific mechanism, and respond
accordingly.  -->

An example request for the Moderator Finalize URL
"https://moderator.example/finalize" is shown below.

~~~
POST /finalize HTTP/1.1
Host: moderator.example
Content-Type: application/mole-finalize+json

{
  "receipt": "<base64url-encoded Receipt>"
}
~~~

The moderator will know if the Credential has been updated with a determined
refund. If the Credential update is still outstanding, the moderator can reply
with a default update value, or it can adjust the refund by coordinating with
the origin. See {{receipts}} for more details.

Once the refund amount is known, and if the `receipt` is valid, the moderator
responds with an update:

~~~
HTTP/1.1 200 OK
Cache-Control: no-store
Content-Type: application/mole-update

<bytes of update>
~~~

The Client processes the update just as it does in {{rp-initiated-update}}.

## Refund Context {#refund-context}

Similar to the spend context and receipt, the refund context is a
deployment-specific value that is used by the Moderator and Relying Party
to agree on the refund for the Credential update. Its exact construction
is not specified.

The refund context MUST authenticate the refund details (the refund amount)
and the receipt, binding the two together, and MUST meet the separation
requirement in {{value-separation}}.

In the case where the Moderator and Relying Party are co-located, i.e., operated
on the same host or same platform, one way to construct it is by producing a
MAC that covers the refund details. For example:

~~~
input = "MOLE-Refund-Context-v1" || 0x00 ||
        I2OSP(refund_amount, 4) || I2OSP(len(receipt), 2) || receipt
refund_context = HMAC(k, input)
~~~

The Moderator, having the same shared key, can verify this refund context as
needed before processing more information. Alternatives such as digital
signatures or an out-of-band mechanism are also possible.

# Separating Spend Contexts, Receipts, and Refund Contexts {#value-separation}

The spend context, receipt, and refund context are each produced by one party
and checked by another, with a mechanism that this document leaves to the
deployment. Whatever the mechanism, they MUST NOT be substitutable for one
another:

* A value produced as one of the three MUST NOT be accepted as either of the
  other two.
* A value produced for one Relying Party MUST NOT be accepted for another
  Relying Party, and a value produced by or for one Moderator MUST NOT be
  accepted by another Moderator, even when they share key material.
* A value MUST NOT be accepted for contents other than those it was produced
  for.

Without this, a Client that is given one kind of value could present it as
another. For example, if a Relying Party and Moderator use one MAC key for all
three values and the MAC inputs are plain concatenations, some byte strings are
valid inputs to more than one of the MACs, so one MAC can verify as another.

How a deployment meets this requirement depends on its mechanism:

* Shared MAC key: start each MAC input with a label that differs between the
  three values, followed by a zero octet, and use fixed-width lengths, as in
  the examples in this document. Alternatively, use a separate key for each of
  the three values, for example derived from one key with a labeled key
  derivation function. Separate keys also keep the three values apart from any
  other use of the key that this document does not describe.
* Digital signatures: sign such a label with the contents, or use a separate
  signing key for each of the three values. The signature scheme SHOULD be
  strongly unforgeable, so that given contents have only one valid value.
* Out-of-band lookup: keep separate records for each of the three values and
  for each Relying Party, and look each value up only among the records of the
  kind and Relying Party being checked.

In the examples, `I2OSP(len(x), 2)` is the length of `x` in octets as a 2-octet
integer. A value longer than 65535 octets cannot be encoded this way and MUST be
rejected.

The choice of mechanism also affects what the Moderator learns. With an
out-of-band lookup for the spend context, the Moderator learns of each spend
challenge when it is made, including challenges the Client never answers. With
a MAC or a signature, the Moderator sees a spend context only when a Client
presents it. Publicly verifiable signatures also let any party that obtains a
receipt or refund context check it, whereas a MAC can only be checked by the
holders of the key.

# Holdbacks

MOLE is intended to improve abuse protection without making access to an otherwise
open service contingent on obtaining an Endorsement. Holdbacks help limit harm to
users without a suitable Anchor. In this context, a holdback is when the Client,
with some probability, refuses to use its Credential when otherwise it could.

Specifically, where a spend is optional, a Client that could obtain or present a
suitable Credential SHOULD instead decline to satisfy a spend challenge with some
non-trivial probability. This holdback gives Clients with usable Credentials the
same default path as Clients that cannot obtain an Endorsement. It makes the
absence of a spend proof an unreliable indication of whether a Client has an
eligible Anchor and helps keep that default path in regular use.

A Client SHOULD make its holdback decision before initiating issuance or presentation,
including any on-demand request to the Moderator for that challenge. On the holdback
path, it does not consume a Credential, obtain one solely to satisfy the challenge,
or send a new spend proof to the Relying Party. It handles an otherwise successful
response normally. For example, if the Relying Party supplied fallback content or
another means of access with a challenge, the Client makes that alternative available
instead of retrying with a proof. The Client SHOULD retain its decision for the same
access attempt, so that a retry or repeated challenge does not turn a holdback into
an automatic spend.

The holdback probability is a matter of Client policy. Clients SHOULD make fresh,
unpredictable decisions for distinct access attempts, rather than permanently
assigning some users to a holdback group or varying the probability according to
identifying information, Anchor choice, or Credential metadata. Relying Parties
SHOULD provide the same useful default treatment whenever no proof is supplied
and, where spending is optional, occasionally omit challenges to exercise that
treatment.

# Privacy Considerations {#privacy-considerations}

* Configuration consistency and on-demand discovery: Fetching Moderator
  configurations dynamically during a navigation allows a malicious Moderator to
  serve distinct `public_key` or `credential_context` values to specific Clients
  (split-view partitioning that destroys unlinkability) and leaks visit timing
  to the Moderator even when the Client aborts. Client implementations SHOULD
  obtain or verify Moderator configurations in a globally consistent manner (see
  the "Configuration Consistency and Partitioning Attacks" section of
  {{ARCHITECTURE}}) rather than fetching them directly on demand. (Non-browser
  deployments with weaker consistency requirements may manage configurations
  locally with strict update rate limits, as noted in the same section of
  {{ARCHITECTURE}}.)
* Key and context rotation: Every active `(credential_type, ciphersuite,
  public_key, credential_context)` entry in `credential_keys` partitions the
  anonymity set of Clients holding Credentials under it. An adversarial
  Moderator could publish many distinct entries to isolate small subsets of
  Clients. Moderators SHOULD publish multiple entries only during bounded key,
  context, or algorithm migration windows (typically at most two), and Clients
  SHOULD enforce a small upper bound on the number of active entries (for
  example, rejecting configurations with more than a handful of keys).
* Uncredentialed Moderator requests (sidecar isolation): Background protocol
  requests from the Client to the Moderator (`issue_url`, `present_url`, and
  `finalize_url`) MUST omit ambient credentials (such as cookies, HTTP
  authentication headers, HTTP message signatures, and client TLS certificates)
  and bypass shared HTTP caches so the Moderator cannot link an anonymous
  Credential operation to a logged-in session or cached identifier on the
  Moderator's origin.
* Sender identity: A Relying Party that binds a spend to the sender of a request
  could reveal that sender to the Moderator through the spend context, or reveal
  whether the request was authenticated. {{sender-binding}} forbids both. A
  Client cannot detect it, because the spend context is opaque to the Client.
  The Moderator can still test whether a challenge was for a request without
  authentication, by delivering a Receipt itself ({{sender-binding}}).
* Connection and transport isolation (cross-site connection pooling): Clients
  MUST NOT reuse TCP connections, HTTP/2 or HTTP/3 streams, or TLS session
  tickets between normal traffic (to a Relying Party or to the Moderator's
  origin) and background MOLE protocol requests to the Moderator. Sharing
  transport-layer state across these contexts allows the Moderator to link
  anonymous Credential operations to identifying traffic.
* Protocol header isolation: Clients that host untrusted application code (such
  as web browsers executing page scripts) SHOULD NOT expose MOLE protocol
  headers (`Mole-Spend-Challenge`, `Mole-Update`, and `Mole-Spend-Receipt`) to
  untrusted application code, to prevent script-level credential harvesting,
  tracking, or replay.

# Security Considerations {#security-considerations}

All exchanges defined in this document MUST be carried over HTTPS.

# IANA Considerations {#iana-considerations}

## Media Types {#iana-media-types}

This document requests IANA to register the following media types in the "Media
Types" registry:

### application/mole-moderator-configuration+json {#iana-media-type}

Type name:
: application

Subtype name:
: mole-moderator-configuration+json

Required parameters:
: N/A

Optional parameters:
: N/A

Encoding considerations:
: binary (UTF-8 encoded JSON)

Security considerations:
: See {{security-considerations}} and {{privacy-considerations}} of this
  document.

Interoperability considerations:
: N/A

Published specification:
: This document ({{moderator-configuration}})

Applications that use this media type:
: Services implementing the MOLE Moderator role, configuration consistency or
  distribution services, and MOLE Clients.

Fragment identifier considerations:
: N/A

Additional information:
: * Deprecated alias names for this type: N/A
  * Magic number(s): N/A
  * File extension(s): N/A
  * Macintosh file type code(s): N/A

Person & email address to contact for further information:
: See the Authors' Addresses section of this document.

Intended usage:
: COMMON

Restrictions on usage:
: N/A

Author:
: See the Authors' Addresses section of this document.

Change controller:
: IETF

### application/mole-issuance-response

Type name:
: application

Subtype name:
: mole-issuance-response

Required parameters:
: N/A

Optional parameters:
: N/A

Encoding considerations:
: binary

Security considerations:
: See {{security-considerations}} and {{privacy-considerations}} of this
  document.

Interoperability considerations:
: N/A

Published specification:
: This document ({{issuance}})

Applications that use this media type:
: Services implementing the MOLE Moderator role and MOLE Clients.

Fragment identifier considerations:
: N/A

Additional information:
: * Deprecated alias names for this type: N/A
  * Magic number(s): N/A
  * File extension(s): N/A
  * Macintosh file type code(s): N/A

Person & email address to contact for further information:
: See the Authors' Addresses section of this document.

Intended usage:
: COMMON

Restrictions on usage:
: N/A

Author:
: See the Authors' Addresses section of this document.

Change controller:
: IETF

### application/mole-presentation-and-update+json

Type name:
: application

Subtype name:
: mole-presentation-and-update+json

Required parameters:
: N/A

Optional parameters:
: N/A

Encoding considerations:
: binary (UTF-8 encoded JSON)

Security considerations:
: See {{security-considerations}} and {{privacy-considerations}} of this
  document.

Interoperability considerations:
: N/A

Published specification:
: This document ({{presentation}})

Applications that use this media type:
: Services implementing the MOLE Moderator role and MOLE Clients.

Fragment identifier considerations:
: N/A

Additional information:
: * Deprecated alias names for this type: N/A
  * Magic number(s): N/A
  * File extension(s): N/A
  * Macintosh file type code(s): N/A

Person & email address to contact for further information:
: See the Authors' Addresses section of this document.

Intended usage:
: COMMON

Restrictions on usage:
: N/A

Author:
: See the Authors' Addresses section of this document.

Change controller:
: IETF

### application/mole-receipt-and-update+json

Type name:
: application

Subtype name:
: mole-receipt-and-update+json

Required parameters:
: N/A

Optional parameters:
: N/A

Encoding considerations:
: binary (UTF-8 encoded JSON)

Security considerations:
: See {{security-considerations}} and {{privacy-considerations}} of this
  document.

Interoperability considerations:
: N/A

Published specification:
: This document ({{presentation}})

Applications that use this media type:
: Services implementing the MOLE Moderator role and MOLE Clients.

Fragment identifier considerations:
: N/A

Additional information:
: * Deprecated alias names for this type: N/A
  * Magic number(s): N/A
  * File extension(s): N/A
  * Macintosh file type code(s): N/A

Person & email address to contact for further information:
: See the Authors' Addresses section of this document.

Intended usage:
: COMMON

Restrictions on usage:
: N/A

Author:
: See the Authors' Addresses section of this document.

Change controller:
: IETF

### application/mole-receipt

Type name:
: application

Subtype name:
: mole-receipt

Required parameters:
: N/A

Optional parameters:
: N/A

Encoding considerations:
: binary

Security considerations:
: See {{security-considerations}} and {{privacy-considerations}} of this
  document.

Interoperability considerations:
: N/A

Published specification:
: This document ({{presentation}})

Applications that use this media type:
: Services implementing the MOLE Moderator and Relying Party roles, and MOLE
  Clients.

Fragment identifier considerations:
: N/A

Additional information:
: * Deprecated alias names for this type: N/A
  * Magic number(s): N/A
  * File extension(s): N/A
  * Macintosh file type code(s): N/A

Person & email address to contact for further information:
: See the Authors' Addresses section of this document.

Intended usage:
: COMMON

Restrictions on usage:
: N/A

Author:
: See the Authors' Addresses section of this document.

Change controller:
: IETF

### application/mole-finalize+json

Type name:
: application

Subtype name:
: mole-finalize+json

Required parameters:
: N/A

Optional parameters:
: N/A

Encoding considerations:
: binary (UTF-8 encoded JSON)

Security considerations:
: See {{security-considerations}} and {{privacy-considerations}} of this
  document.

Interoperability considerations:
: N/A

Published specification:
: This document ({{update}})

Applications that use this media type:
: Services implementing the MOLE Moderator role and MOLE Clients.

Fragment identifier considerations:
: N/A

Additional information:
: * Deprecated alias names for this type: N/A
  * Magic number(s): N/A
  * File extension(s): N/A
  * Macintosh file type code(s): N/A

Person & email address to contact for further information:
: See the Authors' Addresses section of this document.

Intended usage:
: COMMON

Restrictions on usage:
: N/A

Author:
: See the Authors' Addresses section of this document.

Change controller:
: IETF

### application/mole-update

Type name:
: application

Subtype name:
: mole-update

Required parameters:
: N/A

Optional parameters:
: N/A

Encoding considerations:
: binary

Security considerations:
: See {{security-considerations}} and {{privacy-considerations}} of this
  document.

Interoperability considerations:
: N/A

Published specification:
: This document ({{update}})

Applications that use this media type:
: Services implementing the MOLE Moderator role and MOLE Clients.

Fragment identifier considerations:
: N/A

Additional information:
: * Deprecated alias names for this type: N/A
  * Magic number(s): N/A
  * File extension(s): N/A
  * Macintosh file type code(s): N/A

Person & email address to contact for further information:
: See the Authors' Addresses section of this document.

Intended usage:
: COMMON

Restrictions on usage:
: N/A

Author:
: See the Authors' Addresses section of this document.

Change controller:
: IETF

## Authentication Scheme

This document requests IANA to register the following entry in the "HTTP
Authentication Schemes" registry ({{HTTP}}):

| Authentication Scheme Name | Reference | Notes |
|:---------------------------|:----------|:------|
| Mole | {{spend-challenge}} | |
{: #iana-auth-scheme-table title="HTTP Authentication Scheme Registration"}

## HTTP Field Names

This document requests IANA to register the following entries in the "Hypertext
Transfer Protocol (HTTP) Field Name Registry" ({{HTTP}}):

| Field Name | Status | Structured Type | Reference |
|:-----------|:-------|:----------------|:----------|
| Mole-Spend-Challenge | permanent | Dictionary | {{spend-challenge}} |
| Mole-Spend-Receipt | permanent | Dictionary | {{presentation}} |
| Mole-Update | permanent | Dictionary | {{rp-initiated-update}} |
{: #iana-http-fields-table title="HTTP Field Name Registrations"}

[[OPEN ISSUE: Register or reference the MOLE Credential Type registry once
finalized (see {{moderator-configuration-format}}). Endorsement types are
registered in the Privacy Pass Token Types registry ({{ENDORSEMENT}}).]]

--- back

# Acknowledgments
{:numbered="false"}

TODO acknowledge.
