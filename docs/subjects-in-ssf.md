# Subjects in the Shared Signals Framework
Subjects are defined in detail in [RFC 9493](https://www.rfc-editor.org/rfc/rfc9493.html).
SSF 1.1 requires the primary subject of an event to be the top-level `sub_id`
claim. Existing CAEP/RISC event payloads may also use their legacy `subject`
member.

Subject Identifiers are JSON objects and can either be
[Simple Subjects](https://openid.net/specs/openid-sse-framework-1_0.html#simple-subjects),
which have a format field and other claims specific to each subject type, or they can be
[Complex Subjects](https://openid.net/specs/openid-sse-framework-1_0.html#complex-subjects),
which have a number of claims, each of which maps to a Simple Subject.

For instance, here is a Simple Subject with the Email format:

```json5
{
    "format": "email",
    "email": "user@example.com"
}
```

  - `format`: [REQUIRED] A Subject Identifier format, including `account`, `aliases`, `did`, `email`, `iss_sub`, `jwt_id`, `opaque`, `phone_number`, `saml_assertion_id`, and SSF's `ip-addresses`.
  - `email`: [REQUIRED for Email subject identifier] The email address of the subject.

The available Simple Subject types are:
  - [Account](https://datatracker.ietf.org/doc/html/draft-ietf-secevent-subject-identifiers#section-3.2.1)
  - [Aliases](https://datatracker.ietf.org/doc/html/draft-ietf-secevent-subject-identifiers#section-3.2.2)
  - [DID](https://datatracker.ietf.org/doc/html/draft-ietf-secevent-subject-identifiers#section-3.2.3)
  - [Email](https://datatracker.ietf.org/doc/html/draft-ietf-secevent-subject-identifiers#section-3.2.4)
  - [IssSub](https://datatracker.ietf.org/doc/html/draft-ietf-secevent-subject-identifiers#section-3.2.5)
  - [JwtID](https://openid.net/specs/openid-sse-framework-1_0.html#sub-id-jwt-id)
  - [Opaque](https://datatracker.ietf.org/doc/html/draft-ietf-secevent-subject-identifiers#section-3.2.6)
  - [PhoneNumber](https://datatracker.ietf.org/doc/html/draft-ietf-secevent-subject-identifiers#section-3.2.7)
  - [SamlAssertionID](https://openid.net/specs/openid-sse-framework-1_0.html#sub-id-saml-assertion-id)

And here is a Complex Subject that defines the user and tenant claims:
```json5
{
    "format": "complex",
    "user": {
      "format": "email",
        "email": "user@example.com"
    },
    "tenant" : {
      "format": "iss_sub",
      "iss" : "http://example.com/idp1",
      "sub" : "1234"
    }
}
```

  - `user`: [OPTIONAL] A simple subject that identifies a user.
  - `tenant`: [OPTIONAL] A simple subject that identifies a tenant.

Standard Complex Subject claims are OPTIONAL, but at least one member must be
present. SSF 1.1 also permits agreed extension members. The standard members are:
  - application
  - device
  - group
  - org_unit
  - session
  - tenant
  - user
