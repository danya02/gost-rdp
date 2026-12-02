# RD Gateway smart card authentication (HTTP_EXTENDED_AUTH_SC)

MS-TSGU names this method but doesn't describe its payload. This is what mstsc does, as observed
on the wire and in the public symbols of `mstscax.dll` (Windows 10 19044).

The outer connection is ordinary server-authenticated TLS (here with a GOST suite). Over it:

```
C> RDG_OUT_DATA /remoteDesktopGateway/   (Upgrade: websocket)
   RDG-Auth-Scheme: SMARTCARD
   RDG-User-Id: base64(UTF-16LE marshaled certificate credential, "@@B...")
S< 101 Switching Protocols
C> HANDSHAKE_REQUEST   extendedAuth=0x1 (SC)
S< HANDSHAKE_RESPONSE  err 0, supported extendedAuth flags
C> EXTENDED_AUTH_MSG   inner TLS: ClientHello
S< EXTENDED_AUTH_MSG   inner TLS: ServerHello, Certificate, CertificateRequest, ServerHelloDone
C> EXTENDED_AUTH_MSG   inner TLS: Certificate (client), ClientKeyExchange, CertificateVerify, CCS, Finished
S< EXTENDED_AUTH_MSG   inner TLS: CCS, Finished
C> EXTENDED_AUTH_MSG   inner TLS application data: channel binding token
S< EXTENDED_AUTH_MSG   empty blob, err 0: authenticated
   TUNNEL_CREATE / TUNNEL_AUTH / CHANNEL_CREATE as usual
```

The channel binding token is UTF-16LE
`"{RDG-Connection-Id}:b48ab399-022e-47b7-9492-7765d9699199"` including the terminating NUL. The
connection id is the `RDG-Connection-Id` header value with its braces; the suffix is a constant in
`mstscax.dll` (`CAAHttpClientTunnel::StartExtendedAuth`). A wrong suffix gets error 0x80070005; no
message at all gets no reply.

The patch checks that the inner TLS server certificate equals the one of the outer connection.
