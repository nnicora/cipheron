# Changelog

Every release of `github.com/nnicora/cipheron` is listed here. A protocol change (a transcript, a layout, a label or
a version a release reads or writes) is called out as such, with what an existing deployment must do.

## Unreleased

The first release as a repository of its own: the Go client library, the protocol's specification, conformance
vectors and frozen fixtures, the gRPC API definition, and the test server.

- Transcript version 1; ciphertext formats 3, 4, 5 and 6 read and written; tenant key blob, segmented object, key
  statement, key statement export and encrypted JSON field version 1 (`wire/transport/testdata/release.txt`).
- `WithTransport(TransportGRPC | TransportHTTP)`: the JSON API over HTTP/1.1 is available through `New`.
- `IsSocketAddress`: how `New` reads an address, for tools that choose options by it.
- The Java client library (`java/`, Java 21, Maven; built from source, not yet published): every operation, over the
  socket and mutual TLS, gRPC and the JSON API, with the Go library's checks; held to the conformance vectors
  (`make java-conformance`) and tested against `cipherontest` (`make java-test`). No protocol change.
- `transport.OpenRequestPayload` is removed (breaking for a caller of it): a request payload is opened in two steps,
  `transport.NewRequestRecipients` inside the window in which the HPKE private key may be read and
  `RequestRecipients.Open` after it, so the key is readable for the key schedule only. `cipherontest` opens Encrypt's,
  EncryptBatch's and Sign's payloads so, as cipheron does. No protocol change.
- The Java client reads its TLS files (client certificate, private key, CA bundle) through the checked reader Go's
  client reads them through (`secpath.ReadFile`), with Go's kinds, bounds and refusal text: an absolute path, resolved
  one link at a time, every directory on the way owned by root or this user and writable by no one else unless sticky;
  the certificate and the CA file writable by their owner only (at most 1 MiB), the key readable by no one else (at
  most 64 KiB). The request key file and the pins follow the same rules: a private file readable by its group (`0440`,
  `0640`) is accepted, as Go accepts it, and the request key file is bounded at 16 KiB, as Go bounds it. No protocol
  change.
