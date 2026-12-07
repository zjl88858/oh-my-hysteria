# Changelog

## v1.4.1 (Release)

- Extend `cert mldsa` with `--valid-for`, `--ca-valid-for` (new CAs only),
  and repeatable `--san` for multi-domain certificates mixing exact DNS names,
  single-label wildcards and IPs. Print the actual CA and leaf expiry dates.
  The original three-argument command and existing CA trust anchors still work.
- Add [Goanna](docs/goanna.md), a single-port AEGIS-128X2 mode for lossy
  PQC handshakes. RaptorQ protects each long-header QUIC datagram with two
  source symbols and one repair symbol. Short-header traffic stays one UDP
  datagram per write, with 32 bytes of overhead. Share links retain `goanna`
  and existing PQC / certificate settings independently.
- Native builds and the Docker builder enable CGO for the bundled libaegis.
  Cross-builds with AEGIS modes need a C compiler for the target.
- Add `prestoaegis` and `prestoliteaegis` to both peers and share links.
  They keep Presto / PrestoLite scheduling and HKDF-SHA256, using
  AEGIS-128X2 with mode-specific keys and 76 bytes of fixed overhead per fragment.
- Add `prestoaegiskmac` and `prestoliteaegiskmac` as KMAC256-KDF variants of
  those modes, including share-link support. KMAC derives both the 16-byte
  directional AEGIS keys and the 128-byte directional traffic parameters.

## v1.4.0 (Release)

- Add `prestokmac` and `prestolitekmac`: the existing Presto and PrestoLite
  framing and scheduling with KMAC256-KDF instead of HKDF-SHA256 for both
  directional keys and traffic parameters. Each mode has its own config
  section and share-URI type; both peers must select the same mode.
- Upgrade the Go workspace, modules and Docker builder to Go 1.27.4.
- Add `quic.requirePQC` to clients and servers. When enabled, the QUIC TLS
  handshake only accepts X25519MLKEM768 or SecP384r1MLKEM1024. Clients use
  native Go TLS for this policy. Set `quic.pqcGroup` to pin either group,
  even without `requirePQC`. Share links carry `require-pqc=1` and, for a
  pin, `pqc-group`.
- Add `cert mldsa <ca-name> <domain> <44|65|87>` to create/reuse a local
  ML-DSA CA and issue server certificates. The printed `tls.mldsaCA` trusts
  the public root for that client only and requires a verified ML-DSA server
  key. `tls.requireMLDSA` also works with file or system roots.
- Report conflicting trust anchors and group pins by field when importing
  share links. A failed import leaves the local settings intact.

[v1.4.0 release notes / 发布说明](docs/release-v1.4.0.md)

## v1.3.1

- Add [PrestoLite](docs/prestolite.md) and [NetFrontLite](docs/netfrontlite.md)
  as independent obfuscation types. Sustained bulk traffic keeps the original
  length, padding and fragment grammar but observes fewer pauses. Lite uses
  bounded receive credits for established endpoints and separate authentication
  keys; standard modes do not negotiate or accept a downgrade. NetFrontLite
  retains two or three authenticated side ports.
- Existing v1.3.0 configurations keep their original behavior. To use Lite,
  upgrade both peers and select `prestolite` or `netfrontlite`; the latter
  uses its own `obfs.netfrontlite.extraPorts` and `netfrontlite-extra-ports`
  share-URI field. See the [paired file-transfer results](docs/network-test-lite-2026-11-20.md).

[v1.3.1 release notes / 发布说明](docs/release-v1.3.1.md)

## v1.3.0

- Add [NetFront](docs/netfront.md), an opt-in obfuscation mode with a Presto-based
  primary path and two or three authenticated UDP ports for small frames.
  Lane roles are derived from the password; each session independently samples
  its timing. Configure the same ordered `obfs.netfront.extraPorts` on both peers.
  `listen`, `server` and the share URI authority still use only the primary port.
- Include the accepted `.2` renewal fix: on the same verified endpoint, receive
  in-flight frames under the previous credential for up to two seconds, bounded
  by its original expiry. See the [HTTP, SOCKS5 and UDP proxy tests](docs/network-test-netfront-2026-11-20.md).
- Remove seven obsolete quic-go files left in the public v1.2.1 source tree,
  including the old HTTP/3 qlog declarations that caused duplicate-symbol build errors.
  The local QUIC fork and the existing congestion-control defaults are retained.

[v1.3.0 release notes / 发布说明](docs/release-v1.3.0.md)

## v1.2.1

- Merge Hysteria `app/v2.14.0` (`c2b181e0`): expression-based `acl.rules` and
  `acl.rulesFile`, `acl translate` / `acl test`, and lower per-packet UDP forwarding overhead.
  Legacy `acl.file` and `acl.inline` are translated on load. Custom implementations of
  `core/server.Outbound` must accept the new `*server.RequestInfo` first argument.
- Rebase the local quic-go fork onto apernet's v0.65.0-based `2895f039137a`.
  Keep rich congestion events, send-time observation and Tasman's conservative wire reservations.
- Import the optional release banner generator and its OFL-licensed fonts.

## v1.2.0 (release preparation)

- Add opt-in Mariner: password-compiled nonlinear byte relations, interleaving,
  direction-separated authenticated envelopes and balanced two-fragment delivery.
  Include bounded authenticated graph caches, configuration and share URIs.
- Use Go1.26.10 for candidate builds, including the Windows runtime preemption fix.
  Make certificate-loader tests use the standard loopback and an ephemeral port.

- Add opt-in Tasman short-block Cauchy erasure containers, bounded carrier queues,
  explicit data/repair reservations, counted tiny exceptions and finite cover.
  Integrate configuration/share URIs and conservative QUIC wire reservations.
  Recovery feedback is budget-limited; this is not exact outer loss/ECN control.

- Add opt-in Servo: password-derived cross-datagram containers, a two-container
  fragmentation reservation, bounded asynchronous admission and fair peer scheduling.
  Integrate client/server configuration, share URIs, failure notification and statistics.
- Observe original QUIC send timestamps, RTT/PTO and loss snapshots for asynchronous
  PacketConns without changing existing congestion-control accounting or defaults.

Application version: v1.2.0. See [release notes](docs/release-v1.2.0.md),
[Servo](docs/servo.md), [Tasman](docs/tasman.md) and [Mariner](docs/mariner.md).
Tag and Release are not yet published.

## v1.1.0

- Add Carakan target-spectrum shaping with a configurable 1.00..7.50 bits/byte
  target, compact 52-byte authenticated framing, cyclic interleaving, and bounded
  Cauchy GF(256) erasure repair. Handshake and data use the same fragmentation path.
  Only wire v3 is supported; update both endpoints together from development builds.
- Add Trident: a password-compiled 64-instruction bytecode dialect with Byte-Split
  Packing and independently authenticated fragments.
- Add Presto: password-derived Markov packet lengths, prelude, fragmentation and
  burst pacing, with bounded authenticated framing and reassembly.
- Reorganize the three protocol guides around configuration, design, overhead and
  validation. Consolidate deployment/security guidance and keep development records
  separate from the current protocol documentation.
- Align application, build tooling, lockfile and container examples on v1.1.0.

Protocol details and deployment guidance: [obfuscation guide](docs/obfuscation.md).
Release preparation: [v1.1.0 notes](docs/release-v1.1.0.md).

## v1.0.0

- Add opt-in Blink L4 UDP framing: direction-separated XChaCha20-Poly1305,
  bounded client prelude, session-varied padding and optional fragmentation.
- Bound verification CPU, authenticated session admission and reassembly
  resources; keep QUIC at 1200 bytes on framed paths without changing other
  transports. Document MTU/overhead/replay and unproven DPI-resistance limits.

- Add opt-in experimental Geodesic (KCC/UCP-derived) with round-based G1/G2/G3,
  bounded ProbeBW, byte-correct sampling/aggregation and QUIC lifecycle hooks.
- Preserve KCC's selected BSD license option and UCP's MIT notices; explicitly
  document estimator ambiguities, short-path lock and non-equivalence to UCP.

- Add opt-in experimental COPA based on the pinned TQUIC reference, with bounded
  delay filters, velocity/pacing, rich QUIC lifecycle hooks, loss guard and CE.
- Preserve TQUIC Apache-2.0 attribution and ship its license with binaries/images;
  document differences from the paper, including incomplete TCP competition mode.

- Add independent BBRv3 `conservative` / `standard` / `aggressive` probing profiles;
  preserve standard defaults, loss / CE handling, lifecycle bounds and ProbeRTT.
- Add profile lifecycle / gain / safety tests and three-profile Gecko integration;
  extend isolated stress scenarios and add metered-traffic accounting test helpers.

- Add independent experimental `congestion.type: bbr3`, targeting draft-ietf-ccwg-bbr-06,
  with bounded delivery sampling, path models, Startup / Drain / ProbeBW / ProbeRTT,
  pacing, CE response, conservative spurious-loss undo, and optional model snapshots.
- Version the pinned local `third_party/quic-go` transport with opt-in rich congestion
  events, packet retirement, application-limited detection and advanced-controller path reset.
- Add controller / transport / Gecko integration regression tests, bounded fuzz and Linux race CI;
  keep legacy BBR as the default and unchanged Brutal bandwidth-negotiation priority.

- Add `congestion.type: cubic` on both client and server.
- Add opt-in `congestion.slowStart: hystart++` (RFC 9406) for CUBIC and Reno,
  preserving `legacy` slow start as the default fallback.

- Initialize oh-my-hysteria from Hysteria 2 master at
  `fb25dc852ebbc70658e67889f411887a82b7c281`.
- Rename the CLI, build artifacts, container entrypoint and configuration paths.
- Use a fork-owned version file instead of upstream release tags.
- Archive the upstream MIT license as a third-party notice.
- Remove upstream publishing, deployment, installer and update-service bindings.
- License fork-specific additions and modifications under MIT-0; retain upstream MIT notices.
- Migrate Go modules and build metadata to `github.com/zjl88858/oh-my-hysteria`.
- Credit GPT-6.1 Sol (OpenAI) as an AI Co-Developer in the README.

Upstream history: https://hysteria.network/docs/Changelog/
