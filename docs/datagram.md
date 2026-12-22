# Bidirectional datagram FEP instantiation

The datagram implementation follows the atomic construction in Fenske and
Johnson, *Bytes to Schlep? Use a FEP*. It is a separate transport mode, not the
datastream state machine placed on top of UDP.

## Atomic channel

Each direction has an independent AES-256-GCM key. An authenticated datagram
is:

```text
nonce96 || AES-GCM(key, nonce96, plaintext)
```

The nonce is carried on the wire because UDP datagrams may be lost or
reordered. The plaintext is either `0 || padding` for authenticated chaff or
`1 || BE16(message_length) || padding || message` for data. AES-GCM contributes
28 bytes of transmitted nonce and tag; the data encoding contributes three
bytes. Chaff requested below the 29-byte authenticated-null minimum is uniform
random data and is always interpreted as null. The implementation meets every
requested UDP-payload length from zero through 65,507 bytes exactly.

The 65,507-byte value is the IPv4 UDP payload maximum with a conventional
20-byte IP header. It is not a safe Internet MTU. A deployment should select a
schedule that avoids path fragmentation or perform path-MTU discovery outside
the cryptographic construction.

## Bidirectional wrapper and close

An authenticated semantic message begins with:

```text
flags8 || sequence64 || application_data
```

`flags` contains DATA, FIN, and ACK bits. Sequence numbers are encrypted and
are used with authenticated nonce tracking to reject replays while accepting
arbitrary reordering. The minimum authenticated wrapper datagram is 40 bytes:
28 bytes of nonce/tag, three bytes of atomic-channel encoding, and nine bytes
of wrapper header. A scheduled payload of `p` bytes can carry at most `p-40`
application bytes. DATA or a new close request that cannot fit is rejected
atomically while the endpoint still emits chaff of the complete public length.

Once local close is requested, every sufficiently large live datagram carries
FIN. Once a peer FIN is authenticated, every sufficiently large live datagram
carries ACK. An endpoint is ready for visible close only after:

1. local FIN has been requested and emitted;
2. peer FIN has been authenticated;
3. an authenticated peer ACK proves receipt of local FIN; and
4. the endpoint has emitted an ACK for the peer FIN.

Readiness becomes visible only in a public close epoch. This hidden FIN/ACK
exchange is needed because atomic transmission alone does not prove delivery.
Loss or reordering can delay close, but cannot create a premature close.
Availability still cannot be guaranteed against an adversary that drops all
traffic.

## Failure and replay behavior

An invalid authenticated datagram is discarded without poisoning later
datagrams. This differs intentionally from the fail-stop datastream lower
layer: UDP datagrams are independently authenticated. Chaff shorter than the
authentication minimum has no semantic output. Authenticated DATA after peer
FIN, FIN combined with DATA, an unsolicited ACK, unknown flags, duplicate
nonces, and duplicate encrypted sequence numbers produce no application data
or close transition.

The reference receiver retains authenticated nonce and sequence sets through
the configured session limit. This gives exact replay rejection but consumes
memory linear in the number of accepted semantic datagrams. A production
system should replace it with a bounded anti-replay window whose reordering
tolerance is part of the deployment profile.

## Scope

The construction protects payload bytes above UDP. IP addresses, UDP ports,
UDP/IP headers, datagram count, payload lengths, directions, timing, the
realized public schedule, and the visible close bucket remain observable. Key
establishment, return-routability, congestion control, path-MTU discovery,
and reliable application-data retransmission are outside this reference
construction and must be supplied by a deployment without making their wire
behavior part of unacknowledged leakage.

