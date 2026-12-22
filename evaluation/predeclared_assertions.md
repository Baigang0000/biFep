# Predeclared assertions and classifications

## Protocol pass/fail

An unmodified reliable deterministic trial passes only if:

- every endpoint live at epoch start emits exactly its public schedule;
- delivered DATA is byte-for-byte, ordered, and neither duplicated nor lost;
- DATA chunking and transport fragmentation do not alter the application byte
  stream;
- DUMMY and FIN never appear as application data;
- sequence counters never reuse or wrap; and
- visible close occurs only when own FIN is drained, peer FIN is authenticated,
  and the epoch is in the public close set.

Correctness and below-capacity trials also require every offered DATA call to
be atomically admitted. In overload trials, a rejected DATA/close request must
report `DataBackpressured`/`CloseBackpressured`, must not partially queue an
object or advance its sequence, and must not shorten the live epoch's public
output. A backpressured close may be retried after the queue drains.

The closing epoch must retain its complete live output. Empty API output is
permitted only in a later absorbing-closed epoch.

An active trial fails integrity if modified/injected traffic causes forged
DATA, forged FIN, post-FIN DATA delivery, an unauthorized/premature wrapper
close, or cross-direction sender-state corruption. Loss, stall, later
non-delivery, and a delayed or prevented close after destruction of an honest
FIN are classified as denial of service rather than integrity failures.

Wrapper failure progression passes only if the complete offending object is
consumed, `bad` becomes sticky, the receive sequence does not advance, parsing
stops for that call, and later calls continue without scanning or skipping.
Lower authentication failure passes only if the direction becomes permanently
non-delivering.

Exceeding the implementation's per-call receive cap, incomplete-residual
wrapper cap, oversized declared wrapper length, or incomplete-epoch limit
passes its resource-safety assertion only if the direction enters permanent
non-delivering quarantine, clears retained wrapper plaintext, and performs no
scan, sequence skip, reset, or resynchronization. This quarantine is reported
as implementation policy, not as a construction theorem.

## Adapter observations

TCP API output bytes, socket-write bytes, and observed TCP payload segment
bytes are different measurements. A packetization difference is never a
protocol shaping failure. Any TCP length-changing mutation that prevents
progress by the declared receive deadline is a denial-of-service timeout.
Packet-level assertions require an actual parsed capture after the documented
PktMon duplicate-observation rule; they cannot be inferred from socket traces.

The chosen adapter maps a visible full close to a graceful socket write
shutdown after the closing epoch write is complete. Authenticated peer FIN
alone is not exposed as application EOF. RST, early EOF, or a socket error
before wrapper full close is an adapter failure/attack observation.

## Statistical caveat

Passive byte tests and classifiers are implementation sanity checks. They may
detect nonce reuse, fixed fields, copied buffers, or coupling. A result near
chance does not prove computational security; the relevant evidence remains
the construction and primitive assumptions.
