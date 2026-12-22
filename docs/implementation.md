# Concrete BD-FEP instantiation

This document freezes implementation choices that the formal construction
leaves abstract. It also labels adapter and resource-safety behavior that is
not a theorem-level protocol rule.

## Cryptography and serialization

- Wrapper and lower cryptography use AES-256-GCM with a 32-byte key,
  12-byte nonce, 16-byte tag, and empty associated data.
- There are four independent keys: wrapper A→B, wrapper B→A, lower A→B,
  and lower B→A. Test runs derive them deterministically from a recorded seed;
  non-test sessions use operating-system randomness.
- Every nonce is `domain32 || sequence_be64`. Independent keys are the
  primary domain separation. Sequences never wrap.
- All integer fields are unsigned and big-endian.
- Wrapper parameters are `L_in=4`, `L_tag=1`, `L_max=1024`,
  `B_rec=4096`, and `c_aead=16`. Tags are DATA `0x01`, DUMMY `0x02`,
  and FIN `0x03`.
- The initial per-direction sequence is zero. The implementation refuses new
  objects/records at the configured `2^32` per-direction session limit.

Keys are provisioned out-of-band by the harness. Key setup and control
messages are not part of measured BD-FEP traffic.

## Lower datastream FEP

For abstract lower record number `r`, the zero-padding specialization emits:

```text
C = AES-GCM(k, nonce(2r+1), BE16(0) || u)
H = AES-GCM(k, nonce(2r),   BE16(len(C)))
record = H || C
```

No nonce is transmitted. `H` is always 18 bytes, the additive overhead is
`c_enc = 36`, and a payload ciphertext cannot exceed 65,535 bytes. The
configured `B_rec=4096` is below the resulting 65,517-byte plaintext maximum.
The factor-of-two nonce mapping is essential because the paper consumes two
AEAD counters per record while the BD-FEP text exposes one abstract record
counter.

The paper's Figure 2 receive pseudocode appears to remove one byte too many
under its inclusive indexing. Its prose and correctness proof say to consume
exactly `len(H)+len(C)`, which is what this implementation does.

The receiver buffers incomplete pairs. The first length-block or
payload-block authentication failure permanently sets its lower fail bit;
all later input in that direction is ignored, no resynchronization occurs,
and lower close remains zero. If a call decodes valid records and then fails,
that call returns no plaintext and the earlier decoded plaintext is lost,
matching the pseudocode's call-level return behavior. A valid authenticated
length followed by truncation waits for more bytes at protocol level; a TCP
deadline classifies an external stall as denial of service.

## Wrapper state machine

A protected object is:

```text
BE32(len(d)) || d
d = AES-GCM(wrapper_key, sequence, tag || payload)
```

Application byte strings are deterministically split into DATA chunks of at
most `L_max`. Empty application input is encoded as one authenticated
zero-length DATA object; `NoData` is the distinct “no application input”
value. DATA after a local FIN sets the private `bad` bit and is not queued.
Duplicate local close requests are no-ops.

The wrapper receiver returns only ordered DATA chunks. DUMMY and FIN never
become application data. A peer FIN sets private `rfin`; there is deliberately
no application EOF output in the protocol API. Whether a TCP/application
adapter maps peer FIN or only later visible full close to EOF is reported as
an adapter-policy question, not silently made normative.

For a complete wrapper object that fails authentication or frame parsing, the
object is consumed, the expected wrapper sequence is not advanced, `bad` is
set, and parsing stops for that receive call. Later calls still run. A later
valid object for the unchanged expected sequence can be accepted; ordinary
later sequence objects cannot. No sequence skip, scan, reset, or
resynchronization is implemented.

The formal length parser has no resource bound. The implementation accepts at
most 8 MiB of lower ciphertext in one `epoch_receive` call, checked before the
lower receiver copies the input. It parses and removes all complete valid
wrapper objects before applying the separate 1 MiB cap to incomplete residual
wrapper plaintext. This distinction permits honest coalescing of many complete
objects without allowing an incomplete declaration to retain unbounded
memory. A cap violation enters a private, permanently non-delivering safety
quarantine and discards retained wrapper plaintext without scanning,
sequence-skipping, or resetting.

The same quarantine is used for an oversized declared wrapper length (`q`
above the configured valid ciphertext range) or after 64 receive calls with
the same incomplete object. A too-small complete object follows the ordinary
literal wrapper-failure path: it is consumed, `bad` is set, and the sequence is
not advanced. These bounds and the quarantine are implementation-safety
policies and explicit specification gaps, not formal construction claims.

Queued lower plaintext at a sender is capped at 8 MiB. An application DATA or
close request that would exceed the cap is rejected atomically with the
caller-visible `DataBackpressured` or `CloseBackpressured` disposition; it does
not partially queue objects or advance a sequence. The live send operation
still emits its complete public schedule, and a backpressured close request may
be retried after the queue drains. This cap is an adapter/resource policy, not
part of the construction.

Both public schedules must define a strictly positive length through the
configured finite run bound, and each individual scheduled delivery must fit
the 8 MiB receive-call cap. Endpoint send and receive calls are one-based and
strictly consecutive per operation, preventing duplicate or skipped epoch
calls from reusing state. If a coordinator error occurs after either endpoint
has begun an epoch, that coordinator becomes terminal and cannot retry the
partially executed epoch.

The baseline profile fixes `Gamma_A(t)=1200` and `Gamma_B(t)=1000` for every
live epoch, permits visible close at every fourth epoch through epoch 64, and
sets the run bound to 64 epochs. These are public evaluation parameters, not
secret state and not universal BD-FEP constants.

## Epoch and close semantics

The deterministic coordinator is authoritative and executes:

1. supply both application inputs;
2. A send, then B send;
3. collect exactly `Gamma_A(t)` and `Gamma_B(t)` for endpoints live at start;
4. apply independently configured MiTM transforms;
5. deliver/enqueue resulting byte streams;
6. B receive, then A receive;
7. OR send-side and receive-side close outputs per endpoint;
8. apply the absorbing close update to both endpoints; and
9. write a complete epoch trace.

An endpoint that reports visible close in epoch `t` was live at its start and
therefore still emits its full schedule in that epoch. Empty output begins on
later calls. A first local close request queues exactly one FIN. The endpoint
becomes ready only after the complete lower record containing that FIN has
been released and an authenticated peer FIN has been parsed. It reports close
only on an allowed public close epoch; close is absorbing.

The TCP harness writes the exact API output through a socket and coordinates
epochs over a separate, excluded control channel. API output length, socket
write length, and observed TCP-segment payload length are separately logged.
The proxy arms collection in both directions before either endpoint output is
released, then applies the same independently configured datastream mutation
engine. Length-changing mutations use the profile's 1,000 ms receive deadline;
a timeout/stall is denial of service, not an integrity violation. A
protocol-visible full close maps to graceful TCP write shutdown only after the
closing epoch's scheduled bytes have been written. TCP FIN/RST observed during
unconditional harness teardown is labeled separately.

The independently timed mode runs the same endpoint state machines as two
endpoint tasks over loopback TCP. The baseline uses a public 20 ms epoch,
synchronized monotonic start, and 2 ms stated skew tolerance. A missed
deadline runs late without skipping or merging epochs; jitter, skew,
deadline misses, overruns, and catch-up behavior are logged. Every timed trial
is compared with a fresh logical-coordinator oracle. These are systems
observations and never replace the logical coordinator's conformance
authority.

Private state snapshots are not part of the endpoint's ordinary public build:
direct endpoint inspection is public only with the non-default
`test-instrumentation` Cargo feature. The integrated deterministic, TCP, and
timed harnesses can inspect state internally, and none of those values or
control messages enter measured BD-FEP traffic.

## Trace schema and byte accounting

All harness evidence uses trace schema version 2. Epochs are one-based and
consecutive, and validation checks the declared operation order, exact
live-schedule lengths, endpoint-state continuity, absorbing close, monotone
counters, and embedded protocol assertions. In schema v2,
`delivery_selection_duration_ns` is nullable: it is `null` when delivery-queue
selection is performed transactionally inside the measured MiTM operation and
cannot be timed independently without changing execution.

The measurements have intentionally non-interchangeable meanings:

- **offered application bytes** are presented by the workload;
- **admitted application bytes** are DATA bytes atomically accepted by the
  sender after its backpressure decision, and are the useful-input numerator;
- **generated DUMMY payload bytes** count plaintext payload inside
  authenticated DUMMY objects generated by the sender;
- **authenticated DUMMY payload bytes** count DUMMY payload successfully
  accepted at the opposite receiver;
- **BD-FEP API output bytes** are the exact pre-MiTM scheduled protocol
  emission and are the only bytes used for shaping assertions;
- **post-MiTM/delivered bytes** record the transformed datastream and the
  selected receive input;
- **socket-write bytes** are requested and OS-accepted bytes on measured data
  sockets; and
- **TCP segment payload bytes** come only from an actual parsed PCAP/PCAPNG,
  after the documented PktMon duplicate-observation rule.

Cover expansion is defined only when admitted useful input is nonzero:
BD-FEP API output bytes divided by admitted application bytes. Offered but
backpressured DATA is not silently counted as useful traffic. Control-channel
bytes, test instrumentation, keys, logs, and artifact I/O are excluded from
all protocol byte totals.
