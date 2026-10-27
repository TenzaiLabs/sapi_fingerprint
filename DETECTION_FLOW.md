# Detection flow

`observe_sapi()` classifies response behavior, not product headers. It records
`fpm` more precisely as `php_attachment: external-fastcgi` because HTTP cannot
name an arbitrary FastCGI process manager.

## Decision

```mermaid
flowchart TD
    A[Authorized PHP URL] --> B[Healthy baseline GET?]
    B -->|no| U[unknown]
    B -->|yes| C[Run matched fixed-length and chunked control/pressure attempts]
    C --> D[Complete responses and healthy postflight?]
    D -->|no| U
    D -->|yes| E{Fixed-length pressure transition?}
    E -->|no; clean and next bounded profile available| C
    E -->|no; cannot escalate| U
    E -->|yes| F{Pressure-specific HTTP/1.0 500?}
    F -->|yes| M[Candidate: modphp]
    F -->|no| G{Chunked pair avoids the pressure transition?}
    G -->|yes; ordinary or equivalent complete response| X[Candidate: external FastCGI]
    G -->|no| H{Exact PHP 8.2 same-connection close check passes?}
    H -->|yes| M
    H -->|no| U
    M --> R{Every retry agrees?}
    X --> R
    R -->|no| U
    R -->|modphp| MA[modphp; Apache embedded handler]
    R -->|external FastCGI| P[fpm; infer a frontend hint]
    P -->|paired chunked 411| PC[Caddy-compatible]
    P -->|headerless failure becomes 502| PN[nginx-compatible]
    P -->|empty success or Apache-style mapping| PA[Apache-compatible]
    P -->|mixed or rewritten| PU[frontend unknown]
```

A profile may send the chunked pair first or omit it after an already decisive
embedded response. The diagram shows decisions, not wire order.

## Evidence and inference

The report directly records HTTP version, status, completeness, body size and
digest, transport errors, and postflight health. From those observations it
infers:

| Result | Minimum inference predicate |
| --- | --- |
| `modphp` | Pressure-specific HTTP/1.0 500, or the calibrated producer followed by an exact same-connection close and healthy recovery |
| `fpm` | Fixed-length pressure transitions while the chunked pair does not, matching an external FastCGI `CONTENT_LENGTH` boundary |
| Caddy-compatible | The chunked control and pressure receive the same complete 411 after the fixed-length transition |
| `unknown` | Missing, unhealthy, contradictory, normalized, or unsupported observations |

The detector does not claim that a transition is an OOM unless the response
contains the recognized fatal text. It does not treat a frontend hint as an
unforgeable product identity.

## Boundaries

The pressure profiles can cross PHP's request-memory limit on patched or
unpatched releases. A security patch can make OOM handling safe without making
memory exhaustion impossible. The detector does not attempt corruption,
disclosure, address resolution, or execution, but a successful probe can still
retire a PHP-FPM worker or Apache child.

An origin-facing proxy or CDN can buffer a chunked request and synthesize a
length. Both framings may then transition, which returns `unknown`. A
client-side CONNECT proxy preserves bytes to the public endpoint; it does not
bypass an intermediary that terminates HTTP before the origin.

Frontend hints are secondary. Buffering, custom FastCGI parameters, WAF rules,
and error rewriting can hide or imitate their default response shapes.
