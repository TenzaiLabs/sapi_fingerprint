# Detection flow

This document describes the decision implemented by `observe_sapi()`. The
classifier uses response behavior only. Ordinary product headers, application
names, worker counts, process inspection, and server-side access are not
classification inputs.

The public result is `modphp`, `fpm`, or `unknown`. In machine observations,
`fpm` is recorded more precisely as `php_attachment: external-fastcgi`.

## Decision tree

```mermaid
flowchart TD
    A[Authorized URL known to execute PHP] --> B[Baseline GET]
    B -->|missing, incomplete, or unhealthy| U[unknown]
    B -->|healthy| C[Choose bounded pressure profile]
    C --> D[Build equal-size control and pressure bodies]
    D --> E[Send fixed-length and chunked pairs]
    E --> F[Send postflight GET]
    F -->|not equivalent to healthy baseline| U
    F -->|healthy| G{All required responses complete?}
    G -->|no| U
    G -->|yes| H{Fixed pressure differs from its control by a recognized transition?}

    H -->|no| I{Stable clean result and another bounded profile available?}
    I -->|yes| C
    I -->|no| U

    H -->|yes| J{Fixed pressure is in-process HTTP/1.0 500?}
    J -->|yes| M[modphp]
    J -->|no| K{Chunked pair shows no PHP pressure transition?}
    K -->|yes; ordinary response or equivalent complete rejection| X[external FastCGI]
    K -->|no| L{Both framings show a PHP pressure transition?}
    L -->|no| U
    L -->|yes| N{Exact same-connection lifecycle profile eligible?}
    N -->|no| U
    N -->|yes| O[Producer plus cleanup on one connection]
    O -->|exact peer close and independent recovery healthy| M
    O -->|follow-up completes, mismatch, or instability| U

    X --> P[Public result: fpm]
    P --> Q{Frontend-compatible default behavior}
    Q -->|paired chunked 411| QC[Caddy-compatible]
    Q -->|headerless upstream maps to 502| QN[nginx-compatible]
    Q -->|empty success or Apache-style mapping| QA[Apache-compatible]
    Q -->|mixed or rewritten| QU[frontend unknown]

    M --> MA[frontend Apache; embedded apache2handler]
```

The diagram is logical rather than a promise about request order. A profile may
send the chunked pair first, or omit a large chunked request after an already
conclusive embedded result.

## Required evidence

| Decision | Required observations |
| --- | --- |
| Healthy target | Complete baseline and equivalent postflight responses |
| Pressure transition | Equal-size control is healthy while pressure produces a recognized 500, gateway failure, or empty-response transition |
| External FastCGI | Fixed-length pressure transitions, while the chunked pair does not expose the pressure to PHP |
| Caddy-compatible hint | Chunked control and pressure receive the same complete 411 after fixed-length pressure proves the PHP path |
| Embedded mod_php | In-process HTTP/1.0 500, or the exact calibrated same-connection lifecycle witness |
| Decisive result | Every retry for the selected profile produces the same non-`unknown` classification |

Any missing response, unhealthy control, failed postflight, contradictory retry,
or unsupported response shape returns `unknown`.

## Memory pressure versus vulnerability status

The detector requires a bounded PHP-side transition, currently produced by
request-memory pressure. That is not the same as requiring an unpatched PHP
security vulnerability.

A patched PHP can still enforce `memory_limit`, terminate a request or worker
safely, and expose an HTTP transition. Security patches can remove unsafe
post-OOM behavior without making memory exhaustion impossible. The classifier
does not attempt corruption, disclosure, address resolution, or execution.

The practical dependency is therefore:

```text
profile crosses the target's request-memory limit
    + framing changes whether PHP receives that profile
    + responses and recovery satisfy the controls
```

If the selected profiles do not cross the target's limit, the result remains
`unknown`. A successful probe is still disruptive and can retire a PHP-FPM
worker or Apache child, even when PHP is fully patched.

## Reverse proxies and CDNs

An origin-facing intermediary can buffer a chunked request and synthesize a
length. Both framings may then reach PHP and produce the same transition. That
is intentionally classified as `unknown`, because it is consistent with either
embedded PHP or normalized FastCGI traffic.

A client-side CONNECT proxy preserves the bytes sent to the public endpoint; it
does not bypass a CDN or reverse proxy that terminates HTTP before the origin.

## Frontend hints are secondary

Frontend attribution happens only after backend-interface classification.
Caddy, nginx, and Apache hints describe behavior compatible with their default
interfaces. Custom error pages, buffering, parameter rewriting, WAF rules, and
other intermediaries can hide or imitate those responses. When frontend hints
conflict, the backend can remain `external-fastcgi` while the frontend is
reported as `unknown`.
