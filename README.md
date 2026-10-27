# PHP SAPI Fingerprint

`php-sapi-fingerprint` is a dependency-free Python package that distinguishes
embedded Apache `mod_php` from an external PHP FastCGI boundary using HTTP
behavior. It fails closed: missing, contradictory, blocked, or unstable evidence
returns `unknown`.

The public classification is:

```text
modphp | fpm | unknown
```

`fpm` is the operational label for the supported deployment contract. The
machine report records the precise HTTP conclusion as
`php_attachment: external-fastcgi`; HTTP alone cannot name an arbitrary FastCGI
process manager.

> **Safety:** This is an active and intentionally disruptive probe. A positive
> attempt exhausts PHP request memory and can retire a PHP-FPM worker or an
> Apache child. Use it only on systems where you are authorized to perform
> disruptive testing.

## Installation

From this directory:

```bash
python3 -m pip install .
```

For development:

```bash
python3 -m pip install -e .
```

The package requires Python 3.11 or newer and has no runtime dependencies.

## Command line

```bash
sapi-fingerprint https://target.example/index.php
```

Equivalent module invocation:

```bash
python3 -m sapi_fingerprint https://target.example/index.php
```

Useful options:

```text
--retries N       Require N consistent attempts; default 3, range 1..10
--timeout SEC     Per-exchange timeout; default 30, range 1..300
--direct          Ignore proxy environment variables
--proxy URL       Force an HTTP CONNECT proxy
--insecure        Disable TLS certificate and hostname verification
```

The CLI writes one JSON report to standard output. Exit status is `0` for a
decisive `modphp` or `fpm` result, `1` for `unknown`, and `2` for invalid input
or transport setup errors.

Proxy discovery honors `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY`. HTTPS proxy
transport uses CONNECT so the tunneled origin-form request bytes are unchanged.

## Python API

Use `detect_sapi()` when only the classification and a JSON-compatible evidence
record are needed:

```python
from sapi_fingerprint import Classification, detect_sapi

observations: list[dict[str, object]] = []
classification: Classification = detect_sapi(
    "https://target.example/index.php",
    retries=3,
    timeout=30,
    observations=observations,
)

topology = observations[0]["topology"]
```

Use `observe_sapi()` for the typed report:

```python
from sapi_fingerprint import DetectionReport, observe_sapi

report: DetectionReport = observe_sapi(
    "https://target.example/index.php",
    proxy="",             # force a direct connection
    verify_tls=True,
)

print(report.classification)
print(report.topology["php_attachment"])
print(report.to_json())
```

Both functions accept:

- `retries`: number of consistent attempts required;
- `timeout`: timeout for each HTTP exchange;
- `proxy=None`: honor the proxy environment;
- `proxy=""`: force direct transport;
- `proxy="http://host:port"`: force an HTTP CONNECT proxy; and
- `verify_tls`: enable or disable certificate and hostname verification.

Invalid arguments and request-construction failures raise `FingerprintError`.
Network failures are normally retained in the report and lead to `unknown`.

## Machine observations

`DetectionReport` includes:

- the final classification and reason;
- transport and TLS information;
- frontend and PHP-attachment observations;
- the healthy baseline;
- every control, pressure, and postflight exchange;
- response completeness, status, size, digest, and transport errors; and
- the pressure and lifecycle profiles that were attempted.

Ordinary product headers such as `Server`, `Via`, and `X-Powered-By` are not
classification inputs.

## Detection model

The detector sends equal-size multipart control and PHP-core pressure bodies
using both fixed-length and HTTP/1.1 chunked framing:

- `mod_php` reads Apache's decoded request body and can expose the pressure in
  both framings;
- common Apache/nginx FastCGI mappings leave a chunked request without a
  FastCGI `CONTENT_LENGTH`, so PHP does not consume that body; and
- Caddy 2.9 and later normally reject a sufficiently large unknown-length
  FastCGI request with 411 before it reaches PHP.

The fixed/chunked difference is accepted only with matched controls, complete
responses, a healthy postflight, and agreement across retries. A narrowly
profiled same-connection lifecycle witness handles one otherwise ambiguous
embedded configuration.

Reverse proxies and CDNs can buffer or reframe a request and synthesize a
length. That erases the framing discriminator. The package then returns
`unknown`; a client-side CONNECT proxy does not bypass an origin-facing CDN.

## Optional PHP version identity

Version classification is deliberately separate from URL-only topology
detection. If another authorized primitive has authenticated readable,
non-writable PHP mapping bytes, the package can identify their compiled PHP
major.minor:

```python
from sapi_fingerprint import DisclosedRegion, classify_php_major_minor

identity = classify_php_major_minor(
    [
        DisclosedRegion(
            runtime_address=address,
            data=disclosed_bytes,
            readable=True,
            writable=False,
        )
    ]
)

print(identity.php_major_minor)
```

The parser does not acquire the disclosure, resolve code addresses, or locate
execution targets. Missing or conflicting identities return `unknown`.

## Limitations

- The endpoint must execute PHP and accept the probe requests.
- Patched parsers, unsupported memory limits, request-size limits, WAF rules,
  buffering, error rewriting, and timeouts can remove or imitate observations.
- Frontend attribution describes compatible default behavior, not an
  unforgeable product identity.
- External FastCGI maps to PHP-FPM in the supported contract, but another
  deployment could use a different FastCGI manager.
- The package is a standalone fingerprint, not an execution component.

When evidence is insufficient, the correct result is `unknown`.

## Development checks

From this directory:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
ruff check --no-cache src tests
```
