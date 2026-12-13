# CipherLift

Find a TLS cipher suite that slips past a Web Application Firewall.

> **Authorized testing only.** Use it only against hosts you own or have
> written permission to test.

## Idea

Some WAFs do not decrypt every TLS connection the same way: depending on the
negotiated cipher suite, a request carrying an attack payload is either
inspected (and blocked) or passed straight through. CipherLift completes a
real handshake per cipher, sends the same payload, and compares the results.
A cipher is a bypass when the payload gets through while at least one other
cipher is blocked.

## Features

- Real TLS handshake per cipher via OpenSSL 3 (`SSL_CTX_set_cipher_list`,
  TLS 1.2, security level 0 so legacy ciphers can be tested).
- Payload and benign baseline paths are configurable; the benign baseline is
  fetched with the same cipher to separate "different content" from "blocked".
- Repeated payload requests per cipher (`-n`) with a majority verdict.
- Full response reading (`Content-Length` and chunked decoding).
- Verdict by status code and by content: block-body signatures learned from
  error responses, plus comparison with the same-cipher benign body.
- Per-cipher table and a compact bypass summary; `-j FILE` writes JSON.

## Usage

```
cipherlift -t <host> [options]

  -t <host>      target host (required)
  -p <port>      target port (443)
  -u <path>      request path with the payload (/?q=<script>alert(1)</script>)
  -c <list>      comma-separated OpenSSL cipher names
  -l <file>      file with one cipher per line
  -T <ms>        timeout (5000)
  -n <count>     payload requests per cipher (3)
  -b <path>      benign baseline path for content verdict (/)
  -B             skip benign baseline (status-code verdict only)
  -j <file>      write results as JSON
  -v             verbose
```

Example:

```powershell
.\cipherlift.exe -t example.com -c AES128-SHA,AES256-SHA,DHE-RSA-AES128-SHA -n 3 -j out.json
```

## Building (Windows)

The binary links against OpenSSL 3 DLLs (from the Python installation or the
official OpenSSL distribution). Import libraries are generated from the DLLs
on first build:

```powershell
.\build_cipherlift.ps1
```

At runtime put the OpenSSL `DLLs` directory on `PATH` (the verification script
does this automatically).

## Tests

```powershell
.\verify.ps1
```

Starts local Python/OpenSSL HTTPS fixtures (a WAF that blocks for one cipher,
a clean server, and a `content200` fixture serving the block page with HTTP
200) and checks per-cipher verdicts, the bypass list and JSON output.

## Limitations

- TLS 1.2 only; TLS 1.3 suites are not tested.
- The payload and baseline are plain paths; no header/body mutation.
- Depends on OpenSSL 3 DLLs at runtime on Windows.
- Slower against large cipher lists because every cipher performs a fresh
  handshake.

## License

GPL-3.0-or-later.
