# Security Review: OpenSSH-Scanner (`ssh.py`)

**Date:** 2026-02-23
**Reviewed file:** `ssh.py` (v1.1.0)
**Branch:** `claude/security-review-aFiCY`

---

## Summary

This review covers `ssh.py`, a bulk SSH banner-grabbing tool that checks OpenSSH version strings against known-vulnerable version ranges for 21 CVEs. The tool is **not an exploit** — it only reads the SSH banner and does no authentication or exploitation. However, several correctness bugs, resource-safety issues, and minor security concerns were identified.

---

## Findings

### CRITICAL

#### 1. `AttributeError` crashes single-IP scanning — `ssh.py:243`

```python
# args.url does not exist; the argument is named args.ip
host, port = args.url.split(':')
```

When a user supplies `-u IP:port`, Python raises `AttributeError: Namespace object has no attribute 'url'` and the scan aborts entirely. This code path is completely broken.

**Fix:** Replace `args.url` with `args.ip`.

---

### HIGH

#### 2. Socket not closed on exception — `ssh.py:154-190`

```python
sock = socket.create_connection((host, port), timeout=2)
sock.sendall(b'SSH-2.0-CheckVersion\r\n')
response = sock.recv(256)
sock.close()   # never reached if sendall/recv raises
```

If `sendall` or `recv` raises an exception that is not `socket.timeout` or `socket.error` (e.g., `ConnectionResetError`, `BrokenPipeError`, `OSError`), the socket is leaked. Under high thread counts this can exhaust file descriptors.

**Fix:** Use a `with socket.create_connection(...) as sock:` context manager, or wrap with `try/finally`.

#### 3. Unbounded thread count — `ssh.py:203,248-252`

```python
parser.add_argument('-t', '--threads', type=int, default=3, ...)
...
for _ in range(args.threads):
    t = threading.Thread(target=worker, args=(q,))
```

No upper bound is enforced. A user (or accidental input) of `-t 100000` will attempt to create 100,000 threads, likely crashing the process or the host OS via resource exhaustion.

**Fix:** Add a reasonable cap (e.g., `max(1, min(args.threads, 500))`).

---

### MEDIUM

#### 4. Duplicate CVE entries silently shadow correct detection — `ssh.py:141-144`

```python
(parse_version("8.5"), parse_version("9.7"), "CVE-2024-6387"),
(parse_version("8.5p1"), parse_version("9.7p1"), "CVE-2024-6409"),
(parse_version("8.5"), parse_version("9.7"), "CVE-2024-6387"),   # duplicate
(parse_version("8.5"), parse_version("9.7"), "CVE-2024-6409")    # wrong: no p, different range
```

The last two entries are exact or near-duplicates of lines 141-142. The final entry also uses a non-`p` range for CVE-2024-6409, which contradicts the documented affected range (`8.5p1`–`9.7p1`). Because `is_vulnerable` returns on the first match, these duplicates are dead code — but they indicate the CVE-2024-6409 range may never be correctly evaluated for patched-version hosts.

**Fix:** Remove the duplicate entries at lines 143-144.

#### 5. Incorrect `p`-suffix version normalisation — `ssh.py:111-114`

```python
if 'p' in version_str:
    base_version, patch_version = version_str.split('p')
    parsed_version = Version(f"{base_version}.{int(patch_version)-1}")
```

`OpenSSH_8.5p1` is normalised to `Version("8.5.0")` (patch 1 − 1 = 0). This means:
- `8.5p1` and `8.5p0` map to the same internal version, erasing the distinction.
- The CVE-2024-6409 range `8.5p1–9.7p1` is compared against these mangled values, producing unreliable results.
- Version strings with `p10` or higher subtract to `p9`, compounding the error.

OpenSSH's `p` suffix is a *portability patch*, not a semantic version component. The correct approach is to treat `8.5p1` as simply `8.5` for range-based CVE checks, or maintain a separate mapping for p-suffix CVEs.

#### 6. Only first matching CVE is reported — `ssh.py:147-149`

```python
for start, end, cve in cve_ranges:
    if start <= parsed_version < end:
        return True, cve   # returns immediately on first match
```

A host running an old version (e.g., OpenSSH 7.2) may be affected by several CVEs simultaneously (CVE-2016-6210, CVE-2016-10009, CVE-2016-0777, etc.), but only the first range that matches is reported. This produces incomplete and potentially misleading output.

#### 7. Log file parsed with fragile split — `ssh.py:270,280`

```python
# JSON path (line 270):
timestamp, level, message = line.strip().split(' - ', 2)

# CSV path (line 280):
writer.writerow(line.strip().split(' - '))   # no maxsplit
```

The CSV path splits without a limit. If a message contains ` - ` (e.g., a connection error message such as `[Errno 111] Connection refused - retry`), the row will have more than three columns, corrupting the CSV output.

The JSON path uses `maxsplit=2` and is safe, but still relies on the exact log format never changing.

#### 8. Output file path not validated — `ssh.py:202,257`

```python
parser.add_argument('--output', type=str, ...)
...
save_results(args.output, args.format)
```

The output file path is used directly with `open()`. A path such as `../../etc/cron.d/evil` would write outside the working directory with no warning. While this is an operator-controlled input and not a network-facing concern, it is worth noting for environments where the tool is wrapped in automation.

---

### LOW / INFORMATIONAL

#### 9. Log timestamp is captured at import time — `ssh.py:64`

```python
the_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
```

`the_time` is a module-level constant evaluated once when the script starts. Every log entry written during a multi-hour scan will carry the *start* timestamp, not the actual event time. This makes log timestamps meaningless for forensic or audit purposes.

**Fix:** Compute the timestamp inside `log_message` and `print_message`.

#### 10. Thread-unsafe log writes — `ssh.py:86-88`

```python
def log_message(message):
    with open(LOG_FILE, 'a') as log_file:
        log_file.write(f"{the_time} - {message}\n")
```

Multiple threads call `log_message` concurrently with no lock. On CPython this is unlikely to corrupt individual writes due to the GIL, but it can produce interleaved lines on some platforms and is technically a data race.

**Fix:** Use a `threading.Lock` around log writes, or use Python's `logging` module which is thread-safe.

#### 11. No `maxsplit` guard when parsing host:port from file — `ssh.py:228-235`

```python
if ':' in target:
    parts = target.split(':')
    host = parts[0]
    port = int(parts[-1])
```

For IPv6 addresses (e.g., `[::1]:22` or `2001:db8::1`), `split(':')` produces many parts. The current code takes `parts[0]` (which would be an empty string for `[::1]`) and `parts[-1]`. IPv6 scanning will silently produce wrong hosts/ports.

#### 12. `save_results` fails if log file does not exist — `ssh.py:264,278`

If scanning completes with zero successful socket connections (all hosts timed out before `create_log_dir` was called, or the log was never written to), `open(LOG_FILE, 'r')` will raise `FileNotFoundError`. The error is unhandled and produces an unformatted traceback.

---

## Bug Summary Table

| # | Severity  | Location        | Description |
|---|-----------|-----------------|-------------|
| 1 | Critical  | `ssh.py:243`    | `AttributeError`: `args.url` should be `args.ip` |
| 2 | High      | `ssh.py:154-190`| Socket leaked on non-socket exceptions |
| 3 | High      | `ssh.py:248-252`| Unlimited thread count allows resource exhaustion |
| 4 | Medium    | `ssh.py:141-144`| Duplicate/incorrect CVE range entries |
| 5 | Medium    | `ssh.py:111-114`| Incorrect `p`-suffix version normalisation |
| 6 | Medium    | `ssh.py:147-149`| Only first matching CVE returned; multi-CVE hosts under-reported |
| 7 | Medium    | `ssh.py:270,280`| Fragile log-line splitting corrupts CSV output |
| 8 | Low       | `ssh.py:202,257`| No output path validation |
| 9 | Low       | `ssh.py:64`     | Timestamp frozen at script start; all log entries share same time |
| 10| Low       | `ssh.py:86-88`  | Thread-unsafe log writes |
| 11| Low       | `ssh.py:228-235`| IPv6 address parsing broken |
| 12| Low       | `ssh.py:264,278`| `save_results` crashes if log file missing |

---

## Detection Accuracy Note

The tool performs **version-string comparison only**. It cannot detect:
- Backported patches (e.g., Debian/Ubuntu often patch CVEs without bumping the upstream version number).
- Configuration-based mitigations.
- Custom-built OpenSSH with patches applied.

This means the tool may produce **false positives** for patched systems on distributions that do not update the upstream version string.

---

## Out of Scope

This tool connects only to port 22 (or user-specified ports) and reads the SSH banner. It does not attempt authentication, does not exploit any vulnerability, and does not send data beyond the initial `SSH-2.0-CheckVersion\r\n` identification string. The network behaviour is consistent with passive reconnaissance for authorised assessments.
