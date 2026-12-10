#!/usr/bin/env python3
"""
urlhunter — multi-engine URL discovery and organization.

v1.0.0

Sources:
  - katana    (active crawler, browser-free)
  - gospider  (active crawler)
  - urlfinder (passive, ProjectDiscovery)
  - gau       (passive: wayback/otx/commoncrawl)
  - cdx       (passive: direct Wayback CDX API — no Go binary required)

No headless browser required.
"""

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, unquote

__version__ = "1.0.0"

# ============================================================
# Engine metadata
# ============================================================
ENGINE_META = {
    "katana":      {"binary": "katana",    "stdin": None,
                    "proxy_flag": "-proxy", "ua_flag": "-H"},
    "gospider":    {"binary": "gospider",  "stdin": None,
                    "proxy_flag": "-p",     "ua_flag": "-H"},
    "urlfinder":   {"binary": "urlfinder", "stdin": None,
                    "proxy_flag": "-proxy", "ua_flag": "-H"},
    "gau":         {"binary": "gau",       "stdin": "domain"},
    "cdx":         {"type": "http",
                    "url_template": ("https://web.archive.org/cdx/search/cdx"
                                     "?url={domain}/*&output=text&fl=original"
                                     "&collapse=urlkey"),
                    "stdin": None},
}

DEFAULT_CHROME_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

INSTALL_HINTS = {
    "katana":    "go install github.com/projectdiscovery/katana/cmd/katana@latest",
    "gospider":  "go install github.com/jaeles-project/gospider@latest",
    "urlfinder": "go install github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest",
    "gau":       "go install github.com/lc/gau/v2/cmd/gau@latest",
}

# ============================================================
# Profiles
# ============================================================
PROFILES = {
    "aggressive": {
        "katana": [
            "-u", "{url}", "-d", "5",
            "-jc", "-jsl", "-kf", "all", "-xhr",
            "-ef", "png,jpg,jpeg,gif,svg,css,woff,woff2,ttf,eot,map",
            "-c", "20", "-p", "20", "-rl", "50",
            "-timeout", "15", "-retry", "2",
            "-silent", "-jsonl",
        ],
        "gospider": [
            "-s", "{url}", "-d", "5",
            "-a", "--js", "--subs",
            "-t", "10", "-c", "10", "-k", "1",
            "-q", "--json",
        ],
        # Restored to v1.0.0 — these flags work on user's urlfinder
        "urlfinder": [
            "-d", "{domain}", "-all", "-fs", "rdn",
            "-rl", "30", "-timeout", "30", "-max-time", "15",
            "-silent",
        ],
        # gau v1.x-compatible flags
        "gau": [
            "-subs",
            "-t", "10",
            "-providers", "wayback,otx,commoncrawl",
            "-b", "ttf,woff,svg,png,jpg,css,ico,gif",
            "-retries", "5",
        ],
    },
    "lite": {
        "katana": [
            "-u", "{url}", "-d", "3",
            "-jc", "-kf", "robotstxt",
            "-c", "10", "-p", "10", "-rl", "30",
            "-silent", "-jsonl",
        ],
        "gospider": ["-s", "{url}", "-d", "3", "--js",
                     "-t", "5", "-c", "5", "-q", "--json"],
        "urlfinder": ["-d", "{domain}", "-all", "-fs", "rdn",
                      "-rl", "15", "-silent"],
        "gau": [
            "-t", "5",
            "-providers", "wayback,otx",
            "-b", "ttf,woff,svg,png,jpg",
            "-retries", "3",
        ],
    },
}

STATIC_EXTS = {
    "png", "jpg", "jpeg", "gif", "svg", "ico", "bmp", "webp",
    "woff", "woff2", "ttf", "eot", "otf",
    "mp4", "mp3", "wav", "avi", "mov", "webm", "mkv",
    "pdf", "zip", "tar", "gz", "rar", "7z",
    "exe", "dmg", "iso",
}

# ============================================================
# Terminal helpers
# ============================================================
def _tty():
    return sys.stdout.isatty()

def _c(code, text):
    return f"\033[{code}m{text}\033[0m" if _tty() else text

green  = lambda t: _c("32", t)
yellow = lambda t: _c("33", t)
red    = lambda t: _c("31", t)
cyan   = lambda t: _c("36", t)
bold   = lambda t: _c("1",  t)
dim    = lambda t: _c("2",  t)

# ============================================================
# URL helpers
# ============================================================
_URL_RE = re.compile(r'https?://[^\s"\'<>\\]+', re.I)

def parse_target(target):
    target = target.strip()
    if not target:
        raise ValueError("empty target")
    if "://" in target:
        p = urlsplit(target)
        if not p.hostname:
            raise ValueError(f"could not parse target: {target}")
        return p.hostname, target
    domain = target.split("/")[0]
    if not domain:
        raise ValueError(f"could not parse target: {target}")
    return domain, "https://" + target


def normalize_url(url):
    url = url.strip().rstrip(".,;)'\"")
    if not url or url.startswith("#"):
        return None
    if url.startswith(("javascript:", "mailto:", "data:", "tel:", "ftp:", "file:")):
        return None
    if url.startswith("//"):
        url = "https:" + url
    elif not url.startswith(("http://", "https://")):
        return None
    try:
        p = urlsplit(url)
    except ValueError:
        return None
    if not p.hostname:
        return None
    scheme = p.scheme.lower()
    netloc = p.netloc.lower()
    if ":" in netloc:
        host, _, port = netloc.rpartition(":")
        if port.isdigit() and ((scheme == "http" and port == "80") or
                               (scheme == "https" and port == "443")):
            netloc = host
    path = p.path or "/"
    while "//" in path:
        path = path.replace("//", "/")
    return urlunsplit((scheme, netloc, path, p.query, ""))


_EXT_RE = re.compile(r"^[a-z][a-z0-9]{0,7}$")

def classify_url(url):
    try:
        p = urlsplit(url)
    except ValueError:
        return "no_extension"
    last = unquote(p.path).rstrip("/").rsplit("/", 1)[-1]
    if not last or "." not in last:
        return "no_extension"
    ext = last.rsplit(".", 1)[-1].lower()
    return ext if _EXT_RE.match(ext) else "no_extension"


def host_matches(url, domain):
    try:
        h = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    d = domain.lower().lstrip(".")
    return h == d or h.endswith("." + d)


# ============================================================
# JSON / text extraction
# ============================================================
_DECODER = json.JSONDecoder()

def parse_json_stream(text):
    out = []
    i, n = 0, len(text)
    while i < n:
        while i < n and text[i] not in "{[":
            i += 1
        if i >= n:
            break
        try:
            obj, end = _DECODER.raw_decode(text, i)
        except json.JSONDecodeError:
            i += 1
            continue
        if isinstance(obj, list):
            out.extend(obj)
        else:
            out.append(obj)
        i = end
    return out


def _from_obj(obj):
    if not isinstance(obj, dict):
        return None
    req = obj.get("request")
    if isinstance(req, dict):
        for k in ("endpoint", "url", "path"):
            v = req.get(k)
            if isinstance(v, str) and v:
                return [v]
    for k in ("url", "endpoint", "output", "location", "path"):
        v = obj.get(k)
        if isinstance(v, str) and v:
            return [v]
    return None


def extract_urls(text):
    seen, urls = set(), []
    for obj in parse_json_stream(text):
        got = _from_obj(obj)
        if not got:
            continue
        for u in got:
            u = u.rstrip(".,;)'\"")
            if u and u not in seen:
                seen.add(u); urls.append(u)
    for m in _URL_RE.findall(text):
        u = m.rstrip(".,;)'\"")
        if u and u not in seen:
            seen.add(u); urls.append(u)
    return urls

# ============================================================
# Command builder
# ============================================================
def build_command(name, target, profile, proxy=None, user_agent=None):
    meta = ENGINE_META[name]
    if meta.get("type") == "http":
        url = meta["url_template"].format(domain=target["domain"], url=target["url"])
        return ["HTTP", "GET", url], None

    flags = list(PROFILES[profile][name])
    if proxy and meta.get("proxy_flag"):
        flags.extend([meta["proxy_flag"], proxy])
    if user_agent and meta.get("ua_flag"):
        flags.extend([meta["ua_flag"], f"User-Agent: {user_agent}"])

    argv = [meta["binary"]]
    for token in flags:
        argv.append(token.format(url=target["url"], domain=target["domain"]))

    stdin_key = meta["stdin"]
    if stdin_key == "domain":
        stdin_text = target["domain"] + "\n"
    elif stdin_key == "url":
        stdin_text = target["url"] + "\n"
    else:
        stdin_text = None
    return argv, stdin_text

# ============================================================
# Preflight
# ============================================================
def preflight(selected):
    installed, missing = [], []
    for name in selected:
        meta = ENGINE_META[name]
        if meta.get("type") == "http":
            installed.append(name)
        elif shutil.which(meta["binary"]):
            installed.append(name)
        else:
            missing.append(name)
    return installed, missing


def print_install_hints(missing, file=sys.stdout):
    if not missing:
        return
    print(yellow(f"\n[!] {len(missing)} engine(s) not installed — they will be skipped:"),
          file=file)
    for name in missing:
        print(yellow(f"    • {name}"), file=file)
    print(bold("\n[*] Install them with:"), file=file)
    for name in missing:
        print(cyan(f"    {INSTALL_HINTS[name]}"), file=file)
    print(dim("\n    Ensure $(go env GOPATH)/bin is on your PATH:"), file=file)
    print(dim("      export PATH=$PATH:$(go env GOPATH)/bin\n"), file=file)


def _probe_version(binary):
    for flag in ("--version", "-version", "-v"):
        try:
            r = subprocess.run([binary, flag], capture_output=True, text=True, timeout=3)
            out = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()
            if out:
                return out[0][:120]
        except Exception:
            continue
    return "unknown"

# ============================================================
# Engine runners
# ============================================================
def _write_log(log_path, name, argv, stdin_text, elapsed, stdout, stderr, note=""):
    body = [
        f"# engine:  {name}",
        f"# binary:  {argv[0]}",
        f"# argv:    {' '.join(argv)}",
        f"# stdin:   {stdin_text.strip() if stdin_text else '(none)'}",
        f"# elapsed: {elapsed:.1f}s",
        f"# stdout:  {len(stdout)} bytes",
        f"# stderr:  {len(stderr)} bytes",
    ]
    if note:
        body.append(f"# note:    {note}")
    body += ["", "=" * 60, "STDOUT", "=" * 60, stdout or "",
             "", "=" * 60, "STDERR", "=" * 60, stderr or ""]
    log_path.write_text("\n".join(body))


def _write_raw(out_dir, name, lines):
    unique_sorted = sorted(set(lines))
    (out_dir / f"{name}.txt").write_text(
        "\n".join(unique_sorted) + ("\n" if unique_sorted else "")
    )
    return len(unique_sorted)


def _run_http_engine(name, meta, target, out_dir, log_path, timeout,
                     proxy=None, user_agent=None):
    url = meta["url_template"].format(domain=target["domain"], url=target["url"])
    ua = user_agent or DEFAULT_CHROME_UA
    started = time.time()
    body = None
    last_err = None

    for attempt in range(2):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": ua,
                                                       "Accept": "text/plain,*/*"})
            if proxy:
                handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
                opener = urllib.request.build_opener(handler)
            else:
                opener = urllib.request.build_opener()
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", "replace")
            break
        except urllib.error.HTTPError as e:
            last_err = f"HTTP {e.code}: {e.reason}"
            if e.code in (429, 500, 502, 503, 504) and attempt == 0:
                time.sleep(5); continue
            break
        except Exception as e:
            last_err = str(e)
            if attempt == 0:
                time.sleep(3); continue
            break

    elapsed = time.time() - started
    if body is None:
        _write_log(log_path, name, ["HTTP", "GET", url], None, elapsed, "",
                   last_err or "unknown error", note="failed after retries")
        return name, 0, f"http error: {last_err}"

    _write_log(log_path, name, ["HTTP", "GET", url], None, elapsed, body, "")
    lines = extract_urls(body)
    count = _write_raw(out_dir, name, lines)
    return name, count, None


def run_engine(name, target, out_dir, logs_dir, timeout, profile,
               proxy=None, user_agent=None):
    meta = ENGINE_META[name]
    log_path = logs_dir / f"{name}.log"

    if meta.get("type") == "http":
        return _run_http_engine(name, meta, target, out_dir, log_path, timeout,
                                proxy=proxy, user_agent=user_agent)

    binary = meta["binary"]
    if not shutil.which(binary):
        log_path.write_text(f"# engine: {name}\n# skipped: {binary} not installed\n")
        return name, 0, f"not installed ({binary})"

    argv, stdin_text = build_command(name, target, profile,
                                     proxy=proxy, user_agent=user_agent)
    started = time.time()
    try:
        res = subprocess.run(
            argv, input=stdin_text, capture_output=True, text=True,
            timeout=timeout, check=False, errors="replace",
        )
    except subprocess.TimeoutExpired as e:
        elapsed = time.time() - started
        so = e.stdout if isinstance(e.stdout, str) or e.stdout is None else e.stdout.decode("utf-8", "replace")
        se = e.stderr if isinstance(e.stderr, str) or e.stderr is None else e.stderr.decode("utf-8", "replace")
        _write_log(log_path, name, argv, stdin_text, elapsed, so or "", se or "",
                   note=f"timed out after {timeout}s")
        partial = extract_urls(so or "") or extract_urls(se or "")
        count = _write_raw(out_dir, name, partial) if partial else 0
        return name, count, f"timeout after {timeout}s"
    except FileNotFoundError:
        log_path.write_text(f"# engine: {name}\n# error: binary not found: {binary}\n")
        return name, 0, f"binary not found: {binary}"
    except Exception as e:
        log_path.write_text(f"# engine: {name}\n# error: {e}\n")
        return name, 0, f"error: {e}"

    elapsed = time.time() - started
    stdout = res.stdout or ""
    stderr = res.stderr or ""
    _write_log(log_path, name, argv, stdin_text, elapsed, stdout, stderr)

    lines = extract_urls(stdout)
    if not lines:
        lines = extract_urls(stderr)
    count = _write_raw(out_dir, name, lines)
    return name, count, None

# ============================================================
# Organizer
# ============================================================
def organize_urls(input_files, output_dir, domain=None, exclude_static=False):
    if isinstance(domain, str):
        domains = {domain.lower().lstrip(".")}
    elif domain:
        domains = {d.lower().lstrip(".") for d in domain}
    else:
        domains = None

    buckets = defaultdict(set)
    all_urls = set()
    dropped = 0

    for path in input_files:
        try:
            text = path.read_text(errors="replace")
        except Exception as e:
            print(red(f"  [!] cannot read {path}: {e}"), file=sys.stderr)
            continue
        for raw in text.splitlines():
            u = normalize_url(raw)
            if u is None:
                continue
            if domains is not None:
                if not any(host_matches(u, d) for d in domains):
                    dropped += 1
                    continue
            ext = classify_url(u)
            if exclude_static and ext in STATIC_EXTS:
                continue
            buckets[ext].add(u)
            all_urls.add(u)

    output_dir.mkdir(parents=True, exist_ok=True)
    all_path = output_dir / "all_urls.txt"
    all_path.write_text("\n".join(sorted(all_urls)) + ("\n" if all_urls else ""))

    counts = []
    for ext, urls in buckets.items():
        (output_dir / f"{ext}.txt").write_text("\n".join(sorted(urls)) + "\n")
        counts.append((ext, len(urls)))
    counts.sort(key=lambda x: -x[1])

    return {"total_unique": len(all_urls), "buckets": counts,
            "all_path": all_path, "out_of_scope_dropped": dropped}


def print_summary(summary, out_dir, domain=None, verbose=True):
    print()
    if isinstance(domain, (list, set, tuple)):
        ds = sorted(domain)
        if len(ds) == 1:
            scope_label = f" (scope: {ds[0]})"
        elif len(ds) <= 3:
            scope_label = f" (scope: {', '.join(ds)})"
        else:
            scope_label = f" (scope: {', '.join(ds[:3])} +{len(ds)-3} more)"
    elif domain:
        scope_label = f" (scope: {domain})"
    else:
        scope_label = " (no domain filter)"

    print(bold(f"[*] Total unique URLs: {summary['total_unique']}") + dim(scope_label))
    if domain is not None:
        print(dim(f"    out-of-scope dropped: {summary['out_of_scope_dropped']}"))
    print(bold(f"[*] Buckets: {len(summary['buckets'])}"))
    print(dim(f"[*] Logs:    {out_dir / 'logs'}"))
    print()
    if not summary["buckets"]:
        print(yellow("  (no URLs organized)"))
        return
    if not verbose:
        return
    shown = summary["buckets"][:25]
    truncated = len(summary["buckets"]) - len(shown)
    width = max((len(e) for e, _ in summary["buckets"]), default=12)
    width = max(width, len("no_extension"))
    for ext, count in shown:
        print(f"  {ext:<{width}}  {dim(str(count).rjust(8))}  {out_dir / (ext + '.txt')}")
    if truncated:
        print(dim(f"  ... and {truncated} more"))
    print()
    print(f"[+] All URLs: {summary['all_path']}")

# ============================================================
# Multi-target helpers
# ============================================================
def _collect_targets(args):
    raw = list(args.target) if args.target else []
    if args.list:
        try:
            with open(args.list) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        raw.append(line)
        except FileNotFoundError:
            raise FileNotFoundError(f"target list not found: {args.list}")
    seen, out = set(), []
    for t in raw:
        if t not in seen:
            seen.add(t); out.append(t)
    return out


def _target_subdir(out_root, target_str):
    try:
        domain, _ = parse_target(target_str)
        domain = re.sub(r"[^A-Za-z0-9._-]", "_", domain)
        return out_root / domain
    except ValueError:
        return out_root / "_invalid"


def _scan_one_target(target_str, args, out_dir, idx, total):
    try:
        domain, url = parse_target(target_str)
    except ValueError as e:
        print(red(f"[!] invalid target {target_str!r}: {e}"), file=sys.stderr)
        return []

    raw_dir = out_dir / "raw"
    logs_dir = out_dir / "logs"
    raw_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)
    target = {"domain": domain, "url": url}
    scope = None if args.allow_out_of_scope else domain

    selected = [e.strip() for e in args.engines.split(",")] if args.engines else list(ENGINE_META)
    unknown = set(selected) - set(ENGINE_META)
    if unknown:
        print(red(f"[!] unknown engines: {', '.join(sorted(unknown))}"), file=sys.stderr)
        return []

    installed, missing = preflight(selected)
    if missing:
        print_install_hints(missing)
    if not installed:
        print(red(f"[!] No engines available for {target_str} — skipping"), file=sys.stderr)
        return []

    if total > 1:
        print(bold(f"\n=== [{idx}/{total}] {target_str} ===\n"))
    print(f"[*] Running {len(installed)} engine(s) for {cyan(target_str)}...\n")

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(installed)) as ex:
        futures = {
            ex.submit(run_engine, n, target, raw_dir, logs_dir,
                      args.timeout, args.profile,
                      proxy=args.proxy, user_agent=args.user_agent): n
            for n in installed
        }
        for fut in concurrent.futures.as_completed(futures):
            n = futures[fut]
            try:
                rname, count, err = fut.result()
                results.append((rname, count, err))
                prefix = "[!]" if err else "[+]"
                msg = err if err else f"{count} URLs"
                print((yellow if err else green)(f"  {prefix} {rname:14} {msg}"))
            except Exception as e:
                results.append((n, 0, f"crashed: {e}"))
                print(red(f"  [!] {n:14} crashed: {e}"), file=sys.stderr)

    manifest = [
        f"# urlhunter v{__version__}",
        f"# target:  {target_str}",
        f"# domain:  {domain}",
        f"# scope:   {scope or 'unrestricted'}",
        f"# profile: {args.profile}",
        f"# timeout: {args.timeout}s per engine",
    ]
    if args.proxy:
        manifest.append(f"# proxy:   {args.proxy}")
    if args.user_agent:
        manifest.append(f"# ua:      {args.user_agent}")
    manifest += ["", "ENGINE RESULTS", "=" * 60]
    for rname, count, err in sorted(results, key=lambda x: -x[1]):
        manifest.append(f"{rname:14} {('ERROR: ' + err) if err else f'{count} URLs'}")
    (logs_dir / "run.log").write_text("\n".join(manifest) + "\n")

    files = sorted(raw_dir.glob("*.txt"))
    if files:
        summary = organize_urls(files, out_dir, domain=scope,
                                exclude_static=args.exclude_static)
        print_summary(summary, out_dir, domain=scope, verbose=not args.quiet)
    return results

# ============================================================
# Commands
# ============================================================
def cmd_scan(args):
    if args.user_agent and args.user_agent.lower() == "chrome":
        args.user_agent = DEFAULT_CHROME_UA

    try:
        targets = _collect_targets(args)
    except FileNotFoundError as e:
        print(red(f"[!] {e}"), file=sys.stderr)
        return 2

    if not targets:
        print(red("[!] no target specified"), file=sys.stderr)
        print(red("    usage: urlhunter <target> [<target> ...] [flags]"), file=sys.stderr)
        print(red("           urlhunter -l targets.txt [flags]"), file=sys.stderr)
        return 2

    out_root = Path(args.output)
    single = len(targets) == 1

    selected = [e.strip() for e in args.engines.split(",")] if args.engines else list(ENGINE_META)
    unknown = set(selected) - set(ENGINE_META)
    if unknown:
        print(red(f"[!] unknown engines: {', '.join(sorted(unknown))}"), file=sys.stderr)
        print(yellow(f"    available: {', '.join(ENGINE_META)}"), file=sys.stderr)
        return 2

    if args.dry_run:
        print(bold(f"\nurlhunter v{__version__} — dry run\n"))
        print(f"[*] Targets: {len(targets)}")
        for t in targets:
            print(f"    {t}")
        print(f"\n[*] Profile: {cyan(args.profile)}")
        print(f"[*] Output:  {cyan(out_root)}")
        if args.proxy:
            print(f"[*] Proxy:   {cyan(args.proxy)}")
        if args.user_agent:
            ua_short = args.user_agent[:50] + ("..." if len(args.user_agent) > 50 else "")
            print(f"[*] UA:      {cyan(ua_short)}")
        if not single:
            print(f"[*] Mode:    multi-target (one subdirectory per target)")
        print()
        for t in targets:
            try:
                domain, url = parse_target(t)
            except ValueError as e:
                print(yellow(f"  [!] invalid target {t!r}: {e}"))
                continue
            target = {"domain": domain, "url": url}
            print(bold(f"  {t}"))
            for name in selected:
                argv, stdin_text = build_command(name, target, args.profile,
                                                 proxy=args.proxy,
                                                 user_agent=args.user_agent)
                if argv[0] == "HTTP":
                    print(f"    {cyan(' '.join(argv))}")
                elif stdin_text:
                    print(f"    {green('echo')} {stdin_text.strip()!r} | {cyan(' '.join(argv))}")
                else:
                    print(f"    {cyan(' '.join(argv))}")
            print()
        return 0

    run_started = time.time()
    print(bold(f"\nurlhunter v{__version__}"))
    print(f"[*] Targets: {len(targets)}")
    for t in targets:
        print(f"    {cyan(t)}")
    print(f"[*] Profile: {cyan(args.profile)}")
    print(f"[*] Output:  {cyan(out_root)}")
    print(f"[*] Engines: {cyan(', '.join(selected))}")
    print(f"[*] Timeout: {args.timeout}s per engine")
    if args.proxy:
        print(f"[*] Proxy:   {cyan(args.proxy)}")
    if args.user_agent:
        ua_short = args.user_agent[:50] + ("..." if len(args.user_agent) > 50 else "")
        print(f"[*] UA:      {cyan(ua_short)}")
    if not single:
        print(f"[*] Mode:    multi-target (one subdirectory per target)")
    print()

    overall_results = {}
    for i, t in enumerate(targets, 1):
        target_out = out_root if single else _target_subdir(out_root, t)
        overall_results[t] = _scan_one_target(t, args, target_out, i, len(targets))

    elapsed = time.time() - run_started

    if not single and args.merge:
        merged_dir = out_root / "_merged"
        merged_files = []
        all_domains = set()
        for t in targets:
            target_raw = _target_subdir(out_root, t) / "raw"
            if target_raw.exists():
                merged_files.extend(sorted(target_raw.glob("*.txt")))
            try:
                d, _ = parse_target(t)
                all_domains.add(d)
            except ValueError:
                pass
        if merged_files:
            scope_for_merge = None if args.allow_out_of_scope else sorted(all_domains)
            print(bold(f"\n=== Merging results across {len(targets)} targets ===\n"))
            summary = organize_urls(merged_files, merged_dir,
                                    domain=scope_for_merge,
                                    exclude_static=args.exclude_static)
            print_summary(summary, merged_dir, domain=scope_for_merge, verbose=not args.quiet)

    if not single:
        _write_multi_summary(out_root, targets, overall_results, elapsed, args)
        _print_multi_summary(out_root, targets, overall_results, elapsed)

    any_success = any(any(not err for _, _, err in r) for r in overall_results.values())
    return 0 if any_success else 1


def _write_multi_summary(out_root, targets, overall_results, elapsed, args):
    lines = [
        f"# urlhunter v{__version__} — multi-target summary",
        f"# targets: {len(targets)}",
        f"# profile: {args.profile}",
        f"# elapsed: {elapsed:.1f}s total",
    ]
    if args.proxy:
        lines.append(f"# proxy:   {args.proxy}")
    if args.user_agent:
        lines.append(f"# ua:      {args.user_agent}")
    lines += ["", "PER-TARGET RESULTS", "=" * 60]
    total_urls = 0
    for t in targets:
        res = overall_results.get(t, [])
        try:
            all_path = _target_subdir(out_root, t) / "all_urls.txt"
            count = len(all_path.read_text().splitlines()) if all_path.exists() else 0
        except Exception:
            count = 0
        total_urls += count
        success = any(not err for _, _, err in res) if res else False
        lines.append(f"{t:40} {'OK' if success else 'FAILED':8} {count} URLs")
    lines.append("")
    lines.append(f"TOTAL: {total_urls} unique URLs across {len(targets)} targets")
    (out_root / "_summary.log").write_text("\n".join(lines) + "\n")


def _print_multi_summary(out_root, targets, overall_results, elapsed):
    print(bold("\n\n=== MULTI-TARGET SUMMARY ===\n"))
    total_urls = 0
    for t in targets:
        res = overall_results.get(t, [])
        try:
            all_path = _target_subdir(out_root, t) / "all_urls.txt"
            count = len(all_path.read_text().splitlines()) if all_path.exists() else 0
        except Exception:
            count = 0
        total_urls += count
        success = any(not err for _, _, err in res) if res else False
        if success:
            print(f"  {green('✓')} {t:40} {dim(str(count).rjust(8))} URLs")
        else:
            print(f"  {red('✗')} {t:40} {red('failed')}")
    print()
    print(bold(f"[*] Total unique URLs: {total_urls}"))
    print(bold(f"[*] Elapsed: {elapsed:.1f}s"))
    print(f"[+] Summary: {out_root / '_summary.log'}")
    print()


def cmd_organize(args):
    files = []
    for inp in args.input:
        p = Path(inp)
        if p.is_dir():
            files.extend(sorted(p.glob("*.txt")))
        elif p.is_file():
            files.append(p)
        else:
            print(yellow(f"[!] not found, skipping: {inp}"), file=sys.stderr)
    if not files:
        print(red("[!] no input files found"), file=sys.stderr)
        return 1
    domain = None
    if args.domain:
        domain, _ = parse_target(args.domain)
    out_dir = Path(args.output)
    (out_dir / "logs").mkdir(parents=True, exist_ok=True)
    print(f"[*] Reading {len(files)} file(s)...")
    summary = organize_urls(files, out_dir, domain=domain,
                            exclude_static=args.exclude_static)
    print_summary(summary, out_dir, domain=domain, verbose=not args.quiet)
    return 0


def cmd_engines(_args=None):
    print(bold(f"\nurlhunter v{__version__} — engine status\n"))
    w = max(len(n) for n in ENGINE_META)
    for name, meta in ENGINE_META.items():
        if meta.get("type") == "http":
            print(f"  {name:<{w}}  {green('✓ builtin')}  {dim('http source (no install)')}")
            continue
        path = shutil.which(meta["binary"])
        status = green("✓ installed") if path else red("✗ missing  ")
        print(f"  {name:<{w}}  {status}  {dim(path or 'not in PATH')}")
    missing = [n for n, m in ENGINE_META.items()
               if m.get("type") != "http" and not shutil.which(m["binary"])]
    print_install_hints(missing)
    if not missing:
        print(dim("  No Chrome/Chromium required: profiles run katana without -hl.\n"))
    return 0


def cmd_doctor(_args=None):
    print(bold(f"\nurlhunter v{__version__} — doctor\n"))
    issues = 0

    py = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 8)
    print(f"  Python      {green('OK') if py_ok else red('FAIL')}   {py} (need >= 3.8)")
    if not py_ok:
        issues += 1

    print(f"\n  Engines")
    w = max(len(n) for n in ENGINE_META)
    for name, meta in ENGINE_META.items():
        if meta.get("type") == "http":
            print(f"    {name:<{w}}  {green('✓')}  {dim('http source (always available)')}")
            continue
        path = shutil.which(meta["binary"])
        if path:
            ver = _probe_version(meta["binary"])
            print(f"    {name:<{w}}  {green('✓')}  {dim(ver)}")
        else:
            print(f"    {name:<{w}}  {red('✗')}  {dim('not installed')}")
            print(f"    {' ' * w}     {cyan(INSTALL_HINTS[name])}")
            issues += 1

    chrome = (shutil.which("google-chrome") or shutil.which("chromium")
              or shutil.which("chromium-browser") or shutil.which("chrome"))
    if chrome:
        print(f"\n  Browser     {green('OK')}   {dim('detected (not used)')}")
    else:
        print(f"\n  Browser     {green('OK')}   {dim('not required, runs browser-free')}")

    proxy_tools = [(n, shutil.which(n)) for n in ("mitmdump", "mitmproxy", "burpsuite")]
    found = [n for n, p in proxy_tools if p]
    if found:
        print(f"  Proxy tool  {green('OK')}   {', '.join(found)}")
    else:
        print(f"  Proxy tool  {dim('none')}   {dim('optional: mitmproxy, needed only for WAF bypass')}")

    go_bin = Path.home() / "go" / "bin"
    if go_bin.exists():
        on_path = str(go_bin) in os.environ.get("PATH", "").split(os.pathsep)
        status = green("OK") if on_path else yellow("WARN")
        suffix = "" if on_path else dim(f"  (add: export PATH=$PATH:{go_bin})")
        print(f"  Go bin      {status}   {go_bin}{suffix}")
        if not on_path:
            issues += 1

    try:
        free_gb = shutil.disk_usage(".").free / (1024 ** 3)
        ok = free_gb > 0.5
        print(f"  Disk        {green('OK') if ok else yellow('LOW')}   {free_gb:.1f} GB free in cwd")
        if not ok:
            issues += 1
    except Exception:
        pass

    print()
    if issues:
        print(yellow(f"[!] {issues} issue(s) found — see above\n"))
        return 1
    print(green("[+] all checks passed\n"))
    return 0

# ============================================================
# CLI
# ============================================================
def build_scan_parser():
    p = argparse.ArgumentParser(
        prog="urlhunter",
        description="Multi-engine URL discovery + bucket-by-extension. "
                    "No headless browser required.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
sources:
  katana     active crawler (browser-free)
  gospider   active crawler
  urlfinder  passive
  gau        passive (wayback / otx / commoncrawl)
  cdx        passive (Wayback CDX API, builtin — no Go binary)

admin commands:
  urlhunter doctor                        Check prerequisites
  urlhunter engines                       Show which engines are installed
  urlhunter organize -i DIR -o DIR        Re-bucket existing raw/ output

scan examples:
  urlhunter example.com -o ./out
  urlhunter example.com example.org example.net -o ./out
  urlhunter -l targets.txt -o ./out
  urlhunter -l targets.txt --merge -o ./out
  urlhunter https://example.com -o ./out
  urlhunter example.com --profile lite
  urlhunter example.com -e gau,cdx
  urlhunter example.com --exclude-static
  urlhunter example.com --dry-run

cloudflare bypass (via mitmproxy or Burp):
  urlhunter example.com --proxy http://127.0.0.1:8081 --user-agent chrome
  urlhunter example.com --proxy http://127.0.0.1:8080 --user-agent chrome -e katana,gospider
""",
    )
    p.add_argument("target", nargs="*",
                   help="One or more domains/URLs to scan")
    p.add_argument("-l", "--list",
                   help="File with one target per line (# comments allowed)")
    p.add_argument("-o", "--output", default="./urlhunter-out",
                   help="Output directory (default: ./urlhunter-out)")
    p.add_argument("-e", "--engines",
                   help="Comma-separated engine names (default: all). "
                        "Available: katana,gospider,urlfinder,gau,cdx")
    p.add_argument("-p", "--profile", choices=sorted(PROFILES), default="aggressive",
                   help="Flag profile: aggressive (default) or lite")
    p.add_argument("-t", "--timeout", type=int, default=600,
                   help="Per-engine timeout in seconds (default: 600)")
    p.add_argument("--exclude-static", action="store_true",
                   help="Skip image/font/video/archive extensions")
    p.add_argument("--allow-out-of-scope", action="store_true",
                   help="Keep URLs that don't match the target domain (filter OFF)")
    p.add_argument("--merge", action="store_true",
                   help="Also write combined buckets to <output>/_merged/ (multi-target)")
    p.add_argument("--proxy",
                   help="HTTP proxy URL (e.g. http://127.0.0.1:8081)")
    p.add_argument("--user-agent",
                   help="Custom User-Agent (use 'chrome' for a recent Chrome UA)")
    p.add_argument("--dry-run", action="store_true",
                   help="Print the exact commands without executing")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="Suppress per-bucket summary")
    p.add_argument("-V", "--version", action="version", version=f"urlhunter {__version__}")
    return p


def build_organize_parser():
    p = argparse.ArgumentParser(
        prog="urlhunter organize",
        description="Re-bucket existing URL files without re-scanning.",
    )
    p.add_argument("-i", "--input", nargs="+", required=True,
                   help="Input file(s)/director(ies)")
    p.add_argument("-o", "--output", default="./urlhunter-out",
                   help="Output directory (default: ./urlhunter-out)")
    p.add_argument("--domain",
                   help="Keep only URLs on this domain/subdomains (recommended)")
    p.add_argument("--exclude-static", action="store_true")
    p.add_argument("-q", "--quiet", action="store_true")
    return p


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        build_scan_parser().print_help()
        return 0

    if argv[0] == "find":
        argv = argv[1:]
        if not argv:
            build_scan_parser().print_help()
            return 0

    first = argv[0]
    if first == "doctor":
        return cmd_doctor()
    if first == "engines":
        return cmd_engines()
    if first == "organize":
        return cmd_organize(build_organize_parser().parse_args(argv[1:]))

    return cmd_scan(build_scan_parser().parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
