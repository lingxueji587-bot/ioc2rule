# ioc2rule

[![ci](https://github.com/lingxueji587-bot/ioc2rule/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/ioc2rule/actions/workflows/ci.yml)

English | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

Turn a plain IOC list (SHA-256 / SHA-1 / MD5 / domains / IPv4 / URLs) into
detection rules for **YARA**, **Suricata**, **Sigma**, **Splunk SPL** and
**Microsoft Defender XDR (KQL)** — with deterministic IDs and per-type stats.

> Defensive tooling only. No samples are included or downloaded.

## What it does

| Input type | YARA | Suricata | Sigma | Splunk | Defender XDR KQL |
|---|---|---|---|---|---|
| SHA-256 / SHA-1 / MD5 | ✅ `hash.*` rule | — | ✅ `Hashes` field | ✅ hash fields | ✅ `DeviceFileEvents` |
| Domain | ✅ ascii/wide string | ✅ DNS query + HTTP host | ✅ `dns` query | ✅ web/dns fields | ✅ `DeviceNetworkEvents` |
| IPv4 | ✅ ascii/wide string | ✅ src/dst | ✅ firewall `dst_ip` | ✅ src/dst | ✅ `RemoteIP` |
| URL | ✅ ascii/wide string | ✅ `http.uri` | ✅ proxy `c-uri` | ✅ `url` / `cs-uri` | ✅ `RemoteUrl` |

## Install

```bash
pip install .
# or run directly from the checkout without installing:
python -m ioc2rule --help
```

## Usage

```bash
# convert (all five formats, default output directory "out")
ioc2rule convert examples/silverfox_iocs.txt --out out --name silverfox

# choose formats and Suricata sid base
ioc2rule convert iocs.txt --out rules --formats yara,sigma,kql --sid-base 9200000

# just parse / report (exit code 1 if any line was not recognised)
ioc2rule check iocs.txt
```

Output: `out/ioc2rule_<name>.yar` → actually files are named
`ioc2rule_<name>_<format>.{yar,rules,yml,spl,kql}` plus
`ioc2rule_<name>_stats.json`.

### Input format

One IOC per line (or comma separated). Blank lines and `#` comments are
ignored; `#` also starts an inline comment. Force a type with `type|value`
(`type` is one of `sha256`, `sha1`, `md5`, `domain`, `ipv4`, `url`).

```
# hashes
6d6ba2bc9ad414837826f7278bc3e0116f1aeda02d0c2284ed65819f5d9180a8
# domains / ips / urls
2027mz.oss-cn-hangzhou.aliyuncs.com
8.218.106.149
https://2027mz.oss-cn-hangzhou.aliyuncs.com/gp.dat
domain|ss-cn-hangzhou.aliyuncs.com
```

## Generated rules

- **YARA** — `ioc2rule_domains`, `ioc2rule_urls`, `ioc2rule_ipv4` string rules
  and `ioc2rule_sha256` / `ioc2rule_sha1` / `ioc2rule_md5` hash rules
  (`import "hash"`; requires a YARA build with the hash module).
- **Suricata** — `alert dns` / `alert http` / `alert ip` rules; Suricata SIDs
  start at `--sid-base` (default 9100000) and are assigned in a stable order.
  Hash IOCs are skipped because Suricata cannot match file hashes.
- **Sigma** — one rule per category (`dns`, `proxy`, `firewall`,
  `process_creation`), IDs are deterministic UUIDv5.
- **Splunk** — two `index=*` searches (network + hash fields).
- **KQL** — `DeviceNetworkEvents` and `DeviceFileEvents` hunting queries.

## Validation

```bash
python -m unittest discover -s tests -v   # 10 tests
```

CI parses the YAML, compiles the YARA rules with `yara-python` and runs a
CLI smoke test on every push.

## Limitations

- String matches in YARA are simple ascii/wide `nocase` matches — expect false
  positives on generic domains; tune with `condition` and your own triage.
- Sigma / Splunk / KQL field names follow common Windows telemetry
  conventions; adapt `logsource` / table names to your pipeline.
- URLs in Suricata are matched on `http.uri` (without scheme/host); domain rules
  cover the host part.

## License

[Apache-2.0](LICENSE)
