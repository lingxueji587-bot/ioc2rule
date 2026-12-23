# ioc2rule

[![ci](https://github.com/lingxueji587-bot/ioc2rule/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/ioc2rule/actions/workflows/ci.yml)

[English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | 한국어

IOC 목록(SHA-256 / SHA-1 / MD5 / 도메인 / IPv4 / URL)을
**YARA**, **Suricata**, **Sigma**, **Splunk SPL**, **Microsoft Defender XDR(KQL)**
탐지 규칙으로 변환합니다. 결정적 ID와 유형별 통계를 출력합니다.

> 방어 측 도구입니다. 샘플은 포함하지 않으며 다운로드하지도 않습니다.

## 지원 범위

| IOC 유형 | YARA | Suricata | Sigma | Splunk | Defender XDR KQL |
|---|---|---|---|---|---|
| SHA-256 / SHA-1 / MD5 | ✅ `hash.*` 규칙 | — | ✅ `Hashes` 필드 | ✅ 해시 필드 | ✅ `DeviceFileEvents` |
| 도메인 | ✅ ascii/wide | ✅ DNS 쿼리 + HTTP Host | ✅ `dns` 쿼리 | ✅ web/dns 필드 | ✅ `DeviceNetworkEvents` |
| IPv4 | ✅ ascii/wide | ✅ 출발/목적 | ✅ 방화벽 `dst_ip` | ✅ 출발/목적 | ✅ `RemoteIP` |
| URL | ✅ ascii/wide | ✅ `http.uri` | ✅ 프록시 `c-uri` | ✅ `url` / `cs-uri` | ✅ `RemoteUrl` |

## 설치

```bash
pip install .
# 설치 없이 바로 실행:
python -m ioc2rule --help
```

## 사용법

```bash
# 다섯 가지 형식으로 변환 (기본 출력 디렉터리 out)
ioc2rule convert examples/silverfox_iocs.txt --out out --name silverfox

# 형식과 Suricata sid 시작값 지정
ioc2rule convert iocs.txt --out rules --formats yara,sigma,kql --sid-base 9200000

# 파싱·통계만 (인식되지 않는 줄이 있으면 종료 코드 1)
ioc2rule check iocs.txt
```

출력: `ioc2rule_<name>_<format>.{yar,rules,yml,spl,kql}` 및
`ioc2rule_<name>_stats.json`.

### 입력 형식

한 줄에 IOC 하나(쉼표로 구분 가능). 빈 줄과 `#` 주석은 무시됩니다.
`type|value`로 유형을 강제할 수 있습니다(`sha256`, `sha1`, `md5`, `domain`, `ipv4`, `url`).

```
# hashes
6d6ba2bc9ad414837826f7278bc3e0116f1aeda02d0c2284ed65819f5d9180a8
# domains / ips / urls
2027mz.oss-cn-hangzhou.aliyuncs.com
8.218.106.149
https://2027mz.oss-cn-hangzhou.aliyuncs.com/gp.dat
domain|ss-cn-hangzhou.aliyuncs.com
```

## 생성되는 규칙

- **YARA** — `ioc2rule_domains`, `ioc2rule_urls`, `ioc2rule_ipv4` 문자열 규칙과
  `ioc2rule_sha256` / `ioc2rule_sha1` / `ioc2rule_md5` 해시 규칙
  (`import "hash"` 필요. hash 모듈이 포함된 YARA 빌드가 필요합니다).
- **Suricata** — `alert dns` / `alert http` / `alert ip` 규칙. SID는
  `--sid-base`(기본 9100000)부터 안정적인 순서로 할당됩니다. 해시 IOC는
  Suricata로 표현할 수 없어 건너뜁니다.
- **Sigma** — 범주별 규칙 1개(`dns`, `proxy`, `firewall`, `process_creation`),
  ID는 결정적 UUIDv5.
- **Splunk** — `index=*` 검색 2개(네트워크 + 해시 필드).
- **KQL** — `DeviceNetworkEvents`와 `DeviceFileEvents` 헌팅 쿼리.

## 검증

```bash
python -m unittest discover -s tests -v   # 10개 테스트
```

CI는 push마다 YAML 파싱, `yara-python`으로 YARA 컴파일, CLI 스모크 테스트를 실행합니다.

## 제한 사항

- YARA 문자열 매칭은 단순 ascii/wide `nocase`입니다. 일반 도메인은 오탐이
  생길 수 있으니 조건을 조정하세요.
- Sigma / Splunk / KQL 필드 이름은 일반적인 Windows 텔레메트리 관례를
  따릅니다. 사용하는 파이프라인에 맞게 `logsource` / 테이블 이름을 조정하세요.
- Suricata URL 규칙은 `http.uri`(scheme/host 없음)만 매칭합니다. 호스트 부분은
  도메인 규칙이 담당합니다.

## 라이선스

[Apache-2.0](LICENSE)
