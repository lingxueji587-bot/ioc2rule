# ioc2rule

[![ci](https://github.com/lingxueji587-bot/ioc2rule/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/ioc2rule/actions/workflows/ci.yml)

[English](README.md) | [简体中文](README.zh-CN.md) | 日本語 | [한국어](README.ko.md)

IOC リスト（SHA-256 / SHA-1 / MD5 / ドメイン / IPv4 / URL）を
**YARA**、**Suricata**、**Sigma**、**Splunk SPL**、**Microsoft Defender XDR（KQL）**
の検知ルールへ変換します。決定論的な ID と種類別の統計を出力します。

> 防御側のツールのみです。サンプルは一切含まず、ダウンロードもしません。

## 対応表

| IOC の種類 | YARA | Suricata | Sigma | Splunk | Defender XDR KQL |
|---|---|---|---|---|---|
| SHA-256 / SHA-1 / MD5 | ✅ `hash.*` ルール | — | ✅ `Hashes` フィールド | ✅ ハッシュ系フィールド | ✅ `DeviceFileEvents` |
| ドメイン | ✅ ascii/wide | ✅ DNS クエリ + HTTP Host | ✅ `dns` クエリ | ✅ web/dns フィールド | ✅ `DeviceNetworkEvents` |
| IPv4 | ✅ ascii/wide | ✅ 送信元/宛先 | ✅ ファイアウォール `dst_ip` | ✅ 送信元/宛先 | ✅ `RemoteIP` |
| URL | ✅ ascii/wide | ✅ `http.uri` | ✅ プロキシ `c-uri` | ✅ `url` / `cs-uri` | ✅ `RemoteUrl` |

## インストール

```bash
pip install .
# インストールせずにそのまま実行することも可能：
python -m ioc2rule --help
```

## 使い方

```bash
# 全 5 形式へ変換（既定の出力先は out）
ioc2rule convert examples/silverfox_iocs.txt --out out --name silverfox

# 形式と Suricata sid の開始値を指定
ioc2rule convert iocs.txt --out rules --formats yara,sigma,kql --sid-base 9200000

# 解析と統計のみ（認識できない行があると終了コード 1）
ioc2rule check iocs.txt
```

出力: `ioc2rule_<name>_<format>.{yar,rules,yml,spl,kql}` と
`ioc2rule_<name>_stats.json`。

### 入力形式

1 行に 1 つの IOC（カンマ区切りも可）。空行と `#` コメントは無視されます。
`type|value` で種類を強制できます（`sha256`、`sha1`、`md5`、`domain`、`ipv4`、`url`）。

```
# hashes
6d6ba2bc9ad414837826f7278bc3e0116f1aeda02d0c2284ed65819f5d9180a8
# domains / ips / urls
2027mz.oss-cn-hangzhou.aliyuncs.com
8.218.106.149
https://2027mz.oss-cn-hangzhou.aliyuncs.com/gp.dat
domain|ss-cn-hangzhou.aliyuncs.com
```

## 生成されるルール

- **YARA** — `ioc2rule_domains` / `ioc2rule_urls` / `ioc2rule_ipv4` の文字列ルールと
  `ioc2rule_sha256` / `ioc2rule_sha1` / `ioc2rule_md5` のハッシュルール
  （`import "hash"` が必要。hash モジュール付きの YARA ビルドが必要です）。
- **Suricata** — `alert dns` / `alert http` / `alert ip` ルール。SID は
  `--sid-base`（既定 9100000）から安定順で割り当て。ハッシュ IOC は Suricata で
  表現できないためスキップされます。
- **Sigma** — カテゴリごとに 1 ルール（`dns`、`proxy`、`firewall`、`process_creation`）、
  ID は決定論的 UUIDv5。
- **Splunk** — `index=*` 検索 2 本（ネットワーク＋ハッシュフィールド）。
- **KQL** — `DeviceNetworkEvents` / `DeviceFileEvents` のハンティングクエリ。

## 検証

```bash
python -m unittest discover -s tests -v   # 10 テスト
```

CI は push ごとに YAML の解析、`yara-python` での YARA コンパイル、
CLI のスモークテストを実行します。

## 制限事項

- YARA の文字列一致は ascii/wide `nocase` の単純一致です。一般ドメインでは
  誤検知が出るため、条件を調整してください。
- Sigma / Splunk / KQL のフィールド名は一般的な Windows テレメトリの慣例に
  従っています。自組織のパイプラインに合わせて `logsource` やテーブル名を調整してください。
- Suricata の URL ルールは `http.uri`（scheme/host なし）のみを対象にします。
  ホスト部分はドメインルールが担当します。

## ライセンス

[Apache-2.0](LICENSE)
