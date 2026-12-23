# ioc2rule

[![ci](https://github.com/lingxueji587-bot/ioc2rule/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/ioc2rule/actions/workflows/ci.yml)

[English](README.md) | 简体中文 | [日本語](README.ja.md) | [한국어](README.ko.md)

把一份普通 IOC 清单（SHA-256 / SHA-1 / MD5 / 域名 / IPv4 / URL）转换成
**YARA**、**Suricata**、**Sigma**、**Splunk SPL**、**Microsoft Defender XDR（KQL）**
检测规则，带确定性 ID 与分类统计。

> 仅防御侧工具，不包含也不下载任何样本。

## 能力对照

| IOC 类型 | YARA | Suricata | Sigma | Splunk | Defender XDR KQL |
|---|---|---|---|---|---|
| SHA-256 / SHA-1 / MD5 | ✅ `hash.*` 规则 | — | ✅ `Hashes` 字段 | ✅ 哈希字段 | ✅ `DeviceFileEvents` |
| 域名 | ✅ ascii/wide | ✅ DNS 查询 + HTTP Host | ✅ `dns` 查询 | ✅ web/dns 字段 | ✅ `DeviceNetworkEvents` |
| IPv4 | ✅ ascii/wide | ✅ 源/目的 | ✅ 防火墙 `dst_ip` | ✅ 源/目的 | ✅ `RemoteIP` |
| URL | ✅ ascii/wide | ✅ `http.uri` | ✅ 代理 `c-uri` | ✅ `url` / `cs-uri` | ✅ `RemoteUrl` |

## 安装

```bash
pip install .
# 也可以不安装直接运行：
python -m ioc2rule --help
```

## 用法

```bash
# 转换全部五种格式（默认输出到 out 目录）
ioc2rule convert examples/silverfox_iocs.txt --out out --name silverfox

# 指定格式与 Suricata sid 起始值
ioc2rule convert iocs.txt --out rules --formats yara,sigma,kql --sid-base 9200000

# 只做解析与统计（有无法识别的行时退出码为 1）
ioc2rule check iocs.txt
```

输出文件：`ioc2rule_<name>_<format>.{yar,rules,yml,spl,kql}` 以及
`ioc2rule_<name>_stats.json`。

### 输入格式

每行一个 IOC（或用逗号分隔）。空行与 `#` 注释忽略，`#` 也可作行内注释。
用 `type|value` 可强制指定类型（`sha256`、`sha1`、`md5`、`domain`、`ipv4`、`url`）。

```
# 哈希
6d6ba2bc9ad414837826f7278bc3e0116f1aeda02d0c2284ed65819f5d9180a8
# 域名 / IP / URL
2027mz.oss-cn-hangzhou.aliyuncs.com
8.218.106.149
https://2027mz.oss-cn-hangzhou.aliyuncs.com/gp.dat
domain|ss-cn-hangzhou.aliyuncs.com
```

## 生成的规则

- **YARA**：`ioc2rule_domains`、`ioc2rule_urls`、`ioc2rule_ipv4` 字符串规则，
  以及 `ioc2rule_sha256` / `ioc2rule_sha1` / `ioc2rule_md5` 哈希规则
  （`import "hash"`，需要带 hash 模块的 YARA 构建）。
- **Suricata**：`alert dns` / `alert http` / `alert ip` 规则；SID 从
  `--sid-base`（默认 9100000）起按稳定顺序分配。Suricata 不能匹配文件哈希，哈希类 IOC 会跳过。
- **Sigma**：按类别各生成一条（`dns`、`proxy`、`firewall`、`process_creation`），
  ID 为确定性 UUIDv5。
- **Splunk**：两条 `index=*` 搜索（网络字段 + 哈希字段）。
- **KQL**：`DeviceNetworkEvents` 与 `DeviceFileEvents` 狩猎查询。

## 验证

```bash
python -m unittest discover -s tests -v   # 10 个测试
```

CI 会在每次推送时解析 YAML、用 `yara-python` 编译 YARA 规则并跑 CLI 冒烟测试。

## 局限

- YARA 字符串匹配是简单的 ascii/wide `nocase`，通用域名会有误报，请按需调整条件。
- Sigma / Splunk / KQL 字段名按常见 Windows 遥测约定生成，请按自己的管道改 `logsource` / 表名。
- Suricata 的 URL 规则只匹配 `http.uri`（不含 scheme/host），主机部分由域名规则覆盖。

## 许可证

[Apache-2.0](LICENSE)
