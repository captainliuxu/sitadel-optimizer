# Sitadel Optimizer

基于开源项目 [Sitadel](https://github.com/shenril/Sitadel) 的二次开发版本，面向《信息安全》课程的类型四作业（优化已有开源软件）。

原始项目能用，但产出的报告不好用。这个版本改动的是**输出的可用性**，不是检测能力：让每条发现能定位到具体页面、有证据、能聚合、能评分、能和上一次对比。

## 改了什么

| 层 | 内容 |
|---|---|
| 度量 | 请求数、成功/失败/超时、响应延迟（均值与 P95）、分阶段耗时，写入报告的 `scan` 块 |
| 定位 | 响应头随爬取缓存（不增加请求），逐页审计；补齐 `plugin` / `url` / `evidence` 三处归因 |
| 聚合 | `--aggregate {endpoint,site}`，站点级折叠时同一问题只留一行，其余页面进 `other_urls` |
| 评分 | `100 × (1 − exp(−Σ(严重度×置信度×暴露)/K))`，权重外置在 `sitadel/data/scoring_weights.yml` |
| 呈现 | HTML 报告加元数据卡片、内联 SVG 环形图、OWASP 分类条形图、修复优先级分档 |
| 持久化 | SQLite 记录扫描历史，`--save` / `--list` / `--compare` 支持批次对比 |
| 工程 | 配置 schema 校验；外部命令缺失时登记为"未执行"而不是报错 |

## 与原始版本的对照

```
baseline-1.0   原始版本（业务代码 5,827 行）
85b8b96        度量采集 + 发现项定位
386dc3a        站点级聚合 + 可解释评分
79b8bfd        图表化报告 + 扫描历史
3546b6c        配置校验 + 未执行检查登记
```

查看全部改动：

```bash
git diff --stat baseline-1.0..HEAD     # 32 files, +2470 / -59
git log --oneline baseline-1.0..HEAD
```

## 实测数据

同一靶场（自建 Flask 10 页）、同机、`-r 0`、各跑三次取中位。

| 指标 | 原始版本 | 本版本 |
|---|---:|---:|
| URL 归因率 | 0% | 100% |
| 证据覆盖率 | 0% | 100% |
| 被检测页面数 | 1 | 8 |
| HTTP 请求数 | 32 | 32 |
| 报告条目数（站点级聚合） | 不支持 | 32 → 9 |
| 风险评分区分度 | 无评分 | 健康站点 5.0 / 问题站点 38.0 |
| 批次对比 | 覆盖旧报告 | 能识别「新增 0 / 已修复 1」 |
| pytest | 188 passed | 236 passed |

## 安装与使用

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .

# 基础扫描
sitadel http://127.0.0.1:3000 -r 0

# 出报告并入库
sitadel http://127.0.0.1:3000 -r 0 --format html --aggregate site \
        --db scan.db --save -o report.html

# 看历史、做对比
sitadel --list --db scan.db
sitadel http://127.0.0.1:3000 -r 0 --db scan.db --save --compare 0
```

## 兼容性

原有命令行参数全部保留。JSON 输出结构有升级（加了 `schema_version` / `tool` / `scan` 三个字段），需要老格式时加 `--json-legacy`。

## 边界

被动扫描器，只读取响应，不发送攻击载荷。注入类漏洞不在能力范围内，不能当漏扫工具使用。仅可用于已获授权的目标。

## 许可

原始项目为 GPL-3.0，本衍生版本沿用同一许可。
