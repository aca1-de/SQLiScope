# SQLiScope

> 本项目基于 [depycode/burpsuite_hack](https://github.com/depycode/burpsuite_hack) 二次开发，在原版 BurpSuite 插件的基础上重构为独立运行的桌面应用程序。

## 概述

一款 Web 漏洞扫描器，专注于 SQL 注入检测，提供友好的图形化界面。
支持原始 HTTP 请求包的粘贴提交、多线程并发扫描、HTML 报告生成。

## 功能特性

- **SQL 报错注入检测** — 覆盖 12 种数据库（MySQL、MSSQL、Oracle、PostgreSQL、DB2 等），基于错误信息正则匹配
- **SQL 布尔盲注检测** — 基于页面响应相似度对比，支持单引号、双引号、整数型、数字型多种注入上下文
- **动态相似度阈值** — 自动计算基线相似度，自适应动态页面，降低误报/漏报
- **随机内容去除** — 可配置正则过滤时间戳、随机 token 等动态内容，提升检测准确率
- **多线程并发扫描** — 默认 5 个 worker 线程，支持队列管理
- **HTML 报告生成** — 自动生成格式化的漏洞报告（报错注入 / 布尔盲注分开展示）
- **配置热加载** — 使用 watchdog 监控配置文件变更，无需重启
- **黑名单机制** — 支持配置黑名单 Host 和参数，跳过干扰目标

## 项目结构

```
SQLiScope/
├── main.py                     # 入口文件
├── start.bat                   # 一键启动脚本（CMD窗口）
├── start.vbs                   # 一键启动脚本（无窗口静默）
├── requirements.txt            # Python 依赖
├── core/
│   ├── scanner_engine.py       # 扫描引擎（线程池 + 任务队列）
│   ├── request_parser.py       # HTTP 原始请求包解析
│   ├── store.py                # 结果存储（线程安全）
│   ├── conf/settings.py        # 配置管理（INI + watchdog 热加载）
│   ├── plugins/
│   │   ├── sql_error.py        # SQL 报错注入检测插件
│   │   └── sql_bool.py         # SQL 布尔盲注检测插件
│   ├── rules/
│   │   ├── rules_sqli.py       # 数据库错误特征规则库
│   │   └── enums.py            # 枚举定义（数据库类型、漏洞类型）
│   └── utils/
│       ├── HttpWappalyzer.py   # HTTP 请求发送与参数处理
│       ├── diffpage.py         # 页面文本相似度计算
│       ├── diffpage_score.py   # 相似度评分封装
│       ├── outputer.py         # HTML 报告生成（Jinja2）
│       ├── timecalc.py         # 耗时统计装饰器
│       └── CommonLog.py        # 日志记录
├── ui/
│   ├── main_window.py          # 主窗口（菜单栏、状态栏、Notebook）
│   ├── manual_scan_panel.py    # 扫描主控面板
│   ├── results_panel.py        # 扫描结果与报告面板
│   └── settings_panel.py       # 系统设置面板
├── templates/                  # HTML 报告模板（Jinja2）
├── resources/
│   └── app.config              # 应用配置文件
├── logs/                       # 运行日志
└── reports/                    # 生成的 HTML 报告
```

## 运行环境

- Python 3.6+
- 依赖安装：

```bash
pip install -r requirements.txt
```

## 使用方法

### 一键启动

直接双击 `start.bat`（显示控制台）或 `start.vbs`（无窗口静默）。

### 手动启动

```bash
python main.py
```

### 使用流程

1. 在 **扫描主控** 标签页粘贴原始 HTTP 请求包
2. 点击 **提交扫描**，引擎自动检测 SQL 注入
3. 在 **扫描结果** 标签页查看发现的漏洞
4. 生成的 HTML 报告保存在 `reports/` 目录

### 配置说明

编辑 `resources/app.config` 或在 GUI 的 **系统设置** 面板中修改：

| 配置项 | 说明 | 默认值 |
|--------|------|--------|
| `TIMEOUT` | 请求超时（秒） | 60 |
| `SIMILAR` | 页面相似度阈值 | 0.93 |
| `COSINSCORE` | 随机内容检测余弦评分阈值 | 75 |
| `DUPLICATE_LENGTH` | 去重长度下限 | 5000 |
| `BLACK_HOSTS` | 黑名单域名（\|分隔） | 多个 |
| `BLACK_PARAMS` | 黑名单参数（\|分隔） | 多个 |
| `PROXY` | 是否使用代理 | NO |
| `REDIRECT` | 是否允许重定向 | false |

## 与原版的区别

- **独立运行**：无需 BurpSuite 环境，直接作为桌面应用启动
- **GUI 重设计**：重新排版所有面板，70/30 空间分割，引擎状态指示，布局自适应
- **代码清理**：移除 SSRF、RCE 等未完成模块，精简依赖
- **算法优化**：动态相似度阈值替代固定阈值，修复随机内容检测逻辑
- **线程安全**：多 Worker 并发写入加锁保护
- **HTTP 请求修复**：修复 URL 参数重复发送导致检测失效的 Bug

## License

本项目基于原 [depycode/burpsuite_hack](https://github.com/depycode/burpsuite_hack) 项目二次开发，遵循原项目开源协议。
