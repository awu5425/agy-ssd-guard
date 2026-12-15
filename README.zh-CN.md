# `agy-ssd-guard`

**零第三方依赖、零二进制魔改的 3+1 层主动防御插件，专治 Google Antigravity 后台 `task-*.log` 每秒全量重写导致的 $O(N^2)$ SSD 写放大。**

[English](README.md)

> **状态更新（2026-12-15）：已实测确认 Google Antigravity `v2.41.1` 修复该缺陷！**
> 在 `Windows 11 + Antigravity v2.41.1` 上注入 **`6.006 MB` 负载 + 6 次心跳**（`task-916.log`）实测：初始写入 `6.537 MB`，后续 6 拍增量分别为 `+0.156 / +0.156 / +0.156 / +2.286 / +1.628 / +0.156 MB`（**0 次 6 MB 级全量重写**，总写入倍率 `1.85x`，对比 `v2.40.0` 的 `6.75x–8x+`）。
> - 若你已升级到 **`Antigravity v2.41.1+`**，本插件已功成身退，可直接执行 `.\scripts\install.ps1 -Uninstall`（或 `./scripts/install.sh --uninstall`）无残留卸载；
> - 若你仍在 **`v2.40.0` 及更早版本**（或未打补丁的 CLI 版本），建议继续开启本看门狗直到升级完成。

![实测对比图](assets/x-cover-ssd-write-amp.jpg)

---

## 为什么做这个工具（已实测 `v2.40.0` 仍存在、`v2.41.1` 已修复）

在 **Google Antigravity** 中，当 `run_command` 转入后台运行后，`language_server` 会将子进程 stdout/stderr 缓存在内存里，并约每秒轮询一次——只要有哪怕几个字节的新增输出，就会**从头全量覆盖重写 `brain/<会话ID>/.system_generated/tasks/task-*.log`**，而不是使用增量追加（`O_APPEND`）或限制日志体积。

这是一个真实且严重的 $O(N^2)$ 硬盘磨损缺陷：一旦后台构建、开发服务器、`\r` 进度条或流式日志任务把单个文件推到数百 MB 乃至 GB 级，每次微小的输出刷新都会触发整文件全量重写。

### 本机真机实测（`Antigravity v2.40.0` · Windows 11）

直接监测 `language_server.exe` 的 `WriteTransferCount`：

| 测试场景 | 新增输出 / 负载 | `language_server.exe` 实际写盘增量 | 说明 |
| :--- | :--- | :--- | :--- |
| 7.5 秒手动对照 | 先输出 `1.994 MB`，随后 **5 次各追加 `13 B`（合计 `65 B`）** | **`16.629 MB`**（`+2.495`、`+2.620`、`+2.526`、`+4.019`、`+2.432`、`+2.538 MB`） | 渲染进程读取字节数几乎未动（`39.21 MB`），排除 IPC 管道干扰 |
| 自动化探针复测 | `2.000 MB` + 5 次心跳 tick | **`13.501 MB`**（**`6.75x`** 写放大） | `initialDeltaMB: 2.407`、`ticksDeltaMB: 11.095` → `VERDICT=STILL_AFFECTED` |

### 为什么常见的两个“偏方”无效

- **定时清空正在跑的 `task-*.log` 没用**：缓冲区留在 `language_server` 内存里，子进程不停，1 秒后又会整份重写回去。
- **把目录软链到 `D:` 盘往往没用**：多数电脑 `C:` 和 `D:` 在同一块物理 NVMe 闪存上（`Disk 0`），换分区无法减少物理磨损。

---

## 3+1 层防御架构

![架构图](assets/x-architecture-3plus1.jpg)

仅使用 Antigravity 官方 `hooks.json` / `rules/AGENTS.md` 接口与 Node.js 标准库实现：

1. **第 1 层 · 事前拦截（`PreToolUse`）**：
   - 拦截未重定向输出的 `IsDaemon: true` 常驻服务及 `WaitMsBeforeAsync <= 1000` 刻意后台命令（自动豁免插件自身探针）。
   - 拦截无界流命令（裸 `adb logcat`、`docker/kubectl/podman logs -f`、`tail -f`、`Get-Content -Wait`）。
   - 拦截无字节/列宽上限的递归搜索（`rg`、`grep -r`、`git grep`、`findstr /s`、递归 `Select-String`），点明仅靠 `head -n` 挡不住 245 MB 单行压缩 JSON；安全排除引号内字面量、比较符（`x > 0`）与裸 `2>&1`；应急放行可在命令末尾加 `# ssd-guard: allow`。
2. **第 2 层 · 阶梯会话预警 + 升级自动复测（`PreInvocation`, `invocationNum == 0`）**：
   - 按 `10 / 20 / 32 / 50 / 100+ MB` 阶梯对活跃 `task-*.log` 触发防抖告警，并换算持续覆写的 **`GB/hr` 估算写盘速率**，提醒 Agent 主动 `kill` 止损。
   - 每次开轮仅对 `language_server` 做 **`0.2 ms` `fs.statSync`（`size:mtimeMs`）**，一旦发现 Antigravity 升级或热修，首轮自动跑一次 `2.0 MB` 探针并将结果写入 `checked-version.json`（带 10 分钟防重冷却）。
3. **第 3 层 · 独立挂机硬熔断（`watchdog-daemon.cjs`）**：
   - 每 **3 秒**仅做 `stat` 元数据检查（**闲置严格 `0` 字节写盘**），随宿主退出自动退出；Windows 通过 `Win32_Process.Create` 脱离短命 Job Object。
   - 日志突破 **`32 MB`** 且仍在持续每秒覆写（或单次超 **`96 MB`**）时，**仅终止对应失控 shell 子进程树**（显式保护 MCP 服务、Sidecar 与 IDE 零误伤），随后将日志裁剪为「头 `256 KB` + 熔断横幅 + 尾 `256 KB`」。
4. **第 +1 层（可选）· 内存盘透明分流（`SessionStart`）**：配置 `ramdiskTasksDir`（如 `R:\agy-tasks`）后，新会话启动时免管理员权限自动将 `.system_generated/tasks` 指向内存盘，`conversations/*.db` 仍安全落盘 SSD。

---

## 快速安装、体检审计与卸载

### 方式一：Antigravity CLI 插件安装

```bash
agy plugin install https://github.com/awu5425/agy-ssd-guard
```

内置 `/agy-ssd-guard` Skill（[`skills/agy-ssd-guard/SKILL.md`](skills/agy-ssd-guard/SKILL.md)），可在对话中直接呼出体检、只读审计与旧日志清理。

### 方式二：Windows (PowerShell) — 安装插件并立即拉起看门狗

```powershell
git clone https://github.com/awu5425/agy-ssd-guard.git
cd agy-ssd-guard

.\scripts\install.ps1
.\scripts\install.ps1 -Status
.\scripts\install.ps1 -Audit
.\scripts\install.ps1 -CleanStale -MinMB 5 -OlderThanHours 24  # 默认仅 dry-run，加 -Apply 才删除

# 官方修复后一键无残留卸载：
.\scripts\install.ps1 -Uninstall
```

### 方式三：macOS / Linux (Bash)

```bash
git clone https://github.com/awu5425/agy-ssd-guard.git
cd agy-ssd-guard

chmod +x scripts/install.sh
./scripts/install.sh
./scripts/install.sh --status
./scripts/install.sh --audit
./scripts/install.sh --clean-stale --min-mb 5 --older-than-hours 24

# 卸载：
./scripts/install.sh --uninstall
```

---

## 平台支持矩阵

| 平台 | 支持状态 | 说明 |
| :--- | :--- | :--- |
| **Windows 11** | **已全链路真机实测** | 已在 `Antigravity v2.40.0` 完成 `PreToolUse` 拦截、`0 B` 闲置写盘（约 `24 MB` 内存 / `0.52%` 单核 CPU）、`2.80 MB` 失控子进程精准击杀与裁剪、以及模拟升级首轮自动探针验证。 |
| **Linux** | 实验性支持 | 已实现 POSIX `ps` 看门狗及 `/proc/<pid>/io` `write_bytes` 探针计数，尚待真实 Linux 桌面机实测。 |
| **macOS** | 实验性支持 | 第 1~3 层防御可用；`upgrade-probe.cjs` 在 macOS 无免提权进程写字节计数接口时会安全返回 `INCONCLUSIVE`。 |

---

## 测试

```bash
node --test tests/ssd-guard.test.cjs
```

全部 16 项测试均在临时目录隔离运行，不触碰真实 `~/.gemini` 配置，并已接入 GitHub Actions 三端 CI（Ubuntu / macOS / Windows，Node 20 & 22）。

## 致谢

- 感谢 [Google AI Developers Forum #208954（*Antigravity is about to kill my SSD*）](https://discuss.ai.google.dev/t/antigravity-is-about-to-kill-my-ssd/208954) 最先发现并细致取证披露 `LogProgress` 全量重写 `task-*.log` 缺陷。
- 感谢 [Eric Rolph (`eric-rolph/antigravity-ssd-guard`, MIT)](https://github.com/eric-rolph/antigravity-ssd-guard) 的同类社区防御实现，`v0.3.0` 中的无界递归搜索与 245 MB 单行压缩 JSON 门禁、`WaitMsBeforeAsync <= 1000` 后台门禁、阶梯 `GB/hr` 估算、只读盘点/安全清理 CLI 以及标准 `plugin.json` 打包均参考并吸收了其优秀思路。

## 开源协议

[MIT](LICENSE)
