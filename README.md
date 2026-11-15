# OpenWrt Device Access Controller (ODAC)

[![CI](https://github.com/Cloudwhile/ODAC/actions/workflows/ci.yml/badge.svg)](https://github.com/Cloudwhile/ODAC/actions/workflows/ci.yml)
![OpenWrt](https://img.shields.io/badge/OpenWrt-25.12-00B5E2?logo=openwrt&logoColor=white)
![License](https://img.shields.io/badge/License-GPL--2.0--only-blue)

**ODAC** 是一个面向 **OpenWrt 25.12**（APK 包体系）的原生账号认证与单设备准入控制器（Captive Portal & Per-Device Admission Controller）。组件围绕隔离网段、Fail-Closed 防火墙守卫、事务式生命周期管理与 TLS 强制门户构建，在完成设备准入与持久化会话管理的同时，确保管理面与上行链路（WAN/WAN6）不被旁路包修改。

---

## 核心特性

- **原生 C 守护进程与持久化存储**：`odacd` 基于 SQLite（`/etc/odac/odac.db`）存储账号、设备绑定、会话状态与审计记录，支持 Argon2（`libargon2`）密码哈希与自定义带宽/额度策略。
- **持久化会话与旧设备自动淘汰**：默认会话时长 `604800` 秒（7 天）；同一账号超出最大在线设备上限时，自动淘汰最早接入的旧设备会话。
- **认证后门户锁定与无闪烁渲染**：门户前端配合预检脚本 `portal-pre.js` 与后端锁定策略，避免页面刷新时的文案回退闪烁；设备完成认证后非经重新验证流程（`#reverify-card` / `403` 锁定）不得重复进入登录表单。
- **Fail-Closed 事务式准入**：安装包默认保持禁用（`enabled '0'`），绝不主动改写网络配置。启用前执行环境隔离预检，放行前先行安装独立 `nftables` 守卫 `table inet odac_guard`，并在激活失败时按所有权记录精确回滚。
- **安全可审计的停用与卸载**：停用或移除时保留封闭守卫与持久化数据，阻止受控网段在无监管状态下意外放通；支持独立 LuCI Web 管理界面（`luci-app-device-access`）。

---

## 目录结构

```text
.
├── .github/workflows/
│   └── ci.yml                   # GitHub Actions 多架构 SDK 编译、校验与发布工作流
├── argon2/                      # libargon2 移植包配方（禁用 -march=native）
├── device-access/               # 核心控制器软件包
│   ├── src/                     # odacd、odacctl、odac-portal CGI 与平台/策略 C 源码
│   ├── files/
│   │   ├── etc/                 # UCI 默认配置、procd 服务脚本、httpd 与防火墙包含文件
│   │   ├── usr/libexec/         # odac-preflight / setup / remove / purge / firewall 等脚本
│   │   └── www/odac/            # 强制门户前端（index.html、portal-pre.js、portal.js、portal.css）
│   ├── CMakeLists.txt
│   └── Makefile
├── luci-app-device-access/      # 原生 LuCI 管理界面（总览、账号、设备、审批、带宽、WAN、设置）
├── odac-opennds/                # 受控版 openNDS 10.3.1 后端（默认禁用自启、DNS 隔离与 TPROXY 补丁）
├── scripts/                     # OpenWrt SDK 构建、包校验、CI 范围解析与快速验证脚本
│   ├── build-sdk.sh
│   ├── check-apk-content.py
│   ├── check-apk-elf.py
│   ├── fast-check.sh
│   ├── probe-environment.sh
│   ├── resolve-scope.sh
│   ├── targets.txt
│   └── verify-sdk.py
└── tests/
    ├── unit/                    # C 核心单元测试与边界回归测试（CTest）
    ├── platform/                # Linux netns / egress / tproxy 防火墙隔离测试与夹具
    ├── integration/             # 部署检查、配置任务、网络配置、DNS 与生命周期集成测试
    ├── frontend/                # 门户与 LuCI 前端视图 Node.js 测试（*.cjs）
    └── ci/                      # GitHub Actions 工作流、scope 解析与 APK 校验回归测试
```

---

## 架构与安全不变量

ODAC 在安装、启用、停用、恢复网络与清理数据之间建立了严格的边界约束：

| 机制 | 行为说明 |
| :--- | :--- |
| **惰性安装** | 安装 `device-access` 与 `odac-opennds` 不会自动开启服务，不会修改 `/etc/config/network`、WAN6 或 `fw4` 规则，也不附带原版 `opennds` 的 `uci-defaults`。 |
| **受控版 `odac-opennds`** | 固定基于 `opennds` `10.3.1`，通过 `100-isolate-shared-dns.patch` 移除共享 DNS/DHCP 生命周期干预，并通过 `200-tproxy-and-no-flowtable.patch` 允许经 Guard 校验的 TPROXY 流量通过且禁用 nds flowtable。 |
| **独立 TLS 与依赖解耦** | `device-access` 不硬编码 `libustream-mbedtls` / `-openssl` / `-wolfssl` 任一互斥变体，避免安装阶段替换路由器现有 `/lib/libustream-ssl.so` 导致 LuCI/APK HTTPS 失效；启用时由 `odac-preflight` 校验 TLS 能力，绝不静默降级为明文 HTTP。 |
| **管理面与上行链路隔离** | 激活时验证管理接口（`network.lan.device` / `br-lan`）未被 `ip nds_filter` 捕获，并验证 `network.wan6.proto` 未发生变更。 |
| **职责分离的退场流程** | `odac-setup --disable` 保留封闭守卫 `/etc/nftables.d/90-odac-retired.nft`；仅当受控接口管理状态关闭（`IFF_UP` 清零）后才允许执行 `--restore-network` 解除守卫。 |

### 默认 UCI 参数（`/etc/config/odac`）

| 选项 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `enabled` | `0` | 全局开关（必须通过 `odac-setup --enable` 激活） |
| `network` / `interface` / `zone` | `odac` / `br-odac` / `odac` | 受控网段、网桥接口与防火墙区域 |
| `gateway` | `192.168.30.1` | 受控网段网关 IP |
| `portal_port` / `portal_https_port` | `2080` / `8443` | 门户 HTTP / HTTPS 监听端口 |
| `database` / `db_max_kib` | `/etc/odac/odac.db` / `2048` | SQLite 数据库路径与容量上限（KiB） |
| `session_seconds` | `604800` | 单次会话有效时长（7 天） |
| `max_users` / `max_devices` / `max_sessions` | `200` / `500` / `64` | 账号、绑定设备与并发会话上限 |

---

## 软件包说明

| 包名 | 版本 | 说明 | 许可证 |
| :--- | :--- | :--- | :--- |
| `libargon2` | `20190702-1` | Argon2 密码哈希参考实现（可移植编译） | `CC0-1.0 OR Apache-2.0` |
| `odac-opennds` | `10.3.1-2` | 门控且隔离 DNS/WAN6 变更的 openNDS 后端（与 `opennds`、`nodogsplash` 互斥） | `GPL-2.0-or-later` |
| `device-access` | `0.1.0_rc2-1` | 核心 `odacd`、`odacctl`、`odac-portal`、防火墙守卫与门户前端（硬性依赖 `ip-full` 与 `odac-opennds >=10.3.1-r2`） | `GPL-2.0-only` |
| `luci-app-device-access` | `0.1.0_rc2-1` | LuCI Web 管理界面（`PKGARCH=all`） | `GPL-2.0-only` |

---

## 快速开始

> [!IMPORTANT]
> 请确保在**独立管理接口**（如 `br-lan`）上执行配置与验证，避免直接从待管控的接口（默认 `br-odac`）发起管理操作。

### 1. 环境预探（可选，只读）

在目标 OpenWrt 25.12 设备上运行只读探测脚本（不读取密钥与客户端日志）：

```sh
sh scripts/probe-environment.sh
```

### 2. 安装构建产物（APK）

在安装前建议先确认路由器已安装可用 TLS 提供者（如 `libustream-mbedtls`、`libustream-openssl` 或 `libustream-wolfssl`）与受控接口/防火墙区域规划；若使用本地构建产物，建议按依赖顺序或配合软件源索引执行安装：

```sh
apk add --allow-untrusted libargon2-*.apk odac-opennds-*.apk device-access-*.apk luci-app-device-access-*.apk
```

### 3. 常用运维命令

| 操作 | 命令 | 说明 |
| :--- | :--- | :--- |
| **启用管控** | `/usr/libexec/odac-setup --enable` | 执行预检、记录所有权、挂载 Fail-Closed 守卫、启动服务并验证 HTTPS 门户探活 |
| **停用管控** | `/usr/libexec/odac-setup --disable` | 停止服务并保留封闭守卫 `90-odac-retired.nft` 与数据，受控网络保持隔离 |
| **恢复原网络策略** | `/usr/libexec/odac-setup --restore-network` | 需先确保 ODAC 已停用且受控接口处于 down 状态，随后移除遗留封闭守卫 |
| **预演数据清理** | `/usr/libexec/odac-purge --dry-run` | 仅列出待清理数据库与 `/etc/config/odac`，不删除防火墙/守卫/证书 |
| **备份或确认清理数据** | `/usr/libexec/odac-purge --backup` 或 `--confirm --confirm-data` | 离线备份或永久清理数据库与配置（需先停用 ODAC） |
| **守护进程控制查询** | `printf '{}' \| odacctl --wait-ready` | 订阅并等待 `odacd` 控制套接字就绪（也可通过 `--socket PATH METHOD` 调用管理接口） |

---

## 使用 OpenWrt SDK 构建

仓库使用 Linux 下的官方 **OpenWrt 25.12.x SDK** 进行交叉编译：

```sh
sh scripts/build-sdk.sh /path/to/openwrt-sdk-25.12.x-<target>-<subtarget>_... <TARGET> <SUBTARGET>
```

[`scripts/targets.txt`](scripts/targets.txt) 中定义并经 CI 构建矩阵覆盖的目标平台包括：

- `x86/64`
- `mediatek/filogic`
- `bcm27xx/bcm2710`、`bcm27xx/bcm2712`
- `mvebu/cortexa72`、`mvebu/cortexa9`
- `armsr/armv8`、`armsr/armv7`
- `ipq40xx/generic`
- `ramips/mt7621`
- `ath79/generic`

---

## 测试与 CI 验证

提交变更前可执行一体化本地检查脚本：

```sh
sh scripts/fast-check.sh
```

可使用 `ODAC_FAST_BUILD_DIR` 自定义构建输出目录（例如 `ODAC_FAST_BUILD_DIR=/tmp/odac-build-fast sh scripts/fast-check.sh`）。脚本覆盖以下阶段：

1. **Shell 语法检查**：扫描仓库内所有脚本与 OpenWrt 服务脚本语法。
2. **原生 C 构建与单元测试**：通过 CMake 编译并运行 `ctest`（`tests/unit/` 与 `tests/platform/platform_test.c`）。
3. **CI 契约与构建逻辑回归测试**：`tests/ci/` 下全部校验脚本（工作流结构、依赖策略、scope 解析、APK 内容与 ELF 检查）。
4. **集成与配置测试**：`tests/integration/`（部署检查、网络配置、异步配置任务、openNDS DNS 隔离；在 root 环境下自动运行 `lifecycle_test.sh`）。
5. **前端测试**：`node --test tests/frontend/*.cjs`。
6. **平台防火墙隔离测试**：`sh tests/platform/run.sh`（基于 Linux `unshare` 测试 `netns` / `egress` / `tproxy` 规则行为）。

---

## 已知边界与注意事项

- **客户端代理或自定义 DNS 影响**：若接入客户端运行全局系统代理或私有 DNS 劫持工具（例如桌面代理软件接管本地 DNS），可能导致认证门户域名未由路由器 `dnsmasq` 解析，从而无法弹出或打开登录页；使用本地直连/路由器默认 DNS 即可恢复正常访问。
- **TLS 证书链责任**：`/usr/libexec/odac-setup --enable` 会校验实际监听端口返回的证书指纹并验证 HTTPS 门户可达；证书受客户端信任链认可由运维方配置的 `tls_cert` / `tls_key` 负责。
- **BusyBox `ip` 不兼容**：邻居表身份校验依赖 `ip-full`（iproute2）输出格式，`odac-preflight` 会拒绝使用 BusyBox `ip` applet 的环境。

---

## 许可证

仓库内各组件遵循各自目录下 `Makefile` 声明的开源许可证：

- `device-access`、`luci-app-device-access`: `GPL-2.0-only`
- `odac-opennds`: `GPL-2.0-or-later`
- `libargon2` (`argon2/`): `CC0-1.0 OR Apache-2.0`
