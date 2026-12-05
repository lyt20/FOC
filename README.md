# FOC

FOC - Freedom Of Communication
一款 去中心化 端对端非对称加密 即时通讯工具

——————————————————

本程序使用 端对端非对称加密 对每条通讯消息进行银行金库级加密

本程序无中心服务器 任何人都可以搭建并公开自己的节点服务器

以下为2个种子服务器地址：ws://a.foc.teft.us:8765/dchat  ws://b.foc.teft.us:8765/dchat

连接后自动获取更多服务器地址 只需其中一个服务器处于在线状态 便可与您的联系人互发消息

——————————————————

/Server为做中继节点的服务器脚本

/Windows为适用于Windows的全功能客户端代码

/Android为适用于安卓的全功能客户端代码


---

## 许可证

本项目采用 **GNU Affero General Public License v3.0 或（由你选择）任何更新版本**，
SPDX 标识 `AGPL-3.0-or-later`，全文见 [LICENSE](LICENSE)。

- 允许：运行、研究、修改、分发，**包括商业使用与收费**
- 附带专利授权（沿用 GPLv3 第 11 条）
- 强 copyleft：修改后对外分发，衍生作品必须同样以 AGPL 授权，并提供完整
  *Corresponding Source*（含构建脚本），不得附加额外限制
- 第 13 条：修改版若让用户通过网络远程交互（SaaS、Web 服务、托管中继等），
  必须**显著地**向所有远程用户提供该修改版对应源码的免费获取途径
- 不提供担保；不得闭源套壳后对外提供

本项目是 **OSI 认证开源 / FSF 自由软件**。版权人仍可另行授予专有（闭源）或
商业双许可，但已按 AGPL 发布的版本不可撤回。普通商业使用**无需**另行联系授权；
只有需要闭源专有授权或商业支持时才需洽谈。

> 关于 P2P 场景的说明：本项目各节点直接互连、用户彼此通信，单纯运行**未修改**
> 的节点不构成第 13 条下的「与修改版远程交互」。若你修改程序并对外提供中继、
> 托管或在线服务，请按第 13 条提供对应源码。

`Copyright (C) 2026 lyt20`（版权人信息请维护者确认后更新）。
第三方依赖仍按各自原许可证，不受 AGPL 约束，详见 [NOTICE](NOTICE)。

> **二进制分发**：发布 APK / 可执行包时，请把 `LICENSE` 与 `NOTICE`
> 一并随包提供，以同时满足 AGPL 的许可全文要求与 MIT 的版权声明保留要求。

## 目录结构

```
Server/linux.py         中继节点服务器脚本（Linux，只转发密文，不解密、不落库）
Windows/FOC.py          Windows / 全平台单文件客户端（CLI + 本地 Web 界面）
Windows/foc.ico         图标
Android/                Android 客户端（Chaquopy + Kotlin，Gradle 项目）
LICENSE                 GNU AGPL-3.0 许可全文
NOTICE                  第三方组件许可声明
CONTRIBUTING.md         贡献指南
.gitignore              防止误提交私密数据与签名密钥
```

`Windows/FOC.py` 与 `Android/app/src/main/python/FOC.py` 是同一份源码的两个副本，
改动时必须同步。

## 快速开始

**Windows 版**

```bash
cd Windows
python -m pip install websockets cryptography prompt_toolkit
python FOC.py
```

**中继节点**

```bash
python -m pip install websockets cryptography
python Server/linux.py init
python Server/linux.py start --listen 0.0.0.0:8765
```

**Android**

用 Android Studio 打开 `Android/`（Gradle 项目），配置 `ANDROID_HOME` 后构建。
注意：Android Gradle Plugin 不支持含中文等非 ASCII 字符的项目路径，请把仓库
clone 到纯英文目录再构建（仓库在 GitHub 上的路径本身是纯英文，不影响他人）。
发布请使用 **release 构建**（`debuggable=false`、已启用 R8 混淆），并自行配置签名密钥；
`local.properties`、`*.jks`、`keystore.properties` 均不入库。

## 安全与隐私提示

- 数据目录 `FOCDATA/` 内含加密身份、聊天库与收发文件，**永远不要提交或公开**。
- 忘记身份密码无法找回，只能删除数据目录重新生成身份。
- 本项目为静态代码审计过，但未做动态渗透与协议模糊测试，请在信任环境中评估后使用。
- 发现安全问题请先私有渠道报告，不要在公开 Issue 中贴出利用细节。

## 贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。
