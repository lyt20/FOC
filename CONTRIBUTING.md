# 贡献指南

## 前提

向本仓库提交 Issue / Pull Request 即表示你同意：你的贡献将按仓库根目录的
LICENSE（GNU AGPL v3.0 或任何更新版本，SPDX: AGPL-3.0-or-later）随项目一同
分发，且你有权以该许可授权这些内容。若你无法同意，请不要提交代码。

> 关于双许可：本仓库**未设置 CLA / 贡献者许可协议**，因此外部贡献默认仅按
> AGPL 授权，维护者不能单方面把含外部贡献的版本重新以专有许可发布。若后续
> 计划做商业双许可，需要先建立 CLA 流程。

## 提交前必做

1. **不要提交任何真实数据**：`FOCDATA/`、`identity.json`、`transport.json`、
   `*.db`、`foc.log`、聊天文件等。`.gitignore` 已列出主要规则，仍请自行核对。
2. **不要提交签名密钥**：`*.jks`、`keystore.properties`、`local.properties`
   （含本机 SDK 路径）绝不入库。
3. 不要提交构建产物（`build/`、`dist/`、`*.apk`）。
4. Python 代码改动后跑一次 `python -m py_compile <file>`。
5. `Windows/FOC.py` 与 `Android/app/src/main/python/FOC.py` 是同一份源码的副本，
   修改时必须同步，否则桌面端与 Android 端行为会不一致。
6. `Server/linux.py` 是中继节点脚本，与客户端共享协议；改动协议字段需同时评估两端兼容性。
7. 仓库内本项目源码文件均已带 `SPDX-License-Identifier: AGPL-3.0-or-later`
   版权头；新增源码文件请沿用同样格式（格式见 LICENSE 末尾
   "How to Apply These Terms to Your New Programs"）。Gradle wrapper 等第三方
   生成文件保留其原有许可声明，请勿改写。

## 开源义务提醒

若你修改本项目并**对外分发**，或以修改版**通过网络向用户提供服务**，
按 AGPL 第 13 条你必须同时提供该修改版的完整对应源码。请勿提交无法公开的
私有代码或密钥。

## 安全漏洞

请不要在公开 Issue 里贴出可直接利用的细节。建议先通过私有渠道联系维护者，
待修复发布后再公开。

## 许可证相关

本项目是 OSI 认证开源，**允许商业使用**；企业可直接使用而无需额外授权。
如需专有（闭源）授权或商业支持，请另行联系维护者。
