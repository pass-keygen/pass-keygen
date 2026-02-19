# Pass-Keygen v1.0

**基于 WebAuthn PRF 的确定性私钥生成设计（Workspace = Passkey User， 支持 Root Secret 助记词导入 / 导出）**

---

## 1. 概述

Pass-Keygen 是一个确定性的命令行工具，用于从 **WebAuthn Passkey** 派生长期私钥（如 SSH、GPG、BIP39 等）。

与传统“随机生成并长期保存私钥”的模式不同，Pass-Keygen 将 Passkey 视为高熵、硬件保护的信任根，通过严格定义的密码学规则，在需要时**确定性地派生私钥材料并导出为文件**，而不是存储私钥本身。

在 **v1 版本中，Workspace 被建模为 WebAuthn credential 的 `user` 层级概念**，即：

> **不同 workspace 必须使用不同的 Passkey credential。**

---

## 2. 设计目标

* 私钥派生过程完全确定、可复现
* 工具本身无状态，不保存任何私钥
* 支持多设备环境下的密钥再生成
* Workspace 作为一级安全与身份边界
* 明确区分**身份边界**与**派生语义**
* Root Secret 可在用户明确确认下导入导出

---

## 3. 非目标

Pass-Keygen **不**试图解决以下问题：

* 单个 credential 下的多 workspace 管理
* 私钥代理（agent）或后台守护进程
* 私钥同步、托管或备份
* 密钥生命周期管理或自动轮换
* 密码找回或重置
* v1 中不提供算法选择能力

---

## 4. 核心设计原则

### 4.1 Workspace 即身份（Workspace = Credential）

* 每个 workspace 映射为一个独立的 WebAuthn credential
* Workspace 的创建、删除、禁用由 Passkey 管理生命周期
* Workspace 之间在密码学上完全隔离

Workspace 的边界等同于：

* 信任根边界
* 派生空间边界
* 安全审计边界

---

### 4.2 无状态（Stateless）

* 工具不存储任何私钥
* 不维护 workspace / key 索引数据库
* 所有密钥均可通过输入重新派生

---

### 4.3 确定性（Deterministic）

> **相同 credential + 相同密码 + 相同派生描述，必须生成相同密钥**

* 不使用随机数
* 不引入时间、设备 ID 等不稳定因素
* 派生规则完全由协议定义

---

### 4.4 显式信任边界

* WebAuthn 阶段：Workspace 级硬件身份验证
* 私钥导出后：退化为传统文件安全模型

所有写入磁盘的行为都必须：

* 显式提示用户
* 由用户确认
* 不允许静默或后台执行
* Root Secret 的导入 / 导出行为属于**信任模型的显式降级**，必须由用户确认。

---

### 4.5 密码作为 workspace 根级绑定因子

* 密码 **不是必须的**
* 密码为空字符串（empty string）视为合法状态
* 密码被直接绑定进根派生过程
* 忘记密码将导致对应派生路径**完全不可恢复**

---

## 5. 威胁模型

### 5.1 信任假设

* 操作系统可信
* Passkey 由 Secure Enclave / TPM 等保护
* WebAuthn 正确执行用户存在性验证（PIN / 生物识别）

---

### 5.2 攻击场景分析

| 场景 | 结果 |
|---|---|
| 获得某 workspace 的 Passkey | 仅可派生该 workspace 的密钥 |
| 获得密码但无 Passkey | 无法派生任何密钥 |
| 泄露某 workspace 私钥文件 | 不影响其他 workspace |
| 本地恶意软件 | 不在防御范围 |
| 泄露 Root Secret 助记词 | 该 workspace 的所有派生密钥完全暴露 |

---

## 6. 总体架构

```
┌────────────────────┐                         ┌────────────────────┐
│  WebAuthn Passkey  │                         │       助记词        │
│  (per workspace)   │                         │ (Mnemonic Import)  │
└─────────┬──────────┘                         └─────────┬──────────┘
          │ PRF (eval.first)                             │ BIP39 Decode
          └───────────────┐                  ┌───────────┘
                          ▼                  ▼
                    ┌────────────────────────────────┐
                    │        Root Secret (RS)         │
                    └───────────────┬────────────────┘
                                    │
                                    ▼
                                HKDF（域分离）
                                    ↓
                                派生密钥材料
                                    ↓
                               私钥序列化与导出
```

---

## 7. Workspace 与 WebAuthn User 建模

### 7.1 建模原则

* 每个 workspace 对应一个唯一的 WebAuthn `user.id`
* `user.id` 需全局稳定、不可复用
* `user.name` / `displayName` 用于 UX 展示（如 `alice@company-a`）

WebAuthn `user` 的变化 **必然导致新的 credential 创建**。

---

## 8. Root Secret（RS）的生成

### 8.1 WebAuthn PRF 扩展

Pass-Keygen 使用 **WebAuthn PRF Extension** 派生 Root Secret（RS）。

* 仅使用 `eval.first`
* v1 不使用 `eval.second`

```
RS = PRF(
  credential,
  eval.first = PRFInput
)
```

RS 与以下要素绑定：

* Workspace 对应的 Passkey credential
* 密码（包括 empty string）
* 协议版本 v1

---

### 8.2 密码绑定模型

密码被直接绑定进 PRF 输入。

```
password_norm  = UTF-8(NFKC(password))
password_hash = HEX(SHA-256(password_norm))
```

* 密码是可选的
* 未提供密码等价于 empty string
* 忘记密码会导致该 workspace 下的派生路径不可恢复

---

### 8.3 PRF 输入（Canonical）

PRFInput 被刻意设计为**不可扩展、不可组合、不可复用**的根级输入。

```
PRFInput :=
  "pass-keygen\n" ||
  password_hash
```

其中：

* 字符串 `"pass-keygen\n"` 为 ASCII 编码（13 字节）
* `password_hash` 为 SHA-256 的十六进制编码字符串（固定 64 个 ASCII 字符）

`password_hash` 的计算方式如下：

```
password_norm = UTF-8(NFKC(password))
password_hash = HEX(SHA-256(password_norm))
```

因此 `PRFInput` 的总长度固定为 13 + 64 = 77 字节。

若用户未提供密码，则定义：

```
password = ""
password_hash = HEX(SHA-256(""))
```

无论是否提供密码，`PRFInput` **始终由完全相同的结构组成**，仅内容不同。

> PRFInput 不使用 key-value、TLV 或长度前缀等结构，
> 其目的并非承载字段，而是提供一个稳定、单一用途的根级输入。

该字节序列直接作为 `eval.first` 传入浏览器。

浏览器将按照 WebAuthn 规范，自动执行以下上下文绑定哈希：

```
SHA-256("WebAuthn PRF" || 0x00 || PRFInput)
```

任何对 PRFInput 定义的修改 **必须** 通过引入新的协议版本完成。


---

### 8.4 Root Secret 属性

* RS 长度固定为 32 字节
* RS 不落盘、不缓存、不导出
* RS 与以下要素绑定：
  * Passkey credential
  * 密码（包括 empty string）
  * 协议版本 v1
* RS 仅在用户明确请求时可以：
  * 导出为助记词
  * 从助记词重新导入

---

## 9. 密钥派生（HKDF）

### 9.1 作用说明

HKDF 在 v1 中 **仅用于域分离和结构化扩展**，
**不承担密码处理职责**。

---

### 9.2 算法

* HKDF（RFC 5869）
* HMAC-SHA256

---

### 9.3 使用方式

```
PRK = HKDF-Extract(
  IKM  = RS,
  salt = empty string
)

DerivedKey = HKDF-Expand(
  PRK  = PRK,
  info = CanonicalInfo,
  L    = required_length
)
```

---

## 10. Key Descriptor（v1）

Key Descriptor 定义**派生语义本身**，是密码学输入的一部分。

v1 使用最小、但语义明确的字段集合。

```
(type, version, inputs)
```

### 10.1 字段说明

| 字段 | 含义 |
|---|---|
| type | 派生域（ssh、gpg、bip39 等） |
| version | 派生语义版本 |
| inputs.identity | 服务或用途标识 |

---

## 11. Canonical Info（派生 ABI）

### 11.1 定义

Canonical Info 定义派生 ABI，
在所有实现、平台中必须生成完全一致的字节序列。

---

### 11.2 编码格式（v1）

```
type=<value>
version=<value>
identity=<value>
```

规则：

* UTF-8
* Unicode NFKC 规范化
* 固定字段顺序
* 使用换行分隔
* 字段值中禁止包含换行

---

## 12. 算法选择（v1）

* v1 固定使用 **ed25519**
* 不提供算法参数
* 算法变更视为派生语义变更，必须通过新 `version` 引入

---

## 13. Manifest

### 13.1 定位与原则

Manifest 是**派生声明（derivation declaration）**，而不是执行计划。
Manifest 不描述 workspace。

* 描述要派生“什么密钥”
* 不描述“何时 / 在哪里 / 以何种条件执行”

Manifest **不得**：

* 包含密码或密码引用
* 包含环境变量或外部密钥输入
* 包含条件逻辑或平台分支

---

### 13.2 结构划分

Manifest 显式区分以下两类信息：

* `derive`：密码学派生语义（协议层）
* `export`：本地导出行为（I/O 层）

这两者在语义上严格解耦。

---

### 13.3 导出模式

`export` 支持三种模式：

| 模式 | 配置方式 | 说明 |
|---|---|---|
| 文件导出 | `path` + `mode`（可选） | 写入指定路径。密钥对类型（如 SSH）自动拆分为私钥文件和 `.pub` 公钥文件。`mode` 用于设置 Unix 文件权限 |
| 命令导出 | `command` | 通过管道将密钥数据写入指定命令的 stdin |
| 标准输出 | 不配置 `export` | 密钥数据直接输出到 stdout |

`path` 与 `command` 互斥，不可同时出现。

---

### 13.4 Manifest 示例（v1）

```yaml
version: 1

# 可选：username/workspace 若在 manifest 中配置，则授权页不可编辑
# username: alice
# workspace: company-a

keys:
  # 文件导出
  - derive:
      type: ssh
      version: v1
      inputs:
        identity: github.com
    export:
      - path: "~/.ssh/id_ed25519_github"
        mode: "0600"

  # 命令导出
  - derive:
      type: gpg
      version: v1
      inputs:
        identity: user@example.com
    export:
      - command: ["gpg", "--import", "--batch"]

  # 标准输出（无 export）
  - derive:
      type: bip39
      version: v1
      inputs:
        identity: ethereum
```

约束：

* `derive` 中的所有字段必须显式声明
* 不允许任何隐式默认或自动推断
* 不允许重复的 `(derive.type, derive.inputs.identity)` 组合
* `username` / `workspace` 可选；若在 manifest 中指定，则授权页不可修改

---

### 13.5 Manifest 来源

`--manifest` 参数同时接受本地文件路径和 HTTP/HTTPS URL。

* 当值以 `http://` 或 `https://` 开头时，通过 HTTP GET 下载 manifest 内容
* 否则按本地文件路径读取

可通过 `--manifest-http-header` 传入自定义 HTTP 请求头（格式为 `"Name: Value"`，可多次指定）：

```bash
pass-keygen \
  --manifest https://example.com/keys.yaml \
  --manifest-http-header "Authorization: Bearer xxx" \
  --manifest-http-header "X-Custom: value" \
  ssh --identity github.com
```

语义约束：

* `--manifest-http-header` 仅在 manifest 来源为 URL 时生效
* HTTP 响应必须返回 2xx 状态码，否则视为错误
* manifest 来源不影响派生语义，仅影响 manifest 的获取方式

---

## 14. CLI

### 14.1 语义映射

CLI 是 Manifest 的一种等价表达形式。


### 基本用法

```bash
pass-keygen [global flags] <type> --identity <value>
```

### 全局参数（Global Flags）

以下参数为 **全局参数**，适用于所有子命令与派生类型：

| 参数                | 作用                   |
| ------------------- | -------------------- |
| `--root-secret-from`| 指定 Root Secret 的获取方式 |
| `--with-password`   | 启用 workspace 级密码绑定   |
| `--username`        | 指定注册到 passkey 的用户名，默认取系统用户名 |
| `--workspace`       | 可选，指定注册到 passkey 的 workspace 名 |
| `--open-browser`    | 是否自动打开浏览器进行授权（默认 `true`） |
| `--force` / `-f`    | 覆盖已存在的密钥文件，不提示 |
---

### Root Secret 来源选择（`--root-secret-from`）

CLI 默认使用 **WebAuthn Passkey** 作为 Root Secret 来源。

```text
--root-secret-from=passkey        （默认）
--root-secret-from=recovery-code
```

语义规则：

* 未指定 `--root-secret-from` 时，默认等价于 `--root-secret-from=passkey`
* `--root-secret-from=recovery-code` 表示通过助记词导入 Root Secret
* Root Secret 的来源选择：

  * 不参与派生语义
  * 不进入 Manifest
  * 仅影响 RS 的获取方式
* 不允许同时指定多个 Root Secret 来源

---

### Workspace 密码绑定（`--with-password`）

`--with-password` 为 **可选的全局参数**，用于启用 workspace 级密码绑定。

* 未指定时，密码视为 **empty string**
* 指定 `--with-password` 时：

  * CLI 以交互方式提示用户输入密码
  * 输入不回显
  * 密码直接参与 Root Secret 派生
* 密码不会：

  * 出现在命令行参数中
  * 写入配置文件或 Manifest
  * 被工具持久化存储

---

### 示例

```bash
# 默认行为：Passkey + empty password
pass-keygen ssh --identity github.com

# 显式使用 Passkey（与默认等价）
pass-keygen ssh --identity github.com --root-secret-from=passkey

# 使用 Passkey + workspace 密码
pass-keygen ssh --identity github.com --with-password

# 使用助记词作为 Root Secret 来源
pass-keygen ssh --identity github.com --root-secret-from=recovery-code

# 使用助记词 + workspace 密码（注意：密码不影响助记词解码，仅参与后续派生）
pass-keygen ssh --identity github.com --root-secret-from=recovery-code --with-password
```

---

### 助记词输入行为（`--root-secret-from=recovery-code`）

当指定 `--root-secret-from=recovery-code` 时：

* 若 STDIN 连接到 TTY：

  * 进入交互模式
  * 提示用户输入 24 个助记词
  * 输入不回显
  * 支持空格或换行分隔
  * 校验 BIP-39 checksum
* 若 STDIN 非 TTY：

  * 从 STDIN 读取全部内容作为助记词输入

助记词 **不得**：

* 作为命令行参数出现
* 通过环境变量读取
* 写入 Manifest 或配置文件

---

### 语义保证

* `--root-secret-from` 与 `--with-password` 均为**执行时输入参数**
* 两者：

  * 不影响 Key Descriptor
  * 不进入 Manifest
  * 不改变 HKDF 或派生 ABI
* 派生结果唯一由：

  * Root Secret
  * 密码（若启用）
  * `(type, version, inputs)`
    决定

---

## 15. 私钥生成与导出

### 15.1 SSH（ed25519）

* 使用 32 字节派生 seed
* 生成标准 ed25519 密钥对
* 输出 OpenSSH 私钥格式
* 默认权限：0600

---

### 15.2 GPG（Ed25519 + Cv25519）

* 使用 sequoia-openpgp 库直接构建密钥
* 主密钥：Ed25519（签名 / 认证）
* 子密钥：Cv25519（加密），通过独立的 HKDF info（`type=gpg-encrypt`）派生
* 输出 ASCII Armor 格式到 stdout
* 密钥材料确定性派生，签名中的随机盐值不影响密钥本身的确定性

---

### 15.3 Mnemonic（bip39）

* 直接输出到 console
* 通过 web3 钱包导入

---

## 16. 明确不支持的功能

* 密码找回或重置
* agent / daemon 模式
* 静默运行或批量自动执行
* 私钥自动同步
* 密钥生命周期管理
* Root Secret 的自动保存或后台缓存

---

## 17. 协议级保证

在 Pass-Keygen v1 中，派生结果**唯一由以下因素决定**：

* Workspace 对应的 Passkey credential
* 密码（包括 empty string）
* `(type, version, inputs)`

任何一项变化，都会生成密码学上无关的全新私钥。

Root Secret 的导出与导入**不改变派生函数与派生结果的定义，仅改变 RS 的获取方式**。
---

## 18. 总结

Pass-Keygen v1 通过**严格收敛协议边界**：

* 只使用 WebAuthn PRF 的最小能力
* 将密码明确绑定在根派生层
* 使用 HKDF 构建清晰、可扩展的派生 ABI
* 明确区分派生语义与导出行为

最终得到一个：

> **偏身份边界、强隔离、可长期维护的 Passkey 派生系统。**

