# Process9 4.x–9.x 自动 profile 矩阵闭环

## 范围

本轮把 ARM9 运行时中已经实现的 4.x–9.x profile 正式映射到
`tools/firmware/Process9ProfileMatrix.psm1`。矩阵不按版本字符串启用补丁；每个
候选都必须在实际 `process9.bin` 中同时通过代码 ABI、helper、command 边界和
backend 安全区检查，并且整张表必须只有一个候选命中。

新增 13 个 descriptor：

- OLD 4.0–4.5；
- OLD 5.0、5.1；
- OLD 6.0–6.3；
- OLD 7.0–7.1、7.2；
- OLD 8.0–8.1；
- OLD 9.0–9.2、NEW 9.0；
- OLD/NEW 9.3–9.5；
- OLD/NEW 9.6–9.9。

加上既有 2.x、10.x、11.x 和新确认的 2.2 项，矩阵目前共有 30 个 runtime
descriptor。

## ABI 模板

历史 descriptor 不是把 10.x 地址机械替换掉，而是分成四种明确形状：

| 模板 | 系统族 | 关键差异 |
| --- | --- | --- |
| `4x` | 4.0–4.5 OLD | early-r5；digest helper 直接位于单一 vtable cell；4.x content/command 签名 |
| `pre6` | 5.0–5.1 OLD | early-r5；pre6 digest helper 与两个 wrapper call；pre9 command |
| `pre9` | 6.0–8.1 OLD | early-r5；early digest wrapper；pre9 command |
| `early9` | 9.0–9.5 OLD/NEW | early-r5；原 command 45 长 `0x1A8`，额外验证最后 8 字节 |
| `late` | 9.6+ OLD/NEW | late-r4；`0x1A0` command 45 |

所有模板还验证 allocator、no-op Release、outer-IFile capture、state post-init、
14 字节 invariant continuation 前缀、content selector、backend 前缀、完整
`0x80` 零区和后缀。continuation 后面的相对 BL 随布局变化，因此矩阵与运行时都
不把该位移错误地当成 ABI 常量。

## 样本验证

| 版本前缀 | 结果 | profile 数 |
| --- | ---: | ---: |
| 4.x | `5/5` | 1 |
| 5.x | `2/2` | 2 |
| 6.x | `4/4` | 1 |
| 7.x | `3/3` | 2 |
| 8.x | `2/2` | 1 |
| 9.x | `15/15` | 6 |

共 31 份 4.x–9.x Process9 样本通过，且每份都只有一个匹配。回归矩阵同时保持：

- 2.0/2.1 已取得样本 `3/3`；
- 2.2 已取得样本 `1/1`；
- 10.x `16/16`；
- 11.x `34/34`。

总计 85 份已提取二进制唯一命中。`2.2.0-1-E-OLD` 目录没有可提取的
`process9.bin`，不计入通过数，也不被描述为已有支持。

## Fail-closed 变异测试

分别翻转一个关键锚点的单个 bit：

| 被破坏锚点 | 原匹配数 | 变异后匹配数 |
| --- | ---: | ---: |
| 4.x digest vtable cell | 1 | 0 |
| 2.2 digest vtable cell | 1 | 0 |
| 2.2 共享 literal pool | 1 | 0 |
| 9.0 command 45 尾部 | 1 | 0 |
| 9.6 size compare | 1 | 0 |

这验证了三条架构不同的路径都会在关键证据不符时拒绝注入，而非仅凭目录名、版本号
或完整文件 SHA 接受。

## 尚未证明的范围

- 1.x、3.x 仍没有可用 Process9 样本；
- 4.x–8.x 当前主要是欧洲 OLD 样本，NEW 8.1 与其他地区不能从版本号外推；
- 除 11.17 成功基线外，历史 profile 仍需要对应真实系统上的分族实机测试。

因此本轮完成的是“现有运行时 profile 与离线证据闭环”，并不等同于已经完成
Luma 所有历史系统版本的兼容目标。
