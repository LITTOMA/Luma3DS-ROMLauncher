# 欧洲 OLD 3DS 2.x Process9 raw-image 架构边界

> 后续状态：本文定位的 `0x15C` 安全上限现已由专用 legacy2 载荷满足。实现、ABI
> 与验证记录见 `profile-2x-runtime.md`。下文保留最初的边界证据与禁止直接复用
> `0x1A0` 载荷的结论。

## 结论

2.x 不是“缺少一组固定地址”的普通 profile。它的 FSPXI command 45 后半段与
许多其他命令共享 literal pool，而当前 raw-image 主载荷恰好需要 `0x1A0` 字节。
直接覆盖 command 45 的前 `0x1A0` 会破坏外部处理器仍在读取的 17 个常量，属于
确定的启动期崩溃风险。

2.x 可以继续支持，但必须先把主载荷缩至安全前缀，或者将主体搬到另一块经过完整
引用审计的可执行区，仅在 command 45 前缀保留跳板。不能把 2.x 地址加入现有
profile 表后让用户试机。

## 样本

2.x Process9 加载基址为 `0x08030000`，与 4.x 以后的 `0x08028000` 不同。

| family | 样本 | 大小 | SHA-256 |
| --- | --- | ---: | --- |
| A | 2.0.0-2E OLD | `412684` | `630201E6FAE3CB4BB694018B2A77FCE6FBE301A8E3CEADFB9844F682A9A6595F` |
| B | 2.1.0-3E、2.1.0-4E OLD | `412940` | `CB5849EEFEC325691C1F0C4D801A2F8B38F88F34090B8E6C59AC38626820024A` |

2.1.0-0E 与 2.2.0-1E 当前归档没有可提取的 NATIVE_FIRM 内容，因此未计为新
Process9 样本。

## FSPXI command table

通过 dispatcher 的连续指针表和 Ghidra DATA 引用确认：

| 项目 | 2.0 | 2.1 |
| --- | ---: | ---: |
| 指针连续区起点 | `080866EC` | `080867D8` |
| FSPXI command table 基址 | `0808674C` | `08086838` |
| command 45 table cell | `08086800` | `080868EC` |
| command 45 handler | `08089650` | `0808973C` |
| command 46 handler | `08089894` | `08089980` |
| 原始 command 45 span | `0x244` | `0x244` |

command table 在连续区的 index 24 开始，command 45 是连续区 index 69，也就是
table index 45；这与后续版本的 table 语义一致。地址不是靠 handler 字节猜出的。

## 为什么 `0x1A0` 不能覆盖

Ghidra 对区间逐地址统计的结果：

| family | 审计区间 | 内部入边 | 外部入边 | 首个外部 literal read |
| --- | --- | ---: | ---: | ---: |
| 2.0 | `[08089650,080897F0)`，`0x1A0` | 9 | 18 | `080897AC` = start + `0x15C` |
| 2.1 | `[0808973C,080898DC)`，`0x1A0` | 9 | 18 | `08089898` = start + `0x15C` |
| 2.0 | 完整原 handler `0x244` | 11 | 75 | 同上 |
| 2.1 | 完整原 handler `0x244` | 11 | 75 | 同上 |

前 `0x1A0` 的 18 条外部入边包括 1 条 command-table 入口与 17 条来自其他处理器
的 READ 引用。真正不含共享 literal 的独占前缀只有 `0x15C`。当前主载荷大小
正是 `0x1A0`，超出安全容量 `0x44` 字节。

完整引用列表保存在：

- `profile-2.0-old-range-1a0.txt`
- `profile-2.0-old-range-full.txt`
- `profile-2.1-old-range-1a0.txt`
- `profile-2.1-old-range-full.txt`

## backend 零区

两族仍存在可用的 `0x80` 数据区候选：

| family | backend | 全零 | inbound refs | defined data | function overlap |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2.0 | `08092958..080929D7` | 是 | 0 | 0 | 0 |
| 2.1 | `08092A44..08092AC3` | 是 | 0 | 0 | 0 |

这只能证明 backend 数据区安全，不能补偿主可执行载荷缺少 `0x44` 字节，也不能
证明 4.x+ 的 allocator/open/state/content/digest ABI 在 2.x 中仍然存在。通用候选
扫描器对这些语义锚点全部 fail closed，只找到 backend；这是预期结果，不是扫描器
误报。

## 后续实现要求

2.x 支持至少需要：

1. 重新映射 2.x 的 SD IFile、installed-state、content 和 digest 路径，不能复用
   4.x+ 地址或结构假设；
2. 将 command 45 常驻跳板控制在 `0x15C` 内，或找到并审计另一块可执行区；
3. 保留所有共享 literal，从原 handler 退出路径正确返回；
4. 把 Process9 基址 `0x08030000` 纳入 profile/安装器，而不是继续假定
   `0x08028000`；
5. 在实机测试前，完整复核新覆盖区的入边、出边、literal pool 和 ARM/Thumb
   interworking。

因此 2.x 当前状态是“架构边界已定位、需要新 payload 设计”，不是“静态 profile
已可启用”。
