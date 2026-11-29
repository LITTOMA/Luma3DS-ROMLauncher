# 欧洲 OLD 3DS 4.x–8.x Process9 raw-image 兼容性分析

## 结论

本批次完成了可取得的欧洲 OLD 3DS 4.0–8.1 NATIVE_FIRM / Process9 样本的
SHA 聚类、候选地址扫描、Ghidra 12.1.2 控制流核对，以及 command 45 与 backend
覆盖区的逐地址引用审计。

这些版本共形成 **7 个可实施的运行时 profile**：4.x 一个、5.x 两个、6.x
一个、7.x 两个、8.x 一个。它们都使用 `0x08028000` Process9 基址、`0x1A0`
command 45 覆盖区和 `0x80` backend 零区，但存在一个不能被普通地址重定位掩盖的
架构分界：

- 5.x–8.x 的 digest 验证由 mode 1 / mode 0 两个 wrapper 调用同一个 helper；
- 4.x 没有这两个 wrapper call site，digest helper 直接挂在对象 vtable 的 `+0x68`
  槽上；
- 4.x–8.x 的 content-size compare 都属于 `early-r5` ABI，不能复用当前
  10.x/11.x 的 `late-r4` hook；
- 所有代表样本的 command 45 只有 dispatcher/jump table 两条外部入口，且都只
  指向区间起点；backend 完整 `0x80` 范围均无引用、定义数据或函数重叠。

因此，5.x–8.x 可以在安装器加入 `early-r5` payload 后按 profile 重定位；4.x
还要增加 `single-vtable-helper` digest hook 类型。本报告只给出已验证的静态
兼容资料，没有修改运行时 profile、构建产物或设备上的 `boot.firm`。

## 样本与 profile 家族

| profile | 样本范围 | Process9 大小 | SHA-256 | digest 形态 |
| --- | --- | ---: | --- | --- |
| P1 | 4.0 | `462904` | `6E8046EF7B728DB3AC505AEFCFCCE279BBE537C6DD59E39656162C1669C7097C` | single-vtable |
| P1 | 4.1、4.2、4.4、4.5 | `462904` | `0D818A230C0BA090F4D10F36180911B867125C037875944D00B7BA86F192472B` | single-vtable |
| P2 | 5.0 | `449940` | `D36B074D0EE3B9BC52D6BAD0D78FD9C656F3CE5C44F54986BF8789E7CD1B41AC` | two-call-sites |
| P3 | 5.1 | `450068` | `9E8D6F29D3CFFEAC1941E5F5E15DFA441845D1849DEA038186B620222ABCA401` | two-call-sites |
| P4 | 6.0–6.3 | `449300` | `60AC93C7A75B60C93DF50A524ACB0E67A5717C609FCC1894AC16B3364A320F61` | two-call-sites |
| P5 | 7.0–7.1 | `449684` | `A3214CAB5E4700499EEDDAF6C9E77FE425367006DDFBECD369FB107A422983BB` | two-call-sites |
| P6 | 7.2 | `449684` | `7D09082F68508F8951359C904EC17790EF64F6DF7FAED0CEBB63AF799CB5FA6D` | two-call-sites |
| P7 | 8.0–8.1 | `450452` | `722CD2CE7C078E4058B97E90F4757817593196CD1BE7BA1B56ACB5E3FCC73FE5` | two-call-sites |

4.0 与 4.1–4.5 虽然完整 SHA 不同，但本补丁依赖的所有地址、指令和覆盖区逐项
一致，因而合并为同一运行时 profile。

8.1.0-0J NEW 更新包没有可提取的 NATIVE_FIRM CIA，不能作为 NEW 3DS 8.x
Process9 样本。当前 P7 只证明欧洲 OLD 8.x；不能据此宣称 NEW/其他区域同地址。

## 精确 profile 矩阵

下表地址均为对齐地址。作为 Thumb 函数指针写入 payload 时必须设置 bit 0；hook
site 本身保持对齐。

| 依赖 | P1 4.x | P2 5.0 | P3 5.1 | P4 6.x | P5 7.0–7.1 | P6 7.2 | P7 8.x |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| command 45 | `0808CCC4` | `08089F78` | `0808A008` | `08089DD8` | `08089F58` | `08089F5C` | `0808A23C` |
| command 46 | `0808CE64` | `0808A118` | `0808A1A8` | `08089F78` | `0808A0F8` | `0808A0FC` | `0808A3DC` |
| backend | `08096DB0` | `08093AF4` | `08093B88` | `08093888` | `08093A08` | `08093A0C` | `08093D04` |
| allocator (ARM) | `0802AD34` | `0802B18C` | `0802B18C` | `0802B1D0` | `0802B0F0` | `0802B0F0` | `0802B0F0` |
| no-op Release (Thumb) | `080286F8` | `08028780` | `08028780` | `08028A10` | `08028978` | `08028978` | `08028978` |
| outer-IFile capture site | `08079B5A` | `0807929A` | `08079302` | `08079366` | `080793AE` | `080793B2` | `08079632` |
| state post-init site | `08061906` | `0805FB22` | `0805FB1E` | `0805F8C6` | `0805F756` | `0805F75A` | `0805F162` |
| state continuation | `08061932` | `0805FB4E` | `0805FB4A` | `0805F8F2` | `0805F782` | `0805F786` | `0805F18E` |
| size compare site | `0806F43E` | `0806ED9E` | `0806ED9A` | `0806EDC2` | `0806EB22` | `0806EB26` | `0806ED22` |
| content selector site | `0806F300` | `0806EC98` | `0806EC94` | `0806ECBC` | `0806EA1C` | `0806EA20` | `0806EC1C` |
| digest helper | `0806F4CA` | `0806EE1A` | `0806EE16` | `0806EE40` | `0806EBA0` | `0806EBA4` | `0806EDA0` |
| digest mode-1 call | — | `0806EEB4` | `0806EEB0` | `0806EEF8` | `0806EC58` | `0806EC5C` | `0806EE58` |
| digest mode-0 call | — | `0806EFB4` | `0806EFB0` | `0806F070` | `0806EDD0` | `0806EDD4` | `0806EFD0` |
| digest vtable cell | `08095694` | — | — | — | — | — | — |

## 4.x digest 架构

4.x 的候选不是因为扫描器漏掉 mode 0 wrapper。Ghidra 反编译和 vtable 数据共同
证明：

- backend vtable 基址为 `0x0809562C`；
- `vtable + 0x68` 的 cell `0x08095694` 保存 Thumb 指针 `0x0806F4CB`；
- 对齐函数 `0x0806F4CA` 本身完成 digest 处理；
- `vtable + 0x6C` 指向 `0x0806C44D`，是通用 archive dispatcher，不是另一个
  digest 模式。

5.1 的对应表则在 `0x080923D4`，`+0x68` / `+0x6C` 分别指向 mode 1 / mode 0
wrapper。这个差异要求安装器显式区分：

```text
shared-helper-two-call-sites:
    patch wrapper mode1 BL
    patch wrapper mode0 BL

single-vtable-helper:
    patch one vtable method pointer
    preserve direct helper as fallback target
```

不能为 4.x 填入虚假的 mode-0 地址，也不能把 `+0x6C` dispatcher 改成 digest
hook。

## `early-r5` ABI

4.x–8.x 的 size compare 都匹配早期形状：

```text
4A40104300D0194C0299002903D0686A
eors r2, r1
orrs r0, r2
```

raw state 经 `r5` 到达，hook 必须保留这两个原始算术操作，并从 `r5` 相关状态
字段检查 raw tag。当前 10.x/11.x payload 的 `late-r4` 入口使用不同寄存器，不能
只重定位地址后直接复用。

## 覆盖区安全性

4.x–8.x 七个代表 profile 的 command 45 区间都是 `0x1A0`，command 46 紧随
其后。Ghidra 范围审计均确认：

- 10 条内部控制流引用；
- 2 条外部引用，分别来自 jump-table DATA 与 dispatcher computed jump；
- 两条外部引用都只指向 command 45 起点；
- 没有外部引用进入覆盖区内部地址；
- backend 的 `0x80` 字节全零，且全范围 0 引用、0 定义数据、0 函数重叠。

安装器仍需逐 profile 验证 command 45 起始签名、command 46 边界、backend 前缀、
完整零区与后缀；不能仅凭系统版本或完整 SHA 启用。

## 可重复资料与实装顺序

- 机器可读候选：`profile-4x-candidates.json` 至 `profile-8x-candidates.json`；
- 代表 Ghidra 输出：`profile-5.0-old-ghidra.txt`、`profile-6.0-old-ghidra.txt`、
  `profile-7.0-old-ghidra.txt`、`profile-8.0-old-ghidra.txt`；
- 覆盖区审计：对应的 `*-range.txt`；
- 4.x digest 证据：`profile-4.1-digest-helper.txt`、
  `profile-4.1-digest-mode0-actual.txt` 和 `profile-4.1-old-range.txt`。

## 后续实装状态更新

上述两种入口均已汇入 ARM9 运行时，并已加入
`tools/firmware/Process9ProfileMatrix.psm1` 的历史 ABI descriptor：4.x 采用
`single-vtable-helper`，5.x 采用 pre6 digest，6.x–8.x 采用 early-r5/pre9
command。当前欧洲样本的矩阵结果为 4.x `5/5`、5.x `2/2`、6.x `4/4`、
7.x `3/3`、8.x `2/2`，全部恰好命中一个 profile。破坏 4.x digest vtable
cell 后匹配数由 1 降为 0，证明该入口也参与 fail-closed 判定。未知二进制仍拒绝
注入；这些版本尚未取得早期系统实机运行证据。
