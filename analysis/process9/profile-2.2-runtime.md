# Old 3DS 2.2 Process9 raw-image 运行时实现

## 状态

已从一张本地日版 MGS3D 卡带镜像的 update partition 7 提取完整
`0004013800000002`（OLD NATIVE_FIRM）。卡带 Card Info Header 声明 CVer
TitleID `000400DB00017202`（JPN）、version `v2088`；按 6/6/4 位规则解码为
`2.2.8`，而 CVer RomFS 的显示 micro 固定为 0，因此对应核心版本 2.2.0。
提取出的 NATIVE_FIRM title version 为 `v4595`，位于已知 2.1 `v3553` 与 3.0
`v5647` 之间，进一步确认这是 2.2 Process9，而不是 3.0。
静态分析表明它不是新的 payload ABI，而是 2.x `legacy2` 家族的第三种地址布局。
运行时表、离线 profile 矩阵和候选扫描器现已加入该布局。

截至 2026-08-12：真实样本唯一匹配、Ghidra 语义和覆盖区审计通过、负向变异测试
通过、Docker 全量 clean build 通过。尚未在运行 2.2 系统的真实主机上验证，因此状态
是“静态实现并 fail-closed”，不是实机兼容承诺。

## 来源与产物

| 项目 | 值 |
| --- | --- |
| 系统版本 | `2.2.0-4J OLD` |
| update partition | NCSD partition 7 |
| NATIVE_FIRM CIA | `0004013800000002.cia` |
| NATIVE_FIRM CIA SHA-256 | `B0F732564A93263193DDC992CCF526AB1EE80095573DE754BDDB812A620AD466` |
| Process9 load base | `08030000` |
| Process9 size | 413164 bytes |
| Process9 SHA-256 | `4432CE89A3E78FAFF3F2FFD578783C923B16FD19D33C22B546660C52A4355B92` |

完整 ROM 路径和 SHA、`3dstool` SHA、CIA/FIRM/CXI/exheader 哈希均保存在
`analysis/firmware/2.2.0-4-J-OLD/report.json`。分析器只保留 `process9.bin` 和报告；
ROM、update CFA、RomFS、其他 CIA 及 FIRM/CXI/exheader 中间件均未复制进项目。

## Profile 地址

| 接口 | 2.2.0-4J |
| --- | ---: |
| command 45 | `08089814` |
| backend | `08092B1C` |
| allocator (ARM) | `08068DAC` |
| no-op (Thumb) | `080555A8` |
| SD IFile 捕获点 | `0807541C` |
| InstalledState post-init | `08065012` |
| success continuation | `0806502C` |
| installed-content check | `08049412` |
| content-size compare | `0804953C` |
| digest helper | `080495D2` |
| digest vtable cell | `08091704` |

候选扫描器对 allocator 使用扩展到首个语义调用的 32 字节签名，排除了同一二进制中
另一个前 24 字节相同但用途不同的函数。其余九个代码锚点、digest vtable、command
边界和 backend 均为唯一候选。

## ABI 与覆盖区结论

Ghidra 12.1.2 确认：

- SD outer IFile 仍是 8 字节 `{vtable, inner}`；
- 捕获点位于 allocator 返回且 outer 两个字段均写入之后；
- NCCH 文件接口仍使用 vtable `+0x08` Release、`+0x10` Read、`+0x14` GetSize；
- state post-init、success continuation、installed-content、size 和 digest 路径与
  2.0/2.1 的寄存器及栈 ABI 相同；
- digest 仍由单一 vtable cell 直接指向 helper，而不是 4.x 以后的两 wrapper 形状。

command 45 的完整跨度是 `0x244`，但从 `start + 0x15C` 起存在 17 个由其他 PXI
handler 读取的共享 literal。Ghidra range audit 对前 `0x1A0` 找到 18 条外部入边：
一条到入口，另外 17 条全部落在 `+0x15C` 以后的共享数据。因此只能复用 legacy
主载荷的严格 `0x15C` 上限；backend `08092B1C..08092B9B` 为完整 0x80 字节零区，
无引用、无已定义数据、无函数重叠。

## 验证

- `retail-o3ds-2.2-layout-v1` 对真实样本：`1/1 PASS`，恰好一个匹配；
- 当前全部已提取 Process9：`85/85 PASS`，共 30 个 descriptor；
- 翻转 digest vtable 一个 bit：匹配数 `1 -> 0`；
- 翻转共享 literal pool 一个 bit：匹配数 `1 -> 0`；
- Docker `make clean` 后 `make -j2`：通过；
- ARM9 map：`rawImgLegacy2DiagPatch` 跨度 `0x15C`，backend 跨度 `0x80`；
- 工作区 `boot.firm`：332800 bytes，SHA-256
  `6EB90C5A31231DD427177CE4E76ECD1829FC6EC8A633CEBE829AE998963EB95A`。

该 `boot.firm` 只存在于工作区，没有复制到 SD 卡。剩余历史空白是 1.x 和 3.x，
以及尚未取得的其他地区 2.2 二进制；它们继续保持 fail-closed。
