# Process9 1.0/1.1 raw-image 运行时

## 结论

1.0.0-0 与 1.1.0-1 的 Old 3DS Process9 已各自形成一个 fail-closed
运行时 profile。两份二进制的载入基址都是 `0x08030000`，但文件大小、分派器、
状态初始化函数以及可用零区不同，因此不能仅按“1.x”共用固定地址。

这两个版本没有后来固件中的 FSPXI command 45，也没有 2.x/4.x 以后使用的
RawFactory ABI。实现采用专用 `legacy1` 后端：

1. 在 FSPXI 分派器入口增加私有 command 45；其他命令从原函数第二条指令继续，
   不改变官方路径。
2. 在 ARM11 打开 ROM 文件后捕获已经完成初始化的 SD IFile，保持该 handle 到重启。
3. 配置命令为每个 raw TitleID 建立持久 entry，包含 RawArchive、RawFile、两份小
   vtable 和一份官方 installed-state vtable 克隆。
4. 只在请求 TitleID 精确命中 entry 时，将 installed-state 的 backing archive 和
   vtable 换成 raw 版本；普通已安装标题完全走官方对象。
5. RawArchive 忽略官方生成的 `.app` 路径，返回一个只读 RawFile；RawFile 把
   NCCH 逻辑偏移加到 ROM 分区基址，再尾调用被捕获 SD IFile 的官方 Read。
6. cloned state vtable 只替换 `+0x68/+0x6c/+0x70` 三个已安装内容管理方法，分别
   返回“1 个内容”“content id 0”和成功；其余方法仍是原版函数。

因此 1.x 仍然使用官方 NCCH/archive 上层逻辑，只替换最底层内容来源，没有把
ROM 当成物理卡带，也没有伪造全局 IFile vtable。

## 二进制 profile

| 项目 | 1.0.0-0 | 1.1.0-1 |
| --- | --- | --- |
| Process9 大小 | 370408 | 370504 |
| allocator | `080639E8` | `08063F98` |
| FSPXI dispatcher | `0807E318` | `0807E31C` |
| SD IFile capture | `08043D2C` | `08043D2C` |
| installed-state hook | `08060268` | `08060ABC` |
| installed-state vtable | `08087A00` | `080879FC` |

安装器同时检查完整文件大小、allocator 前 16 字节、dispatcher 前 32 字节、
capture/state hook 原指令、官方 vtable 前四槽和 `+0x68/+0x6c/+0x70` 三槽。
任一字节不符即拒绝安装。

## 分段载荷与安全区

1.x 没有一块足以容纳完整后端的连续空区。载荷被拆成 15 个固定容量片段：

| 片段 | 容量 |
| --- | ---: |
| primary | `0x80` |
| config validate / alloc / init | 各 `0x30` |
| config publish | `0x20` |
| state | `0x40` |
| read | `0x30` |
| bounds | `0x10` |
| dispatch / capture | 各 `0x20` |
| build archive / file / clone | 各 `0x30` |
| methods | `0x20` |
| get-size | `0x10` |

Ghidra 最终精确范围审计分别记录在：

- `profile-1.0-legacy1-final-ranges.txt`
- `profile-1.1-legacy1-final-ranges.txt`

每份报告都包含 15 个实际安装区；所有区间均为 `nonzero_bytes=0`、
`inbound_refs=0`、`defined_data_count=0`、`function_overlap_count=0`。
ARM9 安装器在写入前还会重新验证每个区间完整为零，并先生成全部跳转，最后才
提交两个 Thumb hook 和一个 ARM dispatcher branch，避免部分安装。

## ABI 证据

- 捕获对象是 1.x 的旧 IFile ABI：`+0x08 Release`、`+0x10 Read`、
  `+0x14 GetSize`。capture 点位于官方 OpenFile 已填好对象之后。
- installed-state 大小为 `0x44`：`+4` backing archive、`+8` media、
  `+0xc/+0x10` TitleID、`+0x14` discriminator、`+0x38` lock。
- `+0x68` 官方方法向调用者写内容数量；`+0x6c` 选择 content id；`+0x70`
  完成清理。这三槽是 raw archive 绕过 `.cmd/.app` 安装元数据所需的最小集合。
- 状态析构会调用 backing archive 的 `+0x0c`，所以 RawArchive 的对应方法是
  no-op；entry 和被 pin 的 SD IFile 在第一版中保持到重启，不支持热替换。

## 验证状态与限制

- `Process9ProfileMatrix.psm1` 对两份样本均为唯一命中，且会检查 15 个完整零区；
- 正常旧版 `NATIVE_FIRM1X2X` 启动路径会直接调用独立的
  `patchRawImageBackend()`；它不依赖该路径中被刻意禁用的 firmlaunch 补丁；
- ARM9 及全项目 Docker clean build 必须通过后才可生成测试固件；
- 目前是静态反编译、范围审计和构建证据，尚未在真实 1.0/1.1 主机上验证；
- 其他地区或修订版只有在所有锚点和精确文件大小命中时才会复用，否则保持
  fail closed。
