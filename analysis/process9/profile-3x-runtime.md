# Process9 3.0 raw-image 运行时

## 结论

3.0.0-5 Old 3DS 的 Process9 与 1.x 属于同一套可复用的旧 ABI：它没有后来
固件中的 FSPXI command 45，也没有 2.x/4.x 以后使用的 RawFactory 路线。项目
因此让它复用碎片化 `legacy1` 后端，但所有地址、完整文件大小和状态虚表差异都
由独立 profile 描述，未知二进制不会按版本号猜测命中。

样本由任天堂 CDN 的初始 SAFE_MODE_FIRM v5632 提取；下载流程同时校验请求的
NATIVE_FIRM v5647 签名 TMD、映射后的 SAFE_MODE_FIRM 签名 TMD、ticket、内容
SHA-256 和 NCCH 魔数。初始 SAFE_MODE_FIRM 与 NATIVE_FIRM 的差异限于 FIRM
核心版本字段，因此这里使用其 Process9 作为对应二进制证据。保留的
`process9.bin` 大小为 370344 bytes，SHA-256 为
`2C03E0C286899491C57E6B4EEEE0FC632D942F0FBBA5A7875C779CAA0536BEEC`。
3.0.0-6 和 3.1.0-6 没有更新 NATIVE_FIRM，所以同一 v5647 profile 覆盖整个
公开 3.x 系统范围；这里的复用依据是实际 FIRM title version，而不是版本字符串。

## 运行时 profile

| 项目 | 3.0.0-5 |
| --- | --- |
| Process9 载入基址 | `08030000` |
| Process9 大小 | 370344 |
| allocator | `08063F0C` |
| FSPXI dispatcher | `0807E308` |
| SD IFile capture | `08043D2C` |
| installed-state hook | `08060A30` |
| installed-state vtable | `08087960` |
| vtable 第三项 | `080681D9` |

dispatcher、旧 IFile、installed-state 的 `0x44` 对象布局以及 vtable
`+0x68/+0x6c/+0x70` 三个内容方法都与 `legacy1` 的语义相同。3.0 的官方状态
虚表第三项是 `080681D9`，而 1.0/1.1 是 `08068221`；安装器和离线矩阵都把该
差异作为 profile 字段验证，不能互相误认。

## 安全覆盖区

3.0 同样把固定容量 payload 拆到 15 个零区。最终 Ghidra 范围审计记录在
`profile-3.0-legacy1-final-ranges.txt`；15 个实际安装区全部满足：

- `nonzero_bytes=0`
- `inbound_refs=0`
- `defined_data_count=0`
- `function_overlap_count=0`

ARM9 安装器在写入前还会逐字节重新验证所有零区，并验证 allocator、dispatcher、
capture/state 原指令以及官方状态虚表前四项和三个内容方法。任何一项不符即
fail closed。

## 验证状态

- 3.0 样本在完整 profile 矩阵中唯一命中 `retail-o3ds-3.0-layout-v1`；
- allocator、dispatcher、state 与三个内容方法已分别由 Ghidra 反编译确认 ABI；
- 3.x 走正常 `patchNativeFirm()`，由 `patchFirmlaunches()` 调用拆分后的
  `patchRawImageBackend()`；
- 仍缺真实 3.x 主机的运行时验证；
- 其他 3.x 系统修订只有在实际 Process9 的完整大小、所有锚点和 15 个零区完全
  相同时才会自动复用，不能仅凭系统版本号外推。
