# CastPlus Protocol

基于 Rust 实现的华为 Cast+ 无线投屏接收端

仅限 HarmonyOS 2-4, 暂不支持 HarmonyOS 5 以上的系统

## 构建与运行

指定自定义 `ffplay` 路径示例：

```powershell
cargo build --release
cargo run -- <PC IPv4> <phone IPv4> [display name]
$env:FFPLAY = "C:\path\to\ffplay.exe"
cargo run -- 192.168.1.10 192.168.1.20 "My Windows PC"
```

- `<PC IPv4>`：本机局域网单播 IPv4 地址
- `<phone IPv4>`：手机局域网单播 IPv4 地址（不能与本机地址相同）
- `[display name]`：可选，手机端显示的设备名称，默认为 `CastPlus Windows`（1–63 字节 UTF-8，不含控制字符）

- 终端打印 6 位 `Cast+ PIN` 后，在手机端输入该 PIN 码完成配对。

- 投屏期间可在终端输入以下命令并回车：
   - `back`：发送返回键
   - `home`：发送主页键
   - `stop`：断开当前投屏会话
