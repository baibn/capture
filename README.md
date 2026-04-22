 我来根据优化后的脚本更新 README：

---

```markdown
# AndroidCapture

基于 [mitmproxy](https://mitmproxy.org/) 的 Android/iOS HTTPS 流量捕获工具，支持智能内容解析、敏感信息脱敏、WebSocket 抓包、结构化存储与灵活过滤。

## 功能特性

| 特性 | 说明 |
|:---|:---|
| 🎯 **智能过滤** | 内置黑名单 + 自定义白名单，精准捕获目标流量 |
| 🔒 **敏感脱敏** | 自动识别并脱敏 Token、Cookie、Password 等字段 |
| 📦 **内容解析** | 自动识别 JSON / Form / GraphQL / 二进制内容，超大小截断 |
| 🌐 **WebSocket 支持** | 完整捕获 WS/WSS 消息，区分收发方向 |
| 📁 **结构化存储** | 请求 / 响应 / 完整流 / WebSocket 分目录存储 |
| ⏱️ **性能统计** | 自动计算请求耗时，关闭时输出捕获统计 |
| 🎨 **彩色日志** | 终端彩色输出，状态码/耗时/WS 一目了然 |
| ⚙️ **命令行配置** | 支持 `--set` 参数动态调整配置，支持热重载 |
| 🧵 **线程安全** | LRU 缓存策略，防止内存泄漏 |
| 🔤 **多编码支持** | 自动识别 UTF-8 / GBK / GB2312 / Latin-1 |

## 快速开始

### 1. 环境准备

```bash
# 安装 mitmproxy
pip install mitmproxy

# 验证安装
mitmproxy --version
```

### 2. 安装 CA 证书

#### Android

```bash
# 启动 mitmproxy 生成证书
mitmproxy

# 推送证书到手机
adb push ~/.mitmproxy/mitmproxy-ca-cert.cer /sdcard/Download/
```

**手机端安装：**
1. 设置 → 安全 → 加密与凭证 → 安装证书 → CA 证书
2. 选择 `mitmproxy-ca-cert.cer`
3. 设置 WiFi 代理：服务器地址为电脑 IP，端口 `8080`

> ⚠️ **Android 7.0+**：App 默认不信任用户 CA 证书，需配合 SSL Pinning 绕过。

#### iPhone

```bash
# 启动 mitmproxy
mitmproxy
```

**手机端操作：**
1. 设置 Wi-Fi → 配置代理 → 手动 → 填写电脑 IP + 端口 `8080`
2. Safari 访问 `http://mitm.it` → 选择 Apple → 下载描述文件
3. 设置 → 通用 → VPN与设备管理 → 安装 mitmproxy 证书
4. **设置 → 通用 → 关于本机 → 证书信任设置 → 开启 mitmproxy 完全信任**

### 3. 启动捕获

```bash
# 基础使用
mitmproxy -s android_capture.py

# Web 界面版（推荐）
mitmweb -s android_capture.py --web-host 0.0.0.0 --web-port 8081

# 后台静默运行
mitmdump -s android_capture.py

# 只捕获特定域名
mitmproxy -s android_capture.py --set capture_hosts="api.example.com,app.example.com"

# 自定义保存目录和大小限制
mitmproxy -s android_capture.py --set capture_dir="./traffic" --set max_size=2097152

# 关闭脱敏（调试用）
mitmproxy -s android_capture.py --set anonymize=false
```

## 目录结构

```
captures/
├── requests/          # 请求数据（单独保存）
│   ├── a1b2c3d4_req.json
│   └── ...
├── responses/         # 响应数据（单独保存）
│   ├── a1b2c3d4_resp.json
│   └── ...
├── flows/             # 完整请求-响应流（推荐）
│   ├── a1b2c3d4.json
│   └── ...
├── websocket/         # WebSocket 消息
│   ├── ws_a1b2_1.json
│   └── ...
└── replay/            # 自动生成的重放脚本
    └── replay_a1b2.py
```

## 配置选项

| 选项 | 类型 | 默认值 | 说明 |
|:---|:---|:---|:---|
| `capture_dir` | string | `captures` | 捕获文件保存目录 |
| `capture_hosts` | string | `""` | 白名单域名，逗号分隔 |
| `max_size` | int | `1048576` | 最大捕获内容大小（字节） |
| `anonymize` | bool | `true` | 是否脱敏敏感信息 |

## 终端输出示例

```
[→] GET    api.example.com                /api/v1/user/info
[←]  200   api.example.com                /api/v1/user/info (45.23ms)

[→] POST   api.example.com                /api/v1/login
[←]  200   api.example.com                /api/v1/login (124.56ms)

[WS↑] WebSocket 连接 chat.example.com/socket
[WS→] chat.example.com                {"type":"ping","id":123}
[WS←] chat.example.com                {"type":"pong","id":123}
[WS×] WebSocket 关闭 chat.example.com/socket
```

## 数据格式

### HTTP 完整流 (`flows/xxxx.json`)

```json
{
  "meta": {
    "flow_id": "a1b2c3d4-e5f6789012345678",
    "request_time": "2026-04-22T15:55:01.123456",
    "response_time": "2026-04-22T15:55:01.168901",
    "duration_ms": 45.45
  },
  "request": {
    "method": "POST",
    "url": "https://api.example.com/v1/login",
    "url_parsed": {
      "scheme": "https",
      "host": "api.example.com",
      "port": 443,
      "path": "/v1/login",
      "query": {},
      "fragment": ""
    },
    "headers": {
      "content-type": "application/json",
      "authorization": "Bear****token"
    },
    "cookies": {},
    "content": {
      "username": "user@example.com",
      "password": "****"
    },
    "content_length": 56
  },
  "response": {
    "status_code": 200,
    "status_text": "OK",
    "headers": {
      "content-type": "application/json"
    },
    "content": {
      "code": 0,
      "data": {
        "access_token": "eyJ****last",
        "expires_in": 7200
      }
    },
    "content_length": 256,
    "content_type": "application/json"
  }
}
```

### WebSocket 消息 (`websocket/xxxx.json`)

```json
{
  "meta": {
    "flow_id": "ws_a1b2c3d4",
    "timestamp": "2026-04-22T15:55:30.123456",
    "direction": "client_to_server"
  },
  "message": {
    "type": "text",
    "content": "{\"action\":\"subscribe\",\"channel\":\"btc_usdt\"}",
    "is_text": true
  }
}
```

## 脱敏规则

以下字段（不区分大小写）会被自动脱敏：

| 字段 | 示例脱敏效果 |
|:---|:---|
| `password` | `****` |
| `token`, `access_token`, `refresh_token` | `eyJ****last`（保留头尾4位） |
| `authorization` | `Bear****token` |
| `cookie` | `session=****` |
| `api_key`, `apikey` | `****` |
| `jwt`, `bearer` | `****` |

> 使用 `--set anonymize=false` 可关闭脱敏。

## 内置黑名单

以下域名流量会被自动跳过：

- `google.com`, `googleapis.com`
- `firebase`, `crashlytics`
- `app-measurement`, `analytics`
- `umengcloud.com`, `umeng.com`

> 编辑脚本中 `ignore_hosts` 列表可自定义黑名单。

## SSL Pinning 绕过

如果目标 App 使用 SSL Pinning（证书固定），需要额外绕过：

### Android

```bash
# 1. 安装工具
pip install frida-tools objection

# 2. 下载 frida-server（需匹配手机架构）
# https://github.com/frida/frida/releases

# 3. 推送到手机并启动（需 root）
adb push frida-server-android-arm64 /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "/data/local/tmp/frida-server &"

# 4. 绕过目标 App
objection -g <包名> explore -q "android sslpinning disable"

# 示例
objection -g com.example.app explore -q "android sslpinning disable"
```

### iOS

```bash
# 需要越狱设备
objection -g <包名> explore -q "ios sslpinning disable"
```

### 通用 Frida 脚本

```javascript
// ssl_bypass.js
Java.perform(function() {
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    
    var TrustManager = Java.registerClass({
        name: 'com.example.TrustManager',
        implements: [X509TrustManager],
        methods: {
            checkClientTrusted: function() {},
            checkServerTrusted: function() {},
            getAcceptedIssuers: function() { return []; }
        }
    });
    
    var SSLContext_init = SSLContext.init.overload(
        '[Ljavax.net.ssl.KeyManager;', 
        '[Ljavax.net.ssl.TrustManager;', 
        'java.security.SecureRandom'
    );
    
    SSLContext_init.implementation = function(km, tm, random) {
        SSLContext_init.call(this, km, [TrustManager.$new()], random);
    };
    
    console.log("[*] SSL Pinning bypassed");
});
```

运行：
```bash
frida -U -f <包名> -l ssl_bypass.js --no-pause
```

## 常见问题

### Q: 为什么抓不到 HTTPS 包？

**排查步骤：**
1. 浏览器访问 `https://httpbin.org/get` 能否抓到？
   - ❌ 不能 → CA 证书未正确安装或未信任
   - ✅ 能 → 目标 App 有 SSL Pinning，需要绕过

2. Android 7.0+ 检查：证书是否安装在**系统分区**（用户证书不信任）

### Q: WebSocket 抓不到？

确保 mitmproxy 版本 >= 9.0，且 WebSocket 走的是标准 WS/WSS 端口（80/443）。

### Q: 中文显示乱码？

脚本已自动尝试 GBK/GB2312/Latin-1 解码。如果仍乱码，检查服务端返回的 `Content-Type` 是否包含正确的 `charset`。

### Q: 捕获内容太大怎么办？

```bash
# 调大限制（默认 1MB）
mitmproxy -s android_capture.py --set max_size=5242880  # 5MB

# 或调小限制，只保存元数据
mitmproxy -s android_capture.py --set max_size=1024
```

### Q: 如何只关注特定接口？

```bash
# 白名单模式
mitmproxy -s android_capture.py --set capture_hosts="api.example.com"

# 或在 mitmproxy 交互界面按 `f` 过滤
~u /api/v1/user       # URL 包含
~m POST               # POST 请求
~s 200                # 状态码 200
```

### Q: 出现 `Client TLS handshake failed`？

```
[15:55:40] Client TLS handshake failed. The client does not trust 
the proxy's certificate for xxx.com
```

**原因：** 客户端不信任 mitmproxy 的 CA 证书。

**解决：**
- 浏览器报错 → 重新安装并**信任**证书
- 只有特定 App 报错 → SSL Pinning，需要 Frida 绕过

## 依赖

- Python >= 3.8
- mitmproxy >= 9.0（支持 WebSocket）

```bash
pip install mitmproxy
```

## 许可证

MIT License
```

---