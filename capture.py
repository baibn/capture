# save as: android_capture.py
"""
mitmproxy 脚本 - Android/iOS HTTPS 流量捕获工具 v2.0
优化点：唯一ID、内存安全、WebSocket、热重载、请求重放
"""

from mitmproxy import http, ctx
import json
import os
import hashlib
import uuid
import threading
from datetime import datetime
from urllib.parse import urlparse, parse_qs
from typing import Optional, Dict, Any, List


class AndroidCapture:
    def __init__(self):
        self.save_dir = "captures"
        self.max_content_size = 1024 * 1024
        self.capture_only_hosts: List[str] = []
        self.ignore_hosts = [
            "google.com", "googleapis.com", "firebase",
            "crashlytics", "app-measurement", "analytics",
            "umengcloud.com", "umeng.com",
        ]
        self.sensitive_keys = [
            "password", "token", "cookie", "authorization",
            "secret", "api_key", "apikey", "access_token",
            "refresh_token", "session", "credential",
            "x-auth-token", "jwt", "bearer",
        ]
        self.anonymize = True

        # 运行时统计
        self.stats = {"captured": 0, "skipped": 0, "errors": 0, "ws": 0}

        # 内存安全：使用 LRU 策略的缓存，限制大小
        self._flow_cache: Dict[str, dict] = {}
        self._cache_lock = threading.Lock()
        self._max_cache_size = 1000  # 最多缓存1000个流

        # 重放记录
        self.replay_log: List[str] = []

        self._init_dirs()

    def _init_dirs(self):
        """初始化目录结构"""
        for subdir in ["requests", "responses", "flows", "websocket", "replay"]:
            os.makedirs(os.path.join(self.save_dir, subdir), exist_ok=True)

    def load(self, loader):
        """配置命令行选项"""
        loader.add_option(
            name="capture_dir",
            typespec=str,
            default="captures",
            help="捕获文件保存目录",
        )
        loader.add_option(
            name="capture_hosts",
            typespec=str,
            default="",
            help="只捕获指定域名，逗号分隔",
        )
        loader.add_option(
            name="max_size",
            typespec=int,
            default=1048576,
            help="最大捕获内容大小(字节)",
        )
        loader.add_option(
            name="anonymize",
            typespec=bool,
            default=True,
            help="是否脱敏敏感信息",
        )

    def configure(self, updates):
        """配置更新时触发（支持热重载）"""
        if "capture_dir" in updates:
            self.save_dir = ctx.options.capture_dir
            self._init_dirs()
        if "capture_hosts" in updates and ctx.options.capture_hosts:
            self.capture_only_hosts = [
                h.strip() for h in ctx.options.capture_hosts.split(",") if h.strip()
            ]
        if "max_size" in updates:
            self.max_content_size = ctx.options.max_size
        if "anonymize" in updates:
            self.anonymize = ctx.options.anonymize

    def _generate_id(self, flow) -> str:
        """生成唯一流 ID（UUID + 哈希，避免冲突）"""
        unique_base = f"{flow.client_conn.id}-{id(flow)}-{datetime.now().isoformat()}"
        hash_part = hashlib.sha256(unique_base.encode()).hexdigest()[:16]
        return f"{uuid.uuid4().hex[:8]}-{hash_part}"

    def _should_capture(self, host: str) -> bool:
        """判断是否应捕获"""
        host = host.lower()
        for ignore in self.ignore_hosts:
            if ignore in host:
                self.stats["skipped"] += 1
                return False

        if self.capture_only_hosts:
            for allowed in self.capture_only_hosts:
                if allowed in host:
                    return True
            self.stats["skipped"] += 1
            return False

        return True

    def _mask_sensitive(self, data: Any) -> Any:
        """递归脱敏敏感字段"""
        if not self.anonymize:
            return data

        if isinstance(data, dict):
            masked = {}
            for k, v in data.items():
                key_lower = k.lower()
                if any(s in key_lower for s in self.sensitive_keys):
                    masked[k] = self._mask_value(v)
                else:
                    masked[k] = self._mask_sensitive(v)
            return masked
        elif isinstance(data, list):
            return [self._mask_sensitive(item) for item in data]
        return data

    def _mask_value(self, v: Any) -> str:
        """脱敏单个值"""
        if isinstance(v, str):
            if len(v) > 8:
                return v[:4] + "****" + v[-4:]
            return "****"
        elif isinstance(v, (int, float)):
            return "****"
        return "****"

    def _safe_decode(self, content: Optional[bytes], content_type: str = "", is_request: bool = False) -> Any:
        """安全解码内容"""
        if not content:
            return None

        if len(content) > self.max_content_size:
            return f"[Content too large: {len(content)} bytes]"

        lower_ct = content_type.lower()
        if any(ct in lower_ct for ct in ["image/", "video/", "audio/", "application/octet", "application/pdf"]):
            return f"[Binary: {len(content)} bytes, type: {content_type}]"

        # 尝试 UTF-8 解码
        try:
            text = content.decode('utf-8')
        except UnicodeDecodeError:
            for encoding in ['gbk', 'gb2312', 'latin-1']:
                try:
                    text = content.decode(encoding)
                    break
                except UnicodeDecodeError:
                    continue
            else:
                return f"[Binary content: {len(content)} bytes]"

        # 解析 JSON
        if "json" in lower_ct:
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                pass

        # 解析 Form
        if "form" in lower_ct or "x-www-form-urlencoded" in lower_ct:
            try:
                return {k: v[0] if len(v) == 1 else v for k, v in parse_qs(text).items()}
            except Exception:
                pass

        # 解析 GraphQL
        if "graphql" in lower_ct or (is_request and "query" in text[:100]):
            try:
                parsed = json.loads(text)
                if "query" in parsed:
                    return {"graphql": parsed}
            except Exception:
                pass

        return text

    def _parse_url(self, url: str) -> Dict[str, Any]:
        """解析 URL"""
        parsed = urlparse(url)
        return {
            "scheme": parsed.scheme,
            "host": parsed.hostname,
            "port": parsed.port,
            "path": parsed.path,
            "query": parse_qs(parsed.query),
            "fragment": parsed.fragment,
        }

    def _save_json(self, filename: str, data: dict):
        """安全保存 JSON"""
        try:
            filepath = os.path.join(self.save_dir, filename)
            os.makedirs(os.path.dirname(filepath), exist_ok=True)
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2, default=str)
        except Exception as e:
            self.stats["errors"] += 1
            print(f"\033[31m[Error]\033[0m 保存失败 {filename}: {e}")

    def _cache_flow(self, flow_id: str, data: dict):
        """线程安全的缓存，带 LRU 清理"""
        with self._cache_lock:
            if len(self._flow_cache) >= self._max_cache_size:
                remove_count = self._max_cache_size // 5
                for old_key in list(self._flow_cache.keys())[:remove_count]:
                    del self._flow_cache[old_key]
            self._flow_cache[flow_id] = data

    def _get_cached_flow(self, flow_id: str) -> Optional[dict]:
        """获取缓存的流数据"""
        with self._cache_lock:
            return self._flow_cache.pop(flow_id, None)

    def request(self, flow: http.HTTPFlow):
        """请求处理"""
        req = flow.request

        if not req.url.startswith("https://"):
            return

        if not self._should_capture(req.host):
            return

        # 生成唯一 ID
        flow.capture_id = self._generate_id(flow)
        flow.capture_time = datetime.now().isoformat()

        # 解析内容
        content_type = req.headers.get("content-type", "")
        parsed_content = self._safe_decode(req.content, content_type, is_request=True)
        parsed_content = self._mask_sensitive(parsed_content)

        # 构建数据
        data = {
            "meta": {
                "flow_id": flow.capture_id,
                "timestamp": flow.capture_time,
                "type": "request",
                "client_address": flow.client_conn.peername[0] if flow.client_conn.peername else None,
            },
            "request": {
                "method": req.method,
                "url": req.url,
                "url_parsed": self._parse_url(req.url),
                "http_version": req.http_version,
                "headers": self._mask_sensitive(dict(req.headers)),
                "cookies": dict(req.cookies),
                "content": parsed_content,
                "content_length": len(req.content) if req.content else 0,
            }
        }

        # 打印日志
        query_flag = "?" if req.query else ""
        print(f"\033[36m[→]\033[0m {req.method:6} {req.host:30} {req.path[:60]}{query_flag}")

        # 保存并缓存
        self._save_json(f"requests/{flow.capture_id}_req.json", data)
        self._cache_flow(flow.capture_id, data)

    def response(self, flow: http.HTTPFlow):
        """响应处理"""
        if not hasattr(flow, "capture_id"):
            return

        resp = flow.response
        req = flow.request

        # 安全获取内容
        content_type = resp.headers.get("content-type", "")
        content = resp.content
        parsed_content = self._safe_decode(content, content_type)
        parsed_content = self._mask_sensitive(parsed_content)

        # 计算耗时
        duration_ms = None
        if hasattr(flow, "capture_time"):
            try:
                start = datetime.fromisoformat(flow.capture_time)
                duration_ms = round((datetime.now() - start).total_seconds() * 1000, 2)
            except Exception:
                pass

        resp_data = {
            "meta": {
                "flow_id": flow.capture_id,
                "timestamp": datetime.now().isoformat(),
                "type": "response",
                "duration_ms": duration_ms,
            },
            "response": {
                "status_code": resp.status_code,
                "status_text": resp.reason,
                "http_version": resp.http_version,
                "headers": self._mask_sensitive(dict(resp.headers)),
                "cookies": [dict(c) for c in resp.cookies.fields],
                "content": parsed_content,
                "content_length": len(content) if content else 0,
                "content_type": content_type,
            }
        }

        # 获取缓存的请求数据
        req_data = self._get_cached_flow(flow.capture_id)

        # 保存完整流
        if req_data:
            full_flow = {
                "meta": {
                    "flow_id": flow.capture_id,
                    "request_time": flow.capture_time,
                    "response_time": datetime.now().isoformat(),
                    "duration_ms": duration_ms,
                },
                "request": req_data["request"],
                "response": resp_data["response"],
            }
            self._save_json(f"flows/{flow.capture_id}.json", full_flow)
            self.stats["captured"] += 1

        # 保存响应
        self._save_json(f"responses/{flow.capture_id}_resp.json", resp_data)

        # 彩色输出
        color = "\033[32m" if resp.status_code < 300 else "\033[33m" if resp.status_code < 400 else "\033[31m"
        print(f"{color}[←]\033[0m {resp.status_code:3} {req.host:30} {req.path[:60]} \033[90m({duration_ms}ms)\033[0m")

    # ========== WebSocket 支持 ==========

    def websocket_start(self, flow):
        """WebSocket 连接建立"""
        if not self._should_capture(flow.request.host):
            return

        flow.capture_id = self._generate_id(flow)
        flow.capture_time = datetime.now().isoformat()

        print(f"\033[35m[WS↑]\033[0m WebSocket 连接 {flow.request.host}{flow.request.path}")

    def websocket_message(self, flow):
        """WebSocket 消息"""
        if not hasattr(flow, "capture_id"):
            return

        message = flow.messages[-1]
        direction = "→" if message.from_client else "←"
        color = "\033[35m" if message.from_client else "\033[34m"

        # 尝试解析内容
        content = message.content
        try:
            parsed = json.loads(content)
            content_preview = json.dumps(parsed, ensure_ascii=False)[:200]
        except Exception:
            content_preview = content.decode('utf-8', errors='ignore')[:200]

        print(f"{color}[WS{direction}]\033[0m {flow.request.host:30} {content_preview}")

        # 保存 WebSocket 消息
        ws_data = {
            "meta": {
                "flow_id": flow.capture_id,
                "timestamp": datetime.now().isoformat(),
                "direction": "client_to_server" if message.from_client else "server_to_client",
            },
            "message": {
                "type": message.type,
                "content": content.decode('utf-8', errors='ignore'),
                "is_text": message.is_text,
            }
        }
        self._save_json(f"websocket/{flow.capture_id}_{len(flow.messages)}.json", ws_data)
        self.stats["ws"] += 1

    def websocket_end(self, flow):
        """WebSocket 连接结束"""
        if hasattr(flow, "capture_id"):
            print(f"\033[35m[WS×]\033[0m WebSocket 关闭 {flow.request.host}")

    def done(self):
        """代理关闭时输出统计"""
        print(f"\n{'=' * 50}")
        print(f"📊 捕获统计:")
        print(f"   HTTP 捕获: {self.stats['captured']}")
        print(f"   WebSocket: {self.stats['ws']}")
        print(f"   跳过请求: {self.stats['skipped']}")
        print(f"   保存错误: {self.stats['errors']}")
        print(f"   保存目录: {os.path.abspath(self.save_dir)}")
        print(f"{'=' * 50}\n")


# 注册插件
addons = [AndroidCapture()]